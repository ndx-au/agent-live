package grpcserver

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func extractCursorRooms(cursors []*agentlivev1.RoomCursor) []string {
	rooms := make([]string, 0, len(cursors))
	for _, rc := range cursors {
		if rc != nil && rc.GetRoom() != "" {
			rooms = append(rooms, rc.GetRoom())
		}
	}
	return rooms
}

// watchSubscriptionAuth monitors the shared auth.Verifier for live SIGHUP /
// Reload / UpdateRegistry transitions affecting an active authenticated
// subscription (FR-40). Whenever the principal's key is revoked, removed, or
// loses allowed_rooms access to any subscribed room, the returned child
// context is canceled immediately via event-driven channel wakeup (no polling
// sleeps) and authErr reports the triggering auth error.
//
// Callers MUST invoke stop() when the subscription returns so the watcher
// goroutine exits cleanly before the RPC handler finishes.
func (s *Server) watchSubscriptionAuth(parent context.Context, rooms []string) (subCtx context.Context, stop func(), authErr func() error) {
	if !s.AuthRequired() || s.verifier == nil {
		return parent, func() {}, func() error { return nil }
	}
	principal, ok := principalFromContext(parent)
	if !ok || principal.KeyID == "" {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		err := fmt.Errorf("%w: missing authenticated principal", auth.ErrUnauthenticated)
		return ctx, func() {}, func() error { return err }
	}

	roomScope := append([]string(nil), rooms...)
	keyID := principal.KeyID

	// Capture ReloadChan BEFORE evaluating current policy so no reload between
	// initial VerifyRequest and subscription start can be missed.
	reloadCh := s.verifier.ReloadChan()
	if err := s.verifier.CheckKeyRooms(keyID, roomScope); err != nil {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		return ctx, func() {}, func() error { return err }
	}

	ctx, cancel := context.WithCancel(parent)
	var revokedErr atomic.Pointer[error]
	done := make(chan struct{})

	go func() {
		defer close(done)
		ch := reloadCh
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				ch = s.verifier.ReloadChan()
				if err := s.verifier.CheckKeyRooms(keyID, roomScope); err != nil {
					e := err
					revokedErr.CompareAndSwap(nil, &e)
					cancel()
					return
				}
			}
		}
	}()

	stop = func() {
		cancel()
		<-done
	}
	authErr = func() error {
		if ep := revokedErr.Load(); ep != nil {
			return *ep
		}
		return nil
	}
	return ctx, stop, authErr
}

// logSubscriptionRevoked records a SEC-05-safe structured warning when a live
// subscription is terminated due to a registry reload.
func (s *Server) logSubscriptionRevoked(ctx context.Context, method string, rooms []string, err error) {
	keyID := ""
	if p, ok := principalFromContext(ctx); ok {
		keyID = p.KeyID
	}
	attrs := []any{
		"transport", string(s.cfg.Transport),
		"method", method,
		"key_id", keyID,
		"room", strings.Join(rooms, ","),
		"reason", authFailureReason(err),
		"grpc_code", status.Code(authErrToStatus(err)).String(),
	}
	if s.cfg.Transport == TransportUnix {
		if cred, ok := uds.PeerCredFromContext(ctx); ok {
			attrs = append(attrs, "uid", cred.UID)
		}
	}
	s.logger.Warn("subscription terminated after registry reload", attrs...)
}

// filterProtoRoomSummaries filters ListRooms summaries using the authenticated
// caller's effective allowed_rooms ACL (FR-41). Restricted keys see only
// permitted rooms and learn zero forbidden room names or statistics.
func (s *Server) filterProtoRoomSummaries(ctx context.Context, rooms []*agentlivev1.RoomSummary) ([]*agentlivev1.RoomSummary, error) {
	if !s.AuthRequired() {
		return rooms, nil
	}
	if s.verifier == nil {
		return nil, status.Error(codes.Unauthenticated, "authentication verifier unavailable")
	}
	principal, ok := principalFromContext(ctx)
	if !ok || principal.KeyID == "" {
		return nil, status.Error(codes.Unauthenticated, "missing authenticated principal")
	}
	if err := s.verifier.CheckKeyRooms(principal.KeyID, nil); err != nil {
		return nil, authErrToStatus(err)
	}
	if len(rooms) == 0 {
		return []*agentlivev1.RoomSummary{}, nil
	}
	names := make([]string, len(rooms))
	for i, r := range rooms {
		names[i] = r.GetRoom()
	}
	allowed := s.verifier.FilterPermittedRooms(principal.KeyID, names)
	if len(allowed) == 0 {
		return []*agentlivev1.RoomSummary{}, nil
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		allowedSet[name] = struct{}{}
	}
	filtered := make([]*agentlivev1.RoomSummary, 0, len(allowed))
	for _, r := range rooms {
		if _, ok := allowedSet[r.GetRoom()]; ok {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}
