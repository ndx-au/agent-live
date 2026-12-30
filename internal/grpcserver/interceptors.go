package grpcserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type principalCtxKey struct{}

func withPrincipal(ctx context.Context, p auth.Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFromContext(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(auth.Principal)
	return p, ok
}

func isHealthMethod(fullMethod string) bool {
	return strings.HasPrefix(fullMethod, "/grpc.health.v1.Health/")
}

func extractIncomingHeaders(ctx context.Context) (auth.RequestHeaders, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return auth.RequestHeaders{}, fmt.Errorf("%w: missing gRPC authentication metadata", auth.ErrUnauthenticated)
	}
	single := func(name string) (string, error) {
		vals := md.Get(name)
		if len(vals) == 0 {
			return "", nil
		}
		if len(vals) > 1 {
			return "", fmt.Errorf("%w: duplicate authentication metadata header %q", auth.ErrUnauthenticated, name)
		}
		return strings.TrimSpace(vals[0]), nil
	}
	keyID, err := single(auth.HeaderKey)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	ts, err := single(auth.HeaderTS)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	nonce, err := single(auth.HeaderNonce)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	sig, err := single(auth.HeaderSig)
	if err != nil {
		return auth.RequestHeaders{}, err
	}
	return auth.RequestHeaders{
		KeyID: keyID,
		TS:    ts,
		Nonce: nonce,
		Sig:   sig,
	}, nil
}

// extractRoomScope extracts all room scopes from a ChatService request for
// allowed_rooms ACL enforcement. Clear(all=true) requires explicit wildcard
// room capability ("*") enforced via auth.VerifyInput.RequireAllRooms.
func extractRoomScope(req any) (rooms []string, requireAllRooms bool) {
	switch r := req.(type) {
	case *agentlivev1.PostRequest:
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	case *agentlivev1.ReadRequest:
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	case *agentlivev1.TailRequest:
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	case *agentlivev1.WhoRequest:
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	case *agentlivev1.LeaveRequest:
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	case *agentlivev1.WaitRequest:
		rooms := make([]string, 0, len(r.GetRooms()))
		for _, rc := range r.GetRooms() {
			if rc != nil && rc.GetRoom() != "" {
				rooms = append(rooms, rc.GetRoom())
			}
		}
		return rooms, false
	case *agentlivev1.WatchRequest:
		rooms := make([]string, 0, len(r.GetRooms()))
		for _, rc := range r.GetRooms() {
			if rc != nil && rc.GetRoom() != "" {
				rooms = append(rooms, rc.GetRoom())
			}
		}
		return rooms, false
	case *agentlivev1.ClearRequest:
		if r.GetAll() {
			return nil, true
		}
		if r.GetRoom() != "" {
			return []string{r.GetRoom()}, false
		}
	}
	return nil, false
}

func safeRoomAttr(req any) string {
	switch r := req.(type) {
	case *agentlivev1.PostRequest:
		return r.GetRoom()
	case *agentlivev1.ReadRequest:
		return r.GetRoom()
	case *agentlivev1.TailRequest:
		return r.GetRoom()
	case *agentlivev1.WhoRequest:
		return r.GetRoom()
	case *agentlivev1.LeaveRequest:
		return r.GetRoom()
	case *agentlivev1.ClearRequest:
		if r.GetAll() {
			return "*"
		}
		return r.GetRoom()
	case *agentlivev1.WaitRequest:
		names := make([]string, 0, len(r.GetRooms()))
		for _, rc := range r.GetRooms() {
			if rc != nil && rc.GetRoom() != "" {
				names = append(names, rc.GetRoom())
			}
		}
		return strings.Join(names, ",")
	case *agentlivev1.WatchRequest:
		names := make([]string, 0, len(r.GetRooms()))
		for _, rc := range r.GetRooms() {
			if rc != nil && rc.GetRoom() != "" {
				names = append(names, rc.GetRoom())
			}
		}
		return strings.Join(names, ",")
	default:
		return ""
	}
}

func authFailureReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrPermissionDenied):
		return "room_denied"
	case errors.Is(err, auth.ErrKeyRevoked):
		return "key_revoked"
	case errors.Is(err, auth.ErrKeyNotFound):
		return "key_not_found"
	case errors.Is(err, auth.ErrReplayDetected):
		return "replay_detected"
	case errors.Is(err, auth.ErrReplayCacheFull):
		return "replay_cache_full"
	case errors.Is(err, auth.ErrClockSkew):
		return "clock_skew"
	default:
		return "unauthenticated"
	}
}

func (s *Server) verifyProtoRequest(ctx context.Context, fullMethod string, req any) (auth.Principal, error) {
	if s.cfg.InsecureNoAuth {
		return auth.Principal{}, nil
	}
	if s.verifier == nil {
		return auth.Principal{}, fmt.Errorf("%w: authentication verifier unavailable", auth.ErrUnauthenticated)
	}
	hdrs, err := extractIncomingHeaders(ctx)
	if err != nil {
		return auth.Principal{}, err
	}
	msg, ok := req.(proto.Message)
	if !ok {
		return auth.Principal{}, fmt.Errorf("%w: request is not a protobuf message", auth.ErrUnauthenticated)
	}
	body, err := MarshalCanonicalProto(msg)
	if err != nil {
		return auth.Principal{}, fmt.Errorf("%w: canonical proto serialization failed", auth.ErrUnauthenticated)
	}
	rooms, requireAllRooms := extractRoomScope(req)
	return s.verifier.VerifyRequest(auth.VerifyInput{
		Headers:         hdrs,
		Method:          AuthMethodGRPC,
		Target:          fullMethod,
		Body:            body,
		Rooms:           rooms,
		RequireAllRooms: requireAllRooms,
	})
}

func (s *Server) unaryAuthAndLogInterceptor(
	ctx context.Context,
	req any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	start := time.Now()
	cred, hasCred := uds.PeerCredFromContext(ctx)

	if !hasCred {
		s.logger.Warn("rpc rejected: missing kernel peer credentials",
			"method", info.FullMethod,
			"grpc_code", codes.Unauthenticated.String(),
		)
		return nil, status.Error(codes.Unauthenticated, "missing kernel peer credentials")
	}
	if isHealthMethod(info.FullMethod) {
		return handler(ctx, req)
	}

	var keyID string
	if !s.cfg.InsecureNoAuth {
		principal, err := s.verifyProtoRequest(ctx, info.FullMethod, req)
		if err != nil {
			hdrs, _ := extractIncomingHeaders(ctx)
			s.logger.Warn("rpc auth rejected",
				"method", info.FullMethod,
				"uid", cred.UID,
				"key_id", hdrs.KeyID,
				"room", safeRoomAttr(req),
				"reason", authFailureReason(err),
				"grpc_code", status.Code(authErrToStatus(err)).String(),
				"duration_ms", time.Since(start).Milliseconds(),
			)
			return nil, authErrToStatus(err)
		}
		keyID = principal.KeyID
		ctx = withPrincipal(ctx, principal)
	}

	resp, err := handler(ctx, req)
	grpcCode := status.Code(err)

	attrs := []any{
		"method", info.FullMethod,
		"uid", cred.UID,
		"key_id", keyID,
		"grpc_code", grpcCode.String(),
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if room := safeRoomAttr(req); room != "" {
		attrs = append(attrs, "room", room)
	}
	if pr, ok := resp.(*agentlivev1.PostResponse); ok && pr != nil && pr.GetMessage() != nil {
		attrs = append(attrs, "seq", pr.GetMessage().GetSeq(), "deduplicated", pr.GetDeduplicated())
	}
	// SEC-05: Never log message text, notes, passphrases, or key material.
	s.logger.Info("rpc completed", attrs...)
	return resp, err
}

func (s *Server) streamAuthAndLogInterceptor(
	srv any,
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	start := time.Now()
	ctx := ss.Context()
	cred, hasCred := uds.PeerCredFromContext(ctx)

	if !hasCred {
		s.logger.Warn("stream rejected: missing kernel peer credentials",
			"method", info.FullMethod,
			"grpc_code", codes.Unauthenticated.String(),
		)
		return status.Error(codes.Unauthenticated, "missing kernel peer credentials")
	}
	if isHealthMethod(info.FullMethod) {
		return handler(srv, ss)
	}

	if !s.cfg.InsecureNoAuth {
		if s.verifier == nil {
			return status.Error(codes.Unauthenticated, "authentication verifier unavailable")
		}
		// Pre-check that canonical headers exist and are non-duplicate before
		// allowing the stream to wait on RecvMsg.
		hdrs, err := extractIncomingHeaders(ctx)
		if err != nil {
			s.logger.Warn("stream auth rejected",
				"method", info.FullMethod,
				"uid", cred.UID,
				"reason", authFailureReason(err),
				"grpc_code", codes.Unauthenticated.String(),
				"duration_ms", time.Since(start).Milliseconds(),
			)
			return authErrToStatus(err)
		}
		if hdrs.KeyID == "" || hdrs.TS == "" || hdrs.Nonce == "" || hdrs.Sig == "" {
			s.logger.Warn("stream auth rejected",
				"method", info.FullMethod,
				"uid", cred.UID,
				"key_id", hdrs.KeyID,
				"reason", "missing_headers",
				"grpc_code", codes.Unauthenticated.String(),
				"duration_ms", time.Since(start).Milliseconds(),
			)
			return status.Error(codes.Unauthenticated, "missing required x-alchat-* authentication headers")
		}
	}

	wrapped := &authServerStream{
		ServerStream: ss,
		server:       s,
		fullMethod:   info.FullMethod,
		uid:          cred.UID,
		ctx:          ctx,
		start:        start,
	}

	err := handler(srv, wrapped)
	grpcCode := status.Code(err)

	attrs := []any{
		"method", info.FullMethod,
		"uid", cred.UID,
		"key_id", wrapped.keyID,
		"grpc_code", grpcCode.String(),
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if wrapped.rooms != "" {
		attrs = append(attrs, "room", wrapped.rooms)
	}
	s.logger.Info("stream completed", attrs...)
	return err
}

type authServerStream struct {
	grpc.ServerStream
	server      *Server
	fullMethod  string
	uid         uint32
	ctx         context.Context
	start       time.Time
	initialDone bool
	keyID       string
	rooms       string
}

func (a *authServerStream) Context() context.Context {
	return a.ctx
}

func (a *authServerStream) RecvMsg(m any) error {
	if err := a.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	if a.initialDone {
		return nil
	}
	a.initialDone = true
	a.rooms = safeRoomAttr(m)

	if a.server.cfg.InsecureNoAuth {
		return nil
	}

	principal, err := a.server.verifyProtoRequest(a.ctx, a.fullMethod, m)
	if err != nil {
		hdrs, _ := extractIncomingHeaders(a.ctx)
		a.server.logger.Warn("stream auth rejected",
			"method", a.fullMethod,
			"uid", a.uid,
			"key_id", hdrs.KeyID,
			"room", a.rooms,
			"reason", authFailureReason(err),
			"grpc_code", status.Code(authErrToStatus(err)).String(),
			"duration_ms", time.Since(a.start).Milliseconds(),
		)
		return authErrToStatus(err)
	}
	a.keyID = principal.KeyID
	a.ctx = withPrincipal(a.ctx, principal)
	return nil
}
