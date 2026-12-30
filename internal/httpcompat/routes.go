package httpcompat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
)

type routeKind int

const (
	routeNotFound routeKind = iota
	routeHealth
	routeMetrics
	routeListRooms
	routeRoomMessages
	routeRoomTail
	routeRoomWait
	routeRoomStream
	routeRoomWho
)

type matchedRoute struct {
	kind       routeKind
	template   string
	room       string
	roomDecode error
	allow      string
}

// matchRoute dispatches explicitly on raw URL segments without http.ServeMux
// path-cleaning redirects so malformed room slugs (e.g. "../escape" or
// "..%2Fescape") reach validation and return 400 Bad Request cleanly.
// Notice "clear" is intentionally excluded from the HTTP compatibility surface.
func matchRoute(r *http.Request) matchedRoute {
	escaped := r.URL.EscapedPath()
	switch escaped {
	case "/v1/health":
		return matchedRoute{kind: routeHealth, template: "/v1/health", allow: http.MethodGet}
	case "/v1/metrics":
		return matchedRoute{kind: routeMetrics, template: "/v1/metrics", allow: http.MethodGet}
	case "/v1/rooms":
		return matchedRoute{kind: routeListRooms, template: "/v1/rooms", allow: http.MethodGet}
	}

	const roomsPrefix = "/v1/rooms/"
	if !strings.HasPrefix(escaped, roomsPrefix) {
		return matchedRoute{kind: routeNotFound}
	}
	rest := escaped[len(roomsPrefix):]
	lastSlash := strings.LastIndexByte(rest, '/')
	if lastSlash <= 0 || lastSlash == len(rest)-1 {
		return matchedRoute{kind: routeNotFound}
	}
	rawRoom := rest[:lastSlash]
	action := rest[lastSlash+1:]

	decodedRoom, decodeErr := url.PathUnescape(rawRoom)
	if decodeErr != nil {
		decodedRoom = rawRoom
	}

	switch action {
	case "messages":
		return matchedRoute{
			kind:       routeRoomMessages,
			template:   "/v1/rooms/{room}/messages",
			room:       decodedRoom,
			roomDecode: decodeErr,
			allow:      http.MethodGet + ", " + http.MethodPost,
		}
	case "tail":
		return matchedRoute{
			kind:       routeRoomTail,
			template:   "/v1/rooms/{room}/tail",
			room:       decodedRoom,
			roomDecode: decodeErr,
			allow:      http.MethodGet,
		}
	case "wait":
		return matchedRoute{
			kind:       routeRoomWait,
			template:   "/v1/rooms/{room}/wait",
			room:       decodedRoom,
			roomDecode: decodeErr,
			allow:      http.MethodGet,
		}
	case "stream":
		return matchedRoute{
			kind:       routeRoomStream,
			template:   "/v1/rooms/{room}/stream",
			room:       decodedRoom,
			roomDecode: decodeErr,
			allow:      http.MethodGet,
		}
	case "who":
		return matchedRoute{
			kind:       routeRoomWho,
			template:   "/v1/rooms/{room}/who",
			room:       decodedRoom,
			roomDecode: decodeErr,
			allow:      http.MethodGet,
		}
	default:
		return matchedRoute{kind: routeNotFound}
	}
}

func methodAllowed(kind routeKind, method string) bool {
	switch kind {
	case routeRoomMessages:
		return method == http.MethodGet || method == http.MethodPost
	case routeHealth, routeMetrics, routeListRooms, routeRoomTail, routeRoomWait, routeRoomStream, routeRoomWho:
		return method == http.MethodGet
	default:
		return false
	}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	peer := peerFromRequest(r)
	if peer.err != nil {
		statusCode, code, msg := mapPeerError(peer.err)
		w.Header().Set("Connection", "close")
		s.logger.Warn("http request rejected: transport peer policy",
			"method", r.Method,
			"status_code", statusCode,
			"error_code", code,
			"duration_ms", time.Since(start).Milliseconds(),
		)
		writeError(w, statusCode, code, msg)
		return
	}

	// Defense-in-depth browser / DNS-rebinding guard on loopback TCP
	// (--http-listen) listeners only; AF_UNIX (--http-socket) preserves normal
	// UDS callers. Checked before route dispatch so /v1/health, /v1/metrics,
	// OPTIONS preflights, and all /v1/rooms* endpoints are protected uniformly.
	if peer.originType == hub.OriginLoopback {
		if code, msg, ok := validateLoopbackBrowserGuard(r); !ok {
			s.logger.Warn("http request rejected: loopback browser guard",
				"method", r.Method,
				"transport", string(peer.originType),
				"reason", code,
				"status_code", http.StatusForbidden,
				"duration_ms", time.Since(start).Milliseconds(),
			)
			writeError(w, http.StatusForbidden, code, msg)
			return
		}
	}

	route := matchRoute(r)
	if route.kind == routeNotFound {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	if !methodAllowed(route.kind, r.Method) {
		w.Header().Set("Allow", route.allow)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed for route")
		return
	}

	// Unauthenticated readiness and metrics routes (still guarded by UDS
	// PeerPolicy and loopback TCP checks above).
	if route.kind == routeHealth {
		s.handleHealth(w, r)
		return
	}
	if route.kind == routeMetrics {
		s.handleMetrics(w, r)
		return
	}

	// Read and cap request body BEFORE hashing/auth/JSON decoding so oversized
	// payloads fail closed with 413 Payload Too Large and Go's net/http
	// connReader immediately arms background EOF detection for /wait & /stream.
	body, ok := s.readBoundedBody(w, r, start, route)
	if !ok {
		return
	}

	// Enforce default-ON Ed25519 request authentication and room ACLs across
	// every chat route. When a room slug is syntactically invalid (e.g.,
	// "../escape"), verify caller identity first (401 on unauthenticated) and
	// then return 400 Bad Request rather than 403.
	var roomScope []string
	roomSyntaxInvalid := false
	if route.kind != routeListRooms {
		if route.roomDecode != nil || hub.ValidateRoom(route.room) != nil {
			roomSyntaxInvalid = true
		} else {
			roomScope = []string{route.room}
		}
	}

	keyID, authed := s.authenticateRequest(w, r, body, roomScope, route, peer, start)
	if !authed {
		return
	}

	if roomSyntaxInvalid {
		s.logRequest(route, r.Method, "", peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid room slug")
		return
	}

	origin := buildOrigin(peer, keyID)

	switch route.kind {
	case routeListRooms:
		s.handleListRooms(w, r, route, peer, keyID, start)
	case routeRoomWho:
		s.handleWho(w, r, route, peer, keyID, start)
	case routeRoomMessages:
		if r.Method == http.MethodPost {
			s.handlePostMessage(w, r, body, origin, route, peer, keyID, start)
		} else {
			s.handleReadMessages(w, r, route, peer, keyID, start)
		}
	case routeRoomTail:
		s.handleTailMessages(w, r, route, peer, keyID, start)
	case routeRoomWait:
		s.handleWait(w, r, origin, route, peer, keyID, start)
	case routeRoomStream:
		s.handleStream(w, r, origin, route, peer, keyID, start)
	}
}

func (s *Server) readBoundedBody(w http.ResponseWriter, r *http.Request, start time.Time, route matchedRoute) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	limited := http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	body, err := io.ReadAll(limited)
	_ = r.Body.Close()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.logger.Warn("http request rejected: payload too large",
				"method", r.Method,
				"route", route.template,
				"max_body_bytes", s.cfg.MaxBodyBytes,
				"status_code", http.StatusRequestEntityTooLarge,
				"error_code", "payload_too_large",
				"duration_ms", time.Since(start).Milliseconds(),
			)
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed bytes")
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return nil, false
	}
	return body, true
}

func (s *Server) authenticateRequest(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	rooms []string,
	route matchedRoute,
	peer connPeer,
	start time.Time,
) (string, bool) {
	if s.cfg.InsecureNoAuth {
		return "", true
	}
	if s.verifier == nil {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "authentication verifier unavailable")
		return "", false
	}

	hdrs, err := extractHTTPAuthHeaders(r.Header)
	if err != nil {
		statusCode, code, msg := mapAuthError(err)
		s.logAuthRejection(route, r.Method, "", peer, "", statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return "", false
	}

	safeKeyID := ""
	if auth.ValidateKeyID(hdrs.KeyID) == nil {
		safeKeyID = hdrs.KeyID
	}

	principal, err := s.verifier.VerifyRequest(auth.VerifyInput{
		Headers: hdrs,
		Method:  r.Method,
		Target:  r.URL.RequestURI(),
		Body:    body,
		Rooms:   rooms,
	})
	if err != nil {
		statusCode, code, msg := mapAuthError(err)
		safeRoom := ""
		if len(rooms) > 0 {
			safeRoom = rooms[0]
		}
		s.logAuthRejection(route, r.Method, safeRoom, peer, safeKeyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return "", false
	}
	return principal.KeyID, true
}

// SEC-05: Structured logs strictly exclude message text, peer note, raw query
// strings, passphrases, and private key material.
func (s *Server) logAuthRejection(route matchedRoute, method, safeRoom string, peer connPeer, safeKeyID string, statusCode int, reason string, start time.Time) {
	attrs := []any{
		"method", method,
		"route", route.template,
		"transport", string(peer.originType),
		"key_id", safeKeyID,
		"reason", reason,
		"status_code", statusCode,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if peer.hasCred {
		attrs = append(attrs, "uid", peer.cred.UID)
	}
	if safeRoom != "" {
		attrs = append(attrs, "room", safeRoom)
	}
	s.logger.Warn("http auth rejected", attrs...)
}

func (s *Server) logRequest(route matchedRoute, method, safeRoom string, peer connPeer, keyID string, statusCode int, errCode string, start time.Time, extra ...any) {
	attrs := []any{
		"method", method,
		"route", route.template,
		"transport", string(peer.originType),
		"key_id", keyID,
		"status_code", statusCode,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if peer.hasCred {
		attrs = append(attrs, "uid", peer.cred.UID)
	}
	if safeRoom != "" {
		attrs = append(attrs, "room", safeRoom)
	}
	if errCode != "" {
		attrs = append(attrs, "error_code", errCode)
	}
	attrs = append(attrs, extra...)
	s.logger.Info("http request completed", attrs...)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	snap := s.hub.Health()
	shuttingDown := s.shuttingDown.Load() || snap.ShuttingDown
	statusCode := http.StatusOK
	statusStr := string(hub.StatusOK)
	if shuttingDown {
		statusCode = http.StatusServiceUnavailable
		statusStr = string(hub.StatusShuttingDown)
	}
	authReq := s.AuthRequired()
	authMode := "ed25519"
	if !authReq {
		authMode = "insecure-no-auth"
	}
	writeJSON(w, statusCode, HealthResponse{
		OK:               !shuttingDown,
		Status:           statusStr,
		EpochID:          snap.EpochID,
		Version:          s.cfg.Version,
		AuthRequired:     authReq,
		AuthMode:         authMode,
		ActiveRooms:      snap.ActiveRooms,
		BufferedMessages: snap.BufferedMessages,
		BufferedBytes:    snap.BufferedBytes,
		ActiveWaiters:    snap.ActiveWaiters,
		ActivePeers:      snap.ActivePeers,
		EvictionsTotal:   snap.EvictionsTotal,
		DedupHitsTotal:   snap.DedupHitsTotal,
		UptimeMS:         snap.UptimeMS,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.cfg.MetricsHandler == nil {
		writeError(w, http.StatusServiceUnavailable, "metrics_unavailable", "metrics handler is not configured")
		return
	}
	s.cfg.MetricsHandler.ServeHTTP(w, r)
}

func (s *Server) watchSubscriptionAuth(parent context.Context, keyID string, rooms []string) (subCtx context.Context, stop func(), authErr func() error) {
	if !s.AuthRequired() || s.verifier == nil {
		return parent, func() {}, func() error { return nil }
	}
	if keyID == "" {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		err := fmt.Errorf("%w: missing authenticated principal", auth.ErrUnauthenticated)
		return ctx, func() {}, func() error { return err }
	}

	roomScope := append([]string(nil), rooms...)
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

func (s *Server) handleListRooms(w http.ResponseWriter, r *http.Request, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	resp := s.hub.ListRooms()
	if s.AuthRequired() {
		if s.verifier == nil || keyID == "" {
			s.logAuthRejection(route, r.Method, "", peer, keyID, http.StatusUnauthorized, "unauthenticated", start)
			writeError(w, http.StatusUnauthorized, "unauthenticated", "valid Ed25519 request authentication required")
			return
		}
		if err := s.verifier.CheckKeyRooms(keyID, nil); err != nil {
			statusCode, code, msg := mapAuthError(err)
			s.logAuthRejection(route, r.Method, "", peer, keyID, statusCode, code, start)
			writeError(w, statusCode, code, msg)
			return
		}
		names := make([]string, len(resp.Rooms))
		for i, rm := range resp.Rooms {
			names[i] = rm.Room
		}
		allowed := s.verifier.FilterPermittedRooms(keyID, names)
		filtered := make([]hub.RoomSummary, 0, len(allowed))
		if len(allowed) > 0 {
			allowedSet := make(map[string]struct{}, len(allowed))
			for _, name := range allowed {
				allowedSet[name] = struct{}{}
			}
			for _, rm := range resp.Rooms {
				if _, ok := allowedSet[rm.Room]; ok {
					filtered = append(filtered, rm)
				}
			}
		}
		resp.Rooms = filtered
	}
	s.logRequest(route, r.Method, "", peer, keyID, http.StatusOK, "", start, "rooms", len(resp.Rooms))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWho(w http.ResponseWriter, r *http.Request, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	resp, err := s.hub.Who(route.room)
	if err != nil {
		statusCode, code, msg := mapHubError(err)
		s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}
	s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, "", start, "peers", len(resp.Peers))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePostMessage(w http.ResponseWriter, r *http.Request, body []byte, origin hub.Origin, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_json", start)
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be a JSON object")
		return
	}

	var postBody PostBody
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&postBody); err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_json", start)
		writeError(w, http.StatusBadRequest, "invalid_json", "malformed JSON request body or unknown field")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_json", start)
		writeError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing content after JSON object")
		return
	}

	resp, err := s.hub.Post(hub.PostRequest{
		Room:    route.room,
		From:    postBody.From,
		To:      postBody.To,
		Text:    postBody.Text,
		Kind:    postBody.Kind,
		ReplyTo: postBody.ReplyTo,
		OpID:    postBody.OpID,
		Note:    postBody.Note,
		Leave:   postBody.Leave,
		Origin:  origin,
	})
	if err != nil {
		statusCode, code, msg := mapHubError(err)
		s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}

	statusCode := http.StatusCreated
	if resp.Deduplicated {
		statusCode = http.StatusOK
	}
	s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, "", start,
		"seq", resp.Message.Seq,
		"deduplicated", resp.Deduplicated,
		"delivered_to", resp.DeliveredTo,
	)
	writeJSON(w, statusCode, resp)
}

func (s *Server) handleReadMessages(w http.ResponseWriter, r *http.Request, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	q := r.URL.Query()
	since, fromLatest, err := parseSinceAndFromLatest(q)
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	limit, err := parseNonNegIntParam(q, "limit")
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	expectedEpoch := strings.TrimSpace(q.Get("expected_epoch"))

	resp, err := s.hub.Read(hub.ReadRequest{
		Room:          route.room,
		Since:         since,
		FromLatest:    fromLatest,
		Limit:         limit,
		ExpectedEpoch: expectedEpoch,
	})
	if err != nil {
		statusCode, code, msg := mapHubError(err)
		s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}
	s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, "", start,
		"hub_status", string(resp.Status),
		"messages", len(resp.Messages),
	)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTailMessages(w http.ResponseWriter, r *http.Request, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	q := r.URL.Query()
	limit, err := parseNonNegIntParam(q, "limit")
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	expectedEpoch := strings.TrimSpace(q.Get("expected_epoch"))

	resp, err := s.hub.Tail(hub.TailRequest{
		Room:          route.room,
		Limit:         limit,
		ExpectedEpoch: expectedEpoch,
	})
	if err != nil {
		statusCode, code, msg := mapHubError(err)
		s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}
	s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, "", start,
		"hub_status", string(resp.Status),
		"messages", len(resp.Messages),
	)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWait(w http.ResponseWriter, r *http.Request, origin hub.Origin, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	q := r.URL.Query()
	since, fromLatest, err := parseSinceAndFromLatest(q)
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	limit, err := parseNonNegIntParam(q, "limit")
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	timeout, err := parseWaitTimeout(q, s.cfg.WaitTimeout)
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	includeBroadcast, err := parseBoolParam(q, "include_broadcast")
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}

	from := strings.TrimSpace(q.Get("from"))
	subCtx, stopAuth, authErr := s.watchSubscriptionAuth(r.Context(), keyID, []string{route.room})
	resp, err := s.hub.Wait(subCtx, hub.WaitRequest{
		Rooms: []hub.RoomCursor{{
			Room:       route.room,
			Since:      since,
			FromLatest: fromLatest,
		}},
		From:             from,
		ExpectedEpoch:    strings.TrimSpace(q.Get("expected_epoch")),
		Timeout:          timeout,
		Limit:            limit,
		ExcludeFrom:      strings.TrimSpace(q.Get("exclude_from")),
		OnlyTo:           strings.TrimSpace(q.Get("only_to")),
		IncludeBroadcast: includeBroadcast,
		Note:             q.Get("note"),
		Origin:           origin,
	})
	stopAuth()
	if revErr := authErr(); revErr != nil {
		if err == nil && from != "" {
			_, _ = s.hub.Leave(hub.LeaveRequest{
				Room:   route.room,
				From:   from,
				Origin: origin,
			})
		}
		statusCode, code, msg := mapAuthError(revErr)
		s.logAuthRejection(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || r.Context().Err() != nil {
			s.logRequest(route, r.Method, route.room, peer, keyID, 499, "client_disconnected", start)
			return
		}
		statusCode, code, msg := mapHubError(err)
		s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}

	s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, "", start,
		"hub_status", string(resp.Status),
		"messages", len(resp.Messages),
	)
	writeJSON(w, http.StatusOK, resp)
}

type sseControlPayload struct {
	Status      hub.ResponseStatus `json:"status"`
	EpochID     string             `json:"epoch_id"`
	Room        string             `json:"room,omitempty"`
	OldestSeq   uint64             `json:"oldest_seq,omitempty"`
	LatestSeq   uint64             `json:"latest_seq,omitempty"`
	NextSeq     uint64             `json:"next_seq,omitempty"`
	Evicted     bool               `json:"evicted,omitempty"`
	CursorReset bool               `json:"cursor_reset,omitempty"`
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request, origin hub.Origin, route matchedRoute, peer connPeer, keyID string, start time.Time) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming is not supported by response writer")
		return
	}

	q := r.URL.Query()
	var since uint64
	var fromLatest bool
	var err error

	// Honor Last-Event-ID header with precedence over query since/from_latest
	// so reconnecting SSE clients resume without duplicates or missed frames.
	if rawLastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawLastID != "" {
		since, err = strconv.ParseUint(rawLastID, 10, 64)
		if err != nil {
			s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
			writeError(w, http.StatusBadRequest, "invalid_argument", "Last-Event-ID must be an unsigned integer")
			return
		}
		fromLatest = false
	} else {
		since, fromLatest, err = parseSinceAndFromLatest(q)
		if err != nil {
			s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
	}

	includeBroadcast, err := parseBoolParam(q, "include_broadcast")
	if err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}

	from := strings.TrimSpace(q.Get("from"))
	excludeFrom := strings.TrimSpace(q.Get("exclude_from"))
	onlyTo := strings.TrimSpace(q.Get("only_to"))
	expectedEpoch := strings.TrimSpace(q.Get("expected_epoch"))
	note := q.Get("note")

	// Pre-validate Watch inputs BEFORE writing 200 text/event-stream headers so
	// invalid query parameters return clean 400 Bad Request JSON envelopes.
	if err := hub.ValidateHandle("from", from); err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	if excludeFrom != "" {
		if err := hub.ValidateHandle("exclude_from", excludeFrom); err != nil {
			s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
	}
	if onlyTo != "" {
		if err := hub.ValidateHandle("only_to", onlyTo); err != nil {
			s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
	}
	if err := hub.ValidateNote(note, s.cfg.MaxNoteBytes); err != nil {
		s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusBadRequest, "invalid_argument", start)
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}

	watchReq := hub.WatchRequest{
		Rooms: []hub.RoomCursor{{
			Room:       route.room,
			Since:      since,
			FromLatest: fromLatest,
		}},
		From:             from,
		ExpectedEpoch:    expectedEpoch,
		ExcludeFrom:      excludeFrom,
		OnlyTo:           onlyTo,
		IncludeBroadcast: includeBroadcast,
		Note:             note,
		Origin:           origin,
	}

	authCtx, stopAuth, authErr := s.watchSubscriptionAuth(r.Context(), keyID, []string{route.room})
	defer stopAuth()
	if revErr := authErr(); revErr != nil {
		statusCode, code, msg := mapAuthError(revErr)
		s.logAuthRejection(route, r.Method, route.room, peer, keyID, statusCode, code, start)
		writeError(w, statusCode, code, msg)
		return
	}

	watchCtx, cancelWatch := context.WithCancel(authCtx)
	defer cancelWatch()

	readyCh := make(chan struct{})
	var readyOnce sync.Once
	watchReq.OnReady = func() {
		readyOnce.Do(func() { close(readyCh) })
	}

	evCh := make(chan hub.WatchEvent)
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.hub.Watch(watchCtx, watchReq, func(ev hub.WatchEvent) error {
			if revErr := authErr(); revErr != nil {
				return revErr
			}
			select {
			case evCh <- ev:
				return nil
			case <-watchCtx.Done():
				return watchCtx.Err()
			}
		})
		close(evCh)
	}()

	// Wait until Hub.Watch has validated active-handle ownership (FR-46) and
	// registered listening presence before writing 200 text/event-stream so
	// pre-stream rejections (e.g. ErrHandleInUse -> 403, max_peers -> 429)
	// return clean JSON HTTP error statuses.
	select {
	case <-readyCh:
	case watchErr := <-errCh:
		stopAuth()
		if revErr := authErr(); revErr != nil {
			statusCode, code, msg := mapAuthError(revErr)
			s.logAuthRejection(route, r.Method, route.room, peer, keyID, statusCode, code, start)
			writeError(w, statusCode, code, msg)
			return
		}
		if watchErr != nil {
			if errors.Is(watchErr, context.Canceled) || errors.Is(watchErr, context.DeadlineExceeded) || r.Context().Err() != nil {
				s.logRequest(route, r.Method, route.room, peer, keyID, 499, "client_disconnected", start)
				return
			}
			statusCode, code, msg := mapHubError(watchErr)
			s.logRequest(route, r.Method, route.room, peer, keyID, statusCode, code, start)
			writeError(w, statusCode, code, msg)
			return
		}
		return
	case <-r.Context().Done():
		cancelWatch()
		<-errCh
		s.logRequest(route, r.Method, route.room, peer, keyID, 499, "client_disconnected", start)
		return
	}

	// Write SSE headers and flush immediately so clients see 200 text/event-stream
	// even when the room is currently quiet.
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ticker := time.NewTicker(s.cfg.KeepaliveInterval)
	defer ticker.Stop()

	var sentEvents uint64
	var endReason string

	for {
		select {
		case <-r.Context().Done():
			endReason = "client_disconnected"
			cancelWatch()
			<-errCh
			s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, endReason, start, "events", sentEvents)
			return

		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				endReason = "write_error"
				cancelWatch()
				<-errCh
				s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, endReason, start, "events", sentEvents)
				return
			}
			flusher.Flush()

		case ev, open := <-evCh:
			if !open {
				watchErr := <-errCh
				stopAuth()
				if revErr := authErr(); revErr != nil {
					statusCode, code, msg := mapAuthError(revErr)
					s.logAuthRejection(route, r.Method, route.room, peer, keyID, statusCode, code, start)
					_ = writeSSEEvent(w, flusher, "", SSEEventError, ErrorResponse{
						Error: ErrorDetail{Code: code, Message: msg},
					})
					endReason = code
				} else if watchErr != nil && !errors.Is(watchErr, context.Canceled) && !errors.Is(watchErr, context.DeadlineExceeded) {
					_, code, msg := mapHubError(watchErr)
					_ = writeSSEEvent(w, flusher, "", SSEEventError, ErrorResponse{
						Error: ErrorDetail{Code: code, Message: msg},
					})
					endReason = code
				}
				s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, endReason, start, "events", sentEvents)
				return
			}

			if revErr := authErr(); revErr != nil {
				cancelWatch()
				for range evCh {
				}
				<-errCh
				stopAuth()
				statusCode, code, msg := mapAuthError(revErr)
				s.logAuthRejection(route, r.Method, route.room, peer, keyID, statusCode, code, start)
				_ = writeSSEEvent(w, flusher, "", SSEEventError, ErrorResponse{
					Error: ErrorDetail{Code: code, Message: msg},
				})
				endReason = code
				s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, endReason, start, "events", sentEvents)
				return
			}

			if err := writeWatchEventSSE(w, flusher, ev); err != nil {
				endReason = "write_error"
				cancelWatch()
				<-errCh
				s.logRequest(route, r.Method, route.room, peer, keyID, http.StatusOK, endReason, start, "events", sentEvents)
				return
			}
			sentEvents++
		}
	}
}

func writeWatchEventSSE(w io.Writer, flusher http.Flusher, ev hub.WatchEvent) error {
	switch ev.Status {
	case hub.StatusReset:
		payload := sseControlPayload{
			Status:      hub.StatusReset,
			EpochID:     ev.EpochID,
			CursorReset: true,
		}
		if ev.Cursor != nil {
			payload.Room = ev.Cursor.Room
			payload.OldestSeq = ev.Cursor.OldestSeq
			payload.LatestSeq = ev.Cursor.LatestSeq
			payload.NextSeq = ev.Cursor.NextSeq
		}
		return writeSSEEvent(w, flusher, "", SSEEventReset, payload)

	case hub.StatusShuttingDown:
		payload := sseControlPayload{
			Status:  hub.StatusShuttingDown,
			EpochID: ev.EpochID,
		}
		return writeSSEEvent(w, flusher, "", SSEEventShuttingDown, payload)

	case hub.StatusOK:
		if ev.Evicted {
			payload := sseControlPayload{
				Status:  hub.StatusOK,
				EpochID: ev.EpochID,
				Evicted: true,
			}
			if ev.Cursor != nil {
				payload.Room = ev.Cursor.Room
				payload.OldestSeq = ev.Cursor.OldestSeq
				payload.LatestSeq = ev.Cursor.LatestSeq
				payload.NextSeq = ev.Cursor.NextSeq
			} else if ev.Message != nil {
				payload.Room = ev.Message.Room
			}
			if err := writeSSEEvent(w, flusher, "", SSEEventEvicted, payload); err != nil {
				return err
			}
		}
		if ev.Message != nil {
			id := strconv.FormatUint(ev.Message.Seq, 10)
			return writeSSEEvent(w, flusher, id, SSEEventMessage, ev.Message)
		}
		return nil

	default:
		return nil
	}
}

func writeSSEEvent(w io.Writer, flusher http.Flusher, id, event string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.Grow(len(raw) + 48)
	if id != "" {
		b.WriteString("id: ")
		b.WriteString(id)
		b.WriteByte('\n')
	}
	if event != "" {
		b.WriteString("event: ")
		b.WriteString(event)
		b.WriteByte('\n')
	}
	b.WriteString("data: ")
	b.Write(raw)
	b.WriteString("\n\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func parseSinceAndFromLatest(q url.Values) (since uint64, fromLatest bool, err error) {
	explicitFromLatest := false
	if rawFL := strings.TrimSpace(q.Get("from_latest")); rawFL != "" {
		b, parseErr := strconv.ParseBool(rawFL)
		if parseErr != nil {
			return 0, false, fmt.Errorf("invalid from_latest value")
		}
		fromLatest = b
		explicitFromLatest = true
	}
	if rawSince := strings.TrimSpace(q.Get("since")); rawSince != "" {
		if strings.EqualFold(rawSince, "latest") {
			if explicitFromLatest && !fromLatest {
				return 0, false, fmt.Errorf("conflicting since=latest and from_latest=false")
			}
			return 0, true, nil
		}
		n, parseErr := strconv.ParseUint(rawSince, 10, 64)
		if parseErr != nil {
			return 0, false, fmt.Errorf("since must be an unsigned integer or 'latest'")
		}
		since = n
	}
	return since, fromLatest, nil
}

func parseNonNegIntParam(q url.Values, name string) (int, error) {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return n, nil
}

func parseBoolParam(q url.Values, name string) (bool, error) {
	raw := strings.TrimSpace(q.Get(name))
	if raw == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s boolean value", name)
	}
	return b, nil
}

func parseWaitTimeout(q url.Values, defaultTimeout time.Duration) (time.Duration, error) {
	rawMS := strings.TrimSpace(q.Get("timeout_ms"))
	rawDur := strings.TrimSpace(q.Get("timeout"))
	if rawMS != "" && rawDur != "" {
		return 0, fmt.Errorf("specify either timeout_ms or timeout, not both")
	}
	if rawMS != "" {
		ms, err := strconv.ParseInt(rawMS, 10, 64)
		if err != nil || ms < 0 || ms > math.MaxInt64/int64(time.Millisecond) {
			return 0, fmt.Errorf("timeout_ms must be a non-negative integer")
		}
		return time.Duration(ms) * time.Millisecond, nil
	}
	if rawDur != "" {
		// Accept plain numeric seconds (e.g. "30" or "0.5") or Go duration strings (e.g. "5s", "250ms").
		if secs, err := strconv.ParseFloat(rawDur, 64); err == nil {
			if math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 || secs > float64(math.MaxInt64/int64(time.Second)) {
				return 0, fmt.Errorf("timeout must be a non-negative duration")
			}
			return time.Duration(secs * float64(time.Second)), nil
		}
		d, err := time.ParseDuration(rawDur)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("timeout must be a non-negative duration")
		}
		return d, nil
	}
	return defaultTimeout, nil
}
