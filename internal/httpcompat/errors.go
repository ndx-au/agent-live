// Package httpcompat implements the opt-in HTTP/1.1 JSON and Server-Sent Events
// (SSE) compatibility transport for agent-live (alchat). It supports fail-closed
// loopback TCP (--http-listen) and hardened AF_UNIX UDS (--http-socket)
// listeners with default-ON Ed25519 request authentication, room ACLs, bounded
// connections, graceful shutting_down drain, and zero message-body logging.
package httpcompat

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

// Sentinel errors returned by internal/httpcompat listener and server setup.
var (
	ErrInvalidListenAddr    = errors.New("invalid http listen address")
	ErrNonLoopbackAddress   = errors.New("non-loopback address rejected (SEC-01)")
	ErrUnsupportedTransport = errors.New("unsupported listener transport")
)

// ErrorDetail carries a stable machine-readable code and human message inside
// every HTTP JSON error envelope.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse is the standard JSON error envelope returned by all HTTP routes.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"failed to encode response"}}` + "\n"))
		return
	}
	raw = append(raw, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(statusCode)
	_, _ = w.Write(raw)
}

func writeError(w http.ResponseWriter, statusCode int, code, message string) {
	writeJSON(w, statusCode, ErrorResponse{
		Error: ErrorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func mapAuthError(err error) (statusCode int, code, message string) {
	switch {
	case errors.Is(err, auth.ErrPermissionDenied):
		return http.StatusForbidden, "permission_denied", "key not authorized for requested room"
	case errors.Is(err, auth.ErrKeyRevoked):
		return http.StatusUnauthorized, "key_revoked", "authentication key has been revoked"
	case errors.Is(err, auth.ErrKeyNotFound):
		return http.StatusUnauthorized, "key_not_found", "unknown authentication key"
	case errors.Is(err, auth.ErrReplayDetected):
		return http.StatusUnauthorized, "replay_detected", "request nonce replay detected"
	case errors.Is(err, auth.ErrReplayCacheFull):
		return http.StatusUnauthorized, "replay_cache_full", "authentication replay cache saturated"
	case errors.Is(err, auth.ErrClockSkew):
		return http.StatusUnauthorized, "clock_skew", "request timestamp outside allowed clock skew"
	default:
		return http.StatusUnauthorized, "unauthenticated", "valid Ed25519 request authentication required"
	}
}

func authFailureReason(err error) string {
	_, code, _ := mapAuthError(err)
	return code
}

func mapHubError(err error) (statusCode int, code, message string) {
	switch {
	case errors.Is(err, hub.ErrMessageTooLarge):
		return http.StatusRequestEntityTooLarge, "payload_too_large", "message exceeds max_msg_bytes"
	case errors.Is(err, hub.ErrInvalidArgument):
		return http.StatusBadRequest, "invalid_argument", err.Error()
	case errors.Is(err, hub.ErrHandleInUse):
		return http.StatusForbidden, "handle_in_use", err.Error()
	case errors.Is(err, hub.ErrResourceExhausted):
		return http.StatusTooManyRequests, "resource_exhausted", err.Error()
	case errors.Is(err, hub.ErrShuttingDown):
		return http.StatusServiceUnavailable, "shutting_down", "daemon is shutting down"
	default:
		return http.StatusInternalServerError, "internal_error", "internal server error"
	}
}

func mapPeerError(err error) (statusCode int, code, message string) {
	switch {
	case errors.Is(err, uds.ErrUnauthorizedPeer):
		return http.StatusForbidden, "peer_forbidden", "peer UID/GID rejected by policy"
	case errors.Is(err, uds.ErrPeerCredUnavailable):
		return http.StatusForbidden, "peer_forbidden", "kernel peer credentials unavailable"
	case errors.Is(err, ErrNonLoopbackAddress):
		return http.StatusForbidden, "peer_forbidden", "non-loopback remote peer rejected"
	default:
		return http.StatusForbidden, "peer_forbidden", "transport peer rejected"
	}
}
