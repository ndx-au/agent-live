// Package brokerclient implements a pure-Go (CGO_ENABLED=0) HTTP-over-AF_UNIX
// client for the ndx-netd /broker/v1/* IPC protocol (github.com/ndx-au/ndx-ip
// v3.0-draft), covering /identity single-use nonce acquisition, /resolve,
// /verify, /call (C1 read and C2 idempotent write), /diagnostics, strict
// client-side validation, bounded wire/body frame guards, redirect refusal,
// and typed error mapping.
package brokerclient

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrorCode represents one of the 15 upstream ndx-ip wire error codes returned
// in plain-text responses by /broker/v1/* endpoints.
type ErrorCode string

// Upstream ndx-ip wire error codes in canonical definition order
// (github.com/ndx-au/ndx-ip core/wire).
const (
	CodeLimit        ErrorCode = "LIMIT"
	CodeEncoding     ErrorCode = "ENCODING"
	CodeUnsupported  ErrorCode = "UNSUPPORTED"
	CodePolicy       ErrorCode = "POLICY"
	CodeSignature    ErrorCode = "SIGNATURE"
	CodeTrust        ErrorCode = "TRUST"
	CodeDenied       ErrorCode = "DENIED"
	CodeEquivocation ErrorCode = "EQUIVOCATION"
	CodeRollback     ErrorCode = "ROLLBACK"
	CodeRevoked      ErrorCode = "REVOKED"
	CodeStale        ErrorCode = "STALE"
	CodeScope        ErrorCode = "SCOPE"
	CodeReplay       ErrorCode = "REPLAY"
	CodeCollision    ErrorCode = "COLLISION"
	CodeUnavailable  ErrorCode = "UNAVAILABLE"
)

var allErrorCodes = [...]ErrorCode{
	CodeLimit,
	CodeEncoding,
	CodeUnsupported,
	CodePolicy,
	CodeSignature,
	CodeTrust,
	CodeDenied,
	CodeEquivocation,
	CodeRollback,
	CodeRevoked,
	CodeStale,
	CodeScope,
	CodeReplay,
	CodeCollision,
	CodeUnavailable,
}

var errorCodeSet = func() map[ErrorCode]struct{} {
	m := make(map[ErrorCode]struct{}, len(allErrorCodes))
	for _, c := range allErrorCodes {
		m[c] = struct{}{}
	}
	return m
}()

// AllErrorCodes returns all 15 canonical upstream wire error codes.
func AllErrorCodes() []ErrorCode {
	out := make([]ErrorCode, len(allErrorCodes))
	copy(out, allErrorCodes[:])
	return out
}

// ParseErrorCode validates and returns a canonical upstream ErrorCode.
func ParseErrorCode(raw string) (ErrorCode, bool) {
	c := ErrorCode(raw)
	_, ok := errorCodeSet[c]
	if !ok {
		return "", false
	}
	return c, true
}

// Sentinel errors returned by internal/brokerclient. Error strings never
// include request/response message bodies or credentials (SEC-05).
var (
	ErrInvalidCall     = errors.New("brokerclient: invalid broker call")
	ErrInvalidRequest  = errors.New("brokerclient: invalid broker request")
	ErrProtocol        = errors.New("brokerclient: broker protocol error")
	ErrFrameTooLarge   = errors.New("brokerclient: broker response exceeded 2 MiB wire frame limit")
	ErrBodyTooLarge    = errors.New("brokerclient: decoded response body exceeded 1 MiB limit")
	ErrRedirectRefused = errors.New("brokerclient: broker redirect refused")
	ErrMissingNonce    = errors.New("brokerclient: missing Ndx-Request-Id nonce header")
	ErrClosed          = errors.New("brokerclient: client closed")
)

// BrokerError represents a typed error returned by the ndx-netd broker or a
// client-enforced broker frame/body limit. Its Error() string never includes
// untrusted message bodies or credentials (SEC-05).
type BrokerError struct {
	HTTPStatus int
	Code       ErrorCode
	Message    string
	cause      error
}

// Error implements the error interface.
func (e *BrokerError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return fmt.Sprintf("broker error %s (HTTP %d): %s", e.Code, e.HTTPStatus, e.Message)
	}
	return fmt.Sprintf("broker error %s (HTTP %d)", e.Code, e.HTTPStatus)
}

// Unwrap returns the underlying sentinel cause, if any.
func (e *BrokerError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// IsPolicy reports whether the broker rejected the call with HTTP 403.
func (e *BrokerError) IsPolicy() bool { return e != nil && e.HTTPStatus == http.StatusForbidden }

// IsLimit reports whether the error is a broker or frame LIMIT error.
func (e *BrokerError) IsLimit() bool { return e != nil && e.Code == CodeLimit }

// IsStale reports whether the broker's authority view is stale (503 STALE).
func (e *BrokerError) IsStale() bool { return e != nil && e.Code == CodeStale }

// IsUnavailable reports whether the broker or upstream peer is unavailable (502/503 UNAVAILABLE).
func (e *BrokerError) IsUnavailable() bool { return e != nil && e.Code == CodeUnavailable }

// IsRevoked reports whether the peer/grant was revoked (403 REVOKED).
func (e *BrokerError) IsRevoked() bool { return e != nil && e.Code == CodeRevoked }

// IsReplay reports whether the broker rejected a missing or replayed nonce (403 REPLAY).
func (e *BrokerError) IsReplay() bool { return e != nil && e.Code == CodeReplay }

// ValidStatusCodePair reports whether (httpStatus, code) is a valid upstream
// /broker/v1/* error response pairing matching github.com/ndx-au/ndx-ip
// broker/broker.go and broker/testdata/protocol.json.
func ValidStatusCodePair(httpStatus int, code ErrorCode) bool {
	if _, ok := errorCodeSet[code]; !ok {
		return false
	}
	switch code {
	case CodeStale:
		return httpStatus == http.StatusServiceUnavailable
	case CodeUnavailable:
		return httpStatus == http.StatusServiceUnavailable || httpStatus == http.StatusBadGateway
	case CodeLimit:
		return httpStatus == http.StatusRequestEntityTooLarge || httpStatus == http.StatusTooManyRequests
	default:
		return httpStatus == http.StatusForbidden
	}
}

// ValidErrorResponse validates an exact /broker/v1/* plain-text error response
// (HTTP status plus wire body equal to "<CODE>\n"), matching upstream
// broker/fixtures_test.go.
func ValidErrorResponse(httpStatus int, body string) bool {
	if !strings.HasSuffix(body, "\n") {
		return false
	}
	code, ok := ParseErrorCode(strings.TrimSuffix(body, "\n"))
	if !ok {
		return false
	}
	return ValidStatusCodePair(httpStatus, code)
}

const maxWireErrorBodyBytes = 64

// ParseErrorResponse converts a non-200 HTTP broker response into a typed
// *BrokerError when (httpStatus, body) matches a valid upstream status/code
// pair, or fails closed with ErrProtocol / ErrRedirectRefused otherwise.
// Untrusted response body bytes are never echoed into the returned error string
// (SEC-05).
func ParseErrorResponse(httpStatus int, rawBody []byte) error {
	if httpStatus/100 == 3 {
		return fmt.Errorf("%w: %w (HTTP %d)", ErrProtocol, ErrRedirectRefused, httpStatus)
	}
	if len(rawBody) > maxWireErrorBodyBytes {
		return fmt.Errorf("%w: oversized broker error response (HTTP %d)", ErrProtocol, httpStatus)
	}
	body := string(rawBody)
	body = strings.TrimSuffix(body, "\n")
	body = strings.TrimSuffix(body, "\r")
	code, ok := ParseErrorCode(body)
	if !ok || !ValidStatusCodePair(httpStatus, code) {
		return fmt.Errorf("%w: unexpected broker error status/code pair (HTTP %d)", ErrProtocol, httpStatus)
	}
	return &BrokerError{
		HTTPStatus: httpStatus,
		Code:       code,
		Message:    safeBrokerErrorMessage(httpStatus, code),
	}
}

func safeBrokerErrorMessage(status int, code ErrorCode) string {
	switch {
	case status == http.StatusTooManyRequests && code == CodeLimit:
		return "broker concurrency limit reached"
	case status == http.StatusRequestEntityTooLarge && code == CodeLimit:
		return "broker size or request ID limit exceeded"
	case status == http.StatusBadGateway && code == CodeUnavailable:
		return "upstream peer unavailable"
	case status == http.StatusServiceUnavailable && code == CodeStale:
		return "broker overlay authority view is stale"
	case status == http.StatusServiceUnavailable && code == CodeUnavailable:
		return "broker overlay service unavailable"
	case code == CodeReplay:
		return "broker rejected missing or replayed request nonce"
	case code == CodeRevoked:
		return "peer or grant revoked"
	case code == CodePolicy:
		return "broker policy violation"
	case code == CodeScope:
		return "capability scope rejected request"
	case code == CodeTrust:
		return "overlay trust verification failed"
	case code == CodeEquivocation:
		return "peer quarantined for equivocation"
	case code == CodeRollback:
		return "authority rollback detected"
	case code == CodeSignature:
		return "signature verification failed"
	case code == CodeEncoding:
		return "wire encoding rejected by broker"
	case code == CodeUnsupported:
		return "unsupported operation"
	case code == CodeCollision:
		return "identity or record collision"
	default:
		return "request denied by broker"
	}
}
