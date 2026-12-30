package brokerclient

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Protocol constants matching github.com/ndx-au/ndx-ip broker/broker.go and
// broker/client.go (v3.0-draft).
const (
	// PathPrefix is the HTTP path prefix exposed by ndx-netd over its IPC socket.
	PathPrefix = "/broker/v1/"
	// NonceHeader carries the single-use request nonce issued by /identity and
	// consumed by /verify and /call.
	NonceHeader = "Ndx-Request-Id"

	// MaxResponseBody is the maximum decoded upstream response body size (1 MiB).
	MaxResponseBody = 1 << 20
	// MaxBrokerFrame is the maximum raw HTTP wire response body accepted from
	// the broker (2 MiB, matching upstream 2*maxBody).
	MaxBrokerFrame = 2 * MaxResponseBody
	// MaxC2Body is the maximum C2 POST request body size (256 KiB).
	MaxC2Body = 256 << 10
	// MaxWire is the maximum signed CBOR evidence blob size accepted by /verify (1 MiB).
	MaxWire = 1 << 20

	// MaxCallPathLen is the maximum byte length of Call.Path.
	MaxCallPathLen = 256
	// MaxCallPathSegments is the maximum number of slash-separated segments in Call.Path.
	MaxCallPathSegments = 8
	// MaxResponseHeaderBytes bounds HTTP response headers read from the broker.
	MaxResponseHeaderBytes = 16384
	// DefaultRequestTimeout caps individual broker operations (matching upstream 35s).
	DefaultRequestTimeout = 35 * time.Second

	// ConsequenceRead identifies C1 read-only broker calls.
	ConsequenceRead uint8 = 1
	// ConsequenceWrite identifies C2 idempotent write broker calls.
	ConsequenceWrite uint8 = 2

	maxJSONDepth = 32
)

var (
	segmentRE     = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
	operationIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	actionTokenRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	deviceIDEnc   = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// ID is a 32-byte overlay identifier matching upstream core/wire.ID.
// On the JSON wire it encodes and decodes strictly as a 32-element integer
// array of byte values (0..255).
type ID [32]byte

// MarshalJSON encodes ID as a 32-element JSON integer array.
func (id ID) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(128)
	buf.WriteByte('[')
	for i, b := range id {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(strconv.Itoa(int(b)))
	}
	buf.WriteByte(']')
	return buf.Bytes(), nil
}

// UnmarshalJSON decodes a strict 32-element JSON array of integers in [0, 255].
// It rejects null, wrong lengths, floats, strings, booleans, and out-of-range
// values fail-closed.
func (id *ID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return fmt.Errorf("%w: ID must be a 32-byte JSON integer array", ErrProtocol)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: invalid ID JSON", ErrProtocol)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return fmt.Errorf("%w: ID must start with '['", ErrProtocol)
	}
	var out ID
	for i := range len(out) {
		if !dec.More() {
			return fmt.Errorf("%w: ID array too short", ErrProtocol)
		}
		elem, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: invalid ID element", ErrProtocol)
		}
		num, ok := elem.(json.Number)
		if !ok {
			return fmt.Errorf("%w: ID element must be integer", ErrProtocol)
		}
		v, err := parseStrictByteNumber(num.String())
		if err != nil {
			return fmt.Errorf("%w: ID element out of byte range", ErrProtocol)
		}
		out[i] = v
	}
	if dec.More() {
		return fmt.Errorf("%w: ID array exceeds 32 bytes", ErrProtocol)
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: malformed ID array terminator", ErrProtocol)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return fmt.Errorf("%w: malformed ID array terminator", ErrProtocol)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after ID array", ErrProtocol)
	}
	*id = out
	return nil
}

func parseStrictByteNumber(s string) (byte, error) {
	if len(s) == 0 || len(s) > 3 {
		return 0, ErrProtocol
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrProtocol
		}
	}
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, ErrProtocol
	}
	return byte(v), nil
}

// FormatDeviceID formats a 32-byte device ID in canonical lowercase unpadded
// base32 form ("ndi:<52-base32>"), matching github.com/ndx-au/ndx-ip
// core/identity.DeviceID.String.
func FormatDeviceID(id ID) string {
	return "ndi:" + strings.ToLower(deviceIDEnc.EncodeToString(id[:]))
}

// ParseDeviceID validates and decodes a canonical non-zero 56-character
// "ndi:" device ID, rejecting uppercase, padding, non-canonical trailing bits,
// and all-zero IDs fail-closed (matching github.com/ndx-au/ndx-ip
// core/identity.ParseDeviceID).
func ParseDeviceID(s string) (ID, error) {
	if len(s) == 56 && strings.HasPrefix(s, "ndi:") {
		raw, err := deviceIDEnc.DecodeString(strings.ToUpper(s[4:]))
		if err == nil && len(raw) == 32 {
			var id ID
			copy(id[:], raw)
			if FormatDeviceID(id) == s && id != (ID{}) {
				return id, nil
			}
		}
	}
	return ID{}, fmt.Errorf("%w: invalid canonical ndi device ID", ErrInvalidRequest)
}

// Summary is the JSON response payload of GET /broker/v1/identity.
type Summary struct {
	DeviceID    string     `json:"device_id"`
	Incarnation ID         `json:"incarnation"`
	SPKI        ID         `json:"spki"`
	Address     netip.Addr `json:"address"`
	Generation  uint64     `json:"generation"`
	Peers       int        `json:"peers"`
}

// Validate checks semantic invariants of a decoded Summary response.
func (s Summary) Validate() error {
	if s.Peers < 0 {
		return fmt.Errorf("%w: negative peers count", ErrProtocol)
	}
	if s.DeviceID != "" {
		if _, err := ParseDeviceID(s.DeviceID); err != nil {
			return fmt.Errorf("%w: invalid summary device_id", ErrProtocol)
		}
	}
	return nil
}

// ServiceRecord matches upstream core/wire.ServiceRecord JSON wire spelling.
type ServiceRecord struct {
	Node     ID       `json:"Node"`
	Name     string   `json:"Name"`
	Protocol uint8    `json:"Protocol"`
	Port     uint16   `json:"Port"`
	Actions  []string `json:"Actions"`
	Class    uint8    `json:"Class"`
}

// Discovery is the JSON response payload of GET /broker/v1/resolve.
type Discovery struct {
	DeviceID string          `json:"device_id"`
	Services []ServiceRecord `json:"services"`
	Stale    bool            `json:"stale"`
}

// Validate checks semantic invariants of a decoded Discovery response.
func (d Discovery) Validate() error {
	if d.DeviceID != "" {
		if _, err := ParseDeviceID(d.DeviceID); err != nil {
			return fmt.Errorf("%w: invalid discovery device_id", ErrProtocol)
		}
	}
	return nil
}

// ServiceRef matches upstream overlay/service.ServiceRef JSON wire spelling.
type ServiceRef struct {
	Provider ID     `json:"Provider"`
	Name     string `json:"Name"`
	Action   string `json:"Action"`
	Port     uint16 `json:"Port"`
	Protocol uint8  `json:"Protocol"`
	Class    uint8  `json:"Class"`
}

// VerifyRequest is the JSON request payload of POST /broker/v1/verify.
type VerifyRequest struct {
	ServiceRef
	Evidence []byte `json:"evidence,omitempty"`
}

// Validate checks size bounds of VerifyRequest.
func (v VerifyRequest) Validate() error {
	if len(v.Evidence) > MaxWire {
		return fmt.Errorf("%w: evidence exceeds MaxWire (%d bytes)", ErrInvalidRequest, MaxWire)
	}
	return nil
}

// PeerIdentity matches upstream overlay/service.PeerIdentity JSON wire spelling.
type PeerIdentity struct {
	Device      ID         `json:"Device"`
	Incarnation ID         `json:"Incarnation"`
	SPKI        ID         `json:"SPKI"`
	Address     netip.Addr `json:"Address"`
}

// VerifiedService is the JSON response payload of POST /broker/v1/verify,
// matching upstream overlay/service.VerifiedService.
type VerifiedService struct {
	Ref        ServiceRef   `json:"Ref"`
	Peer       PeerIdentity `json:"Peer"`
	Network    ID           `json:"Network"`
	Capability ID           `json:"Capability"`
	Grant      ID           `json:"Grant"`
	Generation uint64       `json:"Generation"`
	Expires    uint64       `json:"Expires"`
}

// Call is the JSON request payload of POST /broker/v1/call.
type Call struct {
	TargetDeviceID string `json:"target_device_id,omitempty"`
	Name           string `json:"name,omitempty"`
	ServiceName    string `json:"service_name"`
	Action         string `json:"action"`
	Consequence    uint8  `json:"consequence"`
	Method         string `json:"method,omitempty"`
	Path           string `json:"path,omitempty"`
	OperationID    string `json:"operation_id,omitempty"`
	ContentType    string `json:"content_type,omitempty"`
	Body           []byte `json:"body,omitempty"`
}

// Validate enforces strict client-side C1/C2 request validation matching
// upstream github.com/ndx-au/ndx-ip broker/broker.go and protocol.json BEFORE
// touching the broker socket.
func (c Call) Validate() error {
	if (c.Name == "") == (c.TargetDeviceID == "") {
		return fmt.Errorf("%w: exactly one of name or target_device_id is required", ErrInvalidCall)
	}
	if c.Name != "" {
		if strings.TrimSpace(c.Name) == "" || hasControlChar(c.Name) {
			return fmt.Errorf("%w: invalid target name", ErrInvalidCall)
		}
	}
	if c.TargetDeviceID != "" {
		if _, err := ParseDeviceID(c.TargetDeviceID); err != nil {
			return fmt.Errorf("%w: invalid target_device_id", ErrInvalidCall)
		}
	}
	if !segmentRE.MatchString(c.ServiceName) {
		return fmt.Errorf("%w: invalid service_name", ErrInvalidCall)
	}
	if c.Path != "" {
		if len(c.Path) > MaxCallPathLen || c.Path[0] != '/' || strings.Count(c.Path, "/") > MaxCallPathSegments {
			return fmt.Errorf("%w: invalid call path", ErrInvalidCall)
		}
		for part := range strings.SplitSeq(c.Path[1:], "/") {
			if !segmentRE.MatchString(part) {
				return fmt.Errorf("%w: invalid call path segment", ErrInvalidCall)
			}
		}
	}
	switch c.Consequence {
	case ConsequenceRead:
		if c.Action != "read" {
			return fmt.Errorf("%w: C1 call requires action \"read\"", ErrInvalidCall)
		}
		if c.Method != "" && c.Method != http.MethodGet {
			return fmt.Errorf("%w: C1 call requires empty or GET method", ErrInvalidCall)
		}
		if len(c.Body) != 0 {
			return fmt.Errorf("%w: C1 call requires empty body", ErrInvalidCall)
		}
		if c.OperationID != "" {
			return fmt.Errorf("%w: C1 call forbids operation_id", ErrInvalidCall)
		}
		if c.ContentType != "" {
			return fmt.Errorf("%w: C1 call forbids content_type", ErrInvalidCall)
		}
		return nil
	case ConsequenceWrite:
		if c.Method != http.MethodPost {
			return fmt.Errorf("%w: C2 call requires POST method", ErrInvalidCall)
		}
		if c.Action == "read" || !actionTokenRE.MatchString(c.Action) {
			return fmt.Errorf("%w: C2 call requires valid non-read action token", ErrInvalidCall)
		}
		if !operationIDRE.MatchString(c.OperationID) {
			return fmt.Errorf("%w: C2 call requires valid operation_id", ErrInvalidCall)
		}
		if len(c.Body) > MaxC2Body {
			return fmt.Errorf("%w: C2 body exceeds 256 KiB limit", ErrInvalidCall)
		}
		if c.ContentType != "" && c.ContentType != "application/json" {
			return fmt.Errorf("%w: C2 content_type must be empty or application/json", ErrInvalidCall)
		}
		return nil
	default:
		return fmt.Errorf("%w: consequence must be 1 or 2", ErrInvalidCall)
	}
}

// Response is the JSON response payload of POST /broker/v1/call.
type Response struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    []byte      `json:"body"`
}

// Validate enforces status, redirect refusal, and decoded body size bounds
// (1 MiB) on a decoded broker call Response.
func (r Response) Validate() error {
	if r.Status/100 == 3 {
		return fmt.Errorf("%w: %w (upstream status %d)", ErrProtocol, ErrRedirectRefused, r.Status)
	}
	if r.Status < 100 || r.Status > 599 {
		return fmt.Errorf("%w: invalid upstream response status %d", ErrProtocol, r.Status)
	}
	if len(r.Body) > MaxResponseBody {
		return &BrokerError{
			HTTPStatus: http.StatusRequestEntityTooLarge,
			Code:       CodeLimit,
			Message:    "decoded response body exceeded 1 MiB limit",
			cause:      ErrBodyTooLarge,
		}
	}
	return nil
}

// Status is the JSON response payload of GET /broker/v1/diagnostics.
type Status struct {
	ActiveStream     string `json:"active_stream"`
	Generation       uint64 `json:"generation"`
	LastUpdateUnix   int64  `json:"last_update_unix"`
	CertNotAfterUnix int64  `json:"cert_not_after_unix"`
	RelayConnected   bool   `json:"relay_connected"`
	GrantExpiresUnix uint64 `json:"grant_expires_unix"`
	Stale            bool   `json:"stale"`
}

func hasControlChar(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// decodeStrictJSON decodes a single JSON object into dst, rejecting non-object
// roots (including null), duplicate keys, unknown fields, and trailing tokens.
func decodeStrictJSON(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: expected JSON object", ErrProtocol)
	}
	if err := checkNoDuplicateJSONKeys(trimmed); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: malformed broker JSON payload", ErrProtocol)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing tokens in broker JSON payload", ErrProtocol)
	}
	return nil
}

func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: malformed broker JSON payload", ErrProtocol)
	}
	if err := walkJSONTokens(dec, tok, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing tokens in broker JSON payload", ErrProtocol)
	}
	return nil
}

func walkJSONTokens(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("%w: JSON nesting depth exceeded", ErrProtocol)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: malformed JSON object key", ErrProtocol)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("%w: non-string JSON object key", ErrProtocol)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: duplicate JSON object key", ErrProtocol)
			}
			seen[key] = struct{}{}
			valTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: malformed JSON object value", ErrProtocol)
			}
			if err := walkJSONTokens(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: unterminated JSON object", ErrProtocol)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return fmt.Errorf("%w: malformed JSON object terminator", ErrProtocol)
		}
	case '[':
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: malformed JSON array element", ErrProtocol)
			}
			if err := walkJSONTokens(dec, elemTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: unterminated JSON array", ErrProtocol)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return fmt.Errorf("%w: malformed JSON array terminator", ErrProtocol)
		}
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter", ErrProtocol)
	}
	return nil
}
