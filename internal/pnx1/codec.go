package pnx1

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PNX1 wire framing bounds matching upstream github.com/ndx-au/ndx-ip (v3.0-draft).
const (
	MaxMetadata = 16 << 10  // 16 KiB
	MaxRequest  = 256 << 10 // 256 KiB
	MaxResponse = 1 << 20   // 1 MiB

	frameMagic = "PNX1"
)

// ErrFrame is returned whenever a PNX1 frame fails structural, canonical JSON,
// semantic, or boundary validation.
var ErrFrame = errors.New("invalid PNX1 frame")

// ErrCloseWriteUnsupported is returned by WriteResponseAndCloseWrite if the
// destination writer does not support half-closing the write side.
var ErrCloseWriteUnsupported = errors.New("pnx1: writer does not support CloseWrite")

// Peer carries the verified overlay peer identity and grant metadata forwarded
// by ndx-netd over --ndx-ingress-socket.
type Peer struct {
	DeviceID    string `json:"device_id"`
	Incarnation string `json:"incarnation_hex"`
	Network     string `json:"network_hex"`
	Capability  string `json:"capability_hex"`
	Grant       string `json:"grant_hex"`
	Generation  string `json:"generation"`
	ExpiresAt   uint64 `json:"expires_at"`
}

// Service describes the capability-separated ndx-ip service targeted by the frame.
type Service struct {
	Name        string `json:"name"`
	Action      string `json:"action"`
	Consequence uint8  `json:"consequence"`
	Port        uint16 `json:"port"`
	Protocol    uint8  `json:"protocol"`
}

// Headers maps lowercase allowed HTTP header names to non-empty lists of
// trimmed, control-character-free UTF-8 values.
type Headers map[string][]string

// Request describes the inner HTTP-like request carried by a PNX1 frame.
type Request struct {
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	Query       string  `json:"query"`
	OperationID string  `json:"operation_id,omitempty"`
	Headers     Headers `json:"headers"`
}

// RequestMeta is the metadata envelope for an inbound PNX1 request frame.
type RequestMeta struct {
	Peer        Peer    `json:"peer"`
	Service     Service `json:"service"`
	Request     Request `json:"request"`
	RemainingMS uint64  `json:"remaining_ms"`
}

// ResponseMeta is the metadata envelope for an outbound PNX1 response frame.
type ResponseMeta struct {
	Status  int     `json:"status"`
	Headers Headers `json:"headers"`
}

// CloseWriter is implemented by half-closable stream connections (such as
// *net.UnixConn and *net.TCPConn).
type CloseWriter interface {
	CloseWrite() error
}

var (
	hexIDRe     = regexp.MustCompile("^[0-9a-f]{64}$")
	tokenRe     = regexp.MustCompile("^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
	operationRe = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")
	pathRe      = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){1,8}$`)
)

// Valid reports whether s satisfies ndx-ip v3.0-draft PNX1 service invariants.
func (s Service) Valid() bool {
	return s.Port != 0 && s.Protocol == 6 &&
		tokenRe.MatchString(s.Name) && tokenRe.MatchString(s.Action) &&
		((s.Consequence == 1 && s.Action == "read") || (s.Consequence == 2 && s.Action != "read"))
}

// RequestHeader reports whether name is in the PNX1 request header allowlist.
func RequestHeader(name string) bool {
	switch name {
	case "accept", "content-type", "if-none-match", "if-match", "x-request-id":
		return true
	}
	return false
}

// ResponseHeader reports whether name is in the PNX1 response header allowlist.
func ResponseHeader(name string) bool {
	switch name {
	case "content-type", "etag", "cache-control", "retry-after", "x-request-id", "x-ndx-operation-id":
		return true
	}
	return false
}

func (h Headers) valid(allowed func(string) bool) bool {
	if h == nil {
		return false
	}
	for k, values := range h {
		if !allowed(k) || len(values) == 0 {
			return false
		}
		for _, v := range values {
			if !utf8.ValidString(v) || strings.TrimSpace(v) != v ||
				strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
				return false
			}
		}
	}
	return true
}

// BodyLimit returns the maximum permitted request body length for r under
// service s, or -1 if the request or service is invalid.
func (r Request) BodyLimit(s Service) int {
	if !s.Valid() || r.Query != "" || len(r.Path) > 256 || !pathRe.MatchString(r.Path) || !r.Headers.valid(RequestHeader) {
		return -1
	}
	if s.Consequence == 1 && r.Method == "GET" && r.OperationID == "" {
		return 0
	}
	if s.Consequence == 2 && r.Method == "POST" && operationRe.MatchString(r.OperationID) {
		return MaxRequest
	}
	return -1
}

func (m RequestMeta) limit() int {
	p := m.Peer
	if _, err := ParseDeviceID(p.DeviceID); err != nil {
		return -1
	}
	g, err := strconv.ParseUint(p.Generation, 10, 64)
	if err != nil || strconv.FormatUint(g, 10) != p.Generation ||
		!hexIDRe.MatchString(p.Incarnation) || !hexIDRe.MatchString(p.Network) ||
		!hexIDRe.MatchString(p.Capability) || !hexIDRe.MatchString(p.Grant) ||
		p.ExpiresAt == 0 || m.RemainingMS == 0 {
		return -1
	}
	return m.Request.BodyLimit(m.Service)
}

func (m ResponseMeta) limit() int {
	if m.Status < 200 || m.Status > 599 || m.Status/100 == 3 || !m.Headers.valid(ResponseHeader) {
		return -1
	}
	if m.Status == 204 || m.Status == 205 {
		return 0
	}
	return MaxResponse
}

func writeFrame(dst io.Writer, limit int, encode func() ([]byte, error), body []byte) error {
	if limit < 0 || len(body) > limit {
		return ErrFrame
	}
	raw, err := encode()
	if err != nil || len(raw) == 0 || len(raw) > MaxMetadata {
		return ErrFrame
	}
	header := make([]byte, 0, 8+len(raw)+8)
	header = append(header, frameMagic...)
	header = binary.BigEndian.AppendUint32(header, uint32(len(raw)))
	header = append(header, raw...)
	header = binary.BigEndian.AppendUint64(header, uint64(len(body)))

	for _, part := range [][]byte{header, body} {
		if len(part) == 0 {
			continue
		}
		n, err := dst.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readFrame(src io.Reader, decode func([]byte) (int, error)) ([]byte, error) {
	var buf [8]byte
	if _, err := io.ReadFull(src, buf[:]); err != nil || string(buf[:4]) != frameMagic {
		return nil, ErrFrame
	}
	size := binary.BigEndian.Uint32(buf[4:])
	if size == 0 || size > MaxMetadata {
		return nil, ErrFrame
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(src, raw); err != nil {
		return nil, ErrFrame
	}
	limit, err := decode(raw)
	if err != nil || limit < 0 {
		return nil, ErrFrame
	}
	if _, err := io.ReadFull(src, buf[:]); err != nil {
		return nil, ErrFrame
	}
	length := binary.BigEndian.Uint64(buf[:])
	if length > uint64(limit) {
		return nil, ErrFrame
	}
	if length == 0 {
		return []byte{}, nil
	}
	body := make([]byte, int(length))
	if _, err := io.ReadFull(src, body); err != nil {
		return nil, ErrFrame
	}
	return body, nil
}

// WriteRequest validates and encodes a single PNX1 request frame to dst using
// deterministic canonical UTF-8 JSON metadata.
func WriteRequest(dst io.Writer, m RequestMeta, body []byte) error {
	return writeFrame(dst, m.limit(), func() ([]byte, error) {
		return marshalRequestMeta(m)
	}, body)
}

// WriteResponse validates and encodes a single PNX1 response frame to dst using
// deterministic canonical UTF-8 JSON metadata.
func WriteResponse(dst io.Writer, m ResponseMeta, body []byte) error {
	return writeFrame(dst, m.limit(), func() ([]byte, error) {
		return marshalResponseMeta(m)
	}, body)
}

// WriteResponseAndCloseWrite writes exactly one PNX1 response frame to dst and
// immediately closes the connection's write half (CloseWrite) as required by
// the PNX1 single-exchange protocol.
func WriteResponseAndCloseWrite(dst io.Writer, m ResponseMeta, body []byte) error {
	cw, ok := dst.(CloseWriter)
	if !ok {
		return ErrCloseWriteUnsupported
	}
	if err := WriteResponse(dst, m, body); err != nil {
		return err
	}
	return cw.CloseWrite()
}

// ReadRequest decodes one PNX1 request frame from src and leaves the stream
// open. The caller must monitor the stream (for example via WatchCancellation)
// for peer EOF/reset or unexpected trailing bytes until dispatch completes.
func ReadRequest(src io.Reader) (RequestMeta, []byte, error) {
	var m RequestMeta
	body, err := readFrame(src, func(raw []byte) (int, error) {
		if err := unmarshalRequestMeta(raw, &m); err != nil {
			return -1, err
		}
		return m.limit(), nil
	})
	if err != nil {
		return RequestMeta{}, nil, ErrFrame
	}
	return m, body, nil
}

// ReadResponse decodes one PNX1 response frame from src and verifies exact EOF
// (zero trailing bytes) immediately following the body.
func ReadResponse(src io.Reader) (ResponseMeta, []byte, error) {
	var m ResponseMeta
	body, err := readFrame(src, func(raw []byte) (int, error) {
		if err := unmarshalResponseMeta(raw, &m); err != nil {
			return -1, err
		}
		return m.limit(), nil
	})
	if err != nil {
		return ResponseMeta{}, nil, ErrFrame
	}
	var extra [1]byte
	if n, err := src.Read(extra[:]); n != 0 || err != io.EOF {
		return ResponseMeta{}, nil, ErrFrame
	}
	return m, body, nil
}

// DecodeRequest validates a complete captured PNX1 request frame, rejecting any
// trailing bytes after the body.
func DecodeRequest(frame []byte) (RequestMeta, []byte, error) {
	src := bytes.NewReader(frame)
	m, body, err := ReadRequest(src)
	if err != nil || src.Len() != 0 {
		return RequestMeta{}, nil, ErrFrame
	}
	return m, body, nil
}
