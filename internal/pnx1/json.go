package pnx1

import (
	"bytes"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const hexDigits = "0123456789abcdef"

// appendJSONString appends s encoded as a canonical RFC 8785 §3.2.2.2 JSON
// string (shortest representable form, without HTML/JS extra escaping).
// It fails closed if s contains invalid UTF-8.
func appendJSONString(dst []byte, s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, ErrFrame
	}
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0x0f])
		}
		start = i + 1
	}
	dst = append(dst, s[start:]...)
	dst = append(dst, '"')
	return dst, nil
}

func appendHeaders(dst []byte, h Headers) ([]byte, error) {
	if h == nil {
		return nil, ErrFrame
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	dst = append(dst, '{')
	for i, k := range keys {
		if i > 0 {
			dst = append(dst, ',')
		}
		var err error
		dst, err = appendJSONString(dst, k)
		if err != nil {
			return nil, err
		}
		dst = append(dst, ':', '[')
		values := h[k]
		if len(values) == 0 {
			return nil, ErrFrame
		}
		for j, v := range values {
			if j > 0 {
				dst = append(dst, ',')
			}
			dst, err = appendJSONString(dst, v)
			if err != nil {
				return nil, err
			}
		}
		dst = append(dst, ']')
	}
	dst = append(dst, '}')
	return dst, nil
}

func marshalRequestMeta(m RequestMeta) ([]byte, error) {
	var dst []byte
	var err error

	dst = append(dst, `{"peer":{"device_id":`...)
	if dst, err = appendJSONString(dst, m.Peer.DeviceID); err != nil {
		return nil, err
	}
	dst = append(dst, `,"incarnation_hex":`...)
	if dst, err = appendJSONString(dst, m.Peer.Incarnation); err != nil {
		return nil, err
	}
	dst = append(dst, `,"network_hex":`...)
	if dst, err = appendJSONString(dst, m.Peer.Network); err != nil {
		return nil, err
	}
	dst = append(dst, `,"capability_hex":`...)
	if dst, err = appendJSONString(dst, m.Peer.Capability); err != nil {
		return nil, err
	}
	dst = append(dst, `,"grant_hex":`...)
	if dst, err = appendJSONString(dst, m.Peer.Grant); err != nil {
		return nil, err
	}
	dst = append(dst, `,"generation":`...)
	if dst, err = appendJSONString(dst, m.Peer.Generation); err != nil {
		return nil, err
	}
	dst = append(dst, `,"expires_at":`...)
	dst = strconv.AppendUint(dst, m.Peer.ExpiresAt, 10)

	dst = append(dst, `},"service":{"name":`...)
	if dst, err = appendJSONString(dst, m.Service.Name); err != nil {
		return nil, err
	}
	dst = append(dst, `,"action":`...)
	if dst, err = appendJSONString(dst, m.Service.Action); err != nil {
		return nil, err
	}
	dst = append(dst, `,"consequence":`...)
	dst = strconv.AppendUint(dst, uint64(m.Service.Consequence), 10)
	dst = append(dst, `,"port":`...)
	dst = strconv.AppendUint(dst, uint64(m.Service.Port), 10)
	dst = append(dst, `,"protocol":`...)
	dst = strconv.AppendUint(dst, uint64(m.Service.Protocol), 10)

	dst = append(dst, `},"request":{"method":`...)
	if dst, err = appendJSONString(dst, m.Request.Method); err != nil {
		return nil, err
	}
	dst = append(dst, `,"path":`...)
	if dst, err = appendJSONString(dst, m.Request.Path); err != nil {
		return nil, err
	}
	dst = append(dst, `,"query":`...)
	if dst, err = appendJSONString(dst, m.Request.Query); err != nil {
		return nil, err
	}
	if m.Request.OperationID != "" {
		dst = append(dst, `,"operation_id":`...)
		if dst, err = appendJSONString(dst, m.Request.OperationID); err != nil {
			return nil, err
		}
	}
	dst = append(dst, `,"headers":`...)
	if dst, err = appendHeaders(dst, m.Request.Headers); err != nil {
		return nil, err
	}
	dst = append(dst, `},"remaining_ms":`...)
	dst = strconv.AppendUint(dst, m.RemainingMS, 10)
	dst = append(dst, '}')
	return dst, nil
}

func marshalResponseMeta(m ResponseMeta) ([]byte, error) {
	var dst []byte
	var err error

	dst = append(dst, `{"status":`...)
	dst = strconv.AppendInt(dst, int64(m.Status), 10)
	dst = append(dst, `,"headers":`...)
	if dst, err = appendHeaders(dst, m.Headers); err != nil {
		return nil, err
	}
	dst = append(dst, '}')
	return dst, nil
}

type strictJSON struct {
	data []byte
	pos  int
}

func unmarshalRequestMeta(raw []byte, out *RequestMeta) error {
	if len(raw) == 0 || len(raw) > MaxMetadata || !utf8.Valid(raw) {
		return ErrFrame
	}
	p := strictJSON{data: raw}
	m, err := p.readRequestMeta()
	if err != nil {
		return ErrFrame
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return ErrFrame
	}
	*out = m
	return nil
}

func unmarshalResponseMeta(raw []byte, out *ResponseMeta) error {
	if len(raw) == 0 || len(raw) > MaxMetadata || !utf8.Valid(raw) {
		return ErrFrame
	}
	p := strictJSON{data: raw}
	m, err := p.readResponseMeta()
	if err != nil {
		return ErrFrame
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return ErrFrame
	}
	*out = m
	return nil
}

func (p *strictJSON) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictJSON) readObject(handle func(key string) error) error {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return ErrFrame
	}
	p.pos++
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return nil
	}
	for {
		key, err := p.readString()
		if err != nil {
			return ErrFrame
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return ErrFrame
		}
		p.pos++
		if err := handle(key); err != nil {
			return ErrFrame
		}
		p.skipWS()
		if p.pos >= len(p.data) {
			return ErrFrame
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return nil
		default:
			return ErrFrame
		}
	}
}

func (p *strictJSON) readRequestMeta() (RequestMeta, error) {
	var m RequestMeta
	var seen uint8
	mark := func(bit uint8) error {
		if seen&bit != 0 {
			return ErrFrame
		}
		seen |= bit
		return nil
	}
	err := p.readObject(func(key string) error {
		switch key {
		case "peer":
			if err := mark(1 << 0); err != nil {
				return err
			}
			v, err := p.readPeer()
			if err != nil {
				return err
			}
			m.Peer = v
		case "service":
			if err := mark(1 << 1); err != nil {
				return err
			}
			v, err := p.readService()
			if err != nil {
				return err
			}
			m.Service = v
		case "request":
			if err := mark(1 << 2); err != nil {
				return err
			}
			v, err := p.readRequest()
			if err != nil {
				return err
			}
			m.Request = v
		case "remaining_ms":
			if err := mark(1 << 3); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil {
				return err
			}
			m.RemainingMS = v
		default:
			return ErrFrame
		}
		return nil
	})
	if err != nil || seen != (1<<4)-1 {
		return RequestMeta{}, ErrFrame
	}
	return m, nil
}

func (p *strictJSON) readPeer() (Peer, error) {
	var peer Peer
	var seen uint8
	mark := func(bit uint8) error {
		if seen&bit != 0 {
			return ErrFrame
		}
		seen |= bit
		return nil
	}
	err := p.readObject(func(key string) error {
		switch key {
		case "device_id":
			if err := mark(1 << 0); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.DeviceID = v
		case "incarnation_hex":
			if err := mark(1 << 1); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.Incarnation = v
		case "network_hex":
			if err := mark(1 << 2); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.Network = v
		case "capability_hex":
			if err := mark(1 << 3); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.Capability = v
		case "grant_hex":
			if err := mark(1 << 4); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.Grant = v
		case "generation":
			if err := mark(1 << 5); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			peer.Generation = v
		case "expires_at":
			if err := mark(1 << 6); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil {
				return err
			}
			peer.ExpiresAt = v
		default:
			return ErrFrame
		}
		return nil
	})
	if err != nil || seen != (1<<7)-1 {
		return Peer{}, ErrFrame
	}
	return peer, nil
}

func (p *strictJSON) readService() (Service, error) {
	var svc Service
	var seen uint8
	mark := func(bit uint8) error {
		if seen&bit != 0 {
			return ErrFrame
		}
		seen |= bit
		return nil
	}
	err := p.readObject(func(key string) error {
		switch key {
		case "name":
			if err := mark(1 << 0); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			svc.Name = v
		case "action":
			if err := mark(1 << 1); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			svc.Action = v
		case "consequence":
			if err := mark(1 << 2); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil || v > math.MaxUint8 {
				return ErrFrame
			}
			svc.Consequence = uint8(v)
		case "port":
			if err := mark(1 << 3); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil || v > math.MaxUint16 {
				return ErrFrame
			}
			svc.Port = uint16(v)
		case "protocol":
			if err := mark(1 << 4); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil || v > math.MaxUint8 {
				return ErrFrame
			}
			svc.Protocol = uint8(v)
		default:
			return ErrFrame
		}
		return nil
	})
	if err != nil || seen != (1<<5)-1 {
		return Service{}, ErrFrame
	}
	return svc, nil
}

func (p *strictJSON) readRequest() (Request, error) {
	var req Request
	var seen uint8
	mark := func(bit uint8) error {
		if seen&bit != 0 {
			return ErrFrame
		}
		seen |= bit
		return nil
	}
	err := p.readObject(func(key string) error {
		switch key {
		case "method":
			if err := mark(1 << 0); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			req.Method = v
		case "path":
			if err := mark(1 << 1); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			req.Path = v
		case "query":
			if err := mark(1 << 2); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil {
				return err
			}
			req.Query = v
		case "operation_id":
			if err := mark(1 << 3); err != nil {
				return err
			}
			v, err := p.readString()
			if err != nil || v == "" {
				// Empty operation_id is omitted in canonical PNX1 encoding.
				return ErrFrame
			}
			req.OperationID = v
		case "headers":
			if err := mark(1 << 4); err != nil {
				return err
			}
			v, err := p.readHeaders()
			if err != nil {
				return err
			}
			req.Headers = v
		default:
			return ErrFrame
		}
		return nil
	})
	const required = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4)
	if err != nil || (seen&required) != required {
		return Request{}, ErrFrame
	}
	return req, nil
}

func (p *strictJSON) readResponseMeta() (ResponseMeta, error) {
	var m ResponseMeta
	var seen uint8
	mark := func(bit uint8) error {
		if seen&bit != 0 {
			return ErrFrame
		}
		seen |= bit
		return nil
	}
	err := p.readObject(func(key string) error {
		switch key {
		case "status":
			if err := mark(1 << 0); err != nil {
				return err
			}
			v, err := p.readUint64()
			if err != nil || v > math.MaxInt {
				return ErrFrame
			}
			m.Status = int(v)
		case "headers":
			if err := mark(1 << 1); err != nil {
				return err
			}
			v, err := p.readHeaders()
			if err != nil {
				return err
			}
			m.Headers = v
		default:
			return ErrFrame
		}
		return nil
	})
	if err != nil || seen != (1<<2)-1 {
		return ResponseMeta{}, ErrFrame
	}
	return m, nil
}

func (p *strictJSON) readHeaders() (Headers, error) {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '{' {
		return nil, ErrFrame
	}
	p.pos++
	h := Headers{}
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return h, nil
	}
	for {
		key, err := p.readString()
		if err != nil {
			return nil, ErrFrame
		}
		if _, dup := h[key]; dup {
			return nil, ErrFrame
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, ErrFrame
		}
		p.pos++
		values, err := p.readStringArray()
		if err != nil {
			return nil, ErrFrame
		}
		h[key] = values
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, ErrFrame
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return h, nil
		default:
			return nil, ErrFrame
		}
	}
}

func (p *strictJSON) readStringArray() ([]string, error) {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '[' {
		return nil, ErrFrame
	}
	p.pos++
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		return nil, ErrFrame
	}
	var values []string
	for {
		v, err := p.readString()
		if err != nil {
			return nil, ErrFrame
		}
		values = append(values, v)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, ErrFrame
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return values, nil
		default:
			return nil, ErrFrame
		}
	}
}

func (p *strictJSON) readString() (string, error) {
	p.skipWS()
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", ErrFrame
	}
	start := p.pos
	p.pos++

	var buf []byte
	plainStart := p.pos
	hasEscape := false

	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			var decoded string
			if !hasEscape {
				decoded = string(p.data[plainStart:p.pos])
			} else {
				buf = append(buf, p.data[plainStart:p.pos]...)
				decoded = string(buf)
			}
			p.pos++
			rawToken := p.data[start:p.pos]
			canonical, err := appendJSONString(nil, decoded)
			if err != nil || !bytes.Equal(rawToken, canonical) {
				return "", ErrFrame
			}
			return decoded, nil
		}
		if b < 0x20 {
			return "", ErrFrame
		}
		if b == '\\' {
			if !hasEscape {
				hasEscape = true
				buf = make([]byte, 0, p.pos-plainStart+8)
			}
			buf = append(buf, p.data[plainStart:p.pos]...)
			p.pos++
			if p.pos >= len(p.data) {
				return "", ErrFrame
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				buf = append(buf, esc)
			case 'b':
				buf = append(buf, '\b')
			case 'f':
				buf = append(buf, '\f')
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case 'u':
				r1, err := p.readHex4()
				if err != nil {
					return "", ErrFrame
				}
				if utf16.IsSurrogate(r1) {
					if r1 < 0xD800 || r1 > 0xDBFF {
						return "", ErrFrame
					}
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", ErrFrame
					}
					p.pos += 2
					r2, err := p.readHex4()
					if err != nil || r2 < 0xDC00 || r2 > 0xDFFF {
						return "", ErrFrame
					}
					r1 = utf16.DecodeRune(r1, r2)
					if r1 == utf8.RuneError {
						return "", ErrFrame
					}
				}
				buf = utf8.AppendRune(buf, r1)
			default:
				return "", ErrFrame
			}
			plainStart = p.pos
			continue
		}
		if b < utf8.RuneSelf {
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", ErrFrame
		}
		p.pos += size
	}
	return "", ErrFrame
}

func (p *strictJSON) readHex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, ErrFrame
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, ErrFrame
		}
	}
	p.pos += 4
	return r, nil
}

func (p *strictJSON) readUint64() (uint64, error) {
	p.skipWS()
	start := p.pos
	if p.pos >= len(p.data) {
		return 0, ErrFrame
	}
	c := p.data[p.pos]
	if c < '0' || c > '9' {
		return 0, ErrFrame
	}
	p.pos++
	if c == '0' {
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return 0, ErrFrame
		}
	} else {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '.', 'e', 'E':
			return 0, ErrFrame
		}
	}
	v, err := strconv.ParseUint(string(p.data[start:p.pos]), 10, 64)
	if err != nil {
		return 0, ErrFrame
	}
	return v, nil
}
