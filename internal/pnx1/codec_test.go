package pnx1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleValidC1Meta() RequestMeta {
	return RequestMeta{
		Peer: Peer{
			DeviceID:    "ndi:aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaq",
			Incarnation: strings.Repeat("02", 32),
			Network:     strings.Repeat("03", 32),
			Capability:  strings.Repeat("04", 32),
			Grant:       strings.Repeat("05", 32),
			Generation:  "18446744073709551615",
			ExpiresAt:   2000000000,
		},
		Service: Service{
			Name:        "agent-live-read",
			Action:      "read",
			Consequence: 1,
			Port:        443,
			Protocol:    6,
		},
		Request: Request{
			Method:  "GET",
			Path:    "/v1/rooms",
			Query:   "",
			Headers: Headers{},
		},
		RemainingMS: 15000,
	}
}

func sampleValidC2Meta() RequestMeta {
	m := sampleValidC1Meta()
	m.Service = Service{
		Name:        "agent-live-write",
		Action:      "post",
		Consequence: 2,
		Port:        8443,
		Protocol:    6,
	}
	m.Request = Request{
		Method:      "POST",
		Path:        "/v1/rooms/dev/messages",
		Query:       "",
		OperationID: "op:123-abc_456.789",
		Headers: Headers{
			"content-type": {"application/json"},
		},
	}
	return m
}

func buildRawFrame(magic string, meta []byte, body []byte) []byte {
	out := make([]byte, 0, len(magic)+4+len(meta)+8+len(body))
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(meta)))
	out = append(out, meta...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(body)))
	out = append(out, body...)
	return out
}

func TestPinnedConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "frames.json"))
	if err != nil {
		t.Fatalf("read testdata/frames.json: %v", err)
	}

	// Verify PIN.txt matches the exact pinned SHA-256 and contains zero local paths.
	pinRaw, err := os.ReadFile(filepath.Join("testdata", "PIN.txt"))
	if err != nil {
		t.Fatalf("read testdata/PIN.txt: %v", err)
	}
	pinText := string(pinRaw)
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])
	for _, want := range []string{
		"https://github.com/ndx-au/ndx-ip",
		"ingress/phc/testdata/frames.json",
		"Apache-2.0",
		"842faee5bfa3ffd6d369942f0d9cd421813ec74e",
		sumHex,
	} {
		if !strings.Contains(pinText, want) {
			t.Fatalf("testdata/PIN.txt missing %q", want)
		}
	}
	for _, line := range strings.Split(pinText, "\n") {
		if _, val, ok := strings.Cut(line, ":"); ok {
			val = strings.TrimSpace(val)
			if filepath.IsAbs(val) || strings.HasPrefix(val, "file://") {
				t.Fatalf("testdata/PIN.txt must not contain absolute local paths: %q", line)
			}
		}
	}

	var cases []struct {
		Name      string `json:"name"`
		Direction string `json:"direction"`
		Valid     bool   `json:"valid"`
		Frame     []byte `json:"frame_base64"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("unmarshal frames.json: %v", err)
	}

	var validCount, invalidCount int
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var out bytes.Buffer
			var decodeErr error

			switch tc.Direction {
			case "request":
				m, body, err := DecodeRequest(tc.Frame)
				decodeErr = err
				if err == nil {
					if m.Peer.Generation != "18446744073709551615" {
						t.Fatalf("lost uint64 max generation: got %q", m.Peer.Generation)
					}
					if err := WriteRequest(&out, m, body); err != nil {
						t.Fatalf("WriteRequest re-encode failed: %v", err)
					}
					if m.Service.Consequence == 2 {
						testRequestRoundTripLimit(t, m, MaxRequest)
						oversized := m
						oversized.Request.Headers = Headers{
							"x-request-id": {strings.Repeat("x", MaxMetadata)},
						}
						if err := WriteRequest(&bytes.Buffer{}, oversized, nil); !errors.Is(err, ErrFrame) {
							t.Fatalf("expected ErrFrame for oversized metadata, got %v", err)
						}
					}
				}
			case "response":
				m, body, err := ReadResponse(bytes.NewReader(tc.Frame))
				decodeErr = err
				if err == nil {
					if err := WriteResponse(&out, m, body); err != nil {
						t.Fatalf("WriteResponse re-encode failed: %v", err)
					}
					testResponseRoundTripLimit(t, m, MaxResponse)
				}
			default:
				t.Fatalf("unexpected direction %q", tc.Direction)
			}

			if (decodeErr == nil) != tc.Valid {
				t.Fatalf("vector %q: expected valid=%t, got err=%v", tc.Name, tc.Valid, decodeErr)
			}
			if tc.Valid {
				validCount++
				if !bytes.Equal(tc.Frame, out.Bytes()) {
					t.Fatalf("vector %q: re-encoded frame differs byte-for-byte\nwant: %x\ngot:  %x", tc.Name, tc.Frame, out.Bytes())
				}
			} else {
				invalidCount++
				if !errors.Is(decodeErr, ErrFrame) {
					t.Fatalf("vector %q: expected errors.Is(err, ErrFrame), got %v", tc.Name, decodeErr)
				}
			}
		})
	}

	if validCount != 3 || invalidCount != 31 {
		t.Fatalf("unexpected corpus counts: valid=%d (want 3), invalid=%d (want 31)", validCount, invalidCount)
	}
}

func testRequestRoundTripLimit(t *testing.T, m RequestMeta, limit int) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteRequest(&buf, m, make([]byte, limit)); err != nil {
		t.Fatalf("WriteRequest at limit %d failed: %v", limit, err)
	}
	if err := WriteRequest(&bytes.Buffer{}, m, make([]byte, limit+1)); !errors.Is(err, ErrFrame) {
		t.Fatalf("WriteRequest at limit+1 (%d) expected ErrFrame, got %v", limit+1, err)
	}
	_, body, err := DecodeRequest(buf.Bytes())
	if err != nil || len(body) != limit {
		t.Fatalf("DecodeRequest at limit %d: err=%v len=%d", limit, err, len(body))
	}
}

func testResponseRoundTripLimit(t *testing.T, m ResponseMeta, limit int) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteResponse(&buf, m, make([]byte, limit)); err != nil {
		t.Fatalf("WriteResponse at limit %d failed: %v", limit, err)
	}
	if err := WriteResponse(&bytes.Buffer{}, m, make([]byte, limit+1)); !errors.Is(err, ErrFrame) {
		t.Fatalf("WriteResponse at limit+1 (%d) expected ErrFrame, got %v", limit+1, err)
	}
	_, body, err := ReadResponse(&buf)
	if err != nil || len(body) != limit {
		t.Fatalf("ReadResponse at limit %d: err=%v len=%d", limit, err, len(body))
	}
}

func TestParseDeviceID(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var sample [32]byte
	sample[0], sample[1], sample[2] = 1, 2, 3
	validID := "ndi:" + strings.ToLower(enc.EncodeToString(sample[:]))

	got, err := ParseDeviceID(validID)
	if err != nil || got != validID {
		t.Fatalf("ParseDeviceID(%q) = (%q, %v), want (%q, nil)", validID, got, err, validID)
	}

	var allOnes [32]byte
	for i := range allOnes {
		allOnes[i] = 0xff
	}
	maxID := "ndi:" + strings.ToLower(enc.EncodeToString(allOnes[:]))
	if got, err := ParseDeviceID(maxID); err != nil || got != maxID {
		t.Fatalf("ParseDeviceID(all-0xff) = (%q, %v)", got, err)
	}

	var zero [32]byte
	zeroID := "ndi:" + strings.ToLower(enc.EncodeToString(zero[:]))

	badIDs := []struct {
		name string
		id   string
	}{
		{"all-zero", zeroID},
		{"nonzero-trailing-pad-bits", validID[:55] + "b"},
		{"with-padding-equals", validID + "="},
		{"uppercase-all", strings.ToUpper(validID)},
		{"uppercase-prefix", "NDI:" + validID[4:]},
		{"uppercase-single-char", validID[:4] + strings.ToUpper(validID[4:5]) + validID[5:]},
		{"missing-prefix", validID[4:]},
		{"wrong-prefix", "ndx:" + validID[4:]},
		{"trailing-newline", validID + "\n"},
		{"leading-space", " " + validID},
		{"too-short", validID[:55]},
		{"too-long", validID + "a"},
		{"invalid-base32-digit-0", validID[:10] + "0" + validID[11:]},
		{"invalid-base32-digit-1", validID[:10] + "1" + validID[11:]},
		{"invalid-base32-digit-8", validID[:10] + "8" + validID[11:]},
		{"invalid-base32-digit-9", validID[:10] + "9" + validID[11:]},
		{"empty", ""},
	}
	for _, tc := range badIDs {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseDeviceID(tc.id); !errors.Is(err, ErrDeviceID) || got != "" {
				t.Fatalf("ParseDeviceID(%q) = (%q, %v), want (\"\", ErrDeviceID)", tc.id, got, err)
			}
		})
	}
}

func TestStrictCanonicalJSONAndKnownBadControls(t *testing.T) {
	// Valid control: canonical response with permuted keys, RFC 8259 whitespace,
	// escaped quotes/backslashes, HTML characters (<>&), and non-ASCII UTF-8.
	t.Run("valid-permuted-keys-whitespace-and-headers", func(t *testing.T) {
		metaJSON := []byte(`{ "headers" : { "x-request-id" : [ "req<1>&2" ] , "etag" : [ "\"v1\\café\"" ] } , "status" : 200 }`)
		frame := buildRawFrame("PNX1", metaJSON, []byte(`{"ok":true}`))
		m, body, err := ReadResponse(bytes.NewReader(frame))
		if err != nil {
			t.Fatalf("expected valid permuted response to succeed, got %v", err)
		}
		if m.Status != 200 || string(body) != `{"ok":true}` {
			t.Fatalf("unexpected decoded response: %+v %q", m, string(body))
		}
		if m.Headers["etag"][0] != "\"v1\\café\"" || m.Headers["x-request-id"][0] != "req<1>&2" {
			t.Fatalf("unexpected headers: %#v", m.Headers)
		}
		// Re-encoding must emit deterministic sorted keys and unescaped <>&.
		var out bytes.Buffer
		if err := WriteResponse(&out, m, body); err != nil {
			t.Fatalf("WriteResponse failed: %v", err)
		}
		wantMeta := `{"status":200,"headers":{"etag":["\"v1\\café\""],"x-request-id":["req<1>&2"]}}`
		wantFrame := buildRawFrame("PNX1", []byte(wantMeta), body)
		if !bytes.Equal(out.Bytes(), wantFrame) {
			t.Fatalf("deterministic re-encode mismatch:\nwant: %s\ngot:  %s", wantFrame, out.Bytes())
		}
	})

	// Known-bad controls on RequestMeta JSON.
	baseReqBytes, err := marshalRequestMeta(sampleValidC1Meta())
	if err != nil {
		t.Fatalf("marshalRequestMeta: %v", err)
	}
	baseReq := string(baseReqBytes)

	badRequests := []struct {
		name string
		meta string
	}{
		{"wrong-case-method-key", strings.Replace(baseReq, `"method":`, `"Method":`, 1)},
		{"wrong-case-peer-key", strings.Replace(baseReq, `"peer":`, `"Peer":`, 1)},
		{"wrong-case-service-key", strings.Replace(baseReq, `"service":`, `"Service":`, 1)},
		{"all-zero-device-id", strings.Replace(baseReq, "ndi:aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaq", "ndi:"+strings.Repeat("a", 52), 1)},
		{"duplicate-peer-key", strings.Replace(baseReq, `"expires_at":2000000000`, `"expires_at":1,"expires_at":2000000000`, 1)},
		{"duplicate-service-key", strings.Replace(baseReq, `"protocol":6`, `"protocol":6,"protocol":6`, 1)},
		{"duplicate-request-key", strings.Replace(baseReq, `"query":""`, `"query":"","query":""`, 1)},
		{"missing-expires-at", strings.Replace(baseReq, `,"expires_at":2000000000`, "", 1)},
		{"missing-remaining-ms", strings.Replace(baseReq, `,"remaining_ms":15000`, "", 1)},
		{"null-query", strings.Replace(baseReq, `"query":""`, `"query":null`, 1)},
		{"null-headers", strings.Replace(baseReq, `"headers":{}`, `"headers":null`, 1)},
		{"null-operation-id", strings.Replace(baseReq, `"headers":{}`, `"operation_id":null,"headers":{}`, 1)},
		{"noncanonical-number-float", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":15000.0`, 1)},
		{"noncanonical-number-exponent", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":1.5e4`, 1)},
		{"noncanonical-number-leading-zero", strings.Replace(baseReq, `"protocol":6`, `"protocol":06`, 1)},
		{"negative-number", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":-1`, 1)},
		{"negative-zero", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":-0`, 1)},
		{"noncanonical-string-unicode-escape", strings.Replace(baseReq, `"GET"`, `"\u0047ET"`, 1)},
		{"noncanonical-string-slash-escape", strings.Replace(baseReq, `"/v1/rooms"`, `"\/v1\/rooms"`, 1)},
		{"noncanonical-key-escape", strings.Replace(baseReq, `"method":`, `"\u006dethod":`, 1)},
		{"trailing-json-token", baseReq + "{}"},
		{"trailing-comma", strings.Replace(baseReq, `"remaining_ms":15000}`, `"remaining_ms":15000,}`, 1)},
		{"utf8-bom", "\xef\xbb\xbf" + baseReq},
		{"zero-expires-at", strings.Replace(baseReq, `"expires_at":2000000000`, `"expires_at":0`, 1)},
		{"zero-remaining-ms", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":0`, 1)},
		{"port-overflow", strings.Replace(baseReq, `"port":443`, `"port":65536`, 1)},
		{"uint64-overflow-remaining-ms", strings.Replace(baseReq, `"remaining_ms":15000`, `"remaining_ms":18446744073709551616`, 1)},
		{"unpaired-high-surrogate", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":["\uD800"]}`, 1)},
		{"unpaired-low-surrogate", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":["\uDC00"]}`, 1)},
		{"noncanonical-surrogate-pair", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":["\uD83D\uDE00"]}`, 1)},
		{"html-escaped-angle", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":["a\u003cb"]}`, 1)},
		{"unescaped-control-in-string", strings.Replace(baseReq, `"headers":{}`, "\"headers\":{\"x-request-id\":[\"a\nb\"]}", 1)},
		{"del-char-in-header", strings.Replace(baseReq, `"headers":{}`, "\"headers\":{\"x-request-id\":[\"a\x7fb\"]}", 1)},
		{"leading-space-in-header", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":[" abc"]}`, 1)},
		{"trailing-space-in-header", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":["abc "]}`, 1)},
		{"empty-header-values", strings.Replace(baseReq, `"headers":{}`, `"headers":{"x-request-id":[]}`, 1)},
		{"duplicate-header-key", strings.Replace(baseReq, `"headers":{}`, `"headers":{"accept":["a"],"accept":["b"]}`, 1)},
		{"wrong-case-header-key", strings.Replace(baseReq, `"headers":{}`, `"headers":{"Accept":["application/json"]}`, 1)},
	}

	for _, tc := range badRequests {
		t.Run("req-"+tc.name, func(t *testing.T) {
			frame := buildRawFrame("PNX1", []byte(tc.meta), nil)
			if _, _, err := DecodeRequest(frame); !errors.Is(err, ErrFrame) {
				t.Fatalf("expected ErrFrame for %s, got %v", tc.name, err)
			}
		})
	}

	badResponses := []struct {
		name string
		meta string
		body []byte
	}{
		{"wrong-case-status", `{"Status":200,"headers":{}}`, nil},
		{"wrong-case-headers", `{"status":200,"Headers":{}}`, nil},
		{"missing-status", `{"headers":{}}`, nil},
		{"missing-headers", `{"status":200}`, nil},
		{"status-199", `{"status":199,"headers":{}}`, nil},
		{"status-300", `{"status":300,"headers":{}}`, nil},
		{"status-399", `{"status":399,"headers":{}}`, nil},
		{"status-600", `{"status":600,"headers":{}}`, nil},
		{"status-204-with-body", `{"status":204,"headers":{}}`, []byte("x")},
		{"status-205-with-body", `{"status":205,"headers":{}}`, []byte("x")},
		{"noncanonical-status-float", `{"status":200.0,"headers":{}}`, nil},
		{"noncanonical-status-exp", `{"status":2e2,"headers":{}}`, nil},
		{"disallowed-response-header", `{"status":200,"headers":{"set-cookie":["a=b"]}}`, nil},
		{"duplicate-response-header", `{"status":200,"headers":{"etag":["a"],"etag":["b"]}}`, nil},
		{"null-header-array", `{"status":200,"headers":{"etag":null}}`, nil},
		{"null-header-elem", `{"status":200,"headers":{"etag":[null]}}`, nil},
		{"trailing-json-token", `{"status":200,"headers":{}} 1`, nil},
		{"zero-meta-len", "", nil},
	}

	for _, tc := range badResponses {
		t.Run("resp-"+tc.name, func(t *testing.T) {
			frame := buildRawFrame("PNX1", []byte(tc.meta), tc.body)
			if _, _, err := ReadResponse(bytes.NewReader(frame)); !errors.Is(err, ErrFrame) {
				t.Fatalf("expected ErrFrame for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestExactBoundariesAndSemanticRules(t *testing.T) {
	// Exact MaxMetadata = 16384 accepted, 16385 rejected on both WriteRequest and DecodeRequest.
	t.Run("exact-max-metadata-boundary", func(t *testing.T) {
		m := sampleValidC1Meta()
		m.Request.Headers = Headers{"x-request-id": {""}}
		baseMeta, err := marshalRequestMeta(m)
		if err != nil {
			t.Fatalf("marshal base: %v", err)
		}
		padLen := MaxMetadata - len(baseMeta)
		if padLen <= 0 {
			t.Fatalf("unexpected baseMeta length %d", len(baseMeta))
		}

		// Exactly MaxMetadata (16384 bytes) must pass.
		mExact := sampleValidC1Meta()
		mExact.Request.Headers = Headers{"x-request-id": {strings.Repeat("a", padLen)}}
		var exactBuf bytes.Buffer
		if err := WriteRequest(&exactBuf, mExact, nil); err != nil {
			t.Fatalf("WriteRequest at exact MaxMetadata (%d) failed: %v", MaxMetadata, err)
		}
		if _, _, err := DecodeRequest(exactBuf.Bytes()); err != nil {
			t.Fatalf("DecodeRequest at exact MaxMetadata (%d) failed: %v", MaxMetadata, err)
		}

		// MaxMetadata + 1 (16385 bytes) must fail closed on WriteRequest and DecodeRequest.
		mOver := sampleValidC1Meta()
		mOver.Request.Headers = Headers{"x-request-id": {strings.Repeat("a", padLen+1)}}
		if err := WriteRequest(&bytes.Buffer{}, mOver, nil); !errors.Is(err, ErrFrame) {
			t.Fatalf("WriteRequest at MaxMetadata+1 expected ErrFrame, got %v", err)
		}
		overMeta, err := marshalRequestMeta(mOver)
		if err != nil || len(overMeta) != MaxMetadata+1 {
			t.Fatalf("expected overMeta len %d, got %d (err=%v)", MaxMetadata+1, len(overMeta), err)
		}
		if _, _, err := DecodeRequest(buildRawFrame("PNX1", overMeta, nil)); !errors.Is(err, ErrFrame) {
			t.Fatalf("DecodeRequest at MaxMetadata+1 expected ErrFrame, got %v", err)
		}
	})

	// Oversize body and 204/205 controls on WriteRequest / WriteResponse.
	t.Run("oversize-and-status-body-controls", func(t *testing.T) {
		c1 := sampleValidC1Meta()
		if err := WriteRequest(&bytes.Buffer{}, c1, []byte("x")); !errors.Is(err, ErrFrame) {
			t.Fatalf("C1 non-empty body expected ErrFrame, got %v", err)
		}
		c2 := sampleValidC2Meta()
		testRequestRoundTripLimit(t, c2, MaxRequest)

		for _, status := range []int{204, 205} {
			resp := ResponseMeta{Status: status, Headers: Headers{}}
			var buf bytes.Buffer
			if err := WriteResponse(&buf, resp, nil); err != nil {
				t.Fatalf("WriteResponse status %d empty body failed: %v", status, err)
			}
			got, body, err := ReadResponse(&buf)
			if err != nil || got.Status != status || len(body) != 0 {
				t.Fatalf("ReadResponse status %d: meta=%+v len=%d err=%v", status, got, len(body), err)
			}
			if err := WriteResponse(&bytes.Buffer{}, resp, []byte("1")); !errors.Is(err, ErrFrame) {
				t.Fatalf("WriteResponse status %d with 1-byte body expected ErrFrame, got %v", status, err)
			}
		}

		for _, status := range []int{200, 201, 299, 400, 403, 500, 599} {
			resp := ResponseMeta{Status: status, Headers: Headers{}}
			var buf bytes.Buffer
			if err := WriteResponse(&buf, resp, []byte("ok")); err != nil {
				t.Fatalf("WriteResponse status %d failed: %v", status, err)
			}
			if got, body, err := ReadResponse(&buf); err != nil || got.Status != status || string(body) != "ok" {
				t.Fatalf("ReadResponse status %d failed: %+v %q %v", status, got, string(body), err)
			}
		}

		for _, status := range []int{0, 100, 199, 300, 301, 302, 307, 308, 399, 600} {
			resp := ResponseMeta{Status: status, Headers: Headers{}}
			if err := WriteResponse(&bytes.Buffer{}, resp, nil); !errors.Is(err, ErrFrame) {
				t.Fatalf("WriteResponse invalid status %d expected ErrFrame, got %v", status, err)
			}
		}

		// Invalid UTF-8 in response headers fails closed on WriteResponse.
		badUTF8 := ResponseMeta{Status: 200, Headers: Headers{"etag": {"\xff"}}}
		if err := WriteResponse(&bytes.Buffer{}, badUTF8, nil); !errors.Is(err, ErrFrame) {
			t.Fatalf("WriteResponse invalid UTF-8 header expected ErrFrame, got %v", err)
		}
	})

	// Service.Valid() and Request.BodyLimit() edge cases.
	t.Run("service-and-request-semantics", func(t *testing.T) {
		validC1 := Service{Name: "a", Action: "read", Consequence: 1, Port: 1, Protocol: 6}
		if !validC1.Valid() {
			t.Fatalf("expected single-char service name to be valid")
		}
		maxName := Service{Name: "a" + strings.Repeat("b", 61) + "c", Action: "post", Consequence: 2, Port: 65535, Protocol: 6}
		if !maxName.Valid() {
			t.Fatalf("expected 63-char service name to be valid")
		}
		badServices := []Service{
			{Name: strings.Repeat("a", 64), Action: "read", Consequence: 1, Port: 443, Protocol: 6},
			{Name: "BadName", Action: "read", Consequence: 1, Port: 443, Protocol: 6},
			{Name: "bad-", Action: "read", Consequence: 1, Port: 443, Protocol: 6},
			{Name: "-bad", Action: "read", Consequence: 1, Port: 443, Protocol: 6},
			{Name: "svc", Action: "post", Consequence: 1, Port: 443, Protocol: 6}, // C1 must be read
			{Name: "svc", Action: "read", Consequence: 2, Port: 443, Protocol: 6}, // C2 must not be read
			{Name: "svc", Action: "post", Consequence: 3, Port: 443, Protocol: 6},
			{Name: "svc", Action: "read", Consequence: 1, Port: 0, Protocol: 6},
			{Name: "svc", Action: "read", Consequence: 1, Port: 443, Protocol: 17},
		}
		for i, s := range badServices {
			if s.Valid() {
				t.Fatalf("badServices[%d] = %+v unexpectedly valid", i, s)
			}
		}

		// Path bounds: 1..8 segments, <= 256 bytes, no "." or "..".
		goodPaths := []string{
			"/a",
			"/v1/rooms/dev/messages/0/50",
			"/a/b/c/d/e/f/g/h",             // 8 segments
			"/" + strings.Repeat("a", 255), // exact 256 bytes
		}
		for _, p := range goodPaths {
			r := Request{Method: "GET", Path: p, Headers: Headers{}}
			if got := r.BodyLimit(validC1); got != 0 {
				t.Fatalf("path %q: BodyLimit = %d, want 0", p, got)
			}
		}
		badPaths := []string{
			"",
			"/",
			"v1/rooms",
			"/v1//rooms",
			"/v1/rooms/",
			"/v1/./rooms",
			"/v1/../rooms",
			"/a/b/c/d/e/f/g/h/i",           // 9 segments
			"/" + strings.Repeat("a", 256), // 257 bytes
			"/v1/rooms?x=1",
			"/v1/rooms/bad space",
		}
		for _, p := range badPaths {
			r := Request{Method: "GET", Path: p, Headers: Headers{}}
			if got := r.BodyLimit(validC1); got != -1 {
				t.Fatalf("bad path %q: BodyLimit = %d, want -1", p, got)
			}
		}

		// OperationID length 1..128 on C2.
		c2Svc := Service{Name: "agent-live-write", Action: "post", Consequence: 2, Port: 8443, Protocol: 6}
		okOp := Request{Method: "POST", Path: "/v1/rooms/dev/messages", OperationID: strings.Repeat("a", 128), Headers: Headers{}}
		if okOp.BodyLimit(c2Svc) != MaxRequest {
			t.Fatalf("expected 128-char operation_id to succeed")
		}
		longOp := Request{Method: "POST", Path: "/v1/rooms/dev/messages", OperationID: strings.Repeat("a", 129), Headers: Headers{}}
		if longOp.BodyLimit(c2Svc) != -1 {
			t.Fatalf("expected 129-char operation_id to fail")
		}
		badOpChar := Request{Method: "POST", Path: "/v1/rooms/dev/messages", OperationID: "op/1", Headers: Headers{}}
		if badOpChar.BodyLimit(c2Svc) != -1 {
			t.Fatalf("expected slash in operation_id to fail")
		}

		// Header allowlists.
		for _, h := range []string{"accept", "content-type", "if-none-match", "if-match", "x-request-id"} {
			if !RequestHeader(h) {
				t.Fatalf("RequestHeader(%q) = false, want true", h)
			}
		}
		for _, h := range []string{"authorization", "cookie", "x-forwarded-for", "etag", "x-ndx-operation-id", "Accept"} {
			if RequestHeader(h) {
				t.Fatalf("RequestHeader(%q) = true, want false", h)
			}
		}
		for _, h := range []string{"content-type", "etag", "cache-control", "retry-after", "x-request-id", "x-ndx-operation-id"} {
			if !ResponseHeader(h) {
				t.Fatalf("ResponseHeader(%q) = false, want true", h)
			}
		}
		for _, h := range []string{"set-cookie", "location", "accept", "x-forwarded-for", "ETag"} {
			if ResponseHeader(h) {
				t.Fatalf("ResponseHeader(%q) = true, want false", h)
			}
		}
	})
}

func newUnixConnPair(t *testing.T) (client *net.UnixConn, server *net.UnixConn) {
	t.Helper()
	// Keep socket path short (< 104 bytes) inside TMPDIR even for long subtest names.
	dir, err := os.MkdirTemp("", "pnx1-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix(%q): %v", sockPath, err)
	}
	defer ln.Close()

	acceptCh := make(chan *net.UnixConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.AcceptUnix()
		if err != nil {
			errCh <- err
			return
		}
		acceptCh <- c
	}()

	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix(%q): %v", sockPath, err)
	}
	t.Cleanup(func() { _ = c.Close() })

	select {
	case s := <-acceptCh:
		t.Cleanup(func() { _ = s.Close() })
		return c, s
	case err := <-errCh:
		t.Fatalf("AcceptUnix: %v", err)
		return nil, nil
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Unix socket accept")
		return nil, nil
	}
}

func TestWriteResponseAndCloseWriteOnUnixStream(t *testing.T) {
	// Non-CloseWriter fails closed.
	if err := WriteResponseAndCloseWrite(&bytes.Buffer{}, ResponseMeta{Status: 200, Headers: Headers{}}, nil); !errors.Is(err, ErrCloseWriteUnsupported) {
		t.Fatalf("expected ErrCloseWriteUnsupported, got %v", err)
	}

	client, server := newUnixConnPair(t)
	reqMeta := sampleValidC2Meta()
	reqBody := []byte(`{"text":"hello"}`)

	if err := WriteRequest(client, reqMeta, reqBody); err != nil {
		t.Fatalf("WriteRequest: %v", err)
	}
	// Notice: client intentionally does NOT call CloseWrite — stream stays open.
	gotReq, gotBody, err := ReadRequest(server)
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if gotReq.Request.OperationID != reqMeta.Request.OperationID || !bytes.Equal(gotBody, reqBody) {
		t.Fatalf("ReadRequest mismatch: meta=%+v body=%q", gotReq, gotBody)
	}

	respMeta := ResponseMeta{
		Status: 201,
		Headers: Headers{
			"content-type":       {"application/json"},
			"x-ndx-operation-id": {reqMeta.Request.OperationID},
		},
	}
	respBody := []byte(`{"seq":1}`)
	if err := WriteResponseAndCloseWrite(server, respMeta, respBody); err != nil {
		t.Fatalf("WriteResponseAndCloseWrite: %v", err)
	}

	gotResp, gotRespBody, err := ReadResponse(client)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if gotResp.Status != 201 || !bytes.Equal(gotRespBody, respBody) {
		t.Fatalf("ReadResponse mismatch: meta=%+v body=%q", gotResp, gotRespBody)
	}
}

func TestWatchCancellationControls(t *testing.T) {
	t.Run("peer-eof-cancels-immediately", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		if err := WriteRequest(client, sampleValidC1Meta(), nil); err != nil {
			t.Fatalf("WriteRequest: %v", err)
		}
		if _, _, err := ReadRequest(server); err != nil {
			t.Fatalf("ReadRequest: %v", err)
		}

		ctx, stop := WatchCancellation(context.Background(), server)
		defer stop()

		// Confirm context stays active while stream remains open.
		select {
		case <-ctx.Done():
			t.Fatal("context canceled prematurely while peer stream still open")
		case <-time.After(20 * time.Millisecond):
		}

		start := time.Now()
		if err := client.CloseWrite(); err != nil {
			t.Fatalf("client.CloseWrite: %v", err)
		}

		select {
		case <-ctx.Done():
			if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
				t.Fatalf("EOF cancellation took %v (want < 100ms)", elapsed)
			}
			if !errors.Is(context.Cause(ctx), io.EOF) {
				t.Fatalf("expected io.EOF cause, got %v", context.Cause(ctx))
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for cancellation on peer CloseWrite EOF")
		}
	})

	t.Run("peer-abrupt-close-cancels-immediately", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		if err := WriteRequest(client, sampleValidC1Meta(), nil); err != nil {
			t.Fatalf("WriteRequest: %v", err)
		}
		if _, _, err := ReadRequest(server); err != nil {
			t.Fatalf("ReadRequest: %v", err)
		}

		ctx, stop := WatchCancellation(context.Background(), server)
		defer stop()

		start := time.Now()
		_ = client.Close()

		select {
		case <-ctx.Done():
			if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
				t.Fatalf("abrupt close cancellation took %v (want < 100ms)", elapsed)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for cancellation on abrupt peer close")
		}
	})

	t.Run("unexpected-trailing-byte-cancels-immediately", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		if err := WriteRequest(client, sampleValidC1Meta(), nil); err != nil {
			t.Fatalf("WriteRequest: %v", err)
		}
		if _, _, err := ReadRequest(server); err != nil {
			t.Fatalf("ReadRequest: %v", err)
		}

		ctx, stop := WatchCancellation(context.Background(), server)
		defer stop()

		start := time.Now()
		if _, err := client.Write([]byte{'x'}); err != nil {
			t.Fatalf("client trailing byte write: %v", err)
		}

		select {
		case <-ctx.Done():
			if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
				t.Fatalf("trailing byte cancellation took %v (want < 100ms)", elapsed)
			}
			if !errors.Is(context.Cause(ctx), ErrTrailingData) {
				t.Fatalf("expected ErrTrailingData cause, got %v", context.Cause(ctx))
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for cancellation on unexpected trailing byte")
		}
	})

	t.Run("normal-stop-before-response-no-leak", func(t *testing.T) {
		baseGoroutines := runtime.NumGoroutine()

		for i := 0; i < 8; i++ {
			client, server := newUnixConnPair(t)
			if err := WriteRequest(client, sampleValidC1Meta(), nil); err != nil {
				t.Fatalf("WriteRequest: %v", err)
			}
			if _, _, err := ReadRequest(server); err != nil {
				t.Fatalf("ReadRequest: %v", err)
			}

			ctx, stop := WatchCancellation(context.Background(), server)
			if ctx.Err() != nil {
				t.Fatalf("unexpected early ctx.Err(): %v", ctx.Err())
			}

			// Normal dispatch finishes; stop() must exit watcher cleanly without
			// interfering with WriteResponseAndCloseWrite.
			stop()
			stop() // idempotent

			resp := ResponseMeta{Status: 200, Headers: Headers{"content-type": {"application/json"}}}
			if err := WriteResponseAndCloseWrite(server, resp, []byte(`{"ok":true}`)); err != nil {
				t.Fatalf("WriteResponseAndCloseWrite after stop: %v", err)
			}
			gotResp, body, err := ReadResponse(client)
			if err != nil || gotResp.Status != 200 || string(body) != `{"ok":true}` {
				t.Fatalf("ReadResponse after stop: meta=%+v body=%q err=%v", gotResp, body, err)
			}
			_ = client.Close()
			_ = server.Close()
		}

		// Allow runtime cleanup to settle and verify no watcher goroutines leaked.
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if runtime.NumGoroutine() <= baseGoroutines+2 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("potential goroutine leak: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
	})

	t.Run("deferred-stop-after-response-race-free", func(t *testing.T) {
		client, server := newUnixConnPair(t)
		if err := WriteRequest(client, sampleValidC1Meta(), nil); err != nil {
			t.Fatalf("WriteRequest: %v", err)
		}
		if _, _, err := ReadRequest(server); err != nil {
			t.Fatalf("ReadRequest: %v", err)
		}

		_, stop := WatchCancellation(context.Background(), server)
		defer stop()

		resp := ResponseMeta{Status: 200, Headers: Headers{"content-type": {"application/json"}}}
		if err := WriteResponseAndCloseWrite(server, resp, []byte(`{"ok":true}`)); err != nil {
			t.Fatalf("WriteResponseAndCloseWrite: %v", err)
		}
		gotResp, body, err := ReadResponse(client)
		if err != nil || gotResp.Status != 200 || string(body) != `{"ok":true}` {
			t.Fatalf("ReadResponse: meta=%+v body=%q err=%v", gotResp, body, err)
		}
		stop()
	})

	t.Run("watchcancel-callback-and-concurrent-stop-stress", func(t *testing.T) {
		// Verify WatchCancel direct callback on EOF.
		client, server := newUnixConnPair(t)
		var called atomic.Bool
		cancelDone := make(chan struct{})
		stop := WatchCancel(server, func() {
			if called.CompareAndSwap(false, true) {
				close(cancelDone)
			}
		})
		defer stop()
		_ = client.CloseWrite()
		select {
		case <-cancelDone:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("WatchCancel callback did not fire on EOF")
		}

		// Stress rapid start + concurrent stop under -race.
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			c1, c2 := net.Pipe()
			var canceled atomic.Bool
			stopFn := WatchCancel(c2, func() { canceled.Store(true) })
			wg.Add(2)
			go func() {
				defer wg.Done()
				stopFn()
			}()
			go func() {
				defer wg.Done()
				stopFn()
			}()
			wg.Wait()
			if canceled.Load() {
				t.Fatal("cancel fired even though peer did not close or write")
			}
			_ = c1.Close()
			_ = c2.Close()
		}

		// Defensive nil conn / nil cancel must not panic.
		WatchCancel(nil, nil)()
		_, s := WatchCancellation(nil, nil)
		s()
	})
}
