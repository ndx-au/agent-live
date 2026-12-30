package brokerclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testLocalDeviceID  = "ndi:aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaq"
	testRemoteDeviceID = "ndi:aibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaiba"
	testOwnerName      = "provider.default.ndx.internal"
)

func filledID(b byte) ID {
	var id ID
	for i := range len(id) {
		id[i] = b
	}
	return id
}

// mockBroker is a concurrency-safe HTTP-over-UDS test double matching upstream
// ndx-netd /broker/v1/* semantics, including single-use Ndx-Request-Id nonces.
type mockBroker struct {
	t *testing.T

	mu            sync.Mutex
	pendingNonces map[string]bool
	usedNonces    []string
	observedOps   []string
	seenCalls     []Call
	seenVerifies  []VerifyRequest

	totalRequests atomic.Int64
	callRequests  atomic.Int64

	// Optional test hooks to inject faults or deterministic controls.
	onIdentity    func(w http.ResponseWriter, r *http.Request) bool
	onResolve     func(w http.ResponseWriter, r *http.Request) bool
	onVerify      func(w http.ResponseWriter, r *http.Request, req VerifyRequest) bool
	onCall        func(w http.ResponseWriter, r *http.Request, c Call) bool
	onDiagnostics func(w http.ResponseWriter, r *http.Request) bool
	onRedirectDst func(w http.ResponseWriter, r *http.Request)

	server     *http.Server
	listener   net.Listener
	socketPath string
}

func startMockBroker(t *testing.T) *mockBroker {
	t.Helper()
	// Use os.MkdirTemp("", "bc*") inside $TMPDIR rather than t.TempDir() so long
	// subtest names cannot push the AF_UNIX socket path over the portable 104-byte
	// sun_path limit.
	dir, err := os.MkdirTemp("", "bc*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "s")
	if len(sockPath) >= 104 {
		t.Fatalf("test socket path too long (%d >= 104): %q", len(sockPath), sockPath)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}
	mb := &mockBroker{
		t:             t,
		pendingNonces: make(map[string]bool),
		listener:      ln,
		socketPath:    sockPath,
	}
	mb.server = &http.Server{
		Handler:           mb,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = mb.server.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = mb.server.Close()
		_ = ln.Close()
	})
	return mb
}

func (m *mockBroker) issueNonce() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	nonce := hex.EncodeToString(buf[:])
	m.mu.Lock()
	m.pendingNonces[nonce] = true
	m.mu.Unlock()
	return nonce
}

func (m *mockBroker) consumeNonce(nonce string) bool {
	if nonce == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ok := m.pendingNonces[nonce]
	delete(m.pendingNonces, nonce)
	if ok {
		m.usedNonces = append(m.usedNonces, nonce)
	}
	return ok
}

func (m *mockBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.totalRequests.Add(1)
	w.Header().Set("Cache-Control", "no-store")

	if r.URL.Path == "/redirect-target" {
		if m.onRedirectDst != nil {
			m.onRedirectDst(w, r)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	switch r.Method + " " + r.URL.Path {
	case "GET " + PathPrefix + "identity":
		if m.onIdentity != nil && m.onIdentity(w, r) {
			return
		}
		nonce := m.issueNonce()
		w.Header().Set(NonceHeader, nonce)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Summary{
			DeviceID:    testLocalDeviceID,
			Incarnation: filledID(5),
			SPKI:        filledID(6),
			Address:     netip.MustParseAddr("fd00::1"),
			Generation:  1,
			Peers:       1,
		})

	case "GET " + PathPrefix + "resolve":
		if m.onResolve != nil && m.onResolve(w, r) {
			return
		}
		name := r.URL.Query().Get("name")
		if name != testOwnerName {
			http.Error(w, string(CodeDenied), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Discovery{
			DeviceID: testRemoteDeviceID,
			Services: []ServiceRecord{{
				Node:     filledID(7),
				Name:     "agent-live-read",
				Protocol: 6,
				Port:     443,
				Actions:  []string{"read"},
				Class:    1,
			}},
			Stale: false,
		})

	case "POST " + PathPrefix + "verify":
		if r.URL.RawQuery != "" || !m.consumeNonce(r.Header.Get(NonceHeader)) {
			http.Error(w, string(CodeReplay), http.StatusForbidden)
			return
		}
		var req VerifyRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, string(CodeDenied), http.StatusForbidden)
			return
		}
		m.mu.Lock()
		m.seenVerifies = append(m.seenVerifies, req)
		m.mu.Unlock()
		if m.onVerify != nil && m.onVerify(w, r, req) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(VerifiedService{
			Ref: req.ServiceRef,
			Peer: PeerIdentity{
				Device:      filledID(2),
				Incarnation: filledID(3),
				SPKI:        filledID(4),
				Address:     netip.MustParseAddr("fd00::2"),
			},
			Network:    filledID(8),
			Capability: filledID(9),
			Grant:      filledID(10),
			Generation: 1,
			Expires:    2000000000,
		})

	case "POST " + PathPrefix + "call":
		m.callRequests.Add(1)
		if r.URL.RawQuery != "" || !m.consumeNonce(r.Header.Get(NonceHeader)) {
			http.Error(w, string(CodeReplay), http.StatusForbidden)
			return
		}
		var c Call
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			http.Error(w, string(CodeDenied), http.StatusForbidden)
			return
		}
		m.mu.Lock()
		m.seenCalls = append(m.seenCalls, c)
		if c.OperationID != "" {
			m.observedOps = append(m.observedOps, c.OperationID)
		}
		m.mu.Unlock()
		if m.onCall != nil && m.onCall(w, r, c) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		respBody := []byte(`{"ok":true}`)
		if c.Consequence == ConsequenceWrite && len(c.Body) > 0 {
			respBody = c.Body
		}
		_ = json.NewEncoder(w).Encode(Response{
			Status: http.StatusOK,
			Headers: http.Header{
				"Content-Type": []string{"application/json"},
				"X-Service":    []string{c.ServiceName},
			},
			Body: respBody,
		})

	case "GET " + PathPrefix + "diagnostics":
		if m.onDiagnostics != nil && m.onDiagnostics(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Status{
			ActiveStream:     "direct",
			Generation:       42,
			LastUpdateUnix:   1700000000,
			CertNotAfterUnix: 1700086400,
			RelayConnected:   true,
			GrantExpiresUnix: 1700043200,
			Stale:            false,
		})

	default:
		http.Error(w, string(CodeDenied), http.StatusForbidden)
	}
}

func TestParseDeviceID(t *testing.T) {
	t.Parallel()

	id1, err := ParseDeviceID(testLocalDeviceID)
	if err != nil {
		t.Fatalf("ParseDeviceID(local) failed: %v", err)
	}
	if id1 != filledID(1) {
		t.Fatalf("ParseDeviceID(local) = %v, want filledID(1)", id1)
	}
	if got := FormatDeviceID(id1); got != testLocalDeviceID {
		t.Fatalf("FormatDeviceID = %q, want %q", got, testLocalDeviceID)
	}

	id2, err := ParseDeviceID(testRemoteDeviceID)
	if err != nil {
		t.Fatalf("ParseDeviceID(remote) failed: %v", err)
	}
	if id2 != filledID(2) {
		t.Fatalf("ParseDeviceID(remote) = %v, want filledID(2)", id2)
	}

	// Non-canonical trailing bits: flip the last base32 char ('q' -> 'r') where bottom 4 bits are pad bits.
	nonCanonical := testLocalDeviceID[:len(testLocalDeviceID)-1] + "r"
	zeroID := FormatDeviceID(ID{})

	invalidCases := []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"missing_prefix", testLocalDeviceID[4:]},
		{"wrong_prefix", "ndx:" + testLocalDeviceID[4:]},
		{"uppercase", "ndi:" + strings.ToUpper(testLocalDeviceID[4:])},
		{"too_short", testLocalDeviceID[:55]},
		{"too_long", testLocalDeviceID + "a"},
		{"with_padding", testLocalDeviceID + "===="},
		{"all_zero", zeroID},
		{"non_canonical_pad_bits", nonCanonical},
		{"invalid_base32_char", "ndi:" + strings.Repeat("0", 52)},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDeviceID(tc.val); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("ParseDeviceID(%q) error = %v, want ErrInvalidRequest", tc.val, err)
			}
		})
	}
}

func TestIDUnmarshalJSONStrictness(t *testing.T) {
	t.Parallel()

	good := filledID(9)
	enc, err := json.Marshal(good)
	if err != nil {
		t.Fatalf("marshal ID: %v", err)
	}
	var dec ID
	if err := json.Unmarshal(enc, &dec); err != nil {
		t.Fatalf("unmarshal valid ID: %v", err)
	}
	if dec != good {
		t.Fatalf("round-trip mismatch: got %v, want %v", dec, good)
	}

	invalidPayloads := []struct {
		name string
		raw  string
	}{
		{"null", "null"},
		{"string", `"abc"`},
		{"empty_array", "[]"},
		{"too_short_31", "[" + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
		{"too_long_33", "[" + strings.TrimSuffix(strings.Repeat("1,", 33), ",") + "]"},
		{"overflow_256", "[256," + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
		{"negative", "[-1," + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
		{"float", "[1.0," + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
		{"string_elem", `["1",` + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
		{"bool_elem", "[true," + strings.TrimSuffix(strings.Repeat("1,", 31), ",") + "]"},
	}
	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			var out ID
			if err := json.Unmarshal([]byte(tc.raw), &out); err == nil {
				t.Fatalf("ID.UnmarshalJSON(%s) unexpectedly succeeded: %v", tc.raw, out)
			}
		})
	}
}

func TestCallValidateMatrix(t *testing.T) {
	t.Parallel()

	validC1 := Call{
		Name:        testOwnerName,
		ServiceName: "agent-live-read",
		Action:      "read",
		Consequence: ConsequenceRead,
		Method:      http.MethodGet,
		Path:        "/v1/rooms/general/wait/10/15000",
	}
	if err := validC1.Validate(); err != nil {
		t.Fatalf("validC1.Validate() = %v", err)
	}

	validC1Minimal := Call{
		TargetDeviceID: testRemoteDeviceID,
		ServiceName:    "inventory",
		Action:         "read",
		Consequence:    ConsequenceRead,
	}
	if err := validC1Minimal.Validate(); err != nil {
		t.Fatalf("validC1Minimal.Validate() = %v", err)
	}

	validC2 := Call{
		TargetDeviceID: testRemoteDeviceID,
		ServiceName:    "agent-live-write",
		Action:         "post",
		Consequence:    ConsequenceWrite,
		Method:         http.MethodPost,
		Path:           "/v1/rooms/general/messages",
		OperationID:    "op:room-1.seq_42",
		ContentType:    "application/json",
		Body:           []byte(`{"from":"agent-a","text":"hello"}`),
	}
	if err := validC2.Validate(); err != nil {
		t.Fatalf("validC2.Validate() = %v", err)
	}

	// Boundary checks: max 8 segments, max 256-byte path, max 256 KiB C2 body, 1-char action, 128-char operation_id.
	maxPathC1 := validC1
	maxPathC1.Path = strings.Repeat("/x", 8)
	if err := maxPathC1.Validate(); err != nil {
		t.Fatalf("8-segment path failed: %v", err)
	}
	maxLenPathC1 := validC1
	maxLenPathC1.Path = "/" + strings.Repeat("a", 255)
	if err := maxLenPathC1.Validate(); err != nil {
		t.Fatalf("256-byte path failed: %v", err)
	}
	maxBodyC2 := validC2
	maxBodyC2.Body = bytes.Repeat([]byte("a"), MaxC2Body)
	maxBodyC2.Action = "a"
	maxBodyC2.OperationID = strings.Repeat("x", 128)
	maxBodyC2.ContentType = ""
	if err := maxBodyC2.Validate(); err != nil {
		t.Fatalf("boundary C2 call failed: %v", err)
	}

	invalidCases := []struct {
		name   string
		mutate func() Call
	}{
		{"neither_name_nor_device_id", func() Call { c := validC1; c.Name = ""; return c }},
		{"both_name_and_device_id", func() Call { c := validC1; c.TargetDeviceID = testRemoteDeviceID; return c }},
		{"whitespace_name", func() Call { c := validC1; c.Name = "   "; return c }},
		{"control_char_name", func() Call { c := validC1; c.Name = "peer\nname"; return c }},
		{"invalid_target_device_id", func() Call { c := validC1Minimal; c.TargetDeviceID = "ndi:invalid"; return c }},
		{"zero_target_device_id", func() Call { c := validC1Minimal; c.TargetDeviceID = FormatDeviceID(ID{}); return c }},
		{"empty_service_name", func() Call { c := validC1; c.ServiceName = ""; return c }},
		{"dot_service_name", func() Call { c := validC1; c.ServiceName = ".hidden"; return c }},
		{"slash_service_name", func() Call { c := validC1; c.ServiceName = "a/b"; return c }},
		{"path_relative", func() Call { c := validC1; c.Path = "v1/rooms"; return c }},
		{"path_root_only", func() Call { c := validC1; c.Path = "/"; return c }},
		{"path_dotdot", func() Call { c := validC1; c.Path = "/v1/../rooms"; return c }},
		{"path_dot", func() Call { c := validC1; c.Path = "/v1/./rooms"; return c }},
		{"path_double_slash", func() Call { c := validC1; c.Path = "/v1//rooms"; return c }},
		{"path_trailing_slash", func() Call { c := validC1; c.Path = "/v1/rooms/"; return c }},
		{"path_query_string", func() Call { c := validC1; c.Path = "/v1/rooms?since=1"; return c }},
		{"path_fragment", func() Call { c := validC1; c.Path = "/v1/rooms#frag"; return c }},
		{"path_percent_encoded", func() Call { c := validC1; c.Path = "/v1/%2e%2e"; return c }},
		{"path_9_segments", func() Call { c := validC1; c.Path = strings.Repeat("/x", 9); return c }},
		{"path_257_bytes", func() Call { c := validC1; c.Path = "/" + strings.Repeat("a", 256); return c }},
		{"consequence_0", func() Call { c := validC1; c.Consequence = 0; return c }},
		{"consequence_3", func() Call { c := validC2; c.Consequence = 3; return c }},
		{"c1_action_not_read", func() Call { c := validC1; c.Action = "post"; return c }},
		{"c1_method_post", func() Call { c := validC1; c.Method = http.MethodPost; return c }},
		{"c1_non_empty_body", func() Call { c := validC1; c.Body = []byte("{}"); return c }},
		{"c1_with_operation_id", func() Call { c := validC1; c.OperationID = "op-1"; return c }},
		{"c1_with_content_type", func() Call { c := validC1; c.ContentType = "application/json"; return c }},
		{"c2_method_get", func() Call { c := validC2; c.Method = http.MethodGet; return c }},
		{"c2_method_put", func() Call { c := validC2; c.Method = http.MethodPut; return c }},
		{"c2_action_read", func() Call { c := validC2; c.Action = "read"; return c }},
		{"c2_action_uppercase", func() Call { c := validC2; c.Action = "Post"; return c }},
		{"c2_action_trailing_dash", func() Call { c := validC2; c.Action = "post-"; return c }},
		{"c2_action_too_long", func() Call { c := validC2; c.Action = strings.Repeat("a", 64); return c }},
		{"c2_missing_operation_id", func() Call { c := validC2; c.OperationID = ""; return c }},
		{"c2_space_operation_id", func() Call { c := validC2; c.OperationID = "op 1"; return c }},
		{"c2_129_byte_operation_id", func() Call { c := validC2; c.OperationID = strings.Repeat("a", 129); return c }},
		{"c2_body_256kib_plus_1", func() Call { c := validC2; c.Body = make([]byte, MaxC2Body+1); return c }},
		{"c2_unsupported_content_type", func() Call { c := validC2; c.ContentType = "text/plain"; return c }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.mutate().Validate(); !errors.Is(err, ErrInvalidCall) {
				t.Fatalf("Validate() error = %v, want ErrInvalidCall", err)
			}
		})
	}
}

func TestClientLiveUDSOperations(t *testing.T) {
	t.Parallel()

	mb := startMockBroker(t)
	cli, err := New(mb.socketPath)
	if err != nil {
		t.Fatalf("New(%q): %v", mb.socketPath, err)
	}
	defer cli.Close()

	ctx := t.Context()

	t.Run("identity", func(t *testing.T) {
		summary, nonce, err := cli.Identity(ctx)
		if err != nil {
			t.Fatalf("Identity: %v", err)
		}
		if summary.DeviceID != testLocalDeviceID || summary.Generation != 1 || summary.Peers != 1 {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if summary.Address != netip.MustParseAddr("fd00::1") {
			t.Fatalf("unexpected address: %v", summary.Address)
		}
		if nonce == "" {
			t.Fatal("expected non-empty Ndx-Request-Id nonce")
		}
	})

	t.Run("resolve", func(t *testing.T) {
		disc, err := cli.Resolve(ctx, testOwnerName)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if disc.DeviceID != testRemoteDeviceID || disc.Stale || len(disc.Services) != 1 || disc.Services[0].Name != "agent-live-read" {
			t.Fatalf("unexpected discovery: %+v", disc)
		}

		// Empty name fails client-side before touching the broker.
		before := mb.totalRequests.Load()
		if _, err := cli.Resolve(ctx, "   "); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Resolve(blank) error = %v, want ErrInvalidRequest", err)
		}
		if mb.totalRequests.Load() != before {
			t.Fatalf("blank resolve hit broker: got %d requests, want %d", mb.totalRequests.Load(), before)
		}
	})

	t.Run("verify_without_and_with_evidence", func(t *testing.T) {
		ref := ServiceRef{
			Provider: filledID(2),
			Name:     "agent-live-read",
			Action:   "read",
			Port:     443,
			Protocol: 6,
			Class:    1,
		}
		v1, err := cli.Verify(ctx, ref, nil)
		if err != nil {
			t.Fatalf("Verify(no evidence): %v", err)
		}
		if v1.Ref != ref || v1.Generation != 1 || v1.Expires != 2000000000 {
			t.Fatalf("unexpected verified service: %+v", v1)
		}

		ev := []byte("signed-cbor-grant-fixture")
		v2, err := cli.Verify(ctx, ref, ev)
		if err != nil {
			t.Fatalf("Verify(with evidence): %v", err)
		}
		if v2.Grant != filledID(10) {
			t.Fatalf("unexpected grant: %v", v2.Grant)
		}

		mb.mu.Lock()
		seen := append([]VerifyRequest(nil), mb.seenVerifies...)
		mb.mu.Unlock()
		if len(seen) < 2 || len(seen[0].Evidence) != 0 || !bytes.Equal(seen[1].Evidence, ev) {
			t.Fatalf("unexpected verify payloads seen by broker: %+v", seen)
		}

		// Evidence exceeding MaxWire fails client-side before touching the broker.
		before := mb.totalRequests.Load()
		if _, err := cli.Verify(ctx, ref, make([]byte, MaxWire+1)); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("Verify(MaxWire+1) error = %v, want ErrInvalidRequest", err)
		}
		if mb.totalRequests.Load() != before {
			t.Fatalf("oversized evidence hit broker: got %d requests, want %d", mb.totalRequests.Load(), before)
		}
	})

	t.Run("call_c1_and_c2_and_diagnostics", func(t *testing.T) {
		resp1, err := cli.Call(ctx, Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
			Method:      http.MethodGet,
			Path:        "/v1/rooms",
		})
		if err != nil {
			t.Fatalf("C1 Call: %v", err)
		}
		if resp1.Status != http.StatusOK || string(resp1.Body) != `{"ok":true}` || resp1.Headers.Get("X-Service") != "agent-live-read" {
			t.Fatalf("unexpected C1 response: %+v", resp1)
		}

		payload := []byte(`{"from":"liaison-a","text":"hello remote"}`)
		c2 := Call{
			TargetDeviceID: testRemoteDeviceID,
			ServiceName:    "agent-live-write",
			Action:         "post",
			Consequence:    ConsequenceWrite,
			Method:         http.MethodPost,
			Path:           "/v1/rooms/general/messages",
			OperationID:    "op-retry-stable-1",
			ContentType:    "application/json",
			Body:           payload,
		}
		resp2, err := cli.Call(ctx, c2)
		if err != nil {
			t.Fatalf("C2 Call: %v", err)
		}
		if resp2.Status != http.StatusOK || !bytes.Equal(resp2.Body, payload) {
			t.Fatalf("unexpected C2 response: %+v", resp2)
		}

		// Retrying the exact same C2 call must acquire a brand-new single-use nonce
		// while preserving the caller's OperationID for upstream deduplication.
		resp3, err := cli.Call(ctx, c2)
		if err != nil {
			t.Fatalf("C2 Retry Call: %v", err)
		}
		if resp3.Status != http.StatusOK || !bytes.Equal(resp3.Body, payload) {
			t.Fatalf("unexpected C2 retry response: %+v", resp3)
		}

		mb.mu.Lock()
		ops := append([]string(nil), mb.observedOps...)
		nonces := append([]string(nil), mb.usedNonces...)
		mb.mu.Unlock()
		if len(ops) < 2 || ops[len(ops)-1] != c2.OperationID || ops[len(ops)-2] != c2.OperationID {
			t.Fatalf("expected identical OperationID across C2 retry, got %v", ops)
		}
		uniqueNonces := make(map[string]struct{}, len(nonces))
		for _, n := range nonces {
			uniqueNonces[n] = struct{}{}
		}
		if len(uniqueNonces) != len(nonces) {
			t.Fatalf("nonce reuse detected: %v", nonces)
		}

		st, err := cli.Diagnostics(ctx)
		if err != nil {
			t.Fatalf("Diagnostics: %v", err)
		}
		if st.Generation != 42 || !st.RelayConnected || st.Stale {
			t.Fatalf("unexpected diagnostics: %+v", st)
		}
	})
}

func TestControlClientSideValidationZeroBrokerHits(t *testing.T) {
	t.Parallel()

	mb := startMockBroker(t)
	cli, err := New(mb.socketPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cli.Close()

	badCalls := []struct {
		name string
		call Call
	}{
		{
			name: "c1_non_empty_body",
			call: Call{
				Name:        testOwnerName,
				ServiceName: "agent-live-read",
				Action:      "read",
				Consequence: ConsequenceRead,
				Body:        []byte("nope"),
			},
		},
		{
			name: "c2_body_256kib_plus_1",
			call: Call{
				TargetDeviceID: testRemoteDeviceID,
				ServiceName:    "agent-live-write",
				Action:         "post",
				Consequence:    ConsequenceWrite,
				Method:         http.MethodPost,
				OperationID:    "op-big",
				Body:           make([]byte, MaxC2Body+1),
			},
		},
		{
			name: "c2_missing_operation_id",
			call: Call{
				TargetDeviceID: testRemoteDeviceID,
				ServiceName:    "agent-live-write",
				Action:         "post",
				Consequence:    ConsequenceWrite,
				Method:         http.MethodPost,
				Body:           []byte(`{}`),
			},
		},
		{
			name: "both_name_and_target_device_id",
			call: Call{
				Name:           testOwnerName,
				TargetDeviceID: testRemoteDeviceID,
				ServiceName:    "agent-live-read",
				Action:         "read",
				Consequence:    ConsequenceRead,
			},
		},
	}

	for _, tc := range badCalls {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cli.Call(t.Context(), tc.call); !errors.Is(err, ErrInvalidCall) {
				t.Fatalf("Call(%s) error = %v, want ErrInvalidCall", tc.name, err)
			}
		})
	}

	if got := mb.totalRequests.Load(); got != 0 {
		t.Fatalf("invalid client-side calls reached broker: observed %d HTTP requests, want 0", got)
	}
}

func TestControlSingleUseNonceAndEmptyNonceRejection(t *testing.T) {
	t.Parallel()

	t.Run("two_sequential_calls_use_distinct_nonces", func(t *testing.T) {
		mb := startMockBroker(t)
		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		c1 := Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		}
		if _, err := cli.Call(t.Context(), c1); err != nil {
			t.Fatalf("first Call: %v", err)
		}
		if _, err := cli.Call(t.Context(), c1); err != nil {
			t.Fatalf("second Call: %v", err)
		}

		mb.mu.Lock()
		nonces := append([]string(nil), mb.usedNonces...)
		mb.mu.Unlock()
		if len(nonces) != 2 || nonces[0] == nonces[1] {
			t.Fatalf("expected 2 distinct fresh nonces, got %v", nonces)
		}
	})

	t.Run("replayed_nonce_rejected_403_replay", func(t *testing.T) {
		mb := startMockBroker(t)
		// Force broker to issue the same already-consumed nonce on the second identity call.
		var firstNonce atomic.Value
		var identityCount atomic.Int32
		mb.onIdentity = func(w http.ResponseWriter, r *http.Request) bool {
			n := identityCount.Add(1)
			var nonce string
			if n == 1 {
				nonce = mb.issueNonce()
				firstNonce.Store(nonce)
			} else {
				nonce = firstNonce.Load().(string)
			}
			w.Header().Set(NonceHeader, nonce)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Summary{
				DeviceID: testLocalDeviceID,
				Address:  netip.MustParseAddr("fd00::1"),
			})
			return true
		}

		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		c1 := Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		}
		if _, err := cli.Call(t.Context(), c1); err != nil {
			t.Fatalf("first Call with fresh nonce failed: %v", err)
		}
		_, err = cli.Call(t.Context(), c1)
		var be *BrokerError
		if !errors.As(err, &be) || be.HTTPStatus != http.StatusForbidden || be.Code != CodeReplay || !be.IsReplay() {
			t.Fatalf("second Call with replayed nonce error = %v, want 403 REPLAY", err)
		}
	})

	t.Run("empty_nonce_on_identity_fails_closed", func(t *testing.T) {
		mb := startMockBroker(t)
		mb.onIdentity = func(w http.ResponseWriter, r *http.Request) bool {
			// Intentionally omit Ndx-Request-Id header.
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Summary{
				DeviceID: testLocalDeviceID,
				Address:  netip.MustParseAddr("fd00::1"),
			})
			return true
		}

		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		if _, _, err := cli.Identity(t.Context()); !errors.Is(err, ErrMissingNonce) || !errors.Is(err, ErrProtocol) {
			t.Fatalf("Identity(empty nonce) error = %v, want ErrMissingNonce + ErrProtocol", err)
		}
		if _, err := cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		}); !errors.Is(err, ErrMissingNonce) {
			t.Fatalf("Call(empty nonce) error = %v, want ErrMissingNonce", err)
		}
		if got := mb.callRequests.Load(); got != 0 {
			t.Fatalf("Call with empty nonce unexpectedly hit /call %d times", got)
		}
	})
}

func TestControlFrameAndDecodedBodyLimits(t *testing.T) {
	t.Parallel()

	t.Run("exact_1MiB_decoded_body_succeeds", func(t *testing.T) {
		mb := startMockBroker(t)
		exact1MiB := bytes.Repeat([]byte("A"), MaxResponseBody)
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Response{
				Status:  http.StatusOK,
				Headers: http.Header{"Content-Type": []string{"application/octet-stream"}},
				Body:    exact1MiB,
			})
			return true
		}
		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		resp, err := cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		})
		if err != nil {
			t.Fatalf("exact 1 MiB Call failed: %v", err)
		}
		if len(resp.Body) != MaxResponseBody || !bytes.Equal(resp.Body, exact1MiB) {
			t.Fatalf("decoded body len = %d, want %d", len(resp.Body), MaxResponseBody)
		}
	})

	t.Run("wire_frame_2MiB_plus_1_fails_closed", func(t *testing.T) {
		mb := startMockBroker(t)
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			w.Header().Set("Content-Type", "application/json")
			// Write 2 MiB + 1 bytes total.
			prefix := []byte(`{"status":200,"headers":{},"body":"`)
			suffix := []byte(`"}`)
			padLen := MaxBrokerFrame + 1 - len(prefix) - len(suffix)
			_, _ = w.Write(prefix)
			chunk := bytes.Repeat([]byte("A"), 64<<10)
			for padLen > 0 {
				n := min(padLen, len(chunk))
				_, _ = w.Write(chunk[:n])
				padLen -= n
			}
			_, _ = w.Write(suffix)
			return true
		}
		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		_, err = cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		})
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("2 MiB + 1 frame error = %v, want ErrFrameTooLarge", err)
		}
		var be *BrokerError
		if !errors.As(err, &be) || be.Code != CodeLimit || be.HTTPStatus != http.StatusRequestEntityTooLarge || !be.IsLimit() {
			t.Fatalf("2 MiB + 1 BrokerError = %+v, want 413 LIMIT", be)
		}
	})

	t.Run("decoded_body_1MiB_plus_1_fails_closed", func(t *testing.T) {
		mb := startMockBroker(t)
		oversizedDecoded := bytes.Repeat([]byte("B"), MaxResponseBody+1)
		encoded := base64.StdEncoding.EncodeToString(oversizedDecoded)
		wirePayload := fmt.Sprintf(`{"status":200,"headers":{},"body":%q}`, encoded)
		if len(wirePayload) > MaxBrokerFrame {
			t.Fatalf("sanity: wire payload %d unexpectedly exceeds 2 MiB frame", len(wirePayload))
		}
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, wirePayload)
			return true
		}
		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		_, err = cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		})
		if !errors.Is(err, ErrBodyTooLarge) {
			t.Fatalf("1 MiB + 1 decoded body error = %v, want ErrBodyTooLarge", err)
		}
		var be *BrokerError
		if !errors.As(err, &be) || be.Code != CodeLimit || be.HTTPStatus != http.StatusRequestEntityTooLarge {
			t.Fatalf("1 MiB + 1 BrokerError = %+v, want 413 LIMIT", be)
		}
	})
}

func TestControlMidCallCancellation(t *testing.T) {
	t.Parallel()

	t.Run("cancel_before_response_headers", func(t *testing.T) {
		mb := startMockBroker(t)
		inHandler := make(chan struct{})
		serverCanceled := make(chan struct{})
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			close(inHandler)
			<-r.Context().Done()
			close(serverCanceled)
			return true
		}

		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		callCtx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			_, err := cli.Call(callCtx, Call{
				Name:        testOwnerName,
				ServiceName: "agent-live-read",
				Action:      "read",
				Consequence: ConsequenceRead,
			})
			errCh <- err
		}()

		select {
		case <-inHandler:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for mock broker /call handler")
		}

		start := time.Now()
		cancel()

		select {
		case err := <-errCh:
			elapsed := time.Since(start)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Call error after cancel = %v, want context.Canceled", err)
			}
			if elapsed >= 1*time.Second {
				t.Fatalf("Call took %v to cancel, want < 1s (<< %v default)", elapsed, DefaultRequestTimeout)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Client.Call did not abort promptly on context cancellation")
		}

		select {
		case <-serverCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("mock broker did not observe request context cancellation")
		}
	})

	t.Run("cancel_mid_response_body_stream", func(t *testing.T) {
		mb := startMockBroker(t)
		bodyStarted := make(chan struct{})
		serverCanceled := make(chan struct{})
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"status":200,"headers":{},"body":"`)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			close(bodyStarted)
			<-r.Context().Done()
			close(serverCanceled)
			return true
		}

		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		callCtx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			_, err := cli.Call(callCtx, Call{
				Name:        testOwnerName,
				ServiceName: "agent-live-read",
				Action:      "read",
				Consequence: ConsequenceRead,
			})
			errCh <- err
		}()

		select {
		case <-bodyStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for streamed response body")
		}

		start := time.Now()
		cancel()

		select {
		case err := <-errCh:
			elapsed := time.Since(start)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Call error after mid-body cancel = %v, want context.Canceled", err)
			}
			if elapsed >= 1*time.Second {
				t.Fatalf("mid-body cancel took %v, want < 1s (<< %v default)", elapsed, DefaultRequestTimeout)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Client.Call did not abort mid-body on context cancellation")
		}

		select {
		case <-serverCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("mock broker did not observe mid-body request context cancellation")
		}
	})

	t.Run("shorter_caller_deadline_aborts_promptly", func(t *testing.T) {
		// Client.Call issues GET /broker/v1/identity before POST /broker/v1/call.
		// Warm up the mock broker and pooled UDS connection first, and escalate
		// bounded deadlines (all << DefaultRequestTimeout = 35s) only if heavy
		// CI -race scheduling expires a short budget before /call enters
		// mb.onCall. Once mb.onCall is entered, deadline abort and server-side
		// r.Context().Done() propagation must pass on that attempt.
		deadlines := []time.Duration{
			150 * time.Millisecond,
			500 * time.Millisecond,
			1500 * time.Millisecond,
		}
		for attempt, deadline := range deadlines {
			reachedHandler := func() bool {
				mb := startMockBroker(t)
				inHandler := make(chan struct{})
				serverCanceled := make(chan struct{})
				mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
					close(inHandler)
					<-r.Context().Done()
					close(serverCanceled)
					return true
				}

				cli, err := New(mb.socketPath)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer cli.Close()

				// Warm up server accept loop and keep-alive UDS connection before
				// starting the caller deadline timer.
				if _, _, err := cli.Identity(t.Context()); err != nil {
					t.Fatalf("warmup Identity: %v", err)
				}

				callCtx, cancel := context.WithTimeout(t.Context(), deadline)
				defer cancel()

				start := time.Now()
				errCh := make(chan error, 1)
				go func() {
					_, err := cli.Call(callCtx, Call{
						Name:        testOwnerName,
						ServiceName: "agent-live-read",
						Action:      "read",
						Consequence: ConsequenceRead,
					})
					errCh <- err
				}()

				// Bound total wait well below DefaultRequestTimeout (35s) so a
				// broken deadline implementation fails fast instead of hanging.
				maxAbortWait := deadline + 2*time.Second
				var enteredHandler bool
				var callErr error
				select {
				case <-inHandler:
					enteredHandler = true
					select {
					case callErr = <-errCh:
					case <-time.After(maxAbortWait):
						t.Fatalf("Client.Call did not abort within %v for %v caller deadline", maxAbortWait, deadline)
					}
				case callErr = <-errCh:
					select {
					case <-inHandler:
						enteredHandler = true
					default:
					}
				case <-time.After(maxAbortWait):
					t.Fatalf("Client.Call did not abort within %v for %v caller deadline", maxAbortWait, deadline)
				}
				elapsed := time.Since(start)

				if !errors.Is(callErr, context.DeadlineExceeded) {
					t.Fatalf("Call with %v deadline error = %v, want context.DeadlineExceeded", deadline, callErr)
				}
				if elapsed >= maxAbortWait {
					t.Fatalf("short deadline (%v) took %v, want < %v (<< %v default)", deadline, elapsed, maxAbortWait, DefaultRequestTimeout)
				}
				if !enteredHandler {
					_ = mb.server.Close()
					return false
				}

				select {
				case <-serverCanceled:
				case <-time.After(2 * time.Second):
					t.Fatal("mock broker did not observe deadline cancellation")
				}
				return true
			}()
			if reachedHandler {
				return
			}
			if attempt == len(deadlines)-1 {
				t.Fatalf("POST /broker/v1/call never reached mock broker handler before %v deadline", deadline)
			}
		}
	})
}

func TestControlTypedErrorsAndProtocolViolations(t *testing.T) {
	t.Parallel()

	t.Run("valid_error_status_and_code_mappings", func(t *testing.T) {
		cases := []struct {
			status int
			code   ErrorCode
			check  func(*BrokerError) bool
		}{
			{http.StatusForbidden, CodeDenied, (*BrokerError).IsPolicy},
			{http.StatusForbidden, CodePolicy, (*BrokerError).IsPolicy},
			{http.StatusForbidden, CodeReplay, (*BrokerError).IsReplay},
			{http.StatusForbidden, CodeRevoked, (*BrokerError).IsRevoked},
			{http.StatusForbidden, CodeTrust, (*BrokerError).IsPolicy},
			{http.StatusForbidden, CodeEquivocation, (*BrokerError).IsPolicy},
			{http.StatusForbidden, CodeScope, (*BrokerError).IsPolicy},
			{http.StatusRequestEntityTooLarge, CodeLimit, (*BrokerError).IsLimit},
			{http.StatusTooManyRequests, CodeLimit, (*BrokerError).IsLimit},
			{http.StatusBadGateway, CodeUnavailable, (*BrokerError).IsUnavailable},
			{http.StatusServiceUnavailable, CodeStale, (*BrokerError).IsStale},
			{http.StatusServiceUnavailable, CodeUnavailable, (*BrokerError).IsUnavailable},
		}

		for _, tc := range cases {
			t.Run(fmt.Sprintf("%d_%s", tc.status, tc.code), func(t *testing.T) {
				mb := startMockBroker(t)
				mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
					http.Error(w, string(tc.code), tc.status)
					return true
				}
				cli, err := New(mb.socketPath)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer cli.Close()

				_, err = cli.Call(t.Context(), Call{
					Name:        testOwnerName,
					ServiceName: "agent-live-read",
					Action:      "read",
					Consequence: ConsequenceRead,
				})
				var be *BrokerError
				if !errors.As(err, &be) {
					t.Fatalf("error = %T (%v), want *BrokerError", err, err)
				}
				if be.HTTPStatus != tc.status || be.Code != tc.code {
					t.Fatalf("BrokerError = (%d, %q), want (%d, %q)", be.HTTPStatus, be.Code, tc.status, tc.code)
				}
				if !tc.check(be) {
					t.Fatalf("predicate failed for BrokerError %+v", be)
				}
			})
		}
	})

	t.Run("invalid_error_pairs_fail_as_protocol_error_without_secret_leak", func(t *testing.T) {
		const secretCanary = "SENSITIVE_CANARY_TOKEN_987654"
		cases := []struct {
			name   string
			status int
			body   string
		}{
			{"403_UNKNOWN", http.StatusForbidden, "UNKNOWN\n"},
			{"403_STALE", http.StatusForbidden, "STALE\n"},
			{"403_UNAVAILABLE", http.StatusForbidden, "UNAVAILABLE\n"},
			{"403_LIMIT", http.StatusForbidden, "LIMIT\n"},
			{"502_DENIED", http.StatusBadGateway, "DENIED\n"},
			{"500_secret_body", http.StatusInternalServerError, secretCanary + "\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mb := startMockBroker(t)
				mb.onResolve = func(w http.ResponseWriter, r *http.Request) bool {
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
					return true
				}
				cli, err := New(mb.socketPath)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer cli.Close()

				_, err = cli.Resolve(t.Context(), testOwnerName)
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("Resolve error = %v, want ErrProtocol", err)
				}
				var be *BrokerError
				if errors.As(err, &be) {
					t.Fatalf("invalid pair %s unexpectedly matched *BrokerError: %+v", tc.name, be)
				}
				if strings.Contains(err.Error(), secretCanary) {
					t.Fatalf("SEC-05 violation: error string leaked raw body canary: %q", err.Error())
				}
			})
		}
	})

	t.Run("redirect_refusal_transport_and_response_status", func(t *testing.T) {
		mb := startMockBroker(t)
		var followed atomic.Bool
		mb.onRedirectDst = func(w http.ResponseWriter, r *http.Request) {
			followed.Store(true)
		}
		mb.onResolve = func(w http.ResponseWriter, r *http.Request) bool {
			http.Redirect(w, r, "/redirect-target", http.StatusFound)
			return true
		}
		mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Response{
				Status:  http.StatusFound,
				Headers: http.Header{"Location": []string{"https://example.invalid/"}},
				Body:    []byte{},
			})
			return true
		}

		cli, err := New(mb.socketPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cli.Close()

		if _, err := cli.Resolve(t.Context(), testOwnerName); !errors.Is(err, ErrRedirectRefused) || !errors.Is(err, ErrProtocol) {
			t.Fatalf("HTTP 302 Resolve error = %v, want ErrRedirectRefused", err)
		}
		if followed.Load() {
			t.Fatal("client followed HTTP 302 redirect")
		}

		if _, err := cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		}); !errors.Is(err, ErrRedirectRefused) || !errors.Is(err, ErrProtocol) {
			t.Fatalf("Response status 302 Call error = %v, want ErrRedirectRefused", err)
		}
	})

	t.Run("strict_json_decoding_rejects_malformed_payloads", func(t *testing.T) {
		const secretCanary = "DO_NOT_ECHO_JSON_CANARY"
		badPayloads := []struct {
			name string
			body string
		}{
			{"null_root", "null"},
			{"array_root", "[]"},
			{"unknown_field", `{"status":200,"headers":{},"body":"e30=","extra":"` + secretCanary + `"}`},
			{"duplicate_key", `{"status":200,"status":201,"headers":{},"body":"e30="}`},
			{"trailing_json_object", `{"status":200,"headers":{},"body":"e30="}{"status":200}`},
			{"trailing_garbage", `{"status":200,"headers":{},"body":"e30="} ` + secretCanary},
			{"invalid_base64", `{"status":200,"headers":{},"body":"!"}`},
			{"invalid_response_status_99", `{"status":99,"headers":{},"body":""}`},
		}
		for _, tc := range badPayloads {
			t.Run(tc.name, func(t *testing.T) {
				mb := startMockBroker(t)
				mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, tc.body)
					return true
				}
				cli, err := New(mb.socketPath)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				defer cli.Close()

				_, err = cli.Call(t.Context(), Call{
					Name:        testOwnerName,
					ServiceName: "agent-live-read",
					Action:      "read",
					Consequence: ConsequenceRead,
				})
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("payload %s error = %v, want ErrProtocol", tc.name, err)
				}
				if strings.Contains(err.Error(), secretCanary) {
					t.Fatalf("SEC-05 violation: error leaked JSON payload canary: %q", err.Error())
				}
			})
		}
	})
}

func TestClientCloseAndConstructors(t *testing.T) {
	t.Parallel()

	if _, err := New(""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("New(empty) error = %v, want ErrInvalidRequest", err)
	}
	if _, err := New("/" + strings.Repeat("a", 104)); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("New(>=104) error = %v, want ErrInvalidRequest", err)
	}
	if _, err := New("/tmp/bad\x00.sock"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("New(NUL) error = %v, want ErrInvalidRequest", err)
	}
	if _, err := NewWithDialer(nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("NewWithDialer(nil) error = %v, want ErrInvalidRequest", err)
	}

	mb := startMockBroker(t)
	inHandler := make(chan struct{})
	mb.onCall = func(w http.ResponseWriter, r *http.Request, c Call) bool {
		close(inHandler)
		<-r.Context().Done()
		return true
	}

	cli, err := New(mb.socketPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := cli.Call(t.Context(), Call{
			Name:        testOwnerName,
			ServiceName: "agent-live-read",
			Action:      "read",
			Consequence: ConsequenceRead,
		})
		errCh <- err
	}()

	select {
	case <-inHandler:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for in-flight call")
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := cli.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("in-flight Call after Close error = %v, want ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight Call did not unblock on Close")
	}

	// Subsequent calls fail closed immediately without touching the broker.
	before := mb.totalRequests.Load()
	if _, _, err := cli.Identity(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Identity after Close error = %v, want ErrClosed", err)
	}
	if mb.totalRequests.Load() != before {
		t.Fatalf("closed client unexpectedly dialed broker")
	}
}

func TestNewWithDialerAndConcurrentRace(t *testing.T) {
	t.Parallel()

	mb := startMockBroker(t)
	cli, err := NewWithDialer(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", mb.socketPath)
	})
	if err != nil {
		t.Fatalf("NewWithDialer: %v", err)
	}
	defer cli.Close()

	const workers = 16
	const iters = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ctx := t.Context()
			for i := range iters {
				switch (workerID + i) % 4 {
				case 0:
					if _, _, err := cli.Identity(ctx); err != nil {
						errCh <- fmt.Errorf("worker %d identity: %w", workerID, err)
						return
					}
				case 1:
					if _, err := cli.Resolve(ctx, testOwnerName); err != nil {
						errCh <- fmt.Errorf("worker %d resolve: %w", workerID, err)
						return
					}
				case 2:
					if _, err := cli.Call(ctx, Call{
						Name:        testOwnerName,
						ServiceName: "agent-live-read",
						Action:      "read",
						Consequence: ConsequenceRead,
						Path:        "/v1/rooms",
					}); err != nil {
						errCh <- fmt.Errorf("worker %d c1 call: %w", workerID, err)
						return
					}
				case 3:
					body := fmt.Appendf(nil, `{"w":%d,"i":%d}`, workerID, i)
					resp, err := cli.Call(ctx, Call{
						TargetDeviceID: testRemoteDeviceID,
						ServiceName:    "agent-live-write",
						Action:         "post",
						Consequence:    ConsequenceWrite,
						Method:         http.MethodPost,
						Path:           "/v1/rooms/general/messages",
						OperationID:    fmt.Sprintf("w%d-i%d", workerID, i),
						ContentType:    "application/json",
						Body:           body,
					})
					if err != nil {
						errCh <- fmt.Errorf("worker %d c2 call: %w", workerID, err)
						return
					}
					if !bytes.Equal(resp.Body, body) {
						errCh <- fmt.Errorf("worker %d c2 body mismatch", workerID)
						return
					}
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
