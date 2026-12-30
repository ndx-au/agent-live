package httpcompat_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
)

func waitForHTTPPeerPresence(t *testing.T, h *hub.Hub, room, from string, wantPresent bool, wantState hub.PresenceState, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		who, err := h.Who(room)
		if err == nil {
			anyFound := false
			matched := false
			for _, p := range who.Peers {
				if p.From == from {
					anyFound = true
					if wantState == "" || p.State == wantState {
						matched = true
						break
					}
				}
			}
			if wantPresent && matched {
				return
			}
			if !wantPresent && !anyFound {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	who, _ := h.Who(room)
	t.Fatalf("peer %q in room %q presence check failed (wantPresent=%v wantState=%q); current peers=%+v", from, room, wantPresent, wantState, who.Peers)
}

func assertNoCORSHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("unexpected permissive CORS header %q: %v", k, h.Values(k))
		}
	}
}

// Pre-Beta Security Boundary Addition (#34#issuecomment-8217419104):
// Loopback TCP (--http-listen) enforces strict loopback Host authority check
// and rejects ANY HTTP Origin header with 403 Forbidden (emitting zero CORS
// headers), while AF_UNIX (--http-socket) preserves normal UDS callers.
func TestLoopbackHTTPBrowserGuard_HostAndOrigin(t *testing.T) {
	t.Parallel()

	metricsH := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "# ok\n")
	})
	th := newTestHarness(t, harnessOpts{
		enableUDS:      true,
		metricsHandler: metricsH,
	})

	// 1. Unit matrix via direct Handler().ServeHTTP simulating loopback TCP RemoteAddr.
	hostCases := []struct {
		name   string
		host   string
		origin string
		want   int
	}{
		{"valid 127.0.0.1", "127.0.0.1", "", http.StatusOK},
		{"valid 127.0.0.1:18789", "127.0.0.1:18789", "", http.StatusOK},
		{"valid 127.0.0.2:18789", "127.0.0.2:18789", "", http.StatusOK},
		{"valid [::1]", "[::1]", "", http.StatusOK},
		{"valid [::1]:18789", "[::1]:18789", "", http.StatusOK},
		{"valid localhost", "localhost", "", http.StatusOK},
		{"valid localhost:18789", "localhost:18789", "", http.StatusOK},
		{"valid LOCALHOST:18789", "LOCALHOST:18789", "", http.StatusOK},
		{"valid LocalHost", "LocalHost", "", http.StatusOK},
		{"missing host", "", "", http.StatusForbidden},
		{"attacker.example", "attacker.example", "", http.StatusForbidden},
		{"attacker.example:18789", "attacker.example:18789", "", http.StatusForbidden},
		{"evil.localhost", "evil.localhost", "", http.StatusForbidden},
		{"evil.localhost:18789", "evil.localhost:18789", "", http.StatusForbidden},
		{"127.0.0.1.evil.com", "127.0.0.1.evil.com", "", http.StatusForbidden},
		{"127.0.0.1.evil.com:18789", "127.0.0.1.evil.com:18789", "", http.StatusForbidden},
		{"localhost.evil.com", "localhost.evil.com:18789", "", http.StatusForbidden},
		{"trailing dot localhost.", "localhost.:18789", "", http.StatusForbidden},
		{"alchat.unix on TCP", "alchat.unix", "", http.StatusForbidden},
		{"empty port 127.0.0.1:", "127.0.0.1:", "", http.StatusForbidden},
		{"empty port [::1]:", "[::1]:", "", http.StatusForbidden},
		{"port zero localhost:0", "localhost:0", "", http.StatusForbidden},
		{"leading zero port localhost:080", "localhost:080", "", http.StatusForbidden},
		{"port overflow localhost:65536", "localhost:65536", "", http.StatusForbidden},
		{"non-numeric port localhost:abc", "localhost:abc", "", http.StatusForbidden},
		{"unbracketed ::1", "::1", "", http.StatusForbidden},
		{"ipv4-mapped ipv6 [::ffff:127.0.0.1]", "[::ffff:127.0.0.1]:18789", "", http.StatusForbidden},
		{"zoned ipv6 [::1%lo0]", "[::1%lo0]:18789", "", http.StatusForbidden},
		{"non-loopback ip 192.0.2.1", "192.0.2.1:18789", "", http.StatusForbidden},
		{"wildcard 0.0.0.0", "0.0.0.0:18789", "", http.StatusForbidden},
		{"shorthand ipv4 127.1", "127.1:18789", "", http.StatusForbidden},
		{"userinfo injection", "127.0.0.1@attacker.example", "", http.StatusForbidden},
		{"browser Origin evil", "127.0.0.1:18789", "https://evil.example", http.StatusForbidden},
		{"browser Origin loopback", "127.0.0.1:18789", "http://127.0.0.1:18789", http.StatusForbidden},
		{"browser Origin null", "localhost:18789", "null", http.StatusForbidden},
	}

	for _, tc := range hostCases {
		tc := tc
		t.Run("unit/"+tc.name, func(t *testing.T) {
			rec := &responseRecorder{header: make(http.Header)}
			req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/v1/health", nil)
			req.RemoteAddr = "127.0.0.1:54321"
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			th.server.Handler().ServeHTTP(rec, req)
			if rec.code != tc.want {
				t.Fatalf("Host=%q Origin=%q status = %d, want %d (body=%s)", tc.host, tc.origin, rec.code, tc.want, rec.body.String())
			}
			assertNoCORSHeaders(t, rec.header)
		})
	}

	// Empty Origin header value ("Origin: ") must also fail closed with 403.
	t.Run("unit/empty Origin header", func(t *testing.T) {
		rec := &responseRecorder{header: make(http.Header)}
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/v1/health", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = "127.0.0.1:18789"
		req.Header["Origin"] = []string{""}
		th.server.Handler().ServeHTTP(rec, req)
		if rec.code != http.StatusForbidden {
			t.Fatalf("empty Origin header status = %d, want 403", rec.code)
		}
		assertNoCORSHeaders(t, rec.header)
	})

	// 2. Live TCP integration tests across /v1/health, /v1/metrics, /v1/rooms,
	// and CORS OPTIONS preflight.
	tcpAddr := th.tcpLn.Addr().String()
	_, tcpPort, err := net.SplitHostPort(tcpAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", tcpAddr, err)
	}

	for _, path := range []string{"/v1/health", "/v1/metrics", "/v1/rooms"} {
		// Bad Host: attacker.example -> 403 Forbidden
		req, _ := http.NewRequest(http.MethodGet, th.tcpBase+path, nil)
		req.Host = "attacker.example:" + tcpPort
		if path == "/v1/rooms" {
			_ = httpcompat.SignHTTPRequest(req, nil, th.kpAll, th.clockNow())
		}
		resp, err := th.tcpClient.Do(req)
		if err != nil {
			t.Fatalf("TCP bad Host %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("TCP bad Host %s status = %d, want 403 (body=%s)", path, resp.StatusCode, body)
		}
		assertNoCORSHeaders(t, resp.Header)

		// Browser Origin: https://evil.example -> 403 Forbidden even with valid Host & valid Ed25519 signature!
		req2, _ := http.NewRequest(http.MethodGet, th.tcpBase+path, nil)
		req2.Header.Set("Origin", "https://evil.example")
		if path == "/v1/rooms" {
			_ = httpcompat.SignHTTPRequest(req2, nil, th.kpAll, th.clockNow())
		}
		resp2, err := th.tcpClient.Do(req2)
		if err != nil {
			t.Fatalf("TCP Origin %s: %v", path, err)
		}
		body2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("TCP Origin %s status = %d, want 403 (body=%s)", path, resp2.StatusCode, body2)
		}
		assertNoCORSHeaders(t, resp2.Header)
	}

	// Browser CORS preflight OPTIONS with Origin -> 403 Forbidden, zero CORS headers.
	optReq, _ := http.NewRequest(http.MethodOptions, th.tcpBase+"/v1/rooms", nil)
	optReq.Header.Set("Origin", "https://evil.example")
	optReq.Header.Set("Access-Control-Request-Method", "POST")
	optResp, err := th.tcpClient.Do(optReq)
	if err != nil {
		t.Fatalf("TCP OPTIONS: %v", err)
	}
	_ = optResp.Body.Close()
	if optResp.StatusCode != http.StatusForbidden {
		t.Fatalf("TCP OPTIONS with Origin status = %d, want 403", optResp.StatusCode)
	}
	assertNoCORSHeaders(t, optResp.Header)

	// Raw HTTP/1.0 request without Host header over live TCP -> 403 Forbidden.
	conn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("raw dial %s: %v", tcpAddr, err)
	}
	_, _ = io.WriteString(conn, "GET /v1/health HTTP/1.0\r\n\r\n")
	rawResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("raw HTTP/1.0 ReadResponse: %v", err)
	}
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusForbidden {
		t.Fatalf("raw HTTP/1.0 missing Host status = %d, want 403", rawResp.StatusCode)
	}
	assertNoCORSHeaders(t, rawResp.Header)

	// Valid loopback Host variants (localhost:<port>, LOCALHOST:<port>, 127.0.0.1:<port>) without Origin PASS.
	for _, validHost := range []string{"127.0.0.1:" + tcpPort, "localhost:" + tcpPort, "LOCALHOST:" + tcpPort, "[::1]:" + tcpPort} {
		req, _ := http.NewRequest(http.MethodGet, th.tcpBase+"/v1/rooms", nil)
		req.Host = validHost
		if err := httpcompat.SignHTTPRequest(req, nil, th.kpAll, th.clockNow()); err != nil {
			t.Fatalf("SignHTTPRequest: %v", err)
		}
		resp, err := th.tcpClient.Do(req)
		if err != nil {
			t.Fatalf("TCP valid Host %q: %v", validHost, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("TCP valid Host %q status = %d, want 200 (body=%s)", validHost, resp.StatusCode, body)
		}
		assertNoCORSHeaders(t, resp.Header)
	}

	// 3. AF_UNIX (--http-socket) preserves normal UDS callers (including
	// synthetic http://alchat.unix Host and callers passing an Origin header).
	udsReq, _ := http.NewRequest(http.MethodGet, "http://alchat.unix/v1/rooms", nil)
	udsReq.Header.Set("Origin", "https://local-uds-client.example")
	if err := httpcompat.SignHTTPRequest(udsReq, nil, th.kpAll, th.clockNow()); err != nil {
		t.Fatalf("SignHTTPRequest UDS: %v", err)
	}
	udsResp, err := th.udsClient.Do(udsReq)
	if err != nil {
		t.Fatalf("UDS request failed: %v", err)
	}
	udsBody, _ := io.ReadAll(udsResp.Body)
	_ = udsResp.Body.Close()
	if udsResp.StatusCode != http.StatusOK {
		t.Fatalf("AF_UNIX --http-socket request should pass, got %d (body=%s)", udsResp.StatusCode, udsBody)
	}
}

// Gate 4 & Control 6c: Live Verifier.Reload() terminates active HTTP /wait
// (returning 401/403 JSON) and HTTP SSE /stream (emitting event: error +
// closing stream immediately) on both loopback TCP and AF_UNIX sockets within
// <= 2s, clears listening presence immediately, keeps unaffected subscribers
// connected, preserves historical origin.key_id, and logs zero sensitive text.
func TestReloadRevocationAndACLNarrowingTerminatesHTTPWaitAndSSE(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		enableUDS: true,
		keepalive: 2 * time.Second,
	})

	now := th.clockNow()
	kpRev := mustGenKey(t, "http-revoke", now)
	kpRem := mustGenKey(t, "http-remove", now)
	kpNar := mustGenKey(t, "http-narrow", now)

	_, _ = th.reg.Add(kpRev.KeyID, "test", kpRev.PublicKey, []string{"*"}, now)
	_, _ = th.reg.Add(kpRem.KeyID, "test", kpRem.PublicKey, []string{"*"}, now)
	_, _ = th.reg.Add(kpNar.KeyID, "test", kpNar.PublicKey, []string{"proj-a", "proj-b"}, now)
	if _, err := auth.SaveRegistry(th.configDir, th.reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("initial Reload: %v", err)
	}

	// Seed historical message from kpRev before revocation.
	const secretBody = "HTTP_SECRET_HISTORY_DO_NOT_LOG_11223"
	const secretNote = "HTTP_SECRET_NOTE_DO_NOT_LOG_44556"
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/proj-a/messages",
		[]byte(`{"from":"hist-http","text":"`+secretBody+`","note":"`+secretNote+`","leave":true}`), kpRev, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed Post status=%d body=%s", resp.StatusCode, raw)
	}
	histPost := decodeJSON[hub.PostResponse](t, raw)

	type waitOut struct {
		status int
		body   []byte
		err    error
		at     time.Time
	}
	startHTTPWait := func(client *http.Client, base, room, from string, kp *auth.KeyPair) chan waitOut {
		ch := make(chan waitOut, 1)
		go func() {
			req, err := http.NewRequest(http.MethodGet, base+"/v1/rooms/"+room+"/wait?from="+from+"&since=latest&timeout_ms=15000&note="+secretNote, nil)
			if err != nil {
				ch <- waitOut{err: err, at: time.Now()}
				return
			}
			if err := httpcompat.SignHTTPRequest(req, nil, kp, th.clockNow()); err != nil {
				ch <- waitOut{err: err, at: time.Now()}
				return
			}
			r, err := client.Do(req)
			if err != nil {
				ch <- waitOut{err: err, at: time.Now()}
				return
			}
			defer r.Body.Close()
			b, err := io.ReadAll(r.Body)
			ch <- waitOut{status: r.StatusCode, body: b, err: err, at: time.Now()}
		}()
		return ch
	}

	type sseOut struct {
		frames []sseFrame
		err    error
		at     time.Time
	}
	startHTTPSSE := func(client *http.Client, base, room, from string, kp *auth.KeyPair) (chan sseOut, chan sseFrame, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		resp, reader := th.openSSE(ctx, client, base, "/v1/rooms/"+room+"/stream?from="+from+"&since=latest&note="+secretNote, kp, "")
		ch := make(chan sseOut, 1)
		frameCh := make(chan sseFrame, 8)
		go func() {
			defer resp.Body.Close()
			var frames []sseFrame
			for {
				f, err := reader.Next()
				if err != nil {
					if err == io.EOF {
						err = nil
					}
					ch <- sseOut{frames: frames, err: err, at: time.Now()}
					return
				}
				if f.Comment != "" && f.Event == "" && f.Data == "" {
					continue
				}
				frames = append(frames, f)
				select {
				case frameCh <- f:
				default:
				}
			}
		}()
		return ch, frameCh, cancel
	}

	tcpWaitRev := startHTTPWait(th.tcpClient, th.tcpBase, "proj-a", "hw-tcp-rev", kpRev)
	udsWaitRem := startHTTPWait(th.udsClient, "http://alchat.unix", "proj-a", "hw-uds-rem", kpRem)
	tcpWaitNar := startHTTPWait(th.tcpClient, th.tcpBase, "proj-b", "hw-tcp-nar", kpNar)
	tcpSSERev, _, _ := startHTTPSSE(th.tcpClient, th.tcpBase, "proj-a", "hs-tcp-rev", kpRev)
	udsSSENar, _, _ := startHTTPSSE(th.udsClient, "http://alchat.unix", "proj-b", "hs-uds-nar", kpNar)
	// Unaffected control SSE & Wait using th.kpAll.
	ctrlWait := startHTTPWait(th.tcpClient, th.tcpBase, "proj-a", "hw-ctrl", th.kpAll)
	ctrlSSE, ctrlSSEFrames, cancelCtrlSSE := startHTTPSSE(th.tcpClient, th.tcpBase, "proj-a", "hs-ctrl", th.kpAll)
	defer cancelCtrlSSE()

	// Confirm explicit listening presence for every subscriber before reload.
	for _, p := range []struct{ room, from string }{
		{"proj-a", "hw-tcp-rev"},
		{"proj-a", "hw-uds-rem"},
		{"proj-b", "hw-tcp-nar"},
		{"proj-a", "hs-tcp-rev"},
		{"proj-b", "hs-uds-nar"},
		{"proj-a", "hw-ctrl"},
		{"proj-a", "hs-ctrl"},
	} {
		waitForHTTPPeerPresence(t, th.hub, p.room, p.from, true, hub.PresenceListening, 2*time.Second)
	}

	// Build updated registry: revoke kpRev, remove kpRem, narrow kpNar to ["proj-a"] (drop proj-b).
	nextReg := auth.NewRegistry()
	_, _ = nextReg.Add(th.kpAll.KeyID, "test", th.kpAll.PublicKey, []string{"*"}, now)
	_, _ = nextReg.Add(th.kpScoped.KeyID, "test", th.kpScoped.PublicKey, []string{"proj-*"}, now)
	_, _ = nextReg.Add(kpRev.KeyID, "test", kpRev.PublicKey, []string{"*"}, now)
	_ = nextReg.Revoke(kpRev.KeyID)
	_, _ = nextReg.Add(kpNar.KeyID, "test", kpNar.PublicKey, []string{"proj-a"}, now)
	if _, err := auth.SaveRegistry(th.configDir, nextReg); err != nil {
		t.Fatalf("SaveRegistry(next): %v", err)
	}

	reloadStart := time.Now()
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	expectWaitHTTP := func(label string, ch chan waitOut, wantStatus int, wantCode string) {
		t.Helper()
		select {
		case out := <-ch:
			if out.err != nil {
				t.Fatalf("%s: unexpected transport error: %v", label, out.err)
			}
			if out.status != wantStatus {
				t.Fatalf("%s: HTTP status = %d, want %d (body=%s)", label, out.status, wantStatus, out.body)
			}
			errEnv := decodeJSON[httpcompat.ErrorResponse](t, out.body)
			if errEnv.Error.Code != wantCode {
				t.Fatalf("%s: error code = %q, want %q", label, errEnv.Error.Code, wantCode)
			}
			if out.at.Sub(reloadStart) > 2*time.Second {
				t.Fatalf("%s: termination exceeded 2s (%s)", label, out.at.Sub(reloadStart))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s", label)
		}
	}

	expectSSEErrorClose := func(label string, ch chan sseOut, wantCode string) {
		t.Helper()
		select {
		case out := <-ch:
			if out.err != nil {
				t.Fatalf("%s: unexpected read error: %v", label, out.err)
			}
			if len(out.frames) != 1 || out.frames[0].Event != httpcompat.SSEEventError {
				t.Fatalf("%s: frames = %+v, want single error event then close", label, out.frames)
			}
			var errEnv httpcompat.ErrorResponse
			if err := json.Unmarshal([]byte(out.frames[0].Data), &errEnv); err != nil {
				t.Fatalf("%s: decode SSE error JSON: %v", label, err)
			}
			if errEnv.Error.Code != wantCode {
				t.Fatalf("%s: SSE error code = %q, want %q", label, errEnv.Error.Code, wantCode)
			}
			if out.at.Sub(reloadStart) > 2*time.Second {
				t.Fatalf("%s: SSE close exceeded 2s (%s)", label, out.at.Sub(reloadStart))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: SSE did not close within 2s", label)
		}
	}

	expectWaitHTTP("TCP /wait revoked", tcpWaitRev, http.StatusUnauthorized, "key_revoked")
	expectWaitHTTP("UDS /wait removed", udsWaitRem, http.StatusUnauthorized, "key_not_found")
	expectWaitHTTP("TCP /wait narrowed", tcpWaitNar, http.StatusForbidden, "permission_denied")
	expectSSEErrorClose("TCP SSE revoked", tcpSSERev, "key_revoked")
	expectSSEErrorClose("UDS SSE narrowed", udsSSENar, "permission_denied")

	// All terminated subscribers' listening presence MUST be cleared immediately.
	for _, gone := range []struct{ room, from string }{
		{"proj-a", "hw-tcp-rev"},
		{"proj-a", "hw-uds-rem"},
		{"proj-b", "hw-tcp-nar"},
		{"proj-a", "hs-tcp-rev"},
		{"proj-b", "hs-uds-nar"},
	} {
		waitForHTTPPeerPresence(t, th.hub, gone.room, gone.from, false, "", 500*time.Millisecond)
	}

	// Post a new message to proj-a: unaffected control Wait & SSE receive it!
	postResp, postRaw := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/proj-a/messages",
		[]byte(`{"from":"ops","text":"after-reload-ok"}`), th.kpAll, nil)
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("post-reload Post status=%d body=%s", postResp.StatusCode, postRaw)
	}

	select {
	case out := <-ctrlWait:
		if out.err != nil || out.status != http.StatusOK {
			t.Fatalf("control HTTP /wait failed: status=%d err=%v body=%s", out.status, out.err, out.body)
		}
		wr := decodeJSON[hub.WaitResponse](t, out.body)
		if len(wr.Messages) != 1 || wr.Messages[0].Text != "after-reload-ok" {
			t.Fatalf("control HTTP /wait messages = %+v", wr.Messages)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("control HTTP /wait did not wake")
	}

	// Wait deterministically for SSE delivery BEFORE canceling control SSE.
	select {
	case f := <-ctrlSSEFrames:
		if f.Event != httpcompat.SSEEventMessage || !strings.Contains(f.Data, "after-reload-ok") {
			t.Fatalf("control HTTP SSE received unexpected frame: %+v", f)
		}
	case out := <-ctrlSSE:
		t.Fatalf("control HTTP SSE closed prematurely: frames=%+v err=%v", out.frames, out.err)
	case <-time.After(2 * time.Second):
		t.Fatalf("control HTTP SSE did not receive post-reload message within 2s")
	}
	cancelCtrlSSE()
	select {
	case out := <-ctrlSSE:
		found := false
		for _, f := range out.frames {
			if f.Event == httpcompat.SSEEventMessage && strings.Contains(f.Data, "after-reload-ok") {
				found = true
			}
		}
		if !found {
			t.Fatalf("control HTTP SSE did not receive post-reload message: frames=%+v err=%v", out.frames, out.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("control HTTP SSE did not close")
	}

	// Historical message retains immutable origin.key_id.
	rdResp, rdRaw := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/proj-a/messages?since=0", nil, th.kpAll, nil)
	if rdResp.StatusCode != http.StatusOK {
		t.Fatalf("Read status=%d body=%s", rdResp.StatusCode, rdRaw)
	}
	rd := decodeJSON[hub.ReadResponse](t, rdRaw)
	foundHist := false
	for _, m := range rd.Messages {
		if m.Seq == histPost.Message.Seq {
			foundHist = true
			if m.Origin.KeyID != kpRev.KeyID {
				t.Fatalf("historical origin.key_id = %q, want %q", m.Origin.KeyID, kpRev.KeyID)
			}
		}
	}
	if !foundHist {
		t.Fatalf("historical message missing after reload")
	}

	// SEC-05 log hygiene.
	logs := th.logs.String()
	for _, forbidden := range []string{secretBody, secretNote} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 violation: sensitive substring %q logged by httpcompat", forbidden)
		}
	}
}

// Gate 5 & Control 6d: GET /v1/rooms filters returned rooms and per-room stats
// by effective allowed_rooms ACL across both loopback TCP and AF_UNIX sockets.
func TestListRoomsACLFilteringHTTP(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{enableUDS: true})
	now := th.clockNow()
	kpSandbox := mustGenKey(t, "sandbox-bot", now)
	kpNone := mustGenKey(t, "none-bot", now)
	_, _ = th.reg.Add(kpSandbox.KeyID, "test", kpSandbox.PublicKey, []string{"sandbox-*"}, now)
	_, _ = th.reg.Add(kpNone.KeyID, "test", kpNone.PublicKey, []string{"empty-*"}, now)
	if _, err := auth.SaveRegistry(th.configDir, th.reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	for _, rm := range []string{"prod-secrets", "ops-internal", "sandbox-a"} {
		resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/"+rm+"/messages",
			[]byte(`{"from":"seed","text":"data-`+rm+`"}`), th.kpAll, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("seed %s failed: %d %s", rm, resp.StatusCode, raw)
		}
	}

	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
	}{
		{"TCP", th.tcpClient, th.tcpBase},
		{"UDS", th.udsClient, "http://alchat.unix"},
	} {
		// Wildcard sees all 3.
		rAll, bAll := th.doReq(tr.client, tr.base, http.MethodGet, "/v1/rooms", nil, th.kpAll, nil)
		if rAll.StatusCode != http.StatusOK {
			t.Fatalf("%s wildcard /v1/rooms = %d: %s", tr.name, rAll.StatusCode, bAll)
		}
		lrAll := decodeJSON[hub.ListRoomsResponse](t, bAll)
		if len(lrAll.Rooms) != 3 {
			t.Fatalf("%s wildcard rooms = %+v, want 3", tr.name, lrAll.Rooms)
		}

		// Restricted sandbox-* sees ONLY sandbox-a, zero forbidden names in raw JSON.
		rSB, bSB := th.doReq(tr.client, tr.base, http.MethodGet, "/v1/rooms", nil, kpSandbox, nil)
		if rSB.StatusCode != http.StatusOK {
			t.Fatalf("%s sandbox /v1/rooms = %d: %s", tr.name, rSB.StatusCode, bSB)
		}
		if strings.Contains(string(bSB), "prod-secrets") || strings.Contains(string(bSB), "ops-internal") {
			t.Fatalf("%s sandbox /v1/rooms leaked forbidden room names: %s", tr.name, bSB)
		}
		lrSB := decodeJSON[hub.ListRoomsResponse](t, bSB)
		if len(lrSB.Rooms) != 1 || lrSB.Rooms[0].Room != "sandbox-a" {
			t.Fatalf("%s sandbox rooms = %+v, want only sandbox-a", tr.name, lrSB.Rooms)
		}

		// Zero-match restricted key receives non-nil empty JSON array "rooms":[]
		rNone, bNone := th.doReq(tr.client, tr.base, http.MethodGet, "/v1/rooms", nil, kpNone, nil)
		if rNone.StatusCode != http.StatusOK {
			t.Fatalf("%s none /v1/rooms = %d: %s", tr.name, rNone.StatusCode, bNone)
		}
		if !strings.Contains(string(bNone), `"rooms":[]`) {
			t.Fatalf("%s none /v1/rooms expected empty JSON array, got: %s", tr.name, bNone)
		}
	}
}

// Gate 5 & Control 6e (FR-46): Cross-origin HTTP Post, Wait, and SSE Stream
// claiming an active handle held by another authenticated key fail closed with
// HTTP 403 Forbidden (handle_in_use) without committing 200 text/event-stream
// or disturbing the legitimate peer's presence.
func TestFR46ActiveHandleAntiSpoofingHTTP(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{enableUDS: true})
	now := th.clockNow()
	kpHolder := th.kpAll
	kpSpoofer := mustGenKey(t, "http-spoofer", now)
	_, _ = th.reg.Add(kpSpoofer.KeyID, "test", kpSpoofer.PublicKey, []string{"*"}, now)
	if _, err := auth.SaveRegistry(th.configDir, th.reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// Holder opens an active SSE stream claiming handle "captain" in "bridge".
	holdCtx, cancelHold := context.WithCancel(context.Background())
	holdResp, _ := th.openSSE(holdCtx, th.tcpClient, th.tcpBase, "/v1/rooms/bridge/stream?from=captain&since=0", kpHolder, "")
	defer holdResp.Body.Close()
	waitForHTTPPeerPresence(t, th.hub, "bridge", "captain", true, hub.PresenceListening, 2*time.Second)

	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
	}{
		{"TCP", th.tcpClient, th.tcpBase},
		{"UDS", th.udsClient, "http://alchat.unix"},
	} {
		// 1. Spoofed POST /messages -> 403 handle_in_use
		rPost, bPost := th.doReq(tr.client, tr.base, http.MethodPost, "/v1/rooms/bridge/messages",
			[]byte(`{"from":"captain","text":"impersonation"}`), kpSpoofer, nil)
		if rPost.StatusCode != http.StatusForbidden {
			t.Fatalf("%s spoofed POST status = %d, want 403 (body=%s)", tr.name, rPost.StatusCode, bPost)
		}
		if errEnv := decodeJSON[httpcompat.ErrorResponse](t, bPost); errEnv.Error.Code != "handle_in_use" {
			t.Fatalf("%s spoofed POST code = %q, want handle_in_use", tr.name, errEnv.Error.Code)
		}

		// 2. Spoofed GET /wait -> 403 handle_in_use
		rWait, bWait := th.doReq(tr.client, tr.base, http.MethodGet, "/v1/rooms/bridge/wait?from=captain&since=0&timeout_ms=500", nil, kpSpoofer, nil)
		if rWait.StatusCode != http.StatusForbidden {
			t.Fatalf("%s spoofed /wait status = %d, want 403 (body=%s)", tr.name, rWait.StatusCode, bWait)
		}
		if errEnv := decodeJSON[httpcompat.ErrorResponse](t, bWait); errEnv.Error.Code != "handle_in_use" {
			t.Fatalf("%s spoofed /wait code = %q, want handle_in_use", tr.name, errEnv.Error.Code)
		}

		// 3. Spoofed GET /stream -> 403 handle_in_use JSON (NOT 200 text/event-stream!)
		rStream, bStream := th.doReq(tr.client, tr.base, http.MethodGet, "/v1/rooms/bridge/stream?from=captain&since=0", nil, kpSpoofer, nil)
		if rStream.StatusCode != http.StatusForbidden {
			t.Fatalf("%s spoofed /stream status = %d, want 403 (body=%s)", tr.name, rStream.StatusCode, bStream)
		}
		if errEnv := decodeJSON[httpcompat.ErrorResponse](t, bStream); errEnv.Error.Code != "handle_in_use" {
			t.Fatalf("%s spoofed /stream code = %q, want handle_in_use", tr.name, errEnv.Error.Code)
		}
	}

	// Verify holder's presence is untouched and zero spoofed messages exist.
	who, err := th.hub.Who("bridge")
	if err != nil {
		t.Fatalf("Who: %v", err)
	}
	if len(who.Peers) != 1 || who.Peers[0].From != "captain" || who.Peers[0].Origin.KeyID != kpHolder.KeyID {
		t.Fatalf("holder presence disturbed: %+v", who.Peers)
	}
	rd, err := th.hub.Read(hub.ReadRequest{Room: "bridge", Since: 0})
	if err != nil || len(rd.Messages) != 0 {
		t.Fatalf("expected 0 messages after spoof attempts, got %+v err=%v", rd.Messages, err)
	}

	// Once holder disconnects (drops presence), holder can rename cleanly and
	// spoofer's post still carries its own immutable origin.key_id.
	cancelHold()
	_ = holdResp.Body.Close()
	waitForHTTPPeerPresence(t, th.hub, "bridge", "captain", false, "", 2*time.Second)

	rRename, bRename := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/bridge/messages",
		[]byte(`{"from":"captain-v2","text":"renamed cleanly"}`), kpHolder, nil)
	if rRename.StatusCode != http.StatusCreated {
		t.Fatalf("holder rename Post status = %d: %s", rRename.StatusCode, bRename)
	}
	rAttr, bAttr := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/bridge/messages",
		[]byte(`{"from":"captain","text":"now free"}`), kpSpoofer, nil)
	if rAttr.StatusCode != http.StatusCreated {
		t.Fatalf("post after handle release status = %d: %s", rAttr.StatusCode, bAttr)
	}
	pr := decodeJSON[hub.PostResponse](t, bAttr)
	if pr.Message.Origin.KeyID != kpSpoofer.KeyID {
		t.Fatalf("origin.key_id = %q, want %q", pr.Message.Origin.KeyID, kpSpoofer.KeyID)
	}
}

func mustGenKey(t *testing.T, id string, now time.Time) *auth.KeyPair {
	t.Helper()
	kp, err := auth.GenerateKeyPair(id, now)
	if err != nil {
		t.Fatalf("GenerateKeyPair(%q): %v", id, err)
	}
	return kp
}
