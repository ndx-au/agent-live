package httpcompat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testHarness struct {
	t         *testing.T
	hub       *hub.Hub
	verifier  *auth.Verifier
	configDir string
	reg       *auth.Registry
	kpAll     *auth.KeyPair
	kpScoped  *auth.KeyPair
	server    *httpcompat.Server
	tcpLn     net.Listener
	udsLn     *uds.Listener
	tcpBase   string
	udsClient *http.Client
	tcpClient *http.Client
	logs      *syncBuffer
	clockNow  func() time.Time
}

type harnessOpts struct {
	hubCfg         hub.Config
	insecureNoAuth bool
	maxConnections int
	maxBodyBytes   int64
	keepalive      time.Duration
	metricsHandler http.Handler
	peerPolicy     uds.PeerPolicy
	enableUDS      bool
	clock          func() time.Time
}

func shortSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hc-")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	p := filepath.Join(dir, name)
	if len(p) >= uds.MaxSunPathLen {
		t.Fatalf("test socket path %q too long (%d >= %d)", p, len(p), uds.MaxSunPathLen)
	}
	return p
}

func newTestHarness(t *testing.T, opts harnessOpts) *testHarness {
	t.Helper()

	hcfg := opts.hubCfg
	hcfg.DisableBackgroundReaper = true
	h, err := hub.New(hcfg)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	nowFn := opts.clock
	if nowFn == nil {
		nowFn = time.Now
	}

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}

	kpAll, err := auth.GenerateKeyPair("harness-all", nowFn())
	if err != nil {
		t.Fatalf("GenerateKeyPair(all): %v", err)
	}
	kpScoped, err := auth.GenerateKeyPair("harness-proj", nowFn())
	if err != nil {
		t.Fatalf("GenerateKeyPair(scoped): %v", err)
	}

	reg := auth.NewRegistry()
	if _, err := reg.Add(kpAll.KeyID, "test", kpAll.PublicKey, []string{"*"}, nowFn()); err != nil {
		t.Fatalf("reg.Add(all): %v", err)
	}
	if _, err := reg.Add(kpScoped.KeyID, "test", kpScoped.PublicKey, []string{"proj-*"}, nowFn()); err != nil {
		t.Fatalf("reg.Add(scoped): %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{
		Clock: nowFn,
	})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}

	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var ver *auth.Verifier
	if !opts.insecureNoAuth {
		ver = verifier
	}

	srv, err := httpcompat.New(httpcompat.Config{
		Hub:               h,
		Verifier:          ver,
		InsecureNoAuth:    opts.insecureNoAuth,
		PeerPolicy:        opts.peerPolicy,
		MetricsHandler:    opts.metricsHandler,
		MaxConnections:    opts.maxConnections,
		MaxBodyBytes:      opts.maxBodyBytes,
		KeepaliveInterval: opts.keepalive,
		Version:           "test-v1",
		Logger:            logger,
	})
	if err != nil {
		t.Fatalf("httpcompat.New: %v", err)
	}

	tcpLn, err := httpcompat.ListenLoopbackTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenLoopbackTCP: %v", err)
	}

	var serveWG sync.WaitGroup
	serveWG.Add(1)
	go func() {
		defer serveWG.Done()
		if err := srv.Serve(tcpLn); err != nil {
			t.Errorf("TCP Serve returned error: %v", err)
		}
	}()

	var udsLn *uds.Listener
	var udsClient *http.Client
	if opts.enableUDS {
		sockPath := shortSocketPath(t, "http.sock")
		udsLn, err = httpcompat.ListenUnix(uds.ListenOptions{SocketPath: sockPath})
		if err != nil {
			_ = tcpLn.Close()
			t.Fatalf("ListenUnix: %v", err)
		}
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			if err := srv.Serve(udsLn); err != nil {
				t.Errorf("UDS Serve returned error: %v", err)
			}
		}()
		udsClient = httpcompat.NewUnixHTTPClient(sockPath)
	}

	tcpClient := &http.Client{
		Transport: &http.Transport{
			DisableCompression: true,
		},
	}

	th := &testHarness{
		t:         t,
		hub:       h,
		verifier:  verifier,
		configDir: cfgDir,
		reg:       reg,
		kpAll:     kpAll,
		kpScoped:  kpScoped,
		server:    srv,
		tcpLn:     tcpLn,
		udsLn:     udsLn,
		tcpBase:   "http://" + tcpLn.Addr().String(),
		udsClient: udsClient,
		tcpClient: tcpClient,
		logs:      logs,
		clockNow:  nowFn,
	}

	t.Cleanup(func() {
		tcpClient.CloseIdleConnections()
		if udsClient != nil {
			udsClient.CloseIdleConnections()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		serveWG.Wait()
	})

	return th
}

func (th *testHarness) doReq(client *http.Client, baseURL, method, path string, body []byte, kp *auth.KeyPair, extraHeaders map[string]string) (*http.Response, []byte) {
	th.t.Helper()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		th.t.Fatalf("NewRequest(%s %s): %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if kp != nil {
		if err := httpcompat.SignHTTPRequest(req, body, kp, th.clockNow()); err != nil {
			th.t.Fatalf("SignHTTPRequest: %v", err)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		th.t.Fatalf("client.Do(%s %s): %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		th.t.Fatalf("read response body: %v", err)
	}
	return resp, raw
}

func decodeJSON[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("json.Unmarshal(%q): %v", string(raw), err)
	}
	return out
}

func TestServerConfigValidation(t *testing.T) {
	t.Parallel()

	h, err := hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	if _, err := httpcompat.New(httpcompat.Config{}); err == nil {
		t.Fatalf("expected error for nil Hub")
	}
	if _, err := httpcompat.New(httpcompat.Config{Hub: h}); err == nil {
		t.Fatalf("expected error for default auth with nil Verifier")
	}
	if _, err := httpcompat.New(httpcompat.Config{Hub: h, InsecureNoAuth: true, MaxConnections: -1}); err == nil {
		t.Fatalf("expected error for negative MaxConnections")
	}
	if _, err := httpcompat.New(httpcompat.Config{Hub: h, InsecureNoAuth: true, MaxBodyBytes: -1}); err == nil {
		t.Fatalf("expected error for negative MaxBodyBytes")
	}
}

func TestAllRoutes_TCPAndUDS_FullFlow(t *testing.T) {
	t.Parallel()

	metricsCalled := false
	metricsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metricsCalled = true
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, "# HELP alchat_test_metric Test gauge.\n# TYPE alchat_test_metric gauge\nalchat_test_metric 1\n")
	})

	th := newTestHarness(t, harnessOpts{
		enableUDS:      true,
		metricsHandler: metricsHandler,
	})

	// 1. GET /v1/health (unauthenticated) over TCP and UDS.
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/health", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200: %s", resp.StatusCode, raw)
	}
	health := decodeJSON[httpcompat.HealthResponse](t, raw)
	if !health.OK || health.Status != "ok" || !health.AuthRequired || health.AuthMode != "ed25519" || health.EpochID != th.hub.EpochID() || health.Version != "test-v1" {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	resp, raw = th.doReq(th.udsClient, "http://alchat.unix", http.MethodGet, "/v1/health", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("UDS health status = %d, want 200: %s", resp.StatusCode, raw)
	}

	// 2. GET /v1/metrics delegates to injected MetricsHandler (unauthenticated).
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/metrics", nil, nil, nil)
	if resp.StatusCode != http.StatusOK || !metricsCalled || !strings.Contains(string(raw), "alchat_test_metric 1") {
		t.Fatalf("metrics failed: status=%d called=%v body=%q", resp.StatusCode, metricsCalled, raw)
	}

	// 3. POST /v1/rooms/dev/messages over TCP -> 201 Created, OriginLoopback + key_id.
	postBody1 := []byte(`{"from":"alice","to":"bob","text":"hello from tcp","kind":"question","op_id":"op-1","note":"working on p04"}`)
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", postBody1, th.kpAll, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST tcp status = %d, want 201: %s", resp.StatusCode, raw)
	}
	pr1 := decodeJSON[hub.PostResponse](t, raw)
	if pr1.Message.Seq != 1 || pr1.Deduplicated || pr1.Message.Origin.Type != hub.OriginLoopback || pr1.Message.Origin.KeyID != th.kpAll.KeyID {
		t.Fatalf("unexpected tcp PostResponse: %+v", pr1)
	}
	if pr1.Message.Kind != hub.KindQuestion || pr1.Message.To != "bob" {
		t.Fatalf("unexpected message fields: %+v", pr1.Message)
	}

	// 4. Replay same op_id over TCP (even with different from under authenticated loopback!) -> 200 OK deduplicated=true.
	postBody1Replay := []byte(`{"from":"alice-alias","text":"duplicate attempt","op_id":"op-1"}`)
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", postBody1Replay, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST replay status = %d, want 200: %s", resp.StatusCode, raw)
	}
	prReplay := decodeJSON[hub.PostResponse](t, raw)
	if !prReplay.Deduplicated || prReplay.Message.Seq != 1 || prReplay.Message.Text != "hello from tcp" {
		t.Fatalf("unexpected replay PostResponse: %+v", prReplay)
	}

	// 5. POST /v1/rooms/dev/messages over UDS -> 201 Created, OriginLocal with kernel UID + key_id.
	postBody2 := []byte(`{"from":"bob","text":"reply from uds","reply_to":1,"kind":"decision"}`)
	resp, raw = th.doReq(th.udsClient, "http://alchat.unix", http.MethodPost, "/v1/rooms/dev/messages", postBody2, th.kpAll, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST uds status = %d, want 201: %s", resp.StatusCode, raw)
	}
	pr2 := decodeJSON[hub.PostResponse](t, raw)
	wantUID := uint32(os.Geteuid())
	if pr2.Message.Seq != 2 || pr2.Message.Origin.Type != hub.OriginLocal || pr2.Message.Origin.UID != wantUID || pr2.Message.Origin.KeyID != th.kpAll.KeyID {
		t.Fatalf("unexpected uds PostResponse: %+v (want uid=%d)", pr2, wantUID)
	}
	if pr2.Message.ReplyTo != 1 || pr2.Message.Kind != hub.KindDecision {
		t.Fatalf("unexpected reply_to/kind: %+v", pr2.Message)
	}

	// 6. GET /v1/rooms -> lists "dev" with count=2.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/rooms status = %d: %s", resp.StatusCode, raw)
	}
	roomsResp := decodeJSON[hub.ListRoomsResponse](t, raw)
	if len(roomsResp.Rooms) != 1 || roomsResp.Rooms[0].Room != "dev" || roomsResp.Rooms[0].Count != 2 {
		t.Fatalf("unexpected ListRoomsResponse: %+v", roomsResp)
	}

	// 7. GET /v1/rooms/dev/who -> active peers alice & bob.
	resp, raw = th.doReq(th.udsClient, "http://alchat.unix", http.MethodGet, "/v1/rooms/dev/who", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /who status = %d: %s", resp.StatusCode, raw)
	}
	whoResp := decodeJSON[hub.WhoResponse](t, raw)
	if len(whoResp.Peers) != 2 {
		t.Fatalf("expected 2 active peers, got %+v", whoResp.Peers)
	}

	// 8. GET /v1/rooms/dev/messages?since=0&limit=1 -> strictly oldest-to-newest with has_more=true.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/messages?since=0&limit=1", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /messages status = %d: %s", resp.StatusCode, raw)
	}
	readResp := decodeJSON[hub.ReadResponse](t, raw)
	if readResp.Status != hub.StatusOK || len(readResp.Messages) != 1 || readResp.Messages[0].Seq != 1 || !readResp.HasMore || readResp.NextSeq != 1 {
		t.Fatalf("unexpected ReadResponse: %+v", readResp)
	}

	// Read with since > latest -> cursor_reset.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/messages?since=99", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /messages reset status = %d: %s", resp.StatusCode, raw)
	}
	readReset := decodeJSON[hub.ReadResponse](t, raw)
	if readReset.Status != hub.StatusReset || !readReset.CursorReset {
		t.Fatalf("expected cursor_reset, got %+v", readReset)
	}

	// 9. GET /v1/rooms/dev/tail?limit=1 -> latest 1 message (seq=2).
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/tail?limit=1", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /tail status = %d: %s", resp.StatusCode, raw)
	}
	tailResp := decodeJSON[hub.ReadResponse](t, raw)
	if tailResp.Status != hub.StatusOK || len(tailResp.Messages) != 1 || tailResp.Messages[0].Seq != 2 || tailResp.OldestSeq != 1 || tailResp.LatestSeq != 2 || tailResp.HasMore {
		t.Fatalf("unexpected TailResponse: %+v", tailResp)
	}

	// Read with since=latest -> empty messages, next_seq=2.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/messages?since=latest", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /messages?since=latest status = %d: %s", resp.StatusCode, raw)
	}
	latestResp := decodeJSON[hub.ReadResponse](t, raw)
	if len(latestResp.Messages) != 0 || latestResp.NextSeq != 2 || latestResp.CursorReset {
		t.Fatalf("unexpected since=latest response: %+v", latestResp)
	}

	// 10. GET /v1/rooms/dev/wait:
	// (a) Immediate unread with exclude_from=alice -> returns only seq=2.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/wait?from=alice&since=0&exclude_from=alice&timeout_ms=1000", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /wait status = %d: %s", resp.StatusCode, raw)
	}
	waitResp := decodeJSON[hub.WaitResponse](t, raw)
	if waitResp.Status != hub.StatusOK || len(waitResp.Messages) != 1 || waitResp.Messages[0].Seq != 2 {
		t.Fatalf("unexpected WaitResponse: %+v", waitResp)
	}

	// (b) Clean timeout returns 200 OK with status="timeout".
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/wait?from=alice&since=2&timeout=40ms", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /wait timeout status = %d: %s", resp.StatusCode, raw)
	}
	waitTO := decodeJSON[hub.WaitResponse](t, raw)
	if waitTO.Status != hub.StatusTimeout || len(waitTO.Messages) != 0 {
		t.Fatalf("expected timeout WaitResponse, got %+v", waitTO)
	}

	// (c) Immediate 0ms reset on expected_epoch mismatch.
	start := time.Now()
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/wait?from=alice&since=2&timeout_ms=10000&expected_epoch=deadbeef", nil, th.kpAll, nil)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected immediate 0ms reset, took %s", elapsed)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /wait reset status = %d: %s", resp.StatusCode, raw)
	}
	waitReset := decodeJSON[hub.WaitResponse](t, raw)
	if waitReset.Status != hub.StatusReset || !waitReset.CursorReset {
		t.Fatalf("expected reset WaitResponse, got %+v", waitReset)
	}

	// (d) Blocking wait wakes promptly on targeted message with only_to filter.
	waitDone := make(chan hub.WaitResponse, 1)
	go func() {
		r, b := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/wait?from=bob&since=2&only_to=bob&timeout_ms=5000", nil, th.kpAll, nil)
		if r.StatusCode != http.StatusOK {
			t.Errorf("blocking /wait status = %d: %s", r.StatusCode, b)
			return
		}
		waitDone <- decodeJSON[hub.WaitResponse](t, b)
	}()

	// Wait until bob is listening.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		who, _ := th.hub.Who("dev")
		listening := false
		for _, p := range who.Peers {
			if p.From == "bob" && p.State == hub.PresenceListening {
				listening = true
			}
		}
		if listening {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Post unrelated message to carol (should NOT wake bob).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","to":"carol","text":"noise for carol"}`), th.kpAll, nil)
	select {
	case unexpected := <-waitDone:
		t.Fatalf("bob woke up on message targeted to carol: %+v", unexpected)
	case <-time.After(40 * time.Millisecond):
	}

	// Post message targeted to bob (MUST wake bob).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","to":"bob","text":"direct ping for bob"}`), th.kpAll, nil)
	select {
	case wr := <-waitDone:
		if wr.Status != hub.StatusOK || len(wr.Messages) != 1 || wr.Messages[0].Text != "direct ping for bob" {
			t.Fatalf("unexpected targeted wait wakeup: %+v", wr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for targeted /wait wakeup")
	}

	// 11. Clear MUST NOT be exposed on HTTP compatibility surface (404).
	for _, clearPath := range []string{"/v1/clear", "/v1/rooms/dev/clear"} {
		resp, _ = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, clearPath, []byte(`{}`), th.kpAll, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %s status = %d, want 404", clearPath, resp.StatusCode)
		}
	}

	// 12. Wrong HTTP methods return 405 Method Not Allowed with Allow header.
	resp, _ = th.doReq(th.tcpClient, th.tcpBase, http.MethodDelete, "/v1/rooms/dev/messages", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") == "" {
		t.Fatalf("DELETE /messages status=%d Allow=%q, want 405 with Allow", resp.StatusCode, resp.Header.Get("Allow"))
	}
	resp, _ = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/health", nil, nil, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/health status=%d, want 405", resp.StatusCode)
	}

	// 13. POST with leave=true immediately drops caller's presence.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","text":"signing off","leave":true}`), th.kpAll, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST leave=true status = %d: %s", resp.StatusCode, raw)
	}
	prLeave := decodeJSON[hub.PostResponse](t, raw)
	for _, p := range prLeave.Peers {
		if p.From == "alice" {
			t.Fatalf("expected alice removed from peers after leave=true, got %+v", prLeave.Peers)
		}
	}
}

func TestSignHTTPRequest_ValidationAndHandlerNonLoopbackFallback(t *testing.T) {
	t.Parallel()

	kp, err := auth.GenerateKeyPair("sign-test", time.Now())
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := httpcompat.SignHTTPRequest(nil, nil, kp, time.Now()); err == nil {
		t.Fatalf("expected error for nil request")
	}
	reqNoURL := &http.Request{}
	if err := httpcompat.SignHTTPRequest(reqNoURL, nil, kp, time.Now()); err == nil {
		t.Fatalf("expected error for nil URL")
	}
	reqOK, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/v1/rooms", nil)
	if err := httpcompat.SignHTTPRequest(reqOK, nil, nil, time.Now()); err == nil {
		t.Fatalf("expected error for nil keypair")
	}

	// Direct Handler().ServeHTTP call with non-loopback RemoteAddr fails closed with 403.
	h, err := hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()
	srv, err := httpcompat.New(httpcompat.Config{Hub: h, InsecureNoAuth: true})
	if err != nil {
		t.Fatalf("httpcompat.New: %v", err)
	}

	rec := &responseRecorder{header: make(http.Header)}
	reqRemote, _ := http.NewRequest(http.MethodGet, "http://192.0.2.1/v1/health", nil)
	reqRemote.RemoteAddr = "192.0.2.1:54321"
	srv.Handler().ServeHTTP(rec, reqRemote)
	if rec.code != http.StatusForbidden {
		t.Fatalf("non-loopback RemoteAddr status = %d, want 403: %s", rec.code, rec.body.String())
	}
}

func TestMetrics_NilHandlerReturns503(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{metricsHandler: nil})
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/metrics", nil, nil, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /v1/metrics with nil handler = %d, want 503: %s", resp.StatusCode, raw)
	}
	errResp := decodeJSON[httpcompat.ErrorResponse](t, raw)
	if errResp.Error.Code != "metrics_unavailable" {
		t.Fatalf("unexpected error code: %+v", errResp)
	}
}

// Known-bad control (FR-32 / Gate 2): Default-ON Ed25519 HTTP auth rejects
// unsigned requests, replayed nonces, duplicate headers, tampered payloads,
// clock skew, revoked keys (after live Reload), and disallowed rooms (403).
func TestKnownBad_DefaultAuthAndACLRejection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := now
	clockFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	th := newTestHarness(t, harnessOpts{clock: clockFn})

	// 1. All chat routes reject unauthenticated requests with 401 JSON envelope.
	unauthRoutes := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, "/v1/rooms", nil},
		{http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"a","text":"hi"}`)},
		{http.MethodGet, "/v1/rooms/dev/messages?since=0", nil},
		{http.MethodGet, "/v1/rooms/dev/tail?limit=5", nil},
		{http.MethodGet, "/v1/rooms/dev/wait?from=a&timeout_ms=100", nil},
		{http.MethodGet, "/v1/rooms/dev/stream?from=a", nil},
		{http.MethodGet, "/v1/rooms/dev/who", nil},
	}
	for _, rt := range unauthRoutes {
		resp, raw := th.doReq(th.tcpClient, th.tcpBase, rt.method, rt.path, rt.body, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s status = %d, want 401: %s", rt.method, rt.path, resp.StatusCode, raw)
		}
		errResp := decodeJSON[httpcompat.ErrorResponse](t, raw)
		if errResp.Error.Code != "unauthenticated" {
			t.Fatalf("unauthenticated %s %s error code = %q, want unauthenticated", rt.method, rt.path, errResp.Error.Code)
		}
	}

	// 2. Nonce replay rejected with 401 replay_detected.
	fixedNonce := "0123456789abcdef0123456789abcdef"
	makeSignedWithNonce := func() (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodGet, th.tcpBase+"/v1/rooms", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if err := httpcompat.SignHTTPRequestWithNonce(req, nil, th.kpAll, clockFn(), fixedNonce); err != nil {
			t.Fatalf("SignHTTPRequestWithNonce: %v", err)
		}
		resp, err := th.tcpClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, _ := makeSignedWithNonce()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first signed request status = %d, want 200", resp.StatusCode)
	}
	resp, raw := makeSignedWithNonce()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed nonce status = %d, want 401: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "replay_detected" {
		t.Fatalf("expected replay_detected, got %+v", errResp)
	}

	// 3. Duplicate x-alchat-* header rejected fail-closed with 401.
	reqDup, _ := http.NewRequest(http.MethodGet, th.tcpBase+"/v1/rooms", nil)
	if err := httpcompat.SignHTTPRequest(reqDup, nil, th.kpAll, clockFn()); err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}
	reqDup.Header.Add(auth.HeaderKey, "harness-other")
	resp, raw = func() (*http.Response, []byte) {
		r, err := th.tcpClient.Do(reqDup)
		if err != nil {
			t.Fatalf("Do dup header: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("duplicate header status = %d, want 401: %s", resp.StatusCode, raw)
	}

	// 4. Clock skew (> 30s) rejected with 401 clock_skew.
	reqSkew, _ := http.NewRequest(http.MethodGet, th.tcpBase+"/v1/rooms", nil)
	if err := httpcompat.SignHTTPRequest(reqSkew, nil, th.kpAll, clockFn().Add(-60*time.Second)); err != nil {
		t.Fatalf("SignHTTPRequest skew: %v", err)
	}
	resp, raw = func() (*http.Response, []byte) {
		r, err := th.tcpClient.Do(reqSkew)
		if err != nil {
			t.Fatalf("Do skew: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("clock skew status = %d, want 401: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "clock_skew" {
		t.Fatalf("expected clock_skew, got %+v", errResp)
	}

	// 5. Tampered body rejected with 401.
	origBody := []byte(`{"from":"alice","text":"original"}`)
	tamperedBody := []byte(`{"from":"alice","text":"tampered"}`)
	reqTamper, _ := http.NewRequest(http.MethodPost, th.tcpBase+"/v1/rooms/dev/messages", bytes.NewReader(tamperedBody))
	if err := httpcompat.SignHTTPRequest(reqTamper, origBody, th.kpAll, clockFn()); err != nil {
		t.Fatalf("SignHTTPRequest tamper: %v", err)
	}
	resp, raw = func() (*http.Response, []byte) {
		r, err := th.tcpClient.Do(reqTamper)
		if err != nil {
			t.Fatalf("Do tamper: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered body status = %d, want 401: %s", resp.StatusCode, raw)
	}

	// 6. Room ACL enforcement: kpScoped ("proj-*") permitted on proj-alpha, denied (403) on dev.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/proj-alpha/messages", []byte(`{"from":"bot","text":"allowed"}`), th.kpScoped, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("scoped key on allowed room status = %d, want 201: %s", resp.StatusCode, raw)
	}
	for _, disallowed := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"bot","text":"denied"}`)},
		{http.MethodGet, "/v1/rooms/dev/messages", nil},
		{http.MethodGet, "/v1/rooms/dev/tail", nil},
		{http.MethodGet, "/v1/rooms/dev/wait?from=bot&timeout_ms=50", nil},
		{http.MethodGet, "/v1/rooms/dev/stream?from=bot", nil},
		{http.MethodGet, "/v1/rooms/dev/who", nil},
	} {
		resp, raw = th.doReq(th.tcpClient, th.tcpBase, disallowed.method, disallowed.path, disallowed.body, th.kpScoped, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("scoped key %s %s status = %d, want 403: %s", disallowed.method, disallowed.path, resp.StatusCode, raw)
		}
		if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "permission_denied" {
			t.Fatalf("expected permission_denied, got %+v", errResp)
		}
	}

	// 7. Live Verifier.Reload() immediately revokes key without dropping active rooms.
	if err := th.reg.Revoke(th.kpScoped.KeyID); err != nil {
		t.Fatalf("reg.Revoke: %v", err)
	}
	if _, err := auth.SaveRegistry(th.configDir, th.reg); err != nil {
		t.Fatalf("SaveRegistry(revoked): %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("verifier.Reload: %v", err)
	}
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/proj-alpha/messages", []byte(`{"from":"bot","text":"after revoke"}`), th.kpScoped, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked key status = %d, want 401: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "key_revoked" {
		t.Fatalf("expected key_revoked, got %+v", errResp)
	}
	// Active room proj-alpha survived reload intact.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/proj-alpha/messages?since=0", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read after reload failed: %d %s", resp.StatusCode, raw)
	}
	if rr := decodeJSON[hub.ReadResponse](t, raw); len(rr.Messages) != 1 || rr.Messages[0].Text != "allowed" {
		t.Fatalf("room history lost across reload: %+v", rr)
	}
}

func TestUDSPeerPolicy_RejectsUnauthorizedUID(t *testing.T) {
	t.Parallel()

	wrongUID := uint32(os.Geteuid()) + 12345
	th := newTestHarness(t, harnessOpts{
		enableUDS:      true,
		insecureNoAuth: true,
		peerPolicy: uds.PeerPolicy{
			AllowedUIDs: []uint32{wrongUID},
		},
	})

	// Even /v1/health and chat routes on UDS must be rejected with 403 when PeerPolicy fails.
	for _, path := range []string{"/v1/health", "/v1/rooms"} {
		resp, raw := th.doReq(th.udsClient, "http://alchat.unix", http.MethodGet, path, nil, nil, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unauthorized UDS peer %s status = %d, want 403: %s", path, resp.StatusCode, raw)
		}
		if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "peer_forbidden" {
			t.Fatalf("expected peer_forbidden, got %+v", errResp)
		}
	}
}

// FR-08: Explicit InsecureNoAuth logs startup WARN and scopes unauthenticated
// loopback deduplication to (loopback, from, op_id) so distinct handles do not collide.
func TestInsecureNoAuth_WarnAndLoopbackDedupScoping(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		insecureNoAuth: true,
	})

	if !strings.Contains(th.logs.String(), "WARN") || !strings.Contains(th.logs.String(), "insecure-no-auth") {
		t.Fatalf("expected startup WARN log for insecure-no-auth, got: %s", th.logs.String())
	}

	// Verify /v1/health reflects auth_required=false and auth_mode=insecure-no-auth.
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/health", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", resp.StatusCode)
	}
	health := decodeJSON[httpcompat.HealthResponse](t, raw)
	if health.AuthRequired || health.AuthMode != "insecure-no-auth" {
		t.Fatalf("unexpected health in insecure mode: %+v", health)
	}

	// agent-a posts op_id="shared-op" -> 201 Created, seq=1.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"agent-a","text":"from a","op_id":"shared-op"}`), nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("agent-a post status = %d, want 201: %s", resp.StatusCode, raw)
	}
	pa := decodeJSON[hub.PostResponse](t, raw)
	if pa.Message.Seq != 1 || pa.Deduplicated || pa.Message.Origin.Type != hub.OriginLoopback || pa.Message.Origin.KeyID != "" {
		t.Fatalf("unexpected agent-a post: %+v", pa)
	}

	// agent-b posts SAME op_id="shared-op" -> MUST NOT collide (201 Created, seq=2).
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"agent-b","text":"from b","op_id":"shared-op"}`), nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("agent-b post status = %d, want 201: %s", resp.StatusCode, raw)
	}
	pb := decodeJSON[hub.PostResponse](t, raw)
	if pb.Message.Seq != 2 || pb.Deduplicated {
		t.Fatalf("expected distinct seq=2 for agent-b, got %+v", pb)
	}

	// agent-a retries op_id="shared-op" -> MUST deduplicate (200 OK, seq=1).
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"agent-a","text":"retry a","op_id":"shared-op"}`), nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent-a replay status = %d, want 200: %s", resp.StatusCode, raw)
	}
	paRetry := decodeJSON[hub.PostResponse](t, raw)
	if !paRetry.Deduplicated || paRetry.Message.Seq != 1 || paRetry.Message.Text != "from a" {
		t.Fatalf("expected deduplicated seq=1 for agent-a retry, got %+v", paRetry)
	}
}

// Known-bad controls (400 / 413 / 429): Unknown JSON field, origin spoof attempt,
// invalid room slug (../escape, ..%2Fescape, UPPER), oversized text (> max_msg_bytes),
// oversized raw HTTP body (> MaxBodyBytes), and max_rooms exhaustion without evicting neighbors.
func TestKnownBad_MalformedOversizedAndResourceExhausted(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		hubCfg: hub.Config{
			MaxRooms:    2,
			MaxMsgBytes: 64,
		},
		maxBodyBytes: 512,
	})

	// Disable automatic redirect following so we prove no 301 happens on "../escape".
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unknown JSON field -> 400.
	resp, raw := th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"a","text":"hi","bogus":123}`), th.kpAll, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown JSON field status = %d, want 400: %s", resp.StatusCode, raw)
	}

	// 2. Origin spoof field -> 400 (unknown field rejected strictly).
	resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"a","text":"hi","origin":{"type":"ndx_ip","device_id":"ndi:fake"}}`), th.kpAll, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("origin spoof field status = %d, want 400: %s", resp.StatusCode, raw)
	}

	// 3. Trailing JSON token -> 400.
	resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"a","text":"hi"}{"extra":true}`), th.kpAll, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing JSON token status = %d, want 400: %s", resp.StatusCode, raw)
	}

	// 4. Invalid room slugs -> 400 (NEVER 301 redirect and NEVER 403 for wildcard key).
	for _, badPath := range []string{
		"/v1/rooms/../escape/messages",
		"/v1/rooms/..%2Fescape/messages",
		"/v1/rooms/UPPER/messages",
		"/v1/rooms/bad..slug/messages",
	} {
		resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, badPath, []byte(`{"from":"a","text":"hi"}`), th.kpAll, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid room slug %s status = %d, want 400: %s", badPath, resp.StatusCode, raw)
		}
	}

	// 5. Invalid query params -> 400.
	for _, badQuery := range []string{
		"/v1/rooms/dev/messages?since=notanumber",
		"/v1/rooms/dev/messages?limit=-5",
		"/v1/rooms/dev/tail?limit=abc",
		"/v1/rooms/dev/wait?from=a&timeout_ms=100&timeout=1s",
		"/v1/rooms/dev/wait?from=a&timeout_ms=-1",
		"/v1/rooms/dev/wait?from=a&include_broadcast=maybe",
		"/v1/rooms/dev/stream?from=a&since=-1",
	} {
		resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodGet, badQuery, nil, th.kpAll, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid query %s status = %d, want 400: %s", badQuery, resp.StatusCode, raw)
		}
	}

	// 6. Message text exceeding hub max_msg_bytes (64 bytes) while body <= MaxBodyBytes -> 413.
	overMsg := fmt.Sprintf(`{"from":"a","text":"%s"}`, strings.Repeat("x", 100))
	resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(overMsg), th.kpAll, nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("text > max_msg_bytes status = %d, want 413: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "payload_too_large" {
		t.Fatalf("expected payload_too_large, got %+v", errResp)
	}

	// 7. Raw HTTP body exceeding MaxBodyBytes (512 bytes) -> 413 before parsing/auth.
	overBody := fmt.Sprintf(`{"from":"a","text":"%s"}`, strings.Repeat("y", 700))
	resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(overBody), th.kpAll, nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("raw body > MaxBodyBytes status = %d, want 413: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "payload_too_large" {
		t.Fatalf("expected payload_too_large, got %+v", errResp)
	}

	// 8. Exhaust max_rooms (2) -> 3rd room returns 429 without evicting rooms 1 or 2.
	for _, rm := range []string{"room-1", "room-2"} {
		resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/"+rm+"/messages", []byte(`{"from":"a","text":"ok"}`), th.kpAll, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("post to %s status = %d, want 201: %s", rm, resp.StatusCode, raw)
		}
	}
	resp, raw = th.doReq(noRedirectClient, th.tcpBase, http.MethodPost, "/v1/rooms/room-3/messages", []byte(`{"from":"a","text":"overflow"}`), th.kpAll, nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("max_rooms overflow status = %d, want 429: %s", resp.StatusCode, raw)
	}
	if errResp := decodeJSON[httpcompat.ErrorResponse](t, raw); errResp.Error.Code != "resource_exhausted" {
		t.Fatalf("expected resource_exhausted, got %+v", errResp)
	}
	// Verify room-1 and room-2 are still intact.
	rooms := th.hub.ListRooms()
	if len(rooms.Rooms) != 2 || rooms.Rooms[0].Room != "room-1" || rooms.Rooms[1].Room != "room-2" {
		t.Fatalf("active rooms unexpectedly altered on max_rooms overflow: %+v", rooms.Rooms)
	}
}

func TestMaxConnectionsEnforcement(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		insecureNoAuth: true,
		maxConnections: 2,
	})

	addr := th.tcpLn.Addr().String()
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// Wait until both connections are accepted and tracked.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && th.server.ActiveConnections() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := th.server.ActiveConnections(); got != 2 {
		t.Fatalf("ActiveConnections = %d, want 2", got)
	}

	// 3rd connection MUST be rejected immediately and increment RejectedConnections().
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 1)
		_, readErr := c3.Read(buf)
		_ = c3.Close()
		if readErr == nil {
			t.Fatalf("expected 3rd connection to be closed immediately by max_connections")
		}
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && th.server.RejectedConnections() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := th.server.RejectedConnections(); got < 1 {
		t.Fatalf("RejectedConnections = %d, want >= 1", got)
	}

	// Closing one connection frees a slot so a new HTTP request succeeds.
	_ = c1.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && th.server.ActiveConnections() >= 2 {
		time.Sleep(10 * time.Millisecond)
	}
	resp, _ := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/health", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health after freeing connection slot = %d, want 200", resp.StatusCode)
	}
}

// Known-bad control (SEC-05): Zero message body or peer note leakage in slog output.
func TestKnownBad_ZeroBodyAndNoteLogAudit(t *testing.T) {
	t.Parallel()

	const sentinelBody = "SENTINEL_SECRET_BODY_P04S02"
	const sentinelNote = "SENTINEL_SECRET_NOTE_P04S02"

	th := newTestHarness(t, harnessOpts{})

	// Post with sentinel text and note.
	payload := fmt.Sprintf(`{"from":"alice","text":"%s","note":"%s"}`, sentinelBody, sentinelNote)
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(payload), th.kpAll, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("post sentinel status = %d: %s", resp.StatusCode, raw)
	}

	// Wait with sentinel note in query string (must not log raw query string).
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/wait?from=bob&since=1&timeout_ms=20&note="+sentinelNote, nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wait sentinel status = %d: %s", resp.StatusCode, raw)
	}

	// Trigger a 400 error with sentinel text inside an invalid JSON body.
	badPayload := fmt.Sprintf(`{"from":"alice","text":"%s","unknown_bad_field":true}`, sentinelBody)
	resp, _ = th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(badPayload), th.kpAll, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field, got %d", resp.StatusCode)
	}

	logOutput := th.logs.String()
	if logOutput == "" {
		t.Fatalf("expected structured slog entries, got empty log output")
	}
	if strings.Contains(logOutput, sentinelBody) {
		t.Fatalf("SEC-05 VIOLATION: message body sentinel leaked into slog output:\n%s", logOutput)
	}
	if strings.Contains(logOutput, sentinelNote) {
		t.Fatalf("SEC-05 VIOLATION: peer note sentinel leaked into slog output:\n%s", logOutput)
	}
}
