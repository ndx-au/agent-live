package httpcompat_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

type sseFrame struct {
	ID      string
	Event   string
	Data    string
	Comment string
}

type sseReader struct {
	scanner *bufio.Scanner
}

func newSSEReader(r io.Reader) *sseReader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	return &sseReader{scanner: sc}
}

func (s *sseReader) Next() (sseFrame, error) {
	var f sseFrame
	var dataLines []string
	hasFields := false

	for s.scanner.Scan() {
		line := s.scanner.Text()
		if line == "" {
			if hasFields {
				f.Data = strings.Join(dataLines, "\n")
				return f, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			f.Comment = strings.TrimSpace(line[1:])
			hasFields = true
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch key {
		case "id":
			f.ID = val
			hasFields = true
		case "event":
			f.Event = val
			hasFields = true
		case "data":
			dataLines = append(dataLines, val)
			hasFields = true
		}
	}
	if err := s.scanner.Err(); err != nil {
		return sseFrame{}, err
	}
	if hasFields {
		f.Data = strings.Join(dataLines, "\n")
		return f, nil
	}
	return sseFrame{}, io.EOF
}

func (th *testHarness) openSSE(ctx context.Context, client *http.Client, baseURL, path string, kp *auth.KeyPair, lastEventID string) (*http.Response, *sseReader) {
	th.t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		th.t.Fatalf("NewRequest SSE: %v", err)
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	if kp != nil {
		if err := httpcompat.SignHTTPRequest(req, nil, kp, th.clockNow()); err != nil {
			th.t.Fatalf("SignHTTPRequest SSE: %v", err)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		th.t.Fatalf("openSSE Do: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		th.t.Fatalf("openSSE status = %d, want 200: %s", resp.StatusCode, raw)
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/event-stream") {
		_ = resp.Body.Close()
		th.t.Fatalf("openSSE Content-Type = %q, want text/event-stream", ct)
	}
	return resp, newSSEReader(resp.Body)
}

func nextMessageFrame(t *testing.T, r *sseReader, timeout time.Duration) sseFrame {
	t.Helper()
	type res struct {
		f   sseFrame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		for {
			f, err := r.Next()
			if err != nil {
				ch <- res{err: err}
				return
			}
			if f.Comment != "" && f.Event == "" && f.Data == "" {
				continue
			}
			ch <- res{f: f}
			return
		}
	}()
	select {
	case out := <-ch:
		if out.err != nil {
			t.Fatalf("SSE read error: %v", out.err)
		}
		return out.f
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for SSE frame")
		return sseFrame{}
	}
}

func TestSSE_RealtimeLastEventIDAndKeepalive(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		enableUDS: true,
		keepalive: 30 * time.Millisecond,
	})

	// Seed 2 messages (including multi-line text to prove SSE single-line JSON safety).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","text":"line1\n\nevent: fake\ndata: spoof"}`), th.kpAll, nil)
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","text":"msg-2"}`), th.kpAll, nil)

	// Open SSE stream over TCP from since=0.
	ctx1, cancel1 := context.WithCancel(context.Background())
	resp1, r1 := th.openSSE(ctx1, th.tcpClient, th.tcpBase, "/v1/rooms/dev/stream?from=watcher&since=0", th.kpAll, "")

	f1 := nextMessageFrame(t, r1, 2*time.Second)
	if f1.ID != "1" || f1.Event != httpcompat.SSEEventMessage {
		t.Fatalf("unexpected frame 1: %+v", f1)
	}
	m1 := decodeJSON[hub.Message](t, []byte(f1.Data))
	if m1.Seq != 1 || m1.Text != "line1\n\nevent: fake\ndata: spoof" {
		t.Fatalf("multiline text corrupted: %+v", m1)
	}

	f2 := nextMessageFrame(t, r1, 2*time.Second)
	if f2.ID != "2" || f2.Event != httpcompat.SSEEventMessage {
		t.Fatalf("unexpected frame 2: %+v", f2)
	}

	// Verify keepalive comment arrives while idle.
	gotKeepalive := make(chan bool, 1)
	go func() {
		for {
			f, err := r1.Next()
			if err != nil {
				gotKeepalive <- false
				return
			}
			if f.Comment == "keepalive" {
				gotKeepalive <- true
				return
			}
		}
	}()
	select {
	case ok := <-gotKeepalive:
		if !ok {
			t.Fatalf("SSE stream ended before keepalive comment")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for SSE keepalive comment")
	}

	// Close first stream.
	cancel1()
	_ = resp1.Body.Close()

	// Post seq=3 and seq=4 while disconnected.
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"bob","text":"msg-3"}`), th.kpAll, nil)
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"bob","text":"msg-4"}`), th.kpAll, nil)

	// Reconnect over UDS with Last-Event-ID: 2 AND conflicting query since=0&from_latest=true.
	// Last-Event-ID MUST take precedence so we get strictly seq=3 and seq=4 with zero gaps or duplicates!
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	resp2, r2 := th.openSSE(ctx2, th.udsClient, "http://alchat.unix", "/v1/rooms/dev/stream?from=watcher&since=0&from_latest=true", th.kpAll, "2")
	defer resp2.Body.Close()

	f3 := nextMessageFrame(t, r2, 2*time.Second)
	f4 := nextMessageFrame(t, r2, 2*time.Second)
	if f3.ID != "3" || f4.ID != "4" {
		t.Fatalf("Last-Event-ID resume mismatch: got IDs %q, %q (want 3, 4)", f3.ID, f4.ID)
	}

	// Live message posted while connected streams immediately.
	th.doReq(th.udsClient, "http://alchat.unix", http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","text":"live-5"}`), th.kpAll, nil)
	f5 := nextMessageFrame(t, r2, 2*time.Second)
	m5 := decodeJSON[hub.Message](t, []byte(f5.Data))
	if f5.ID != "5" || m5.Text != "live-5" {
		t.Fatalf("unexpected live frame 5: %+v (%+v)", f5, m5)
	}
}

func TestSSE_EvictedResetAndInvalidLastEventID(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		hubCfg: hub.Config{
			MaxMsgsPerRoom: 2,
		},
		keepalive: 5 * time.Second,
	})

	// Invalid Last-Event-ID returns 400 JSON before switching to SSE.
	resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/stream?from=w", nil, th.kpAll, map[string]string{
		"Last-Event-ID": "not-a-seq",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid Last-Event-ID status = %d, want 400: %s", resp.StatusCode, raw)
	}

	// Missing from handle returns 400 JSON before switching to SSE.
	resp, raw = th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/dev/stream", nil, th.kpAll, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing from status = %d, want 400: %s", resp.StatusCode, raw)
	}

	// Post 4 messages into a ring of size 2 -> oldest_seq=3, latest_seq=4.
	for i := 1; i <= 4; i++ {
		body := fmt.Sprintf(`{"from":"alice","text":"m-%d"}`, i)
		th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(body), th.kpAll, nil)
	}

	// Reconnect with Last-Event-ID: 1 -> MUST emit event: evicted followed by seq=3, seq=4.
	ctx1, cancel1 := context.WithCancel(context.Background())
	resp1, r1 := th.openSSE(ctx1, th.tcpClient, th.tcpBase, "/v1/rooms/dev/stream?from=w", th.kpAll, "1")
	fEv := nextMessageFrame(t, r1, 2*time.Second)
	if fEv.Event != httpcompat.SSEEventEvicted {
		t.Fatalf("expected event: evicted first, got %+v", fEv)
	}
	f3 := nextMessageFrame(t, r1, 2*time.Second)
	f4 := nextMessageFrame(t, r1, 2*time.Second)
	if f3.Event != httpcompat.SSEEventMessage || f3.ID != "3" || f4.ID != "4" {
		t.Fatalf("expected surviving messages 3 and 4, got %+v, %+v", f3, f4)
	}
	cancel1()
	_ = resp1.Body.Close()

	// Connect with since > latest_seq -> MUST emit event: reset and close cleanly.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	resp2, r2 := th.openSSE(ctx2, th.tcpClient, th.tcpBase, "/v1/rooms/dev/stream?from=w&since=99", th.kpAll, "")
	defer resp2.Body.Close()

	fReset := nextMessageFrame(t, r2, 2*time.Second)
	if fReset.Event != httpcompat.SSEEventReset {
		t.Fatalf("expected event: reset, got %+v", fReset)
	}
	if !strings.Contains(fReset.Data, `"cursor_reset":true`) {
		t.Fatalf("expected cursor_reset:true in reset event data, got %q", fReset.Data)
	}
	if _, err := r2.Next(); err != io.EOF {
		t.Fatalf("expected EOF after reset event, got %v", err)
	}

	// Verify live Hub.Clear mid-stream emits event: reset promptly and closes cleanly.
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	resp3, r3 := th.openSSE(ctx3, th.tcpClient, th.tcpBase, "/v1/rooms/dev/stream?from=w-clear&from_latest=true", th.kpAll, "")
	defer resp3.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		who, _ := th.hub.Who("dev")
		found := false
		for _, p := range who.Peers {
			if p.From == "w-clear" && p.State == hub.PresenceListening {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := th.hub.Clear(hub.ClearRequest{Room: "dev"}); err != nil {
		t.Fatalf("hub.Clear: %v", err)
	}
	fClearReset := nextMessageFrame(t, r3, 2*time.Second)
	if fClearReset.Event != httpcompat.SSEEventReset {
		t.Fatalf("expected event: reset after Hub.Clear, got %+v", fClearReset)
	}
	if _, err := r3.Next(); err != io.EOF {
		t.Fatalf("expected EOF after mid-stream reset, got %v", err)
	}
}

func TestSSE_FiltersExcludeFromAndOnlyTo(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{keepalive: 5 * time.Second})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, r := th.openSSE(ctx, th.tcpClient, th.tcpBase, "/v1/rooms/dev/stream?from=bob&since=0&exclude_from=bob&only_to=bob&include_broadcast=true", th.kpAll, "")
	defer resp.Body.Close()

	// Self-post (filtered out by exclude_from).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"bob","to":"bob","text":"self echo"}`), th.kpAll, nil)
	// Targeted to carol (filtered out by only_to=bob).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","to":"carol","text":"for carol"}`), th.kpAll, nil)
	// Untargeted broadcast (included because include_broadcast=true).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","text":"broadcast hello"}`), th.kpAll, nil)
	// Directly targeted to bob (included).
	th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/dev/messages", []byte(`{"from":"alice","to":"bob","text":"direct hello"}`), th.kpAll, nil)

	f1 := nextMessageFrame(t, r, 2*time.Second)
	f2 := nextMessageFrame(t, r, 2*time.Second)
	m1 := decodeJSON[hub.Message](t, []byte(f1.Data))
	m2 := decodeJSON[hub.Message](t, []byte(f2.Data))
	if m1.Text != "broadcast hello" || m2.Text != "direct hello" {
		t.Fatalf("unexpected filtered SSE sequence: m1=%+v m2=%+v", m1, m2)
	}
}

// Known-bad control: Abrupt SSE & /wait client disconnects MUST drop listening
// presence promptly with NO working lease (FR-13 #4, FR-20).
func TestKnownBad_AbruptDisconnectDropsListeningPresence(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		enableUDS: true,
		keepalive: 5 * time.Second,
	})

	checkDisconnect := func(label string, client *http.Client, baseURL, handle string) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		resp, _ := th.openSSE(ctx, client, baseURL, "/v1/rooms/dev/stream?from="+handle+"&since=0", th.kpAll, "")

		// Wait until listening presence is registered.
		deadline := time.Now().Add(2 * time.Second)
		found := false
		for time.Now().Before(deadline) {
			who, _ := th.hub.Who("dev")
			for _, p := range who.Peers {
				if p.From == handle && p.State == hub.PresenceListening {
					found = true
				}
			}
			if found {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !found {
			cancel()
			_ = resp.Body.Close()
			t.Fatalf("%s: peer %q never appeared as listening", label, handle)
		}

		// Abruptly abort the client connection.
		cancel()
		_ = resp.Body.Close()

		// Presence MUST disappear promptly with NO working lease!
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			who, _ := th.hub.Who("dev")
			present := false
			for _, p := range who.Peers {
				if p.From == handle {
					present = true
				}
			}
			if !present {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		who, _ := th.hub.Who("dev")
		t.Fatalf("%s: peer %q remained in presence after abrupt disconnect (expected immediate removal, no working lease): %+v", label, handle, who.Peers)
	}

	checkDisconnect("TCP-SSE", th.tcpClient, th.tcpBase, "sse-tcp-peer")
	checkDisconnect("UDS-SSE", th.udsClient, "http://alchat.unix", "sse-uds-peer")

	// Also verify abrupt disconnect mid-/wait drops listening presence promptly.
	waitCtx, waitCancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(waitCtx, http.MethodGet, th.tcpBase+"/v1/rooms/dev/wait?from=wait-abort-peer&since=0&timeout_ms=30000", nil)
	if err := httpcompat.SignHTTPRequest(req, nil, th.kpAll, th.clockNow()); err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}
	waitErrCh := make(chan error, 1)
	go func() {
		r, err := th.tcpClient.Do(req)
		if r != nil {
			_ = r.Body.Close()
		}
		waitErrCh <- err
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		who, _ := th.hub.Who("dev")
		listening := false
		for _, p := range who.Peers {
			if p.From == "wait-abort-peer" && p.State == hub.PresenceListening {
				listening = true
			}
		}
		if listening {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	waitCancel()
	<-waitErrCh

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		who, _ := th.hub.Who("dev")
		present := false
		for _, p := range who.Peers {
			if p.From == "wait-abort-peer" {
				present = true
			}
		}
		if !present {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	who, _ := th.hub.Who("dev")
	t.Fatalf("wait-abort-peer still present after abrupt disconnect: %+v", who.Peers)
}

// Known-bad control (OPS-01): Shutdown(ctx) transitions /v1/health to 503,
// wakes active /wait callers with status="shutting_down" and active /stream
// SSE clients with event: shutting_down, drains cleanly, and unlinks UDS socket.
func TestKnownBad_GracefulShutdownDrainAndHealth503(t *testing.T) {
	t.Parallel()

	h, err := hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	kp, err := auth.GenerateKeyPair("drain-key", time.Now())
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	reg := auth.NewRegistry()
	if _, err := reg.Add(kp.KeyID, "test", kp.PublicKey, []string{"*"}, time.Now()); err != nil {
		t.Fatalf("reg.Add: %v", err)
	}
	verifier, err := auth.NewVerifier(reg, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	srv, err := httpcompat.New(httpcompat.Config{
		Hub:               h,
		Verifier:          verifier,
		KeepaliveInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("httpcompat.New: %v", err)
	}

	tcpLn, err := httpcompat.ListenLoopbackTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenLoopbackTCP: %v", err)
	}
	sockPath := shortSocketPath(t, "drain.sock")
	udsLn, err := httpcompat.ListenUnix(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("ListenUnix: %v", err)
	}

	var serveWG sync.WaitGroup
	serveWG.Add(2)
	go func() {
		defer serveWG.Done()
		_ = srv.Serve(tcpLn)
	}()
	go func() {
		defer serveWG.Done()
		_ = srv.Serve(udsLn)
	}()

	tcpBase := "http://" + tcpLn.Addr().String()
	tcpClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	udsClient := httpcompat.NewUnixHTTPClient(sockPath)
	defer tcpClient.CloseIdleConnections()
	defer udsClient.CloseIdleConnections()

	// 1. Start a blocked /wait caller over TCP.
	waitDone := make(chan hub.WaitResponse, 1)
	waitErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, tcpBase+"/v1/rooms/dev/wait?from=waiter-1&since=0&timeout_ms=30000", nil)
		if err := httpcompat.SignHTTPRequest(req, nil, kp, time.Now()); err != nil {
			waitErr <- err
			return
		}
		resp, err := tcpClient.Do(req)
		if err != nil {
			waitErr <- err
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			waitErr <- fmt.Errorf("wait status=%d body=%s", resp.StatusCode, raw)
			return
		}
		var wr hub.WaitResponse
		if err := json.Unmarshal(raw, &wr); err != nil {
			waitErr <- err
			return
		}
		waitDone <- wr
	}()

	// 2. Start a blocked /stream SSE client over UDS.
	sseReq, _ := http.NewRequest(http.MethodGet, "http://alchat.unix/v1/rooms/dev/stream?from=streamer-1&since=0", nil)
	if err := httpcompat.SignHTTPRequest(sseReq, nil, kp, time.Now()); err != nil {
		t.Fatalf("SignHTTPRequest SSE: %v", err)
	}
	sseResp, err := udsClient.Do(sseReq)
	if err != nil {
		t.Fatalf("UDS SSE Do: %v", err)
	}
	defer sseResp.Body.Close()
	sseR := newSSEReader(sseResp.Body)

	// Wait until both waiter-1 and streamer-1 are registered as active waiters.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.Health().ActiveWaiters < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.Health().ActiveWaiters; got < 2 {
		t.Fatalf("expected 2 active waiters before shutdown, got %d", got)
	}

	// 3. Trigger graceful Shutdown(ctx) and verify both wake promptly.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutCancel()

	shutErrCh := make(chan error, 1)
	go func() {
		shutErrCh <- srv.Shutdown(shutCtx)
	}()

	// Verify /wait received status: "shutting_down".
	select {
	case err := <-waitErr:
		t.Fatalf("/wait failed on shutdown: %v", err)
	case wr := <-waitDone:
		if wr.Status != hub.StatusShuttingDown {
			t.Fatalf("/wait status on shutdown = %q, want shutting_down", wr.Status)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("/wait hung during Shutdown")
	}

	// Verify /stream received event: shutting_down and closed cleanly.
	fShut := nextMessageFrame(t, sseR, 2*time.Second)
	if fShut.Event != httpcompat.SSEEventShuttingDown {
		t.Fatalf("SSE event on shutdown = %q, want shutting_down (%+v)", fShut.Event, fShut)
	}
	if !strings.Contains(fShut.Data, `"status":"shutting_down"`) {
		t.Fatalf("unexpected SSE shutting_down data: %q", fShut.Data)
	}
	if _, err := sseR.Next(); err != io.EOF {
		t.Fatalf("expected EOF after SSE shutting_down, got %v", err)
	}

	// Shutdown itself completes cleanly without hitting deadline.
	select {
	case err := <-shutErrCh:
		if err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Shutdown timed out")
	}
	serveWG.Wait()

	// Verify /v1/health reports 503 shutting_down via direct handler check after Shutdown.
	rec := &responseRecorder{header: make(http.Header)}
	hReq, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/v1/health", nil)
	hReq.RemoteAddr = "127.0.0.1:44444"
	srv.Handler().ServeHTTP(rec, hReq)
	if rec.code != http.StatusServiceUnavailable {
		t.Fatalf("/v1/health after Shutdown status = %d, want 503: %s", rec.code, rec.body.String())
	}
	healthAfter := decodeJSON[httpcompat.HealthResponse](t, rec.body.Bytes())
	if healthAfter.OK || healthAfter.Status != "shutting_down" {
		t.Fatalf("unexpected post-shutdown health payload: %+v", healthAfter)
	}

	// Verify UDS socket file was unlinked cleanly on shutdown (SEC-02).
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected UDS socket %q to be unlinked on shutdown, lstat err=%v", sockPath, err)
	}
}

type responseRecorder struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (r *responseRecorder) Header() http.Header         { return r.header }
func (r *responseRecorder) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *responseRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }

// Concurrency / -race verification across simultaneous TCP + UDS posters,
// readers, waiters, and SSE streamers.
func TestConcurrentTCPAndUDS_RaceStress(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t, harnessOpts{
		enableUDS: true,
		keepalive: 25 * time.Millisecond,
	})

	const totalMsgs = 20

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sseResp, sseR := th.openSSE(ctx, th.tcpClient, th.tcpBase, "/v1/rooms/stress/stream?from=sse-race&since=0", th.kpAll, "")
	defer sseResp.Body.Close()

	var wg sync.WaitGroup
	// Concurrent posters alternating TCP and UDS.
	for i := 0; i < totalMsgs; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"from":"poster-%d","text":"msg-%d"}`, i%4, i)
			if i%2 == 0 {
				resp, raw := th.doReq(th.tcpClient, th.tcpBase, http.MethodPost, "/v1/rooms/stress/messages", []byte(body), th.kpAll, nil)
				if resp.StatusCode != http.StatusCreated {
					t.Errorf("tcp post %d failed: %d %s", i, resp.StatusCode, raw)
				}
			} else {
				resp, raw := th.doReq(th.udsClient, "http://alchat.unix", http.MethodPost, "/v1/rooms/stress/messages", []byte(body), th.kpAll, nil)
				if resp.StatusCode != http.StatusCreated {
					t.Errorf("uds post %d failed: %d %s", i, resp.StatusCode, raw)
				}
			}
		}()
	}

	// Concurrent readers & health checks.
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				resp, _ := th.doReq(th.tcpClient, th.tcpBase, http.MethodGet, "/v1/rooms/stress/messages?since=0", nil, th.kpAll, nil)
				if resp.StatusCode != http.StatusOK {
					t.Errorf("concurrent read failed: %d", resp.StatusCode)
				}
				resp, _ = th.doReq(th.udsClient, "http://alchat.unix", http.MethodGet, "/v1/health", nil, nil, nil)
				if resp.StatusCode != http.StatusOK {
					t.Errorf("concurrent health failed: %d", resp.StatusCode)
				}
			}
		}()
	}

	received := 0
	for received < totalMsgs {
		f := nextMessageFrame(t, sseR, 5*time.Second)
		if f.Event == httpcompat.SSEEventMessage {
			received++
		}
	}
	wg.Wait()

	if received != totalMsgs {
		t.Fatalf("SSE received %d messages, want %d", received, totalMsgs)
	}
}
