package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ---------------------------------------------------------------------------
// P04-S03 real-binary helpers
// ---------------------------------------------------------------------------

const p04UnixBase = "http://alchat.unix"

// freeLoopbackAddr reserves and releases an ephemeral 127.0.0.1 port.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type p04Daemon struct {
	cmd    *exec.Cmd
	stderr *lockedBuffer
	done   chan error
}

func startP04Daemon(t *testing.T, bin string, env []string, args ...string) *p04Daemon {
	t.Helper()
	stderrBuf := &lockedBuffer{}
	cmd := exec.Command(bin, append([]string{"serve"}, args...)...)
	if env != nil {
		cmd.Env = env
	}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start alchat serve: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGKILL)
		}
	})
	return &p04Daemon{cmd: cmd, stderr: stderrBuf, done: done}
}

// waitHTTPHealthy polls GET /v1/health until 200 OK.
func waitHTTPHealthy(t *testing.T, client *http.Client, base string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get(base + "/v1/health")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("HTTP endpoint %s did not become healthy within %s", base, timeout)
}

func newTCPHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableCompression: true}}
}

// httpCall sends an optionally Ed25519-signed HTTP request and returns status
// code and raw body.
func httpCall(t *testing.T, client *http.Client, base, method, path string, body []byte, kp *auth.KeyPair) (int, []byte) {
	t.Helper()
	return httpCallNonce(t, client, base, method, path, body, kp, "")
}

func httpCallNonce(t *testing.T, client *http.Client, base, method, path string, body []byte, kp *auth.KeyPair, nonce string) (int, []byte) {
	t.Helper()
	code, raw, err := httpCallE(client, base, method, path, body, kp, nonce)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, base, path, err)
	}
	return code, raw
}

// httpCallE is the non-fatal variant safe to use from non-test goroutines.
func httpCallE(client *http.Client, base, method, path string, body []byte, kp *auth.KeyPair, nonce string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if kp != nil {
		if nonce == "" {
			err = httpcompat.SignHTTPRequest(req, body, kp, time.Now())
		} else {
			err = httpcompat.SignHTTPRequestWithNonce(req, body, kp, time.Now(), nonce)
		}
		if err != nil {
			return 0, nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

func mustJSON[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %T: %v (body=%s)", v, err, raw)
	}
	return v
}

type p04SSEFrame struct {
	ID, Event, Data, Comment string
}

type p04SSE struct {
	resp   *http.Response
	cancel context.CancelFunc
	frames chan p04SSEFrame
	errs   chan error
}

func openP04SSE(t *testing.T, client *http.Client, base, path string, kp *auth.KeyPair, lastEventID string) *p04SSE {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		cancel()
		t.Fatalf("NewRequest SSE: %v", err)
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	if kp != nil {
		if err := httpcompat.SignHTTPRequest(req, nil, kp, time.Now()); err != nil {
			cancel()
			t.Fatalf("sign SSE: %v", err)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open SSE %s: %v", path, err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("open SSE %s: status=%d ct=%q body=%s", path, resp.StatusCode, resp.Header.Get("Content-Type"), raw)
	}
	s := &p04SSE{resp: resp, cancel: cancel, frames: make(chan p04SSEFrame, 64), errs: make(chan error, 1)}
	go func() {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 4096), 1<<20)
		var f p04SSEFrame
		var data []string
		has := false
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if has {
					f.Data = strings.Join(data, "\n")
					s.frames <- f
				}
				f, data, has = p04SSEFrame{}, nil, false
				continue
			}
			if strings.HasPrefix(line, ":") {
				f.Comment = strings.TrimSpace(line[1:])
				has = true
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimPrefix(v, " ")
			switch k {
			case "id":
				f.ID, has = v, true
			case "event":
				f.Event, has = v, true
			case "data":
				data, has = append(data, v), true
			}
		}
		err := sc.Err()
		if err == nil {
			err = io.EOF
		}
		s.errs <- err
	}()
	return s
}

// next returns the next non-comment SSE frame.
func (s *p04SSE) next(t *testing.T, timeout time.Duration) p04SSEFrame {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case f := <-s.frames:
			if f.Event == "" && f.Data == "" && f.Comment != "" {
				continue
			}
			return f
		case err := <-s.errs:
			t.Fatalf("SSE stream ended: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for SSE frame")
		}
	}
}

func (s *p04SSE) close() {
	s.cancel()
	_ = s.resp.Body.Close()
}

// scrapeMetrics fetches /v1/metrics and parses the Prometheus 0.0.4 text into
// a map keyed by "name" or "name{labels}".
func scrapeMetrics(t *testing.T, client *http.Client, base string) (map[string]float64, string) {
	t.Helper()
	resp, err := client.Get(base + "/v1/metrics")
	if err != nil {
		t.Fatalf("GET /v1/metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/metrics status = %d body=%s", resp.StatusCode, raw)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "version=0.0.4") || !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("/v1/metrics Content-Type = %q, want Prometheus 0.0.4 text", ct)
	}
	out := make(map[string]float64)
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.LastIndexByte(line, ' ')
		if idx <= 0 {
			t.Fatalf("malformed exposition line %q", line)
		}
		v, err := strconv.ParseFloat(line[idx+1:], 64)
		if err != nil {
			t.Fatalf("malformed exposition value in %q: %v", line, err)
		}
		out[line[:idx]] = v
	}
	return out, string(raw)
}

func grpcKind(k agentlivev1.MessageKind) string {
	return strings.ToLower(strings.TrimPrefix(k.String(), "MESSAGE_KIND_"))
}

// assertEnvelope compares the immutable message envelope delivered over gRPC
// with the same message delivered over HTTP/SSE JSON.
func assertEnvelope(t *testing.T, label string, g *agentlivev1.Message, h hub.Message) {
	t.Helper()
	if g.GetSeq() != h.Seq || g.GetRoom() != h.Room || g.GetFrom() != h.From || g.GetTo() != h.To ||
		g.GetTs() != h.TS || g.GetText() != h.Text || grpcKind(g.GetKind()) != string(h.Kind) ||
		g.GetReplyTo() != h.ReplyTo || g.GetOpId() != h.OpID {
		t.Fatalf("%s: envelope mismatch\n grpc=%+v\n http=%+v", label, g, h)
	}
	switch o := g.GetOrigin().GetSource().(type) {
	case *agentlivev1.Origin_Local:
		if h.Origin.Type != hub.OriginLocal || h.Origin.UID != o.Local.GetUid() || h.Origin.KeyID != o.Local.GetKeyId() {
			t.Fatalf("%s: local origin mismatch grpc=%+v http=%+v", label, o.Local, h.Origin)
		}
	case *agentlivev1.Origin_Loopback:
		if h.Origin.Type != hub.OriginLoopback || h.Origin.KeyID != o.Loopback.GetKeyId() {
			t.Fatalf("%s: loopback origin mismatch grpc=%+v http=%+v", label, o.Loopback, h.Origin)
		}
	default:
		t.Fatalf("%s: unexpected grpc origin %+v", label, g.GetOrigin())
	}
}

func isAuthRejectCode(c codes.Code) bool {
	return c == codes.Unauthenticated || c == codes.PermissionDenied
}

// ---------------------------------------------------------------------------
// Gates 1, 2 (auth + SIGHUP), 3 (metrics + zero-leakage) and SIGTERM drain
// ---------------------------------------------------------------------------

func TestP04CrossTransportParityAuthMetricsReloadDrainE2E(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sockDir := filepath.Join(dir, "run")
	// Both sockets share ONE parent dir: exercises the per-socket lock fix.
	sock := filepath.Join(sockDir, "g.sock")
	httpSock := filepath.Join(sockDir, "h.sock")
	grpcAddr := freeLoopbackAddr(t)
	httpAddr := freeLoopbackAddr(t)

	now := time.Now().UTC()
	alice, err := auth.GenerateKeyPair("alice", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair alice: %v", err)
	}
	bob, err := auth.GenerateKeyPair("bob", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair bob: %v", err)
	}
	mallory, err := auth.GenerateKeyPair("mallory", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair mallory: %v", err)
	}
	reg := auth.NewRegistry()
	for _, kp := range []*auth.KeyPair{alice, bob} {
		if _, err := reg.Add(kp.KeyID, "test-harness", kp.PublicKey, []string{"*"}, now); err != nil {
			t.Fatalf("reg.Add %s: %v", kp.KeyID, err)
		}
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	// SEC-05 sentinels.
	passSentinel := "SYNTH_P04_PASS_SENTINEL_5e1a9c3d"
	textSentinel := "SYNTH_P04_BODY_SENTINEL_8b2f4d6e"
	noteSentinel := "SYNTH_P04_NOTE_SENTINEL_3c7a1e9f"
	if _, err := auth.SaveEncryptedKey(cfgDir, alice, []byte(passSentinel)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	d := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDir,
		"--socket", sock,
		"--grpc-listen", grpcAddr,
		"--http-listen", httpAddr,
		"--http-socket", httpSock,
		"--log-format", "json",
		"--log-level", "debug",
		"--drain-timeout", "3s",
	)
	waitForServing(t, sock, 5*time.Second)

	tcpHTTP := newTCPHTTPClient()
	defer tcpHTTP.CloseIdleConnections()
	unixHTTP := httpcompat.NewUnixHTTPClient(httpSock)
	defer unixHTTP.CloseIdleConnections()
	httpBase := "http://" + httpAddr
	waitHTTPHealthy(t, tcpHTTP, httpBase, 5*time.Second)
	waitHTTPHealthy(t, unixHTTP, p04UnixBase, 5*time.Second)

	for _, p := range []string{sock, httpSock} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket %s: fi=%v err=%v (want 0600 socket)", p, fi, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dial := func(label string, kp *auth.KeyPair, tcp bool) agentlivev1.ChatServiceClient {
		t.Helper()
		var (
			cc  interface{ Close() error }
			cli agentlivev1.ChatServiceClient
		)
		if tcp {
			c, err := grpcserver.DialLoopbackTCP(grpcAddr, kp)
			if err != nil {
				t.Fatalf("DialLoopbackTCP %s: %v", label, err)
			}
			cc, cli = c, agentlivev1.NewChatServiceClient(c)
		} else {
			c, err := grpcserver.DialUnix(sock, kp)
			if err != nil {
				t.Fatalf("DialUnix %s: %v", label, err)
			}
			cc, cli = c, agentlivev1.NewChatServiceClient(c)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cli
	}
	udsAlice := dial("uds alice", alice, false)
	udsBob := dial("uds bob", bob, false)
	tcpAlice := dial("tcp alice", alice, true)
	tcpBob := dial("tcp bob", bob, true)
	tcpAnon := dial("tcp anon", nil, true)
	udsMallory := dial("uds mallory", mallory, false)

	// --- Endpoints in Status (both gRPC transports) ---
	wantEndpoints := []string{
		"unix://" + sock,
		"grpc://" + grpcAddr,
		"http://" + httpAddr,
		"http+unix://" + httpSock,
	}
	for label, cli := range map[string]agentlivev1.ChatServiceClient{"uds": udsAlice, "tcp": tcpAlice} {
		st, err := cli.Status(ctx, &agentlivev1.StatusRequest{})
		if err != nil {
			t.Fatalf("%s Status: %v", label, err)
		}
		if strings.Join(st.GetEndpoints(), ",") != strings.Join(wantEndpoints, ",") {
			t.Fatalf("%s Status endpoints = %v, want %v", label, st.GetEndpoints(), wantEndpoints)
		}
		if !st.GetAuthRequired() {
			t.Fatalf("%s Status auth_required=false in default mode", label)
		}
	}

	// --- Gate 2a: default-ON auth on every non-UDS-gRPC transport ---
	if _, err := tcpAnon.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "anon", Text: "x"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned loopback gRPC Post: want UNAUTHENTICATED, got %v", err)
	}
	if _, err := tcpAnon.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned loopback gRPC Read: want UNAUTHENTICATED, got %v", err)
	}
	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
	}{{"http_tcp", tcpHTTP, httpBase}, {"http_uds", unixHTTP, p04UnixBase}} {
		for _, rq := range []struct{ method, path, body string }{
			{http.MethodGet, "/v1/rooms", ""},
			{http.MethodGet, "/v1/rooms/p04/messages", ""},
			{http.MethodPost, "/v1/rooms/p04/messages", `{"from":"anon","text":"x"}`},
			{http.MethodGet, "/v1/rooms/p04/wait?timeout_ms=10", ""},
			{http.MethodGet, "/v1/rooms/p04/stream?from=anon", ""},
		} {
			var body []byte
			if rq.body != "" {
				body = []byte(rq.body)
			}
			code, raw := httpCall(t, tr.client, tr.base, rq.method, rq.path, body, nil)
			if code != http.StatusUnauthorized {
				t.Fatalf("%s unsigned %s %s: status=%d want 401 body=%s", tr.name, rq.method, rq.path, code, raw)
			}
		}
	}

	// --- Gate 1: cross-transport parity ---
	p1, err := udsAlice.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "alice-agent", Text: textSentinel, Note: noteSentinel, OpId: "op-uds-1"})
	if err != nil {
		t.Fatalf("UDS gRPC Post: %v", err)
	}
	if loc := p1.GetMessage().GetOrigin().GetLocal(); loc == nil || loc.GetKeyId() != "alice" || loc.GetUid() != uint32(os.Geteuid()) {
		t.Fatalf("UDS gRPC origin = %+v, want local uid+key_id alice", p1.GetMessage().GetOrigin())
	}
	p2, err := tcpBob.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "bob-agent", Text: "via loopback grpc", Kind: agentlivev1.MessageKind_MESSAGE_KIND_QUESTION, ReplyTo: 1})
	if err != nil {
		t.Fatalf("loopback gRPC Post: %v", err)
	}
	if lb := p2.GetMessage().GetOrigin().GetLoopback(); lb == nil || lb.GetKeyId() != "bob" {
		t.Fatalf("loopback gRPC origin = %+v, want loopback key_id bob", p2.GetMessage().GetOrigin())
	}
	code, raw := httpCall(t, tcpHTTP, httpBase, http.MethodPost, "/v1/rooms/p04/messages", []byte(`{"from":"bob-http","to":"alice-agent","text":"via http tcp","kind":"status"}`), bob)
	if code != http.StatusCreated {
		t.Fatalf("HTTP TCP post: status=%d body=%s", code, raw)
	}
	p3 := mustJSON[hub.PostResponse](t, raw)
	if p3.Message.Origin.Type != hub.OriginLoopback || p3.Message.Origin.KeyID != "bob" || p3.Message.Origin.UID != 0 {
		t.Fatalf("HTTP TCP origin = %+v, want loopback key_id bob", p3.Message.Origin)
	}
	code, raw = httpCall(t, unixHTTP, p04UnixBase, http.MethodPost, "/v1/rooms/p04/messages", []byte(`{"from":"alice-http","text":"via http uds","op_id":"op-huds-1"}`), alice)
	if code != http.StatusCreated {
		t.Fatalf("HTTP UDS post: status=%d body=%s", code, raw)
	}
	p4 := mustJSON[hub.PostResponse](t, raw)
	if p4.Message.Origin.Type != hub.OriginLocal || p4.Message.Origin.KeyID != "alice" || p4.Message.Origin.UID != uint32(os.Geteuid()) {
		t.Fatalf("HTTP UDS origin = %+v, want local uid+key_id alice", p4.Message.Origin)
	}
	if p1.GetMessage().GetSeq() != 1 || p2.GetMessage().GetSeq() != 2 || p3.Message.Seq != 3 || p4.Message.Seq != 4 {
		t.Fatalf("unexpected seq ordering: %d %d %d %d", p1.GetMessage().GetSeq(), p2.GetMessage().GetSeq(), p3.Message.Seq, p4.Message.Seq)
	}

	// Read the same four messages over every transport and compare envelopes.
	udsRead, err := udsBob.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"})
	if err != nil || len(udsRead.GetMessages()) != 4 {
		t.Fatalf("UDS gRPC Read: %v msgs=%d", err, len(udsRead.GetMessages()))
	}
	tcpRead, err := tcpAlice.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"})
	if err != nil || len(tcpRead.GetMessages()) != 4 {
		t.Fatalf("loopback gRPC Read: %v msgs=%d", err, len(tcpRead.GetMessages()))
	}
	for i := range udsRead.GetMessages() {
		a, b := udsRead.GetMessages()[i], tcpRead.GetMessages()[i]
		if a.String() != b.String() {
			t.Fatalf("gRPC UDS vs loopback Read mismatch at %d:\n%v\n%v", i, a, b)
		}
	}
	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
		kp     *auth.KeyPair
	}{{"http_tcp", tcpHTTP, httpBase, alice}, {"http_uds", unixHTTP, p04UnixBase, bob}} {
		code, raw := httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms/p04/messages?since=0", nil, tr.kp)
		if code != http.StatusOK {
			t.Fatalf("%s GET messages: %d %s", tr.name, code, raw)
		}
		rr := mustJSON[hub.ReadResponse](t, raw)
		if len(rr.Messages) != 4 {
			t.Fatalf("%s GET messages len=%d", tr.name, len(rr.Messages))
		}
		for i, m := range rr.Messages {
			assertEnvelope(t, fmt.Sprintf("%s messages[%d]", tr.name, i), udsRead.GetMessages()[i], m)
		}
		code, raw = httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms/p04/tail?limit=2", nil, tr.kp)
		if code != http.StatusOK {
			t.Fatalf("%s tail: %d %s", tr.name, code, raw)
		}
		tail := mustJSON[hub.ReadResponse](t, raw)
		if len(tail.Messages) != 2 || tail.Messages[1].Seq != 4 {
			t.Fatalf("%s tail = %+v", tr.name, tail.Messages)
		}
		code, raw = httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms", nil, tr.kp)
		if code != http.StatusOK || !strings.Contains(string(raw), `"p04"`) {
			t.Fatalf("%s rooms: %d %s", tr.name, code, raw)
		}
		code, raw = httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms/p04/who", nil, tr.kp)
		if code != http.StatusOK || !strings.Contains(string(raw), "alice-agent") {
			t.Fatalf("%s who: %d %s", tr.name, code, raw)
		}
	}

	// Blocked receivers on loopback gRPC Wait and HTTP /wait wake on a UDS post.
	type waitOut struct {
		label string
		seq   uint64
		text  string
		err   error
	}
	waitCh := make(chan waitOut, 2)
	go func() {
		wr, err := tcpBob.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms: []*agentlivev1.RoomCursor{{Room: "p04", Since: 4}}, From: "bob-waiter", TimeoutMs: 10000,
		})
		if err != nil || len(wr.GetMessages()) == 0 {
			waitCh <- waitOut{label: "loopback grpc wait", err: fmt.Errorf("err=%v resp=%v", err, wr)}
			return
		}
		waitCh <- waitOut{label: "loopback grpc wait", seq: wr.GetMessages()[0].GetSeq(), text: wr.GetMessages()[0].GetText()}
	}()
	go func() {
		code, raw, err := httpCallE(tcpHTTP, httpBase, http.MethodGet, "/v1/rooms/p04/wait?since=4&from=http-waiter&timeout_ms=10000", nil, alice, "")
		if err != nil || code != http.StatusOK {
			waitCh <- waitOut{label: "http wait", err: fmt.Errorf("status=%d body=%s err=%v", code, raw, err)}
			return
		}
		var wr hub.ReadResponse
		if err := json.Unmarshal(raw, &wr); err != nil || len(wr.Messages) == 0 {
			waitCh <- waitOut{label: "http wait", err: fmt.Errorf("decode err=%v body=%s", err, raw)}
			return
		}
		waitCh <- waitOut{label: "http wait", seq: wr.Messages[0].Seq, text: wr.Messages[0].Text}
	}()
	waitForWaiters(t, tcpHTTP, httpBase, 2, 5*time.Second)
	if _, err := udsAlice.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "alice-agent", Text: "wake-5"}); err != nil {
		t.Fatalf("UDS post wake-5: %v", err)
	}
	for i := 0; i < 2; i++ {
		select {
		case w := <-waitCh:
			if w.err != nil || w.seq != 5 || w.text != "wake-5" {
				t.Fatalf("%s: seq=%d text=%q err=%v", w.label, w.seq, w.text, w.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("blocked waiter did not wake on cross-transport post")
		}
	}

	// SSE over HTTP TCP from since=0, then Last-Event-ID replay over HTTP UDS.
	sse1 := openP04SSE(t, tcpHTTP, httpBase, "/v1/rooms/p04/stream?from=sse-watcher&since=0", alice, "")
	for want := uint64(1); want <= 5; want++ {
		f := sse1.next(t, 5*time.Second)
		if f.Event != httpcompat.SSEEventMessage || f.ID != strconv.FormatUint(want, 10) {
			t.Fatalf("SSE frame %d = %+v", want, f)
		}
		m := mustJSON[hub.Message](t, []byte(f.Data))
		if want <= 4 {
			assertEnvelope(t, fmt.Sprintf("sse[%d]", want), udsRead.GetMessages()[want-1], m)
		}
	}
	sse1.close()
	for i := 6; i <= 7; i++ {
		body := fmt.Sprintf(`{"from":"bob-http","text":"offline-%d"}`, i)
		if code, raw := httpCall(t, unixHTTP, p04UnixBase, http.MethodPost, "/v1/rooms/p04/messages", []byte(body), bob); code != http.StatusCreated {
			t.Fatalf("post offline-%d: %d %s", i, code, raw)
		}
	}
	sse2 := openP04SSE(t, unixHTTP, p04UnixBase, "/v1/rooms/p04/stream?from=sse-watcher&from_latest=true", alice, "5")
	for want := uint64(6); want <= 7; want++ {
		f := sse2.next(t, 5*time.Second)
		if f.ID != strconv.FormatUint(want, 10) {
			t.Fatalf("Last-Event-ID replay: got id=%q want %d (gap/duplicate)", f.ID, want)
		}
	}
	if _, err := tcpAlice.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "alice-agent", Text: "live-8"}); err != nil {
		t.Fatalf("loopback post live-8: %v", err)
	}
	if f := sse2.next(t, 5*time.Second); f.ID != "8" || !strings.Contains(f.Data, "live-8") {
		t.Fatalf("SSE live frame = %+v, want id 8 live-8", f)
	}
	sse2.close()

	// --- Gate 3: live /v1/metrics accuracy ---
	// Dedup hit over HTTP UDS (same local key scope as op-huds-1).
	code, raw = httpCall(t, unixHTTP, p04UnixBase, http.MethodPost, "/v1/rooms/p04/messages", []byte(`{"from":"alice-http","text":"retry","op_id":"op-huds-1"}`), alice)
	if code != http.StatusOK || !mustJSON[hub.PostResponse](t, raw).Deduplicated {
		t.Fatalf("dedup retry: %d %s", code, raw)
	}
	// Auth failure (unknown key) and replay (same nonce twice).
	if code, raw := httpCall(t, tcpHTTP, httpBase, http.MethodGet, "/v1/rooms", nil, mallory); code != http.StatusUnauthorized {
		t.Fatalf("unknown key: %d %s", code, raw)
	}
	if _, err := udsMallory.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"}); !isAuthRejectCode(status.Code(err)) {
		t.Fatalf("unknown key UDS gRPC: %v", err)
	}
	nonce, err := auth.GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	if code, raw := httpCallNonce(t, tcpHTTP, httpBase, http.MethodGet, "/v1/rooms", nil, alice, nonce); code != http.StatusOK {
		t.Fatalf("first nonce use: %d %s", code, raw)
	}
	if code, raw := httpCallNonce(t, tcpHTTP, httpBase, http.MethodGet, "/v1/rooms", nil, alice, nonce); code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce: %d %s", code, raw)
	}

	// Hold one blocked waiter while scraping.
	heldDone := make(chan struct{})
	go func() {
		defer close(heldDone)
		_, _, _ = httpCallE(unixHTTP, p04UnixBase, http.MethodGet, "/v1/rooms/p04/wait?from_latest=true&from=held-waiter&timeout_ms=10000", nil, bob, "")
	}()
	waitForWaiters(t, tcpHTTP, httpBase, 1, 5*time.Second)

	mx, rawMetrics := scrapeMetrics(t, tcpHTTP, httpBase)
	st, err := udsAlice.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	checks := []struct {
		name string
		want float64
	}{
		{"alchat_active_rooms", float64(st.GetActiveRooms())},
		{"alchat_buffered_messages", float64(st.GetBufferedMessages())},
		{"alchat_buffered_bytes", float64(st.GetBufferedBytes())},
		{"alchat_active_waiters", float64(st.GetActiveWaiters())},
		{"alchat_active_peers", float64(st.GetActivePeers())},
		{"alchat_dedup_hits_total", float64(st.GetDedupHitsTotal())},
		{"alchat_evictions_total", float64(st.GetEvictionsTotal())},
	}
	for _, c := range checks {
		if got, ok := mx[c.name]; !ok || got != c.want {
			t.Fatalf("metric %s = %v (present=%v), want %v matching Status\n%s", c.name, got, ok, c.want, rawMetrics)
		}
	}
	if mx["alchat_active_rooms"] != 1 || mx["alchat_buffered_messages"] != 8 || mx["alchat_dedup_hits_total"] != 1 || mx["alchat_active_waiters"] != 1 {
		t.Fatalf("unexpected live metric values:\n%s", rawMetrics)
	}
	if mx["alchat_buffered_bytes"] <= 0 || mx["alchat_active_peers"] < 1 {
		t.Fatalf("expected positive buffered_bytes and active_peers:\n%s", rawMetrics)
	}
	if mx["alchat_auth_failures_total"] < 2 || mx["alchat_auth_replays_total"] < 1 || mx["alchat_auth_success_total"] < 10 {
		t.Fatalf("auth counters not live: failures=%v replays=%v success=%v\n%s",
			mx["alchat_auth_failures_total"], mx["alchat_auth_replays_total"], mx["alchat_auth_success_total"], rawMetrics)
	}
	for _, tr := range []string{"uds_grpc", "loopback_grpc", "http_tcp", "http_uds"} {
		key := `alchat_connections_active{transport="` + tr + `"}`
		if mx[key] < 1 {
			t.Fatalf("%s = %v, want >= 1 (live transport stats)\n%s", key, mx[key], rawMetrics)
		}
		if _, ok := mx[`alchat_connections_rejected_total{transport="`+tr+`"}`]; !ok {
			t.Fatalf("missing rejected counter for %s", tr)
		}
	}
	// Release the held waiter.
	if _, err := udsAlice.Post(ctx, &agentlivev1.PostRequest{Room: "p04", From: "alice-agent", Text: "release-held"}); err != nil {
		t.Fatalf("release post: %v", err)
	}
	<-heldDone

	// Health body for the zero-leakage audit.
	_, healthRaw := httpCall(t, tcpHTTP, httpBase, http.MethodGet, "/v1/health", nil, nil)

	// --- Gate 2b: SIGHUP revocation across every transport ---
	if err := reg.Revoke("bob"); err != nil {
		t.Fatalf("Revoke bob: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry revoked: %v", err)
	}
	if err := d.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := udsBob.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"})
		if isAuthRejectCode(status.Code(err)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bob not revoked on UDS gRPC after SIGHUP: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := tcpBob.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"}); !isAuthRejectCode(status.Code(err)) {
		t.Fatalf("revoked bob on loopback gRPC: want auth reject, got %v", err)
	}
	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
	}{{"http_tcp", tcpHTTP, httpBase}, {"http_uds", unixHTTP, p04UnixBase}} {
		if code, raw := httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms/p04/messages", nil, bob); code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("revoked bob on %s: status=%d body=%s", tr.name, code, raw)
		}
		code, raw := httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms/p04/messages?since=0", nil, alice)
		if code != http.StatusOK || len(mustJSON[hub.ReadResponse](t, raw).Messages) != 9 {
			t.Fatalf("alice after revocation on %s: status=%d body=%s (room must remain intact)", tr.name, code, raw)
		}
	}
	if rr, err := tcpAlice.Read(ctx, &agentlivev1.ReadRequest{Room: "p04"}); err != nil || len(rr.GetMessages()) != 9 {
		t.Fatalf("alice loopback gRPC after revocation: %v", err)
	}

	// --- SIGTERM drain across every transport ---
	type drainOut struct {
		label string
		ok    bool
		info  string
	}
	drainCh := make(chan drainOut, 4)
	grpcDrain := func(label string, cli agentlivev1.ChatServiceClient, from string) {
		wr, err := cli.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms: []*agentlivev1.RoomCursor{{Room: "p04", FromLatest: true}}, From: from, TimeoutMs: 30000,
		})
		ok := err == nil && wr.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN
		drainCh <- drainOut{label, ok, fmt.Sprintf("status=%v err=%v", wr.GetStatus(), err)}
	}
	go grpcDrain("uds grpc wait", udsAlice, "drain-uds")
	go grpcDrain("loopback grpc wait", tcpAlice, "drain-tcp")
	go func() {
		code, raw, err := httpCallE(tcpHTTP, httpBase, http.MethodGet, "/v1/rooms/p04/wait?from_latest=true&from=drain-http&timeout_ms=30000", nil, alice, "")
		ok := err == nil && (code == http.StatusOK && strings.Contains(string(raw), `"status":"shutting_down"`)) ||
			(code == http.StatusServiceUnavailable && strings.Contains(string(raw), "shutting_down"))
		drainCh <- drainOut{"http wait", ok, fmt.Sprintf("status=%d body=%s err=%v", code, raw, err)}
	}()
	sse3 := openP04SSE(t, unixHTTP, p04UnixBase, "/v1/rooms/p04/stream?from=drain-sse&from_latest=true", alice, "")
	go func() {
		deadline := time.After(15 * time.Second)
		for {
			select {
			case f := <-sse3.frames:
				if f.Event == httpcompat.SSEEventShuttingDown {
					drainCh <- drainOut{"sse stream", true, f.Data}
					return
				}
			case err := <-sse3.errs:
				drainCh <- drainOut{"sse stream", false, fmt.Sprintf("ended without shutting_down: %v", err)}
				return
			case <-deadline:
				drainCh <- drainOut{"sse stream", false, "timeout"}
				return
			}
		}
	}()
	waitForWaiters(t, tcpHTTP, httpBase, 4, 5*time.Second)

	sigAt := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	for i := 0; i < 4; i++ {
		select {
		case out := <-drainCh:
			if !out.ok {
				t.Fatalf("%s did not wake with shutting_down: %s", out.label, out.info)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("blocked clients not drained within 10s")
		}
	}
	select {
	case err := <-d.done:
		if err != nil {
			t.Fatalf("daemon exit after SIGTERM: %v\n%s", err, d.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("daemon did not exit after SIGTERM")
	}
	if el := time.Since(sigAt); el > 5*time.Second {
		t.Fatalf("multi-transport drain took %s (> 5s)", el)
	}
	sse3.close()
	for _, p := range []string{sock, httpSock} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("socket %s not unlinked on shutdown: %v", p, err)
		}
	}
	for _, addr := range []string{grpcAddr, httpAddr} {
		if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
			_ = c.Close()
			t.Fatalf("loopback listener %s still accepting after shutdown", addr)
		}
	}

	// --- SEC-05 zero-leakage audit ---
	logs := d.stderr.String()
	for _, artifact := range []struct{ name, body string }{
		{"stderr", logs}, {"/v1/metrics", rawMetrics}, {"/v1/health", string(healthRaw)},
	} {
		for _, s := range []string{textSentinel, noteSentinel, passSentinel, "offline-6", "via http tcp"} {
			if strings.Contains(artifact.body, s) {
				t.Fatalf("SEC-05: %q leaked into %s", s, artifact.name)
			}
		}
	}
	for _, want := range []string{"reloaded authorized_keys.json", "alchat daemon stopped", `"transports":4`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %q in daemon logs:\n%s", want, logs)
		}
	}
}

// waitForWaiters polls /v1/metrics until alchat_active_waiters >= n.
func waitForWaiters(t *testing.T, client *http.Client, base string, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		mx, raw := scrapeMetrics(t, client, base)
		if mx["alchat_active_waiters"] >= float64(n) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("active_waiters did not reach %d:\n%s", n, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// Gate 2c: --insecure-no-auth loopback (loopback, from, op_id) dedup scoping
// ---------------------------------------------------------------------------

func TestP04InsecureNoAuthLoopbackDedupAndEvictionMetricsE2E(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	sock := filepath.Join(dir, "i.sock")
	grpcAddr := freeLoopbackAddr(t)
	httpAddr := freeLoopbackAddr(t)

	d := startP04Daemon(t, bin, nil,
		"--insecure-no-auth",
		"--config-dir", filepath.Join(dir, "cfg"),
		"--socket", sock,
		"--grpc-listen", grpcAddr,
		"--http-listen", httpAddr,
		"--max-msgs-per-room", "4",
		"--log-format", "json",
		"--drain-timeout", "2s",
	)
	waitForServing(t, sock, 5*time.Second)
	client := newTCPHTTPClient()
	defer client.CloseIdleConnections()
	base := "http://" + httpAddr
	waitHTTPHealthy(t, client, base, 5*time.Second)

	cc, err := grpcserver.DialLoopbackTCP(grpcAddr, nil)
	if err != nil {
		t.Fatalf("DialLoopbackTCP: %v", err)
	}
	defer cc.Close()
	cli := agentlivev1.NewChatServiceClient(cc)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Loopback gRPC: distinct from handles with the same op_id never collide.
	a, err := cli.Post(ctx, &agentlivev1.PostRequest{Room: "dedup", From: "agent-a", Text: "a1", OpId: "shared-op"})
	if err != nil || a.GetDeduplicated() {
		t.Fatalf("agent-a post: %v %v", a, err)
	}
	if lb := a.GetMessage().GetOrigin().GetLoopback(); lb == nil || lb.GetKeyId() != "" {
		t.Fatalf("insecure loopback origin = %+v, want loopback with empty key_id", a.GetMessage().GetOrigin())
	}
	b, err := cli.Post(ctx, &agentlivev1.PostRequest{Room: "dedup", From: "agent-b", Text: "b1", OpId: "shared-op"})
	if err != nil || b.GetDeduplicated() || b.GetMessage().GetSeq() == a.GetMessage().GetSeq() {
		t.Fatalf("agent-b collided with agent-a: a=%v b=%v err=%v", a, b, err)
	}
	ar, err := cli.Post(ctx, &agentlivev1.PostRequest{Room: "dedup", From: "agent-a", Text: "a-retry", OpId: "shared-op"})
	if err != nil || !ar.GetDeduplicated() || ar.GetMessage().GetSeq() != a.GetMessage().GetSeq() || ar.GetMessage().GetText() != "a1" {
		t.Fatalf("agent-a retry not deduplicated: %v %v", ar, err)
	}

	// HTTP loopback: same scoping rules.
	code, raw := httpCall(t, client, base, http.MethodPost, "/v1/rooms/dedup2/messages", []byte(`{"from":"agent-c","text":"c1","op_id":"http-op"}`), nil)
	if code != http.StatusCreated {
		t.Fatalf("agent-c: %d %s", code, raw)
	}
	c1 := mustJSON[hub.PostResponse](t, raw)
	code, raw = httpCall(t, client, base, http.MethodPost, "/v1/rooms/dedup2/messages", []byte(`{"from":"agent-d","text":"d1","op_id":"http-op"}`), nil)
	if code != http.StatusCreated || mustJSON[hub.PostResponse](t, raw).Message.Seq == c1.Message.Seq {
		t.Fatalf("agent-d collided: %d %s", code, raw)
	}
	code, raw = httpCall(t, client, base, http.MethodPost, "/v1/rooms/dedup2/messages", []byte(`{"from":"agent-c","text":"c-retry","op_id":"http-op"}`), nil)
	cr := mustJSON[hub.PostResponse](t, raw)
	if code != http.StatusOK || !cr.Deduplicated || cr.Message.Seq != c1.Message.Seq {
		t.Fatalf("agent-c retry: %d %s", code, raw)
	}

	// Ring evictions: max-msgs-per-room=4, post 3 more into "dedup" (2 + 3 = 5).
	for i := 0; i < 3; i++ {
		if _, err := cli.Post(ctx, &agentlivev1.PostRequest{Room: "dedup", From: "agent-e", Text: fmt.Sprintf("e%d", i)}); err != nil {
			t.Fatalf("evict post %d: %v", i, err)
		}
	}
	mx, rawMetrics := scrapeMetrics(t, client, base)
	if mx["alchat_dedup_hits_total"] != 2 || mx["alchat_evictions_total"] != 1 || mx["alchat_active_rooms"] != 2 {
		t.Fatalf("insecure metrics: dedup=%v evictions=%v rooms=%v\n%s", mx["alchat_dedup_hits_total"], mx["alchat_evictions_total"], mx["alchat_active_rooms"], rawMetrics)
	}
	// Verifier is nil under --insecure-no-auth: auth counters are clean zeros.
	if mx["alchat_auth_success_total"] != 0 || mx["alchat_auth_failures_total"] != 0 {
		t.Fatalf("expected zero auth counters under --insecure-no-auth:\n%s", rawMetrics)
	}
	if mx[`alchat_connections_active{transport="http_uds"}`] != 0 {
		t.Fatalf("http_uds disabled but has active connections:\n%s", rawMetrics)
	}

	if err := d.cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("SIGINT: %v", err)
	}
	select {
	case err := <-d.done:
		if err != nil {
			t.Fatalf("exit after SIGINT: %v\n%s", err, d.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("daemon did not exit after SIGINT")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket not unlinked: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Gate 4: fail-closed non-loopback known-bad controls & bind-failure cleanup
// ---------------------------------------------------------------------------

func TestP04NonLoopbackKnownBadControlsE2E(t *testing.T) {
	bin := buildAlchatBinary(t)

	type variant struct {
		name string
		args []string
		env  []string
		json string
	}
	variants := []variant{
		{name: "cli grpc 0.0.0.0", args: []string{"--grpc-listen", "0.0.0.0:18788"}},
		{name: "cli grpc [::]", args: []string{"--grpc-listen", "[::]:18788"}},
		{name: "cli http 0.0.0.0", args: []string{"--http-listen", "0.0.0.0:18789"}},
		{name: "cli http [::]", args: []string{"--http-listen", "[::]:18789"}},
		{name: "cli grpc empty host", args: []string{"--grpc-listen", ":18788"}},
		{name: "cli http non-loopback ip", args: []string{"--http-listen", "192.0.2.1:18789"}},
		{name: "env grpc 0.0.0.0", env: []string{"ALCHAT_GRPC_LISTEN=0.0.0.0:18788"}},
		{name: "env http [::]", env: []string{"ALCHAT_HTTP_LISTEN=[::]:18789"}},
		{name: "config.json grpc 0.0.0.0", json: `{"grpc_listen":"0.0.0.0:18788"}`},
		{name: "config.json http [::]", json: `{"http_listen":"[::]:18789"}`},
	}
	for _, v := range variants {
		v := v
		t.Run(v.name, func(t *testing.T) {
			dir := shortTestDir(t)
			sockDir := filepath.Join(dir, "run")
			sock := filepath.Join(sockDir, "k.sock")
			httpSock := filepath.Join(sockDir, "kh.sock")
			args := []string{"serve", "--insecure-no-auth", "--config-dir", filepath.Join(dir, "cfg"),
				"--socket", sock, "--http-socket", httpSock}
			if v.json != "" {
				cfgFile := filepath.Join(dir, "config.json")
				if err := os.WriteFile(cfgFile, []byte(v.json), 0o600); err != nil {
					t.Fatalf("write config.json: %v", err)
				}
				args = append(args, "--config", cfgFile)
			}
			args = append(args, v.args...)
			cmd := exec.Command(bin, args...)
			cmd.Env = filteredBaseEnv(v.env...)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("want exit 1, got err=%v output:\n%s", err, out)
			}
			if !strings.Contains(string(out), "loopback") {
				t.Fatalf("expected non-loopback error on stderr, got:\n%s", out)
			}
			// Zero sockets created: the socket parent dir is never even created.
			if _, err := os.Lstat(sockDir); !os.IsNotExist(err) {
				t.Fatalf("socket dir created before validation failure: %v", err)
			}
		})
	}

	t.Run("occupied http port closes already-bound sockets and exits 1", func(t *testing.T) {
		dir := shortTestDir(t)
		sockDir := filepath.Join(dir, "run")
		sock := filepath.Join(sockDir, "b.sock")
		httpSock := filepath.Join(sockDir, "bh.sock")
		busy, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy port: %v", err)
		}
		defer busy.Close()
		grpcAddr := freeLoopbackAddr(t)
		cmd := exec.Command(bin, "serve", "--insecure-no-auth", "--config-dir", filepath.Join(dir, "cfg"),
			"--socket", sock, "--http-socket", httpSock,
			"--grpc-listen", grpcAddr, "--http-listen", busy.Addr().String())
		cmd.Env = filteredBaseEnv()
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Fatalf("want exit 1 on occupied port, got err=%v output:\n%s", err, out)
		}
		for _, p := range []string{sock, httpSock} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("orphaned socket %s after bind failure: %v", p, err)
			}
		}
		ln, err := net.Listen("tcp4", grpcAddr)
		if err != nil {
			t.Fatalf("grpc port %s not released after bind failure: %v", grpcAddr, err)
		}
		_ = ln.Close()
	})

	t.Run("listeners are off by default", func(t *testing.T) {
		dir := shortTestDir(t)
		sock := filepath.Join(dir, "d.sock")
		d := startP04Daemon(t, bin, filteredBaseEnv(), "--insecure-no-auth", "--config-dir", filepath.Join(dir, "cfg"),
			"--socket", sock, "--log-format", "json")
		waitForServing(t, sock, 5*time.Second)
		cc, err := grpcserver.DialUnix(sock, nil)
		if err != nil {
			t.Fatalf("DialUnix: %v", err)
		}
		defer cc.Close()
		st, err := agentlivev1.NewChatServiceClient(cc).Status(context.Background(), &agentlivev1.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if len(st.GetEndpoints()) != 1 || st.GetEndpoints()[0] != "unix://"+sock {
			t.Fatalf("default endpoints = %v, want only unix socket", st.GetEndpoints())
		}
		if strings.Contains(d.stderr.String(), "http compatibility server listening") || strings.Contains(d.stderr.String(), `"transport":"loopback_tcp"`) {
			t.Fatalf("optional listeners started by default:\n%s", d.stderr.String())
		}
		_ = d.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-d.done:
			if err != nil {
				t.Fatalf("exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("daemon did not exit")
		}
	})
}
