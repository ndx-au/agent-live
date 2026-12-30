//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/pnx1"
	"github.com/ndx-au/agent-live/internal/uds"
)

var (
	p06LocalNDIStr  = brokerclient.FormatDeviceID(brokerclient.ID{0xaa, 0x01})
	p06RemoteNDIStr = brokerclient.FormatDeviceID(brokerclient.ID{0xbb, 0x02})
)

type mockNDXNetd struct {
	sockPath string
	ln       net.Listener
	srv      *http.Server

	localID  brokerclient.ID
	remoteID brokerclient.ID

	mu              sync.Mutex
	targetSock      string
	postRespMutator func(status int, body []byte) (int, []byte)
	nonces          map[string]bool
	nextNonce       atomic.Uint64
	callCount       atomic.Int64
	waitCount       atomic.Int64
	staleMode       atomic.Bool
	c1OnlyMode      atomic.Bool
	c2OnlyMode      atomic.Bool
}

func startMockNDXNetd(t *testing.T, sockPath, targetPNX1Sock string) *mockNDXNetd {
	t.Helper()
	localID, err := brokerclient.ParseDeviceID(p06LocalNDIStr)
	if err != nil {
		t.Fatalf("parse local NDI: %v", err)
	}
	remoteID, err := brokerclient.ParseDeviceID(p06RemoteNDIStr)
	if err != nil {
		t.Fatalf("parse remote NDI: %v", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock ndx-netd %q: %v", sockPath, err)
	}
	m := &mockNDXNetd{
		sockPath:   sockPath,
		ln:         ln,
		localID:    localID,
		remoteID:   remoteID,
		targetSock: targetPNX1Sock,
		nonces:     make(map[string]bool),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/broker/v1/identity", m.handleIdentity)
	mux.HandleFunc("/broker/v1/resolve", m.handleResolve)
	mux.HandleFunc("/broker/v1/verify", m.handleVerify)
	mux.HandleFunc("/broker/v1/call", m.handleCall)
	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = m.srv.Close()
		_ = ln.Close()
	})
	return m
}

func (m *mockNDXNetd) SetTargetSock(sock string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targetSock = sock
}

func (m *mockNDXNetd) SetPostRespMutator(fn func(status int, body []byte) (int, []byte)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.postRespMutator = fn
}

func (m *mockNDXNetd) getPostRespMutator() func(status int, body []byte) (int, []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.postRespMutator
}

func (m *mockNDXNetd) getTargetSock() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.targetSock
}

func (m *mockNDXNetd) issueNonce() string {
	n := fmt.Sprintf("nonce-%d", m.nextNonce.Add(1))
	m.mu.Lock()
	m.nonces[n] = true
	m.mu.Unlock()
	return n
}

func (m *mockNDXNetd) consumeNonce(n string) bool {
	if n == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ok := m.nonces[n]
	delete(m.nonces, n)
	return ok
}

func writeBrokerCode(w http.ResponseWriter, status int, code brokerclient.ErrorCode) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, string(code)+"\n")
}

func (m *mockNDXNetd) handleIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeUnsupported)
		return
	}
	nonce := m.issueNonce()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(brokerclient.NonceHeader, nonce)
	_ = json.NewEncoder(w).Encode(brokerclient.Summary{
		DeviceID:   p06LocalNDIStr,
		Address:    netip.MustParseAddr("fd00::1"),
		Generation: 1,
		Peers:      1,
	})
}

func (m *mockNDXNetd) handleResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeUnsupported)
		return
	}
	if m.staleMode.Load() {
		writeBrokerCode(w, http.StatusServiceUnavailable, brokerclient.CodeStale)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.Discovery{
		DeviceID: p06RemoteNDIStr,
		Services: []brokerclient.ServiceRecord{
			{Node: m.remoteID, Name: "agent-live-read", Protocol: 1, Port: 1, Actions: []string{"read"}, Class: 1},
			{Node: m.remoteID, Name: "agent-live-write", Protocol: 1, Port: 2, Actions: []string{"post"}, Class: 2},
		},
	})
}

func (m *mockNDXNetd) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !m.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeReplay)
		return
	}
	var req brokerclient.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeEncoding)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.VerifiedService{
		Ref: req.ServiceRef,
		Peer: brokerclient.PeerIdentity{
			Device:  m.remoteID,
			Address: netip.MustParseAddr("fd00::2"),
		},
		Generation: 1,
	})
}

func (m *mockNDXNetd) handleCall(w http.ResponseWriter, r *http.Request) {
	m.callCount.Add(1)
	if !m.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeReplay)
		return
	}
	var op brokerclient.Call
	if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeEncoding)
		return
	}
	if strings.Contains(op.Path, "/wait/") {
		m.waitCount.Add(1)
	}
	if m.staleMode.Load() {
		writeBrokerCode(w, http.StatusServiceUnavailable, brokerclient.CodeStale)
		return
	}
	if m.c1OnlyMode.Load() && op.Consequence == brokerclient.ConsequenceWrite {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeDenied)
		return
	}
	if m.c2OnlyMode.Load() && op.Consequence == brokerclient.ConsequenceRead {
		writeBrokerCode(w, http.StatusForbidden, brokerclient.CodeDenied)
		return
	}
	target := op.TargetDeviceID
	if target == "" {
		target = p06RemoteNDIStr
	}
	if target != p06RemoteNDIStr {
		writeBrokerCode(w, http.StatusBadGateway, brokerclient.CodeUnavailable)
		return
	}

	sock := m.getTargetSock()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		writeBrokerCode(w, http.StatusBadGateway, brokerclient.CodeUnavailable)
		return
	}
	defer conn.Close()

	// Cancel propagation: when caller closes HTTP request, send PNX1 CANCEL to Daemon B.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	headers := pnx1.Headers{}
	if op.ContentType != "" {
		headers["content-type"] = []string{op.ContentType}
	}
	method := op.Method
	if method == "" {
		method = http.MethodGet
	}
	hex64 := strings.Repeat("1", 64)
	meta := pnx1.RequestMeta{
		RemainingMS: 25000,
		Peer: pnx1.Peer{
			DeviceID:    p06LocalNDIStr,
			Incarnation: hex64,
			Network:     hex64,
			Capability:  hex64,
			Grant:       hex64,
			Generation:  "1",
			ExpiresAt:   uint64(time.Now().Add(time.Hour).Unix()),
		},
		Service: pnx1.Service{
			Name:        op.ServiceName,
			Action:      op.Action,
			Consequence: op.Consequence,
			Port:        1,
			Protocol:    6,
		},
		Request: pnx1.Request{
			Method:      method,
			Path:        op.Path,
			Headers:     headers,
			OperationID: op.OperationID,
		},
	}
	if err := pnx1.WriteRequest(conn, meta, op.Body); err != nil {
		if ctx.Err() != nil {
			return
		}
		writeBrokerCode(w, http.StatusBadGateway, brokerclient.CodeUnavailable)
		return
	}
	respMeta, respBody, err := pnx1.ReadResponse(conn)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		writeBrokerCode(w, http.StatusBadGateway, brokerclient.CodeUnavailable)
		return
	}
	hdrs := make(http.Header, len(respMeta.Headers))
	for k, vals := range respMeta.Headers {
		hdrs[k] = append([]string(nil), vals...)
	}
	outStatus := respMeta.Status
	outBody := respBody
	if op.Consequence == brokerclient.ConsequenceWrite {
		if mut := m.getPostRespMutator(); mut != nil {
			outStatus, outBody = mut(outStatus, outBody)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.Response{
		Status:  outStatus,
		Headers: hdrs,
		Body:    outBody,
	})
}

type p06RemoteDaemon struct {
	hub  *hub.Hub
	srv  *pnx1.Server
	ln   *uds.Listener
	sock string
	logs *lockedBuffer
}

func startP06RemoteDaemon(t *testing.T, sockPath string) *p06RemoteDaemon {
	t.Helper()
	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("remote hub.New: %v", err)
	}
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ln, err := uds.Listen(uds.ListenOptions{
		SocketPath: sockPath,
		SocketMode: 0o600,
	})
	if err != nil {
		h.Shutdown()
		t.Fatalf("remote uds.Listen %q: %v", sockPath, err)
	}
	srv, err := pnx1.NewServer(pnx1.ServerConfig{
		Hub: h,
		PeerPolicy: uds.PeerPolicy{
			AllowedUIDs: []uint32{uint32(os.Geteuid())},
		},
		AllowPeers: []string{p06LocalNDIStr},
		Logger:     logger,
	})
	if err != nil {
		_ = ln.Close()
		h.Shutdown()
		t.Fatalf("remote pnx1.NewServer: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	return &p06RemoteDaemon{
		hub:  h,
		srv:  srv,
		ln:   ln,
		sock: sockPath,
		logs: logs,
	}
}

func (d *p06RemoteDaemon) Stop(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = d.srv.Shutdown(ctx)
	d.hub.Shutdown()
	_ = d.ln.Close()
}

func TestP06DualDaemonMockNDXNetdE2EAndKnownBadControls(t *testing.T) {
	bin := buildAlchatBinary(t)

	// Keep all UDS paths short (< 104 bytes) using /tmp or $TMPDIR.
	dir, err := os.MkdirTemp("", "p06e2e-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDirA := filepath.Join(dir, "cfgA")
	sockA := filepath.Join(dir, "a.sock")
	sockB := filepath.Join(dir, "b.sock")
	brokerSock := filepath.Join(dir, "brk.sock")

	const testPassphrase = "p06-test-passphrase-secret"
	envA := append(os.Environ(), "ALCHAT_PASSPHRASE="+testPassphrase)

	// Provision Daemon A keystore with an authorized key (key-a) and a revoked key (key-rev).
	for _, args := range [][]string{
		{"key", "gen", "--config-dir", cfgDirA, "--name", "key-a", "--harness", "codex", "--rooms", "*"},
		{"key", "gen", "--config-dir", cfgDirA, "--name", "key-rev", "--harness", "codex", "--rooms", "*"},
		{"key", "revoke", "--config-dir", cfgDirA, "--name", "key-rev"},
	} {
		if code, _, errOut := runAlchatCmd(t, bin, envA, "", args...); code != 0 {
			t.Fatalf("provision %v failed (%d): %s", args, code, errOut)
		}
	}

	// Start Daemon B (PNX1 ingress) and mock ndx-netd broker.
	daemonB := startP06RemoteDaemon(t, sockB)
	t.Cleanup(func() { daemonB.Stop(t) })
	broker := startMockNDXNetd(t, brokerSock, sockB)

	// Start Daemon A (real alchat serve binary with --ndx-broker-socket + --peer-alias).
	daemonA := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDirA,
		"--socket", sockA,
		"--log-format", "json",
		"--log-level", "debug",
		"--ndx-broker-socket", brokerSock,
		"--peer-alias", "peer-b="+p06RemoteNDIStr,
	)
	waitSocketReady(t, sockA)
	var stopOnce sync.Once
	stopDaemonA := func() {
		stopOnce.Do(func() { daemonA.stop(t) })
	}
	t.Cleanup(stopDaemonA)

	// -----------------------------------------------------------------------
	// Gate 2a: Dual-daemon cross-host E2E (say, rooms, who, read, tail, wait, ask, watch, C2 dedup, ndi: origin)
	// -----------------------------------------------------------------------
	t.Run("cross_host_say_rooms_who_read_tail_dedup", func(t *testing.T) {
		const sentinelBody = "SENTINEL_SECRET_BODY_P06S02"
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dev", "--from", "alice",
			"--op-id", "op-dedup-1", sentinelBody,
		)
		if code != 0 {
			t.Fatalf("say --peer failed (%d): stdout=%s stderr=%s", code, out, errOut)
		}
		var postResp struct {
			Message struct {
				Seq    uint64 `json:"seq"`
				From   string `json:"from"`
				Text   string `json:"text"`
				Origin struct {
					Type     string `json:"type"`
					DeviceID string `json:"device_id"`
				} `json:"origin"`
			} `json:"message"`
			Deduplicated bool `json:"deduplicated"`
		}
		if err := json.Unmarshal([]byte(out), &postResp); err != nil {
			t.Fatalf("unmarshal say output: %v (%s)", err, out)
		}
		if postResp.Message.Seq != 1 || postResp.Message.Text != sentinelBody || postResp.Deduplicated {
			t.Fatalf("unexpected postResp: %+v", postResp)
		}
		if postResp.Message.Origin.Type != "ndx_ip" || postResp.Message.Origin.DeviceID != p06LocalNDIStr {
			t.Fatalf("expected ndi: origin %s, got %+v", p06LocalNDIStr, postResp.Message.Origin)
		}

		// C2 retry deduplication with same --op-id.
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dev", "--from", "alice",
			"--op-id", "op-dedup-1", sentinelBody,
		)
		if code != 0 {
			t.Fatalf("say retry --peer failed (%d): %s", code, errOut)
		}
		var retryResp struct {
			Message struct {
				Seq uint64 `json:"seq"`
			} `json:"message"`
			Deduplicated bool `json:"deduplicated"`
		}
		if err := json.Unmarshal([]byte(out), &retryResp); err != nil {
			t.Fatalf("unmarshal retry output: %v", err)
		}
		if !retryResp.Deduplicated || retryResp.Message.Seq != 1 {
			t.Fatalf("expected deduplicated seq=1, got %+v", retryResp)
		}

		// rooms --peer
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b",
		)
		if code != 0 || !strings.Contains(out, `"dev"`) {
			t.Fatalf("rooms --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// read --since 0 --peer
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dev", "--since", "0",
		)
		if code != 0 || !strings.Contains(out, sentinelBody) {
			t.Fatalf("read --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// read --tail 1 --peer
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dev", "--tail", "1",
		)
		if code != 0 || !strings.Contains(out, sentinelBody) {
			t.Fatalf("tail --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// who --peer
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"who", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dev",
		)
		if code != 0 || !strings.Contains(out, `"peers"`) {
			t.Fatalf("who --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// SEC-05 log audit: neither Daemon A nor Daemon B logs contain sentinelBody or passphrase.
		logA := daemonA.stderr.String()
		logB := daemonB.logs.String()
		for _, forbidden := range []string{sentinelBody, testPassphrase} {
			if strings.Contains(logA, forbidden) {
				t.Fatalf("SEC-05 VIOLATION: Daemon A logs contain %q", forbidden)
			}
			if strings.Contains(logB, forbidden) {
				t.Fatalf("SEC-05 VIOLATION: Daemon B logs contain %q", forbidden)
			}
		}
	})

	t.Run("cross_host_wait_ask_watch", func(t *testing.T) {
		// Wait until Daemon B sees alice's question in askroom before bob replies.
		go func() {
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				if r, err := daemonB.hub.Read(hub.ReadRequest{Room: "askroom", Since: 0, Limit: 10}); err == nil && len(r.Messages) > 0 {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			_, _ = daemonB.hub.Post(hub.PostRequest{
				Room:   "askroom",
				From:   "bob",
				To:     "alice",
				Text:   "answer-from-b",
				Kind:   hub.KindDecision,
				Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
			})
		}()

		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "askroom", "--from", "alice", "--timeout", "5", "question-for-b",
		)
		if code != 0 || !strings.Contains(out, "answer-from-b") {
			t.Fatalf("ask --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// wait --peer
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "waitroom",
			From:   "bob",
			Text:   "wait-msg-1",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "waitroom", "--from", "alice", "--since", "0", "--timeout", "2",
		)
		if code != 0 || !strings.Contains(out, "wait-msg-1") {
			t.Fatalf("wait --peer failed (%d): out=%s err=%s", code, out, errOut)
		}

		// watch --peer NDJSON streaming (terminated cleanly via SIGINT after receiving message).
		watchCmd := exec.Command(bin,
			"watch", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "watchroom", "--from", "alice", "--since", "0",
		)
		watchCmd.Env = envA
		stdoutPipe, err := watchCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("watch stdout pipe: %v", err)
		}
		if err := watchCmd.Start(); err != nil {
			t.Fatalf("start watch: %v", err)
		}
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "watchroom",
			From:   "bob",
			Text:   "watch-stream-msg",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		lineCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			if sc.Scan() {
				lineCh <- sc.Text()
			}
		}()
		select {
		case line := <-lineCh:
			if !strings.Contains(line, "watch-stream-msg") {
				t.Fatalf("unexpected watch NDJSON line: %s", line)
			}
		case <-time.After(5 * time.Second):
			_ = watchCmd.Process.Kill()
			t.Fatal("timed out waiting for watch --peer NDJSON event")
		}
		_ = watchCmd.Process.Signal(syscall.SIGINT)
		_ = watchCmd.Wait()
	})

	// -----------------------------------------------------------------------
	// Known-Bad Controls 3a - 3f
	// -----------------------------------------------------------------------
	t.Run("3a_clear_peer_rejected_locally_zero_broker_calls", func(t *testing.T) {
		before := broker.callCount.Load()
		for _, args := range [][]string{
			{"clear", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "dev", "--peer", "peer-b"},
			{"clear", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--all", "--peer", "peer-b"},
			{"clear", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "dev", "--direct-broker", brokerSock, "--peer", "peer-b"},
		} {
			code, _, _ := runAlchatCmd(t, bin, envA, "", args...)
			if code != 1 {
				t.Fatalf("3a %v: expected exit 1, got %d", args, code)
			}
		}
		after := broker.callCount.Load()
		if after != before {
			t.Fatalf("3a VIOLATION: broker call count increased from %d to %d", before, after)
		}
		// Daemon B's room messages remain intact.
		readResp, err := daemonB.hub.Read(hub.ReadRequest{Room: "dev", Since: 0, Limit: 10})
		if err != nil || len(readResp.Messages) == 0 {
			t.Fatalf("3a VIOLATION: Daemon B room dev modified: len=%d err=%v", len(readResp.Messages), err)
		}
	})

	t.Run("3b_unauthenticated_local_client_rejected_before_broker", func(t *testing.T) {
		before := broker.callCount.Load()
		for _, args := range [][]string{
			{"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--insecure-no-auth", "--peer", "peer-b"},
			{"say", "--config-dir", cfgDirA, "--socket", sockA, "--insecure-no-auth", "--peer", "peer-b", "--room", "dev", "--from", "rogue", "hi"},
			{"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-rev", "--peer", "peer-b"},
		} {
			code, _, _ := runAlchatCmd(t, bin, envA, "", args...)
			if code != 1 {
				t.Fatalf("3b %v: expected exit 1, got %d", args, code)
			}
		}
		after := broker.callCount.Load()
		if after != before {
			t.Fatalf("3b VIOLATION: unauthenticated client reached broker (%d -> %d)", before, after)
		}
	})

	t.Run("3c_mid_wait_cli_kill_aborts_broker_poll_loop", func(t *testing.T) {
		waitBefore := broker.waitCount.Load()
		waitCmd := exec.Command(bin,
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "killroom", "--from", "liaison", "--since", "0", "--timeout", "60",
		)
		waitCmd.Env = envA
		if err := waitCmd.Start(); err != nil {
			t.Fatalf("start wait: %v", err)
		}
		// Wait until mock ndx-netd receives the initial C1 wait hop.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if broker.waitCount.Load() > waitBefore {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if broker.waitCount.Load() <= waitBefore {
			_ = waitCmd.Process.Kill()
			t.Fatal("3c: mock ndx-netd never received initial wait hop")
		}

		// Kill CLI mid-wait.
		_ = waitCmd.Process.Kill()
		_ = waitCmd.Wait()

		// Confirm Daemon B drops remote listening presence promptly (< 1s) and no further wait hops occur.
		snapCount := broker.waitCount.Load()
		dropped := false
		dropDeadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(dropDeadline) {
			whoResp, err := daemonB.hub.Who("killroom")
			if err == nil && len(whoResp.Peers) == 0 {
				dropped = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !dropped {
			t.Fatalf("3c VIOLATION: Daemon B did not drop remote listening presence promptly")
		}
		time.Sleep(250 * time.Millisecond)
		if broker.waitCount.Load() != snapCount {
			t.Fatalf("3c VIOLATION: broker wait count continued after kill (%d -> %d)", snapCount, broker.waitCount.Load())
		}
	})

	t.Run("3d_c1_only_grant_rejects_remote_say_403", func(t *testing.T) {
		broker.c1OnlyMode.Store(true)
		defer broker.c1OnlyMode.Store(false)

		code, _, errOut := runAlchatCmd(t, bin, envA, "",
			"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b",
		)
		if code != 0 {
			t.Fatalf("3d rooms expected exit 0, got %d: %s", code, errOut)
		}

		code, _, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "c1only", "--from", "liaison", "blocked",
		)
		if code != 1 || !strings.Contains(errOut, "403") || !strings.Contains(errOut, "DENIED") {
			t.Fatalf("3d say expected exit 1 with 403 DENIED, got code=%d err=%s", code, errOut)
		}
	})

	t.Run("3e_stale_overlay_view_returns_503", func(t *testing.T) {
		broker.staleMode.Store(true)
		defer broker.staleMode.Store(false)

		code, _, errOut := runAlchatCmd(t, bin, envA, "",
			"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b",
		)
		if code != 1 || !strings.Contains(errOut, "503") || !strings.Contains(errOut, "STALE") {
			t.Fatalf("3e expected exit 1 with 503 STALE, got code=%d err=%s", code, errOut)
		}
	})

	t.Run("3f_remote_daemon_restart_triggers_immediate_reset_exit_3", func(t *testing.T) {
		cursorFile := filepath.Join(dir, "peer-b-cursor.json")
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "resetroom",
			From:   "bob",
			Text:   "before-restart",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		code, _, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "resetroom", "--since", "0", "--cursor-file", cursorFile,
		)
		if code != 0 {
			t.Fatalf("3f seed read failed (%d): %s", code, errOut)
		}

		// Restart Daemon B with a new Hub (new epoch_id, empty room).
		daemonB.Stop(t)
		daemonB = startP06RemoteDaemon(t, sockB)
		broker.SetTargetSock(sockB)

		start := time.Now()
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "resetroom", "--from", "liaison",
			"--cursor-file", cursorFile, "--timeout", "30",
		)
		elapsed := time.Since(start)
		if code != 3 {
			t.Fatalf("3f expected exit 3, got %d (out=%s err=%s)", code, out, errOut)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("3f expected immediate reset (<3s), took %s", elapsed)
		}
		var resetResp struct {
			Status      string `json:"status"`
			CursorReset bool   `json:"cursor_reset"`
		}
		if err := json.Unmarshal([]byte(out), &resetResp); err != nil {
			t.Fatalf("3f unmarshal output: %v (%s)", err, out)
		}
		if resetResp.Status != "reset" || !resetResp.CursorReset {
			t.Fatalf("3f expected status=reset and cursor_reset=true, got: %s", out)
		}
	})

	// -----------------------------------------------------------------------
	// F03: Multi-room --peer Wait, Watch, and --cursor-file cursor advancement
	// -----------------------------------------------------------------------
	t.Run("multi_room_peer_wait_watch_and_cursor_file", func(t *testing.T) {
		cursorFile := filepath.Join(dir, "mr-peer-cursor.json")

		// Seed ready room (mr-ready-b) with seq=1 while mr-quiet-a stays empty.
		_, err := daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-ready-b",
			From:   "bob",
			Text:   "ready-b-msg-1",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		if err != nil {
			t.Fatalf("seed mr-ready-b: %v", err)
		}

		// With timeout <= 1.5s, mr-quiet-a MUST NOT starve mr-ready-b.
		start := time.Now()
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--rooms", "mr-quiet-a,mr-ready-b",
			"--from", "alice", "--since", "0", "--timeout", "1.5",
			"--cursor-file", cursorFile,
		)
		elapsed := time.Since(start)
		if code != 0 || !strings.Contains(out, "ready-b-msg-1") {
			t.Fatalf("multi-room wait failed (%d): out=%s err=%s", code, out, errOut)
		}
		if elapsed > 1*time.Second {
			t.Fatalf("multi-room wait took %s (expected immediate non-blocking sweep)", elapsed)
		}
		var mrOut1 struct {
			Status   string `json:"status"`
			Messages []struct {
				Room string `json:"room"`
				Seq  uint64 `json:"seq"`
			} `json:"messages"`
			Cursors map[string]struct {
				NextSeq uint64 `json:"next_seq"`
			} `json:"cursors"`
		}
		if err := json.Unmarshal([]byte(out), &mrOut1); err != nil {
			t.Fatalf("unmarshal multi-room wait 1: %v (%s)", err, out)
		}
		if mrOut1.Cursors["mr-quiet-a"].NextSeq != 0 || mrOut1.Cursors["mr-ready-b"].NextSeq != 1 {
			t.Fatalf("unexpected multi-room cursors after step 1: %+v", mrOut1.Cursors)
		}

		// Step 2: Post a self-filtered message to mr-quiet-a (from=alice) and a target
		// message to mr-ready-b (seq=2), then wait with --exclude-self --cursor-file.
		// Both mr-quiet-a (next_seq=1) and mr-ready-b (next_seq=2) must advance!
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-quiet-a",
			From:   "alice",
			Text:   "self-filtered-in-a",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-ready-b",
			From:   "bob",
			Text:   "ready-b-msg-2",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--rooms", "mr-quiet-a,mr-ready-b",
			"--from", "alice", "--exclude-self", "--timeout", "1.5",
			"--cursor-file", cursorFile,
		)
		if code != 0 || !strings.Contains(out, "ready-b-msg-2") {
			t.Fatalf("multi-room wait step 2 failed (%d): out=%s err=%s", code, out, errOut)
		}
		var mrOut2 struct {
			Cursors map[string]struct {
				NextSeq uint64 `json:"next_seq"`
			} `json:"cursors"`
		}
		if err := json.Unmarshal([]byte(out), &mrOut2); err != nil {
			t.Fatalf("unmarshal multi-room wait 2: %v", err)
		}
		if mrOut2.Cursors["mr-quiet-a"].NextSeq != 1 || mrOut2.Cursors["mr-ready-b"].NextSeq != 2 {
			t.Fatalf("expected cursors mr-quiet-a=1, mr-ready-b=2, got %+v", mrOut2.Cursors)
		}

		// Step 3: Post another self-filtered message to mr-quiet-a (seq=2), let wait time out,
		// and verify TIMEOUT response + cursorFile both advance mr-quiet-a to 2.
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-quiet-a",
			From:   "alice",
			Text:   "self-filtered-timeout-in-a",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--rooms", "mr-quiet-a,mr-ready-b",
			"--from", "alice", "--exclude-self", "--timeout", "300ms",
			"--cursor-file", cursorFile,
		)
		if code != 0 {
			t.Fatalf("multi-room wait timeout failed (%d): out=%s err=%s", code, out, errOut)
		}
		var mrTimeout struct {
			Status  string `json:"status"`
			Cursors map[string]struct {
				NextSeq uint64 `json:"next_seq"`
			} `json:"cursors"`
		}
		if err := json.Unmarshal([]byte(out), &mrTimeout); err != nil {
			t.Fatalf("unmarshal multi-room timeout: %v", err)
		}
		if mrTimeout.Status != "timeout" {
			t.Fatalf("expected timeout status, got %+v", mrTimeout)
		}
		if mrTimeout.Cursors["mr-quiet-a"].NextSeq != 2 || mrTimeout.Cursors["mr-ready-b"].NextSeq != 2 {
			t.Fatalf("expected timeout cursors mr-quiet-a=2, mr-ready-b=2, got %+v", mrTimeout.Cursors)
		}
		rawCF, err := os.ReadFile(cursorFile)
		if err != nil {
			t.Fatalf("read cursor file: %v", err)
		}
		var cf struct {
			Cursors map[string]uint64 `json:"cursors"`
		}
		if err := json.Unmarshal(rawCF, &cf); err != nil {
			t.Fatalf("unmarshal cursor file: %v", err)
		}
		if cf.Cursors["mr-quiet-a"] != 2 || cf.Cursors["mr-ready-b"] != 2 {
			t.Fatalf("expected persisted cursor file mr-quiet-a=2, mr-ready-b=2, got %+v", cf.Cursors)
		}

		// Step 4: Multi-room --peer watch with quiet room 1 (mr-w1) and ready room 2 (mr-w2)
		// must emit mr-w2 immediately without blocking 2s on mr-w1, then receive mr-w1.
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-w2",
			From:   "bob",
			Text:   "watch-mr-w2-ready",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		watchCmd := exec.Command(bin,
			"watch", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--rooms", "mr-w1,mr-w2", "--from", "alice", "--since", "0",
		)
		watchCmd.Env = envA
		stdoutPipe, err := watchCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("multi-room watch stdout pipe: %v", err)
		}
		watchStart := time.Now()
		if err := watchCmd.Start(); err != nil {
			t.Fatalf("start multi-room watch: %v", err)
		}
		lineCh := make(chan string, 4)
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			for sc.Scan() {
				lineCh <- sc.Text()
			}
		}()

		select {
		case line1 := <-lineCh:
			if !strings.Contains(line1, "watch-mr-w2-ready") {
				_ = watchCmd.Process.Kill()
				t.Fatalf("unexpected first multi-room watch line: %s", line1)
			}
			if elapsed := time.Since(watchStart); elapsed > 1200*time.Millisecond {
				_ = watchCmd.Process.Kill()
				t.Fatalf("multi-room watch starved mr-w2 for %s", elapsed)
			}
		case <-time.After(3 * time.Second):
			_ = watchCmd.Process.Kill()
			t.Fatal("timed out waiting for pre-buffered mr-w2 watch event")
		}

		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room:   "mr-w1",
			From:   "bob",
			Text:   "watch-mr-w1-live",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: 1000, KeyID: "local-b"},
		})
		select {
		case line2 := <-lineCh:
			if !strings.Contains(line2, "watch-mr-w1-live") {
				_ = watchCmd.Process.Kill()
				t.Fatalf("unexpected second multi-room watch line: %s", line2)
			}
		case <-time.After(3 * time.Second):
			_ = watchCmd.Process.Kill()
			t.Fatal("timed out waiting for live mr-w1 watch event")
		}
		_ = watchCmd.Process.Signal(syscall.SIGINT)
		_ = watchCmd.Wait()
	})

	// -----------------------------------------------------------------------
	// Gate 2b: Secondary --direct-broker & ALCHAT_DIRECT_BROKER with Daemon A stopped
	// -----------------------------------------------------------------------
	t.Run("direct_broker_one_shot_without_daemon_a", func(t *testing.T) {
		stopDaemonA()

		// Fails closed when --peer is omitted (CLI --direct-broker).
		code, _, _ := runAlchatCmd(t, bin, envA, "",
			"rooms", "--direct-broker", brokerSock,
		)
		if code != 1 {
			t.Fatalf("expected --direct-broker without --peer to exit 1, got %d", code)
		}

		// Fails closed when ALCHAT_DIRECT_BROKER is set without --peer (known-bad control).
		envDirect := append(append([]string(nil), envA...), "ALCHAT_DIRECT_BROKER="+brokerSock)
		beforeCalls := broker.callCount.Load()
		for _, args := range [][]string{
			{"rooms"},
			{"leave", "--room", "direct", "--from", "solo"},
			{"clear", "--room", "direct"},
			{"clear", "--room", "direct", "--peer", p06RemoteNDIStr},
			{"status"},
			{"status", "--peer", p06RemoteNDIStr},
		} {
			code, _, _ := runAlchatCmd(t, bin, envDirect, "", args...)
			if code != 1 {
				t.Fatalf("ALCHAT_DIRECT_BROKER %v expected exit 1, got %d", args, code)
			}
		}
		if after := broker.callCount.Load(); after != beforeCalls {
			t.Fatalf("ALCHAT_DIRECT_BROKER invalid invocations reached broker (%d -> %d)", beforeCalls, after)
		}

		// Succeeds via ALCHAT_DIRECT_BROKER + --peer <ndi> with Daemon A stopped.
		code, out, errOut := runAlchatCmd(t, bin, envDirect, "",
			"say", "--peer", p06RemoteNDIStr,
			"--room", "direct", "--from", "solo", "hello-env-direct",
		)
		if code != 0 || !strings.Contains(out, "hello-env-direct") {
			t.Fatalf("ALCHAT_DIRECT_BROKER say failed (%d): out=%s err=%s", code, out, errOut)
		}

		// CLI --direct-broker overrides ALCHAT_DIRECT_BROKER (pointing to bogus path).
		envBadDirect := append(append([]string(nil), envA...), "ALCHAT_DIRECT_BROKER=/tmp/nonexistent-alchat-brk.sock")
		code, out, errOut = runAlchatCmd(t, bin, envBadDirect, "",
			"read", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
			"--room", "direct", "--since", "0",
		)
		if code != 0 || !strings.Contains(out, "hello-env-direct") {
			t.Fatalf("CLI --direct-broker override failed (%d): out=%s err=%s", code, out, errOut)
		}

		// Succeeds with --peer <ndi> with Daemon A stopped.
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
			"--room", "direct", "--from", "solo", "hello-direct",
		)
		if code != 0 || !strings.Contains(out, "hello-direct") {
			t.Fatalf("direct-broker say failed (%d): out=%s err=%s", code, out, errOut)
		}

		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"read", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
			"--room", "direct", "--since", "0",
		)
		if code != 0 || !strings.Contains(out, "hello-direct") {
			t.Fatalf("direct-broker read failed (%d): out=%s err=%s", code, out, errOut)
		}

		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"rooms", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
		)
		if code != 0 || !strings.Contains(out, `"direct"`) {
			t.Fatalf("direct-broker rooms failed (%d): out=%s err=%s", code, out, errOut)
		}
	})
}

func waitSocketReady(t *testing.T, sockPath string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", sockPath, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("socket %q not ready within 5s", sockPath)
}

func (d *p04Daemon) stop(t *testing.T) {
	t.Helper()
	if d == nil || d.cmd == nil || d.cmd.Process == nil {
		return
	}
	_ = d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.done:
	case <-time.After(3 * time.Second):
		_ = d.cmd.Process.Kill()
		<-d.done
	}
}

var _ = strconv.Itoa
var _ = bytes.Compare
