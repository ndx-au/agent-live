//go:build unix

package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/platform"
	"github.com/ndx-au/agent-live/internal/pnx1"
	"github.com/ndx-au/agent-live/internal/uds"
)

func p05DeviceID(seed byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	if raw[0] == 0 {
		raw[0] = 1
	}
	return "ndi:" + strings.ToLower(enc.EncodeToString(raw[:]))
}

func p05C1Meta(deviceID, path string, remainingMS uint64) pnx1.RequestMeta {
	return pnx1.RequestMeta{
		Peer: pnx1.Peer{
			DeviceID:    deviceID,
			Incarnation: strings.Repeat("02", 32),
			Network:     strings.Repeat("03", 32),
			Capability:  strings.Repeat("04", 32),
			Grant:       strings.Repeat("05", 32),
			Generation:  "1",
			ExpiresAt:   2000000000,
		},
		Service: pnx1.Service{
			Name:        "agent-live-read",
			Action:      "read",
			Consequence: 1,
			Port:        7443,
			Protocol:    6,
		},
		Request: pnx1.Request{
			Method:  "GET",
			Path:    path,
			Query:   "",
			Headers: pnx1.Headers{},
		},
		RemainingMS: remainingMS,
	}
}

func p05C2Meta(deviceID, path, opID string, remainingMS uint64) pnx1.RequestMeta {
	return pnx1.RequestMeta{
		Peer: pnx1.Peer{
			DeviceID:    deviceID,
			Incarnation: strings.Repeat("02", 32),
			Network:     strings.Repeat("03", 32),
			Capability:  strings.Repeat("04", 32),
			Grant:       strings.Repeat("05", 32),
			Generation:  "1",
			ExpiresAt:   2000000000,
		},
		Service: pnx1.Service{
			Name:        "agent-live-write",
			Action:      "post",
			Consequence: 2,
			Port:        7444,
			Protocol:    6,
		},
		Request: pnx1.Request{
			Method:      "POST",
			Path:        path,
			Query:       "",
			OperationID: opID,
			Headers: pnx1.Headers{
				"content-type": {"application/json"},
			},
		},
		RemainingMS: remainingMS,
	}
}

func pnx1Call(t *testing.T, sockPath string, meta pnx1.RequestMeta, body []byte) (pnx1.ResponseMeta, []byte) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial pnx1 %s: %v", sockPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := pnx1.WriteRequest(conn, meta, body); err != nil {
		t.Fatalf("WriteRequest(%s %s): %v", meta.Request.Method, meta.Request.Path, err)
	}
	respMeta, respBody, err := pnx1.ReadResponse(conn)
	if err != nil {
		t.Fatalf("ReadResponse(%s %s): %v", meta.Request.Method, meta.Request.Path, err)
	}
	return respMeta, respBody
}

func TestBuildSandboxConfigM3Ingress(t *testing.T) {
	dir := shortTestDir(t)
	otherDir := filepath.Join(dir, "in")
	primary, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(dir, "p.sock")})
	if err != nil {
		t.Fatalf("Listen primary: %v", err)
	}
	defer primary.Close()
	ingressOther, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(otherDir, "in.sock")})
	if err != nil {
		t.Fatalf("Listen ingress: %v", err)
	}
	defer ingressOther.Close()

	cfg := &config.ServeConfig{ConfigDir: filepath.Join(dir, "cfg")}
	ts := &transportSet{primary: primary, ndxIngress: ingressOther}
	sc := buildSandboxConfig(cfg, ts)
	plan := platform.BuildOpenBSDSandboxPlan(sc)

	var rwcDirs []string
	for _, u := range plan.Unveils {
		if u.Perms == "rwc" {
			rwcDirs = append(rwcDirs, u.Path)
		}
	}
	if strings.Join(rwcDirs, ",") != strings.Join([]string{dir, otherDir}, ",") {
		t.Fatalf("rwc unveils = %v, want [%s %s]", rwcDirs, dir, otherDir)
	}
	if got := strings.Join(ts.endpoints(), ","); got != "unix://"+primary.Path()+",pnx1://"+ingressOther.Path() {
		t.Fatalf("endpoints = %q", got)
	}
}

func TestBuildSandboxConfigM3BrokerSocket(t *testing.T) {
	dir := shortTestDir(t)
	primary, err := uds.Listen(uds.ListenOptions{SocketPath: filepath.Join(dir, "p.sock")})
	if err != nil {
		t.Fatalf("Listen primary: %v", err)
	}
	defer primary.Close()

	brokerSock := "/run/ndx-netd/broker.sock"
	cfg := &config.ServeConfig{
		ConfigDir:       filepath.Join(dir, "cfg"),
		NDXBrokerSocket: brokerSock,
	}
	ts := &transportSet{primary: primary}
	sc := buildSandboxConfig(cfg, ts)
	plan := platform.BuildOpenBSDSandboxPlan(sc)

	foundBroker := false
	for _, u := range plan.Unveils {
		if u.Path == brokerSock {
			if u.Perms != "w" {
				t.Fatalf("broker socket unveil perms = %q, want %q", u.Perms, "w")
			}
			foundBroker = true
		}
		if u.Path == "/run/ndx-netd" {
			t.Fatalf("unexpected broad unveil of broker parent directory %q in %+v", u.Path, plan.Unveils)
		}
	}
	if !foundBroker {
		t.Fatalf("broker socket %q missing from OpenBSD unveil plan: %+v", brokerSock, plan.Unveils)
	}
}

func TestP05RealBinaryIngressE2EAndKnownBadControls(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	sockPath := filepath.Join(dir, "live.sock")
	ingressPath := filepath.Join(dir, "in.sock")
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}

	euid := os.Geteuid()
	peerA := p05DeviceID(0x11)
	peerB := p05DeviceID(0x22)

	d := startP04Daemon(t, bin, filteredBaseEnv(),
		"--config-dir", cfgDir,
		"--socket", sockPath,
		"--ndx-ingress-socket", ingressPath,
		"--ndx-ingress-uid", stringFromInt(euid),
		"--allow-peer", peerA,
		"--insecure-no-auth",
		"--log-format", "json",
		"--log-level", "debug",
		"--drain-timeout", "2s",
	)
	waitForServing(t, sockPath, 5*time.Second)

	// Connect local UDS gRPC client.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	grpcConn, err := grpcserver.DialUnix(sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer grpcConn.Close()
	client := agentlivev1.NewChatServiceClient(grpcConn)

	// Verify Status lists pnx1:// endpoint.
	statusResp, err := client.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	foundPNX1 := false
	for _, ep := range statusResp.GetEndpoints() {
		if ep == "pnx1://"+ingressPath {
			foundPNX1 = true
		}
	}
	if !foundPNX1 {
		t.Fatalf("Status endpoints missing pnx1://%s: %v", ingressPath, statusResp.GetEndpoints())
	}

	// Local UDS gRPC posts a message with a canary secret body & note (SEC-05 audit).
	const canaryBody = "CANARY_SECRET_BODY_DO_NOT_LOG"
	const canaryNote = "CANARY_SECRET_NOTE_DO_NOT_LOG"
	sayResp, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "room-a",
		From: "local-agent",
		Text: canaryBody,
		Kind: agentlivev1.MessageKind_MESSAGE_KIND_CHAT,
		Note: canaryNote,
	})
	if err != nil {
		t.Fatalf("local Post: %v", err)
	}
	if sayResp.GetMessage().GetSeq() != 1 {
		t.Fatalf("expected seq=1, got %d", sayResp.GetMessage().GetSeq())
	}

	// 1. PNX1 GET /v1/rooms
	rm, body := pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms", 5000), nil)
	if rm.Status != 200 || !strings.Contains(string(body), `"room-a"`) {
		t.Fatalf("GET /v1/rooms: status=%d body=%s", rm.Status, body)
	}

	// 2. PNX1 GET /v1/rooms/room-a/who
	rm, body = pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms/room-a/who", 5000), nil)
	if rm.Status != 200 || !strings.Contains(string(body), `"local-agent"`) {
		t.Fatalf("GET /who: status=%d body=%s", rm.Status, body)
	}

	// 3. PNX1 GET /v1/rooms/room-a/tail/10
	rm, body = pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms/room-a/tail/10", 5000), nil)
	if rm.Status != 200 || !strings.Contains(string(body), canaryBody) {
		t.Fatalf("GET /tail/10: status=%d body=%s", rm.Status, body)
	}

	// 4. PNX1 GET /v1/rooms/room-a/messages/0/10
	rm, body = pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms/room-a/messages/0/10", 5000), nil)
	if rm.Status != 200 || !strings.Contains(string(body), canaryBody) {
		t.Fatalf("GET /messages/0/10: status=%d body=%s", rm.Status, body)
	}

	// 5. PNX1 POST /v1/rooms/room-a/messages (C2) + idempotent replay
	postPayload := []byte(`{"from":"remote-a","text":"hello from peerA","kind":"chat"}`)
	rm, body = pnx1Call(t, ingressPath, p05C2Meta(peerA, "/v1/rooms/room-a/messages", "op-1", 5000), postPayload)
	if rm.Status != 201 && rm.Status != 200 {
		t.Fatalf("POST /messages: status=%d body=%s", rm.Status, body)
	}
	var postObj struct {
		Message struct {
			Seq    uint64 `json:"seq"`
			Origin struct {
				Type     string `json:"type"`
				DeviceID string `json:"device_id"`
			} `json:"origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body, &postObj); err != nil {
		t.Fatalf("decode POST response: %v (%s)", err, body)
	}
	if postObj.Message.Seq != 2 || postObj.Message.Origin.Type != "ndx_ip" || postObj.Message.Origin.DeviceID != peerA {
		t.Fatalf("unexpected POST message: %+v", postObj)
	}

	// Idempotent replay with same (room, peer.device_id, operation_id)
	rm2, body2 := pnx1Call(t, ingressPath, p05C2Meta(peerA, "/v1/rooms/room-a/messages", "op-1", 5000), postPayload)
	var postObj2 struct {
		Deduplicated bool `json:"deduplicated"`
		Message      struct {
			Seq    uint64 `json:"seq"`
			Origin struct {
				Type     string `json:"type"`
				DeviceID string `json:"device_id"`
			} `json:"origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal(body2, &postObj2); err != nil {
		t.Fatalf("decode replay response: %v (%s)", err, body2)
	}
	if rm2.Status != 200 || !postObj2.Deduplicated || postObj2.Message.Seq != postObj.Message.Seq || postObj2.Message.Origin != postObj.Message.Origin {
		t.Fatalf("idempotent replay mismatch: status=%d body=%s", rm2.Status, body2)
	}

	// Local UDS gRPC reader sees immutable ndx_ip(peerA) origin.
	readResp, err := client.Read(ctx, &agentlivev1.ReadRequest{Room: "room-a", Since: 1, Limit: 10})
	if err != nil {
		t.Fatalf("local Read: %v", err)
	}
	if len(readResp.GetMessages()) != 1 {
		t.Fatalf("expected 1 new message, got %d", len(readResp.GetMessages()))
	}
	gotMsg := readResp.GetMessages()[0]
	if gotMsg.GetOrigin().GetNdxIp() == nil || gotMsg.GetOrigin().GetNdxIp().GetDeviceId() != peerA {
		t.Fatalf("unexpected local gRPC origin: %+v", gotMsg.GetOrigin())
	}

	// 6. Wait clamping: remaining_ms <= 2000 -> immediate 0ms timeout
	start := time.Now()
	rm, body = pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms/room-a/wait/2/5000", 1500), nil)
	if rm.Status != 200 || !strings.Contains(string(body), `"timeout"`) || time.Since(start) > 1*time.Second {
		t.Fatalf("remaining_ms<=2000 wait failed: status=%d elapsed=%s body=%s", rm.Status, time.Since(start), body)
	}

	// 7. Wait since > latest_seq -> immediate 0ms cursor_reset
	start = time.Now()
	rm, body = pnx1Call(t, ingressPath, p05C1Meta(peerA, "/v1/rooms/room-a/wait/999/5000", 10000), nil)
	if rm.Status != 200 || !strings.Contains(string(body), `"cursor_reset"`) || time.Since(start) > 1*time.Second {
		t.Fatalf("cursor_reset wait failed: status=%d elapsed=%s body=%s", rm.Status, time.Since(start), body)
	}

	// 8. Blocking wait + FR-14 presence attribution + wake on local gRPC Say
	waitConn, err := net.DialTimeout("unix", ingressPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial blocking wait: %v", err)
	}
	if err := pnx1.WriteRequest(waitConn, p05C1Meta(peerA, "/v1/rooms/room-a/wait/2/10000", 30000), nil); err != nil {
		t.Fatalf("WriteRequest blocking wait: %v", err)
	}

	// Poll Who until FR-14 listening presence for peerA appears.
	deadline := time.Now().Add(3 * time.Second)
	foundListening := false
	for time.Now().Before(deadline) {
		whoResp, err := client.Who(ctx, &agentlivev1.WhoRequest{Room: "room-a"})
		if err == nil {
			for _, p := range whoResp.GetPeers() {
				if p.GetOrigin().GetNdxIp() != nil &&
					p.GetOrigin().GetNdxIp().GetDeviceId() == peerA &&
					p.GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING &&
					p.GetFrom() == "remote-a" {
					foundListening = true
					break
				}
			}
		}
		if foundListening {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !foundListening {
		_ = waitConn.Close()
		t.Fatal("FR-14 listening presence for peerA not observed in Who")
	}

	if _, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "room-a",
		From: "local-agent",
		Text: "wake up remote",
	}); err != nil {
		_ = waitConn.Close()
		t.Fatalf("Post wake: %v", err)
	}
	rm, body = func() (pnx1.ResponseMeta, []byte) {
		defer waitConn.Close()
		_ = waitConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		m, b, e := pnx1.ReadResponse(waitConn)
		if e != nil {
			t.Fatalf("ReadResponse wake: %v", e)
		}
		return m, b
	}()
	if rm.Status != 200 || !strings.Contains(string(body), `"wake up remote"`) {
		t.Fatalf("blocking wait wake failed: status=%d body=%s", rm.Status, body)
	}

	// Known-bad control (4c): Disallowed ndi: peer returns 403.
	rm, _ = pnx1Call(t, ingressPath, p05C1Meta(peerB, "/v1/rooms", 5000), nil)
	if rm.Status != 403 {
		t.Fatalf("4c: expected 403 for disallowed peer, got %d", rm.Status)
	}

	// Known-bad control (4d): clear strictly refused (404) on ingress.
	rm, _ = pnx1Call(t, ingressPath, p05C2Meta(peerA, "/v1/rooms/room-a/clear", "op-clr-1", 5000), []byte(`{}`))
	if rm.Status != 404 {
		t.Fatalf("4d: expected 404 for /v1/rooms/room-a/clear, got %d", rm.Status)
	}
	rm, _ = pnx1Call(t, ingressPath, p05C2Meta(peerA, "/v1/clear", "op-clr-2", 5000), []byte(`{}`))
	if rm.Status != 404 {
		t.Fatalf("4d: expected 404 for /v1/clear, got %d", rm.Status)
	}

	// Known-bad control (4e): Closing PNX1 request stream mid-wait cancels dispatch immediately and drops FR-14 presence.
	cancelConn, err := net.DialTimeout("unix", ingressPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 4e: %v", err)
	}
	if err := pnx1.WriteRequest(cancelConn, p05C1Meta(peerA, "/v1/rooms/room-a/wait/3/10000", 30000), nil); err != nil {
		t.Fatalf("WriteRequest 4e: %v", err)
	}
	// Wait until listening presence is active, then close stream.
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		whoResp, err := client.Who(ctx, &agentlivev1.WhoRequest{Room: "room-a"})
		if err == nil {
			active := false
			for _, p := range whoResp.GetPeers() {
				if p.GetOrigin().GetNdxIp() != nil &&
					p.GetOrigin().GetNdxIp().GetDeviceId() == peerA &&
					p.GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
					active = true
				}
			}
			if active {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cancelConn.Close()
	// Presence must drop promptly.
	deadline = time.Now().Add(2 * time.Second)
	dropped := false
	for time.Now().Before(deadline) {
		whoResp, err := client.Who(ctx, &agentlivev1.WhoRequest{Room: "room-a"})
		if err == nil {
			stillListening := false
			for _, p := range whoResp.GetPeers() {
				if p.GetOrigin().GetNdxIp() != nil &&
					p.GetOrigin().GetNdxIp().GetDeviceId() == peerA &&
					p.GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
					stillListening = true
				}
			}
			if !stillListening {
				dropped = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !dropped {
		t.Fatal("4e: FR-14 listening presence did not drop after PNX1 stream close")
	}

	// Graceful shutdown: blocked PNX1 wait wakes with shutting_down and ingress socket is unlinked.
	shutConn, err := net.DialTimeout("unix", ingressPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial shutdown wait: %v", err)
	}
	defer shutConn.Close()
	if err := pnx1.WriteRequest(shutConn, p05C1Meta(peerA, "/v1/rooms/room-a/wait/3/10000", 30000), nil); err != nil {
		t.Fatalf("WriteRequest shutdown wait: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	_ = shutConn.SetReadDeadline(time.Now().Add(4 * time.Second))
	rm, body, err = pnx1.ReadResponse(shutConn)
	if err != nil {
		t.Fatalf("ReadResponse on SIGTERM: %v", err)
	}
	if rm.Status != 200 || !strings.Contains(string(body), `"shutting_down"`) {
		t.Fatalf("expected shutting_down on SIGTERM, got status=%d body=%s", rm.Status, body)
	}
	if err := <-d.done; err != nil {
		t.Fatalf("daemon exited with error: %v\nstderr:\n%s", err, d.stderr.String())
	}
	if _, err := os.Stat(ingressPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ingress socket %s to be unlinked after shutdown, stat err=%v", ingressPath, err)
	}

	// SEC-05 audit: stderr must NEVER contain message body or presence note.
	stderrText := d.stderr.String()
	if strings.Contains(stderrText, canaryBody) || strings.Contains(stderrText, canaryNote) {
		t.Fatalf("SEC-05 violation: secret body or note leaked into stderr logs:\n%s", stderrText)
	}
}

func TestP05KnownBadControls4aAnd4bRealBinary(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}

	// 4a: --ndx-ingress-socket == --socket and == --http-socket fail closed at startup (exit 1).
	for _, args := range [][]string{
		{"serve", "--config-dir", cfgDir, "--insecure-no-auth", "--socket", filepath.Join(dir, "s1.sock"), "--ndx-ingress-socket", filepath.Join(dir, "s1.sock"), "--ndx-ingress-uid", "1000"},
		{"serve", "--config-dir", cfgDir, "--insecure-no-auth", "--socket", filepath.Join(dir, "s1.sock"), "--http-socket", filepath.Join(dir, "h1.sock"), "--ndx-ingress-socket", filepath.Join(dir, "h1.sock"), "--ndx-ingress-uid", "1000"},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Env = filteredBaseEnv()
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Fatalf("4a: expected exit 1 for %v, got err=%v out=%s", args, err, out)
		}
	}

	// 4b: Unauthorized UID connecting to --ndx-ingress-socket is rejected via peercred before reading any frame.
	sockPath := filepath.Join(dir, "live4b.sock")
	ingressPath := filepath.Join(dir, "in4b.sock")
	wrongUID := os.Geteuid() + 1
	d := startP04Daemon(t, bin, filteredBaseEnv(),
		"--config-dir", cfgDir,
		"--socket", sockPath,
		"--ndx-ingress-socket", ingressPath,
		"--ndx-ingress-uid", stringFromInt(wrongUID),
		"--insecure-no-auth",
	)
	waitForServing(t, sockPath, 5*time.Second)

	conn, err := net.DialTimeout("unix", ingressPath, 2*time.Second)
	if err != nil {
		t.Fatalf("4b dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	// Server must close the connection immediately before reading a frame.
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)
	if readErr == nil || !errors.Is(readErr, io.EOF) && !strings.Contains(readErr.Error(), "reset") {
		t.Fatalf("4b: expected EOF/reset on unauthorized peercred, got %v", readErr)
	}

	_ = d.cmd.Process.Signal(syscall.SIGTERM)
	<-d.done
}

func stringFromInt(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
