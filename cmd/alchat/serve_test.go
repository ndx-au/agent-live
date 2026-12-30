package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

var (
	buildBinOnce sync.Once
	builtBinDir  string
	builtBinPath string
	builtBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if builtBinDir != "" {
		_ = os.RemoveAll(builtBinDir)
	}
	os.Exit(code)
}

func buildAlchatBinary(t *testing.T) string {
	t.Helper()
	buildBinOnce.Do(func() {
		dir, err := os.MkdirTemp(os.TempDir(), "alchat-bin-")
		if err != nil {
			builtBinErr = err
			return
		}
		builtBinDir = dir
		binPath := filepath.Join(dir, "alchat")
		cmd := exec.Command("go", "build", "-o", binPath, ".")
		out, err := cmd.CombinedOutput()
		if err != nil {
			builtBinErr = os.NewSyscallError("go build: "+string(out), err)
			return
		}
		builtBinPath = binPath
	})
	if builtBinErr != nil {
		t.Fatalf("build alchat binary: %v", builtBinErr)
	}
	return builtBinPath
}

func shortTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "s")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForServing(t *testing.T, sockPath string, timeout time.Duration) {
	t.Helper()
	cc, err := grpc.NewClient(
		"passthrough:///"+sockPath,
		grpc.WithContextDialer(uds.DialContext),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer cc.Close()

	hc := grpc_health_v1.NewHealthClient(cc)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		resp, err := hc.Check(ctx, &grpc_health_v1.HealthCheckRequest{
			Service: agentlivev1.ChatService_ServiceDesc.ServiceName,
		})
		cancel()
		if err == nil && resp.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("alchat serve did not become SERVING at %q within %s", sockPath, timeout)
}

func TestServeStartupFailClosedKnownBadControls(t *testing.T) {
	bin := buildAlchatBinary(t)

	t.Run("missing authorized_keys.json fails closed before binding socket", func(t *testing.T) {
		dir := shortTestDir(t)
		cfgDir := filepath.Join(dir, "missing-cfg")
		sock := filepath.Join(dir, "no.sock")

		cmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for missing authorized_keys.json; output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "alchat init") || !strings.Contains(string(out), "--insecure-no-auth") {
			t.Fatalf("expected actionable remediation guidance, got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("socket must not be bound when startup auth check fails; statErr=%v", statErr)
		}
	})

	t.Run("empty authorized_keys.json fails closed before binding socket", func(t *testing.T) {
		dir := shortTestDir(t)
		cfgDir := filepath.Join(dir, "empty-cfg")
		sock := filepath.Join(dir, "empty.sock")
		if _, err := auth.SaveRegistry(cfgDir, auth.NewRegistry()); err != nil {
			t.Fatalf("SaveRegistry empty: %v", err)
		}

		cmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for empty authorized_keys.json; output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "zero active") {
			t.Fatalf("expected zero active keys error, got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("socket must not be bound when zero active keys; statErr=%v", statErr)
		}
	})

	t.Run("insecure 0644 authorized_keys.json fails closed", func(t *testing.T) {
		dir := shortTestDir(t)
		cfgDir := filepath.Join(dir, "badperm-cfg")
		sock := filepath.Join(dir, "badperm.sock")
		kp, err := auth.GenerateKeyPair("alice", time.Now().UTC())
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		reg := auth.NewRegistry()
		if _, err := reg.Add("alice", "claude-code", kp.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
			t.Fatalf("Add: %v", err)
		}
		regPath, err := auth.SaveRegistry(cfgDir, reg)
		if err != nil {
			t.Fatalf("SaveRegistry: %v", err)
		}
		if err := os.Chmod(regPath, 0o644); err != nil {
			t.Fatalf("Chmod 0644: %v", err)
		}

		cmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for 0644 authorized_keys.json; output:\n%s", string(out))
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("socket must not be bound on insecure registry permissions; statErr=%v", statErr)
		}
	})

	t.Run("unknown JSON field and invalid --socket-mode 0777 fail closed", func(t *testing.T) {
		dir := shortTestDir(t)
		badCfg := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badCfg, []byte(`{"unknown_knob": true}`), 0o600); err != nil {
			t.Fatalf("write bad.json: %v", err)
		}
		if out, err := exec.Command(bin, "serve", "--config", badCfg).CombinedOutput(); err == nil {
			t.Fatalf("expected unknown JSON field to fail closed; output:\n%s", string(out))
		}
		if out, err := exec.Command(bin, "serve", "--socket-mode", "0777", "--insecure-no-auth").CombinedOutput(); err == nil {
			t.Fatalf("expected --socket-mode 0777 to fail closed; output:\n%s", string(out))
		}
		if out, err := exec.Command(bin, "serve", "--help").CombinedOutput(); err != nil {
			t.Fatalf("alchat serve --help failed: %v\n%s", err, string(out))
		}
	})
}

func TestServeRealBinaryFullLifecycleControls(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "live.sock")

	alice, err := auth.GenerateKeyPair("alice", time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateKeyPair alice: %v", err)
	}
	bob, err := auth.GenerateKeyPair("bob", time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateKeyPair bob: %v", err)
	}

	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	// Synthetic passphrase & body sentinels for Gate 4g / SEC-05 stderr log audit.
	passSentinel := "SYNTH_DAEMON_PASS_SENTINEL_7c3e9a1b"
	textSentinel := "SYNTH_DAEMON_BODY_SENTINEL_4d8f2e6a"
	noteSentinel := "SYNTH_DAEMON_NOTE_SENTINEL_9b1c5d7e"
	if _, err := auth.SaveEncryptedKey(cfgDir, alice, []byte(passSentinel)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	stderrBuf := &lockedBuffer{}
	cmd := exec.Command(bin, "serve",
		"--config-dir", cfgDir,
		"--socket", sock,
		"--log-format", "json",
		"--log-level", "debug",
		"--memory-limit", "160MiB",
		"--drain-timeout", "2s",
	)
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start alchat serve: %v", err)
	}

	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
	}()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGKILL)
		}
	})

	waitForServing(t, sock, 5*time.Second)

	// Confirm bound socket permissions are 0600 and GOMEMLIMIT was wired cleanly.
	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("lstat bound socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("bound socket mode = %04o, want 0600", fi.Mode().Perm())
	}
	if !strings.Contains(stderrBuf.String(), `"memory_limit_bytes":167772160`) {
		t.Fatalf("expected 160MiB memory_limit_bytes in startup log, got:\n%s", stderrBuf.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Gate 4a: Unsigned client rejected with UNAUTHENTICATED by default.
	ccUnsigned, err := grpcserver.DialUnix(sock, nil)
	if err != nil {
		t.Fatalf("DialUnix unsigned: %v", err)
	}
	defer ccUnsigned.Close()
	if _, err := agentlivev1.NewChatServiceClient(ccUnsigned).Post(ctx, &agentlivev1.PostRequest{
		Room: "ops-room", From: "anon", Text: "should fail",
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Gate 4a unsigned Post: expected Unauthenticated, got %v", err)
	}

	// Signed alice & bob post messages.
	ccAlice, err := grpcserver.DialUnix(sock, alice)
	if err != nil {
		t.Fatalf("DialUnix alice: %v", err)
	}
	defer ccAlice.Close()
	ccBob, err := grpcserver.DialUnix(sock, bob)
	if err != nil {
		t.Fatalf("DialUnix bob: %v", err)
	}
	defer ccBob.Close()

	clientA := agentlivev1.NewChatServiceClient(ccAlice)
	clientB := agentlivev1.NewChatServiceClient(ccBob)

	pA, err := clientA.Post(ctx, &agentlivev1.PostRequest{
		Room: "ops-room", From: "alice-agent", Text: textSentinel, Note: noteSentinel,
	})
	if err != nil {
		t.Fatalf("alice Post: %v", err)
	}
	if pA.GetMessage().GetOrigin().GetLocal().GetKeyId() != "alice" || pA.GetMessage().GetOrigin().GetLocal().GetUid() != uint32(os.Geteuid()) {
		t.Fatalf("unexpected alice origin: %+v", pA.GetMessage().GetOrigin())
	}
	if _, err := clientB.Post(ctx, &agentlivev1.PostRequest{
		Room: "ops-room", From: "bob-agent", Text: "bob initial check",
	}); err != nil {
		t.Fatalf("bob Post: %v", err)
	}

	// Gate 4c: Second alchat serve against live socket fails non-zero without clobbering first daemon.
	secondCmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock)
	secondOut, secondErr := secondCmd.CombinedOutput()
	if secondErr == nil {
		t.Fatalf("Gate 4c: expected second alchat serve on live socket to exit non-zero; output:\n%s", string(secondOut))
	}
	if _, err := clientA.Status(ctx, &agentlivev1.StatusRequest{}); err != nil {
		t.Fatalf("Gate 4c: first daemon broken after second daemon startup refusal: %v", err)
	}

	// Gate 4b: Revoke bob in authorized_keys.json, send SIGHUP, confirm immediate rejection while alice retains history.
	if err := reg.Revoke("bob"); err != nil {
		t.Fatalf("Revoke bob: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry revoked bob: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal SIGHUP: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(stderrBuf.String(), "reloaded authorized_keys.json") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for SIGHUP reload log; stderr:\n%s", stderrBuf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}

	if _, err := clientB.Read(ctx, &agentlivev1.ReadRequest{Room: "ops-room"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Gate 4b: revoked bob Read expected Unauthenticated, got %v", err)
	}
	wsBob, err := grpcserver.WatchSigned(ctx, clientB, bob, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "ops-room"}},
		From:  "bob-agent",
	}, nil)
	if err == nil {
		_, err = wsBob.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Gate 4b: revoked bob Watch expected Unauthenticated, got %v", err)
	}

	// Alice still reads all pre-existing ops-room messages intact across SIGHUP reload.
	rr, err := clientA.Read(ctx, &agentlivev1.ReadRequest{Room: "ops-room", Since: 0})
	if err != nil {
		t.Fatalf("alice Read after SIGHUP: %v", err)
	}
	if len(rr.GetMessages()) != 2 || rr.GetMessages()[0].GetText() != textSentinel {
		t.Fatalf("expected 2 intact messages across SIGHUP, got %+v", rr.GetMessages())
	}

	// Malformed SIGHUP reload retains prior valid key table cleanly.
	if err := os.WriteFile(auth.RegistryPath(cfgDir), []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt registry: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal SIGHUP corrupt: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for !strings.Contains(stderrBuf.String(), "retaining previous key table") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for corrupt SIGHUP error log; stderr:\n%s", stderrBuf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := clientA.Status(ctx, &agentlivev1.StatusRequest{}); err != nil {
		t.Fatalf("alice should remain authorized after failed reload: %v", err)
	}

	// Gate 4e: Abrupt client disconnect mid-Wait drops listening presence immediately without working lease.
	ccEphem, err := grpcserver.DialUnix(sock, alice)
	if err != nil {
		t.Fatalf("DialUnix ephem: %v", err)
	}
	ephemDone := make(chan error, 1)
	go func() {
		_, wErr := agentlivev1.NewChatServiceClient(ccEphem).Wait(context.Background(), &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "ephem-room"}},
			From:      "ephem-peer",
			TimeoutMs: 30000,
		})
		ephemDone <- wErr
	}()

	deadline = time.Now().Add(2 * time.Second)
	for {
		who, err := clientA.Who(ctx, &agentlivev1.WhoRequest{Room: "ephem-room"})
		if err != nil {
			t.Fatalf("Who ephem-room: %v", err)
		}
		if len(who.GetPeers()) == 1 && who.GetPeers()[0].GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for ephem-peer listening presence")
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = ccEphem.Close()
	<-ephemDone

	deadline = time.Now().Add(1 * time.Second)
	for {
		who, err := clientA.Who(ctx, &agentlivev1.WhoRequest{Room: "ephem-room"})
		if err != nil {
			t.Fatalf("Who after abrupt disconnect: %v", err)
		}
		if len(who.GetPeers()) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Gate 4e: presence did not drop promptly after abrupt disconnect: %+v", who.GetPeers())
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Gate 4f: SIGTERM wakes blocked Wait and Watch with RESPONSE_STATUS_SHUTTING_DOWN, unlinks socket, exits 0.
	waitRespCh := make(chan *agentlivev1.WaitResponse, 1)
	waitErrCh := make(chan error, 1)
	go func() {
		r, err := clientA.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "drain-room"}},
			From:      "drain-waiter",
			TimeoutMs: 30000,
		})
		waitRespCh <- r
		waitErrCh <- err
	}()

	watchStream, err := grpcserver.WatchSigned(ctx, clientA, alice, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "drain-room"}},
		From:  "drain-watcher",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned drain: %v", err)
	}
	watchEvCh := make(chan *agentlivev1.WatchEvent, 1)
	watchErrCh := make(chan error, 1)
	go func() {
		ev, err := watchStream.Recv()
		watchEvCh <- ev
		watchErrCh <- err
	}()

	deadline = time.Now().Add(2 * time.Second)
	for {
		st, err := clientA.Status(ctx, &agentlivev1.StatusRequest{})
		if err != nil {
			t.Fatalf("Status waiting for drain waiters: %v", err)
		}
		if st.GetActiveWaiters() >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected >= 2 active waiters, got %d", st.GetActiveWaiters())
		}
		time.Sleep(15 * time.Millisecond)
	}

	termStart := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal SIGTERM: %v", err)
	}

	if wErr := <-waitErrCh; wErr != nil {
		t.Fatalf("Gate 4f: Wait returned error on SIGTERM: %v", wErr)
	}
	if wResp := <-waitRespCh; wResp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("Gate 4f: Wait status = %v, want RESPONSE_STATUS_SHUTTING_DOWN", wResp.GetStatus())
	}

	if sErr := <-watchErrCh; sErr != nil && sErr != io.EOF {
		t.Fatalf("Gate 4f: Watch returned error on SIGTERM: %v", sErr)
	}
	if sEv := <-watchEvCh; sEv == nil || sEv.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("Gate 4f: Watch event = %+v, want RESPONSE_STATUS_SHUTTING_DOWN", sEv)
	}

	select {
	case exitErr := <-exited:
		if exitErr != nil {
			t.Fatalf("Gate 4f: alchat serve did not exit 0 on SIGTERM: %v\nstderr:\n%s", exitErr, stderrBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Gate 4f: alchat serve did not exit within drain window\nstderr:\n%s", stderrBuf.String())
	}
	if elapsed := time.Since(termStart); elapsed > 2*time.Second {
		t.Fatalf("Gate 4f: drain took too long: %s", elapsed)
	}
	if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
		t.Fatalf("Gate 4f: bound socket was not unlinked on SIGTERM; statErr=%v", statErr)
	}

	// Gate 4g / SEC-05: Audit complete daemon stderr logs for zero message body / note / passphrase substrings.
	logs := stderrBuf.String()
	for _, forbidden := range []string{textSentinel, noteSentinel, passSentinel} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("Gate 4g / SEC-05 VIOLATION: sentinel %q found in alchat serve stderr:\n%s", forbidden, logs)
		}
	}
	for _, expected := range []string{"alchat daemon started", "reloaded authorized_keys.json", "shutdown signal received"} {
		if !strings.Contains(logs, expected) {
			t.Fatalf("expected lifecycle log %q in stderr:\n%s", expected, logs)
		}
	}
}

func TestServeRealBinaryInsecureOptOutAndSIGINT(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	sock := filepath.Join(dir, "insec.sock")

	stderrBuf := &lockedBuffer{}
	cmd := exec.Command(bin, "serve",
		"--socket", sock,
		"--insecure-no-auth",
		"--log-format", "json",
	)
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start insecure alchat serve: %v", err)
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGKILL)
		}
	})

	waitForServing(t, sock, 5*time.Second)

	if !strings.Contains(stderrBuf.String(), "WARN") || !strings.Contains(stderrBuf.String(), "--insecure-no-auth") {
		t.Fatalf("expected WARN log for --insecure-no-auth, got:\n%s", stderrBuf.String())
	}

	cc, err := grpcserver.DialUnix(sock, nil)
	if err != nil {
		t.Fatalf("DialUnix insecure: %v", err)
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pr, err := agentlivev1.NewChatServiceClient(cc).Post(ctx, &agentlivev1.PostRequest{
		Room: "local-dev", From: "dev-agent", Text: "hello insecure mode",
	})
	if err != nil {
		t.Fatalf("Post in --insecure-no-auth mode: %v", err)
	}
	if pr.GetMessage().GetOrigin().GetLocal().GetUid() != uint32(os.Geteuid()) || pr.GetMessage().GetOrigin().GetLocal().GetKeyId() != "" {
		t.Fatalf("unexpected origin in --insecure-no-auth mode: %+v", pr.GetMessage().GetOrigin())
	}

	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("signal SIGINT: %v", err)
	}
	select {
	case exitErr := <-exited:
		if exitErr != nil {
			t.Fatalf("alchat serve did not exit 0 on SIGINT: %v\nstderr:\n%s", exitErr, stderrBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("alchat serve did not exit on SIGINT\nstderr:\n%s", stderrBuf.String())
	}
	if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
		t.Fatalf("socket not unlinked after SIGINT; statErr=%v", statErr)
	}
}

func filteredBaseEnv(extra ...string) []string {
	dropPrefixes := []string{
		"LISTEN_PID=",
		"LISTEN_FDS=",
		"LISTEN_FDNAMES=",
		"NOTIFY_SOCKET=",
		"WSL_DISTRO_NAME=",
		"WSL_INTEROP=",
		"ALCHAT_",
	}
	var env []string
	for _, kv := range os.Environ() {
		skip := false
		for _, p := range dropPrefixes {
			if strings.HasPrefix(kv, p) {
				skip = true
				break
			}
		}
		if !skip {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

func TestServeSystemdActivationAndNotifyE2E(t *testing.T) {
	bin := buildAlchatBinary(t)

	modes := []struct {
		name     string
		abstract bool
	}{
		{name: "filesystem_notify_socket", abstract: false},
	}
	if runtime.GOOS == "linux" {
		modes = append(modes, struct {
			name     string
			abstract bool
		}{name: "abstract_notify_socket", abstract: true})
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortTestDir(t)
			cfgDir := filepath.Join(dir, "cfg")
			actSock := filepath.Join(dir, "act.sock")

			alice, err := auth.GenerateKeyPair("alice", time.Now().UTC())
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			reg := auth.NewRegistry()
			if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
				t.Fatalf("reg.Add: %v", err)
			}
			if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
				t.Fatalf("SaveRegistry: %v", err)
			}

			// Start mock systemd NOTIFY_SOCKET datagram receiver.
			notifyAddr := filepath.Join(dir, "notify.sock")
			if tc.abstract {
				notifyAddr = fmt.Sprintf("@alchat-e2e-notify-%d-%d", os.Getpid(), time.Now().UnixNano())
			}
			notifyConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyAddr, Net: "unixgram"})
			if err != nil {
				t.Fatalf("ListenUnixgram(%q): %v", notifyAddr, err)
			}
			defer notifyConn.Close()

			notifyMsgs := make(chan string, 16)
			go func() {
				buf := make([]byte, 512)
				for {
					n, _, err := notifyConn.ReadFromUnix(buf)
					if err != nil {
						return
					}
					notifyMsgs <- string(buf[:n])
				}
			}()

			// Create externally-managed listening AF_UNIX socket simulating systemd alchat.socket.
			extLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: actSock, Net: "unix"})
			if err != nil {
				t.Fatalf("ListenUnix(%q): %v", actSock, err)
			}
			extLn.SetUnlinkOnClose(false)
			if err := os.Chmod(actSock, 0o600); err != nil {
				_ = extLn.Close()
				t.Fatalf("Chmod actSock: %v", err)
			}
			listenFile, err := extLn.File()
			if err != nil {
				_ = extLn.Close()
				t.Fatalf("extLn.File: %v", err)
			}
			_ = extLn.Close()
			defer listenFile.Close()
			defer os.Remove(actSock)

			// Launch real alchat binary with LISTEN_PID == child PID via POSIX exec.
			stderrBuf := &lockedBuffer{}
			cmd := exec.Command(
				"/bin/sh", "-c", `LISTEN_PID=$$ exec "$0" "$@"`,
				bin, "serve",
				"--config-dir", cfgDir,
				"--log-format", "json",
				"--log-level", "debug",
				"--drain-timeout", "2s",
			)
			cmd.ExtraFiles = []*os.File{listenFile} // becomes FD 3 in child
			cmd.Env = filteredBaseEnv(
				"LISTEN_FDS=1",
				"LISTEN_FDNAMES=alchat-ipc",
				"NOTIFY_SOCKET="+notifyAddr,
			)
			cmd.Stderr = stderrBuf

			if err := cmd.Start(); err != nil {
				t.Fatalf("start activated alchat serve: %v", err)
			}
			_ = listenFile.Close()

			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			t.Cleanup(func() {
				if cmd.Process != nil {
					_ = cmd.Process.Signal(syscall.SIGKILL)
				}
			})

			// 1. Confirm sd_notify READY=1 arrives over mock NOTIFY_SOCKET.
			select {
			case msg := <-notifyMsgs:
				if msg != "READY=1" {
					t.Fatalf("first sd_notify message = %q, want READY=1\nstderr:\n%s", msg, stderrBuf.String())
				}
			case err := <-exited:
				t.Fatalf("alchat serve exited before READY=1: %v\nstderr:\n%s", err, stderrBuf.String())
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for sd_notify READY=1\nstderr:\n%s", stderrBuf.String())
			}

			// 2. Confirm authenticated gRPC RPC works over the activated FD 3 (and unsigned still rejected).
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			ccUnsigned, err := grpcserver.DialUnix(actSock, nil)
			if err != nil {
				t.Fatalf("DialUnix unsigned: %v", err)
			}
			defer ccUnsigned.Close()
			if _, err := agentlivev1.NewChatServiceClient(ccUnsigned).Post(ctx, &agentlivev1.PostRequest{
				Room: "systemd-room", From: "anon", Text: "must fail",
			}); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("unsigned Post over activated FD: expected Unauthenticated, got %v", err)
			}

			ccAlice, err := grpcserver.DialUnix(actSock, alice)
			if err != nil {
				t.Fatalf("DialUnix alice: %v", err)
			}
			defer ccAlice.Close()
			clientA := agentlivev1.NewChatServiceClient(ccAlice)

			stResp, err := clientA.Status(ctx, &agentlivev1.StatusRequest{})
			if err != nil {
				t.Fatalf("Status over activated FD: %v", err)
			}
			wantEndpoint := "unix://" + actSock
			if len(stResp.GetEndpoints()) == 0 || stResp.GetEndpoints()[0] != wantEndpoint {
				t.Fatalf("Status endpoints = %v, want [%q]", stResp.GetEndpoints(), wantEndpoint)
			}

			postResp, err := clientA.Post(ctx, &agentlivev1.PostRequest{
				Room: "systemd-room", From: "alice-agent", Text: "hello over LISTEN_FDS",
			})
			if err != nil {
				t.Fatalf("signed Post over activated FD: %v", err)
			}
			if postResp.GetMessage().GetOrigin().GetLocal().GetKeyId() != "alice" ||
				postResp.GetMessage().GetOrigin().GetLocal().GetUid() != uint32(os.Geteuid()) {
				t.Fatalf("unexpected origin over activated FD: %+v", postResp.GetMessage().GetOrigin())
			}

			// 3. Start a blocked Wait, send SIGTERM, verify STOPPING=1 + shutting_down + socket NOT unlinked.
			waitRespCh := make(chan *agentlivev1.WaitResponse, 1)
			waitErrCh := make(chan error, 1)
			go func() {
				r, err := clientA.Wait(ctx, &agentlivev1.WaitRequest{
					Rooms:     []*agentlivev1.RoomCursor{{Room: "systemd-room", Since: 1}},
					From:      "alice-waiter",
					TimeoutMs: 30000,
				})
				waitRespCh <- r
				waitErrCh <- err
			}()

			deadline := time.Now().Add(2 * time.Second)
			for {
				st, err := clientA.Status(ctx, &agentlivev1.StatusRequest{})
				if err != nil {
					t.Fatalf("Status waiting for active waiter: %v", err)
				}
				if st.GetActiveWaiters() >= 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for active waiter on activated FD")
				}
				time.Sleep(15 * time.Millisecond)
			}

			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("signal SIGTERM: %v", err)
			}

			select {
			case msg := <-notifyMsgs:
				if msg != "STOPPING=1" {
					t.Fatalf("shutdown sd_notify message = %q, want STOPPING=1", msg)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for sd_notify STOPPING=1\nstderr:\n%s", stderrBuf.String())
			}

			if wErr := <-waitErrCh; wErr != nil {
				t.Fatalf("Wait returned error on SIGTERM: %v", wErr)
			}
			if wResp := <-waitRespCh; wResp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
				t.Fatalf("Wait status = %v, want RESPONSE_STATUS_SHUTTING_DOWN", wResp.GetStatus())
			}

			select {
			case exitErr := <-exited:
				if exitErr != nil {
					t.Fatalf("activated alchat serve did not exit 0: %v\nstderr:\n%s", exitErr, stderrBuf.String())
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("activated alchat serve did not exit within drain timeout\nstderr:\n%s", stderrBuf.String())
			}

			// CRITICAL: systemd-owned activated socket MUST remain intact on disk!
			fi, statErr := os.Lstat(actSock)
			if statErr != nil {
				t.Fatalf("activated socket %q was unlinked on SIGTERM! statErr=%v", actSock, statErr)
			}
			if fi.Mode()&os.ModeSocket == 0 {
				t.Fatalf("expected socket at %q, got mode %s", actSock, fi.Mode())
			}

			logs := stderrBuf.String()
			for _, wantLog := range []string{`"activation":"systemd"`, `"activation_name":"alchat-ipc"`, `"externally_managed":true`} {
				if !strings.Contains(logs, wantLog) {
					t.Fatalf("expected %s in startup log, got:\n%s", wantLog, logs)
				}
			}
		})
	}
}

func TestServeActivationAndWSL2KnownBadControls(t *testing.T) {
	bin := buildAlchatBinary(t)

	t.Run("known-bad control: LISTEN_FDS=2 fails closed", func(t *testing.T) {
		dir := shortTestDir(t)
		sock := filepath.Join(dir, "unused.sock")
		cmd := exec.Command(
			"/bin/sh", "-c", `LISTEN_PID=$$ exec "$0" "$@"`,
			bin, "serve", "--socket", sock, "--insecure-no-auth",
		)
		cmd.Env = filteredBaseEnv("LISTEN_FDS=2")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected LISTEN_FDS=2 to fail closed (exit 1); output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "LISTEN_FDS=2") {
			t.Fatalf("expected clear diagnostic mentioning LISTEN_FDS=2, got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("socket must not be created when activation fails; statErr=%v", statErr)
		}
	})

	t.Run("known-bad control: LISTEN_FDS=1 with pipe FD fails closed", func(t *testing.T) {
		dir := shortTestDir(t)
		sock := filepath.Join(dir, "unused-pipe.sock")
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer pr.Close()
		defer pw.Close()

		cmd := exec.Command(
			"/bin/sh", "-c", `LISTEN_PID=$$ exec "$0" "$@"`,
			bin, "serve", "--socket", sock, "--insecure-no-auth",
		)
		cmd.ExtraFiles = []*os.File{pr} // FD 3 is a regular pipe, NOT an AF_UNIX socket
		cmd.Env = filteredBaseEnv("LISTEN_FDS=1")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected LISTEN_FDS=1 with pipe FD to fail closed (exit 1); output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "not a socket") {
			t.Fatalf("expected clear diagnostic mentioning 'not a socket', got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
			t.Fatalf("socket must not be created when pipe FD activation fails; statErr=%v", statErr)
		}
	})

	t.Run("known-bad control: WSL2 --socket /mnt/c/temp/live.sock fails closed before touching disk", func(t *testing.T) {
		cmd := exec.Command(bin, "serve", "--socket", "/mnt/c/temp/live.sock", "--insecure-no-auth")
		cmd.Env = filteredBaseEnv("WSL_DISTRO_NAME=Ubuntu")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected WSL2 /mnt/c socket to fail closed (exit 1); output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "/mnt/*") || !strings.Contains(string(out), "WSL2") {
			t.Fatalf("expected clear WSL2 /mnt/* diagnostic, got:\n%s", string(out))
		}
	})

	t.Run("known-bad control: explicit >= 104-byte --socket fails closed", func(t *testing.T) {
		dir := shortTestDir(t)
		nonExistent := filepath.Join(dir, "never-created")
		overlong := nonExistent + "/" + strings.Repeat("s", 104-len(nonExistent)-1)
		if len(overlong) != 104 {
			t.Fatalf("setup len(overlong) = %d", len(overlong))
		}
		cmd := exec.Command(bin, "serve", "--socket", overlong, "--insecure-no-auth")
		cmd.Env = filteredBaseEnv()
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected 104-byte --socket to fail closed (exit 1); output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "104") {
			t.Fatalf("expected sun_path 104-byte diagnostic, got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(nonExistent); !os.IsNotExist(statErr) {
			t.Fatalf("parent dir must not be created when sun_path >= 104 fails closed; statErr=%v", statErr)
		}
	})
}
