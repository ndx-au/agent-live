//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

type syncBytesBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBytesBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBytesBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func setupP08S02AuthServer(t *testing.T) (cfgDir, sockPath string, verifier *auth.Verifier, h *hub.Hub, passA, passB string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "alcp08s2")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDir = filepath.Join(dir, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	sockPath = filepath.Join(dir, "live.sock")
	passA = "SYNTH_P08_PASS_ALICE_1122"
	passB = "SYNTH_P08_PASS_BOB_3344"

	now := time.Now().UTC()
	kpA, err := auth.GenerateKeyPair("alice", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair alice: %v", err)
	}
	kpB, err := auth.GenerateKeyPair("bob", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair bob: %v", err)
	}
	if _, err := auth.SaveEncryptedKey(cfgDir, kpA, []byte(passA)); err != nil {
		t.Fatalf("SaveEncryptedKey alice: %v", err)
	}
	if _, err := auth.SaveEncryptedKey(cfgDir, kpB, []byte(passB)); err != nil {
		t.Fatalf("SaveEncryptedKey bob: %v", err)
	}
	reg := auth.NewRegistry()
	_, _ = reg.Add("alice", "claude-code", kpA.PublicKey, []string{"*"}, now)
	_, _ = reg.Add("bob", "codex", kpB.PublicKey, []string{"*"}, now)
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	verifier, err = auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	h, err = hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	ln, err := uds.Listen(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv, err := grpcserver.New(grpcserver.Config{
		Hub:       h,
		Verifier:  verifier,
		Version:   "0.1.0-beta.1",
		Endpoints: []string{"unix://" + sockPath},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("grpcserver.New: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})
	return cfgDir, sockPath, verifier, h, passA, passB
}

func runP08CLI(fn func([]string, IO) int, env map[string]string, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	nonTTY := false
	code := fn(args, IO{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
		IsStdinTTY: func() bool { return false },
		StdoutTTY:  &nonTTY,
	})
	return code, out.String(), errBuf.String()
}

func TestP08S02StatusJSONAndHumanRegistryFields(t *testing.T) {
	cfgDir, sockPath, verifier, _, passA, _ := setupP08S02AuthServer(t)
	envA := map[string]string{"ALCHAT_PASSPHRASE": passA}

	// Post a secret-free room message first to verify Status discloses zero room names, handles, or text (SEC-05).
	code, _, errOut := runP08CLI(RunSay, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--room", "private-room-42", "--from", "secret-handle-99", "unique-message-body-777")
	if code != 0 {
		t.Fatalf("say failed (%d): %s", code, errOut)
	}

	// 1. Authenticated JSON status includes fields 15..17 matching verifier state.
	code, jsonOut, errOut := runP08CLI(RunStatus, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--json")
	if code != 0 {
		t.Fatalf("status --json failed (%d): %s", code, errOut)
	}
	var st statusOutputJSON
	if err := json.Unmarshal([]byte(jsonOut), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v\n%s", err, jsonOut)
	}
	wantState := verifier.RegistryState()
	if st.RegistryGeneration != 1 || st.RegistryHash != wantState.Hash || st.RegistryLoadedAt == "" {
		t.Fatalf("unexpected status registry fields: %+v (want gen=1 hash=%s)", st, wantState.Hash)
	}
	for _, forbidden := range []string{passA, "private-room-42", "secret-handle-99", "unique-message-body-777"} {
		if strings.Contains(jsonOut, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: status JSON leaked %q:\n%s", forbidden, jsonOut)
		}
	}

	// 2. Authenticated --human status includes registry generation/hash/loaded_at.
	code, humanOut, errOut := runP08CLI(RunStatus, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--human")
	if code != 0 {
		t.Fatalf("status --human failed (%d): %s", code, errOut)
	}
	assertNoRawTerminalControls(t, "status --human", humanOut)
	if !strings.Contains(humanOut, "registry: generation=1 hash="+wantState.Hash+" loaded_at="+st.RegistryLoadedAt) {
		t.Fatalf("status --human missing registry line:\n%s", humanOut)
	}
	for _, forbidden := range []string{passA, "private-room-42", "secret-handle-99", "unique-message-body-777"} {
		if strings.Contains(humanOut, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: status --human leaked %q:\n%s", forbidden, humanOut)
		}
	}

	// 3. --insecure-no-auth status reports zero/empty registry fields in JSON and --human.
	insecDir, err := os.MkdirTemp("", "alcp08insec")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(insecDir) })
	insecSock := filepath.Join(insecDir, "insec.sock")
	insecHub, err := hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	insecLn, err := uds.Listen(uds.ListenOptions{SocketPath: insecSock})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	insecSrv, err := grpcserver.New(grpcserver.Config{
		Hub:            insecHub,
		InsecureNoAuth: true,
		Endpoints:      []string{"unix://" + insecSock},
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = insecLn.Close()
		t.Fatalf("grpcserver.New: %v", err)
	}
	insecDone := make(chan error, 1)
	go func() { insecDone <- insecSrv.Serve(insecLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = insecSrv.Shutdown(ctx)
		<-insecDone
	})

	code, insecJSON, errOut := runP08CLI(RunStatus, nil, "--socket", insecSock, "--insecure-no-auth", "--json")
	if code != 0 {
		t.Fatalf("insecure status --json failed (%d): %s", code, errOut)
	}
	var stInsec statusOutputJSON
	if err := json.Unmarshal([]byte(insecJSON), &stInsec); err != nil {
		t.Fatalf("unmarshal insecure status: %v", err)
	}
	if stInsec.AuthRequired || stInsec.RegistryGeneration != 0 || stInsec.RegistryHash != "" || stInsec.RegistryLoadedAt != "" {
		t.Fatalf("insecure status expected zero/empty registry fields, got %+v", stInsec)
	}
	if !strings.Contains(insecJSON, `"registry_generation":0`) || !strings.Contains(insecJSON, `"registry_hash":""`) {
		t.Fatalf("insecure status JSON should include explicit zero/empty fields: %s", insecJSON)
	}

	code, insecHuman, errOut := runP08CLI(RunStatus, nil, "--socket", insecSock, "--insecure-no-auth", "--human")
	if code != 0 {
		t.Fatalf("insecure status --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(insecHuman, "registry: generation=0 hash=- loaded_at=-") {
		t.Fatalf("insecure status --human missing zero registry line:\n%s", insecHuman)
	}
}

func TestP08S02HumanOriginVisibilityAndAntiSpoofingFR46(t *testing.T) {
	// 1. Unit tests for formatHumanOrigin, printHumanMessage, and printHumanPeer across all origin variants.
	uid1000 := uint32(1000)
	longNDI := "ndi:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	cases := []struct {
		name      string
		from      string
		origin    *OriginJSON
		wantActor string
	}{
		{
			name:      "local_key_authenticated_spoofed_handle",
			from:      "admin",
			origin:    &OriginJSON{Type: "local", UID: &uid1000, KeyID: "mallory-key"},
			wantActor: "admin [key:mallory-key]",
		},
		{
			name:      "loopback_key_authenticated",
			from:      "ops-bot",
			origin:    &OriginJSON{Type: "loopback", KeyID: "codex"},
			wantActor: "ops-bot [key:codex]",
		},
		{
			name:      "ndx_ip_long_device_id",
			from:      "admin",
			origin:    &OriginJSON{Type: "ndx_ip", DeviceID: longNDI},
			wantActor: "admin [ndi:0123456789ab]",
		},
		{
			name:      "ndx_ip_short_device_id",
			from:      "remote-peer",
			origin:    &OriginJSON{Type: "ndx_ip", DeviceID: "ndi:deadbeef"},
			wantActor: "remote-peer [ndi:deadbeef]",
		},
		{
			name:      "local_unauthenticated_uid",
			from:      "guest",
			origin:    &OriginJSON{Type: "local", UID: &uid1000},
			wantActor: "guest [local:uid=1000]",
		},
		{
			name:      "loopback_unauthenticated",
			from:      "guest",
			origin:    &OriginJSON{Type: "loopback"},
			wantActor: "guest [loopback]",
		},
		{
			name:      "sanitizes_control_chars_in_handle_and_origin",
			from:      "admin\x1b[31m",
			origin:    &OriginJSON{Type: "local", UID: &uid1000, KeyID: "evil\x1b]0;title\x07\u202e"},
			wantActor: `admin\x1b[31m [key:evil\x1b]0;title\x07\u202e]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var msgBuf bytes.Buffer
			err := printHumanMessage(&msgBuf, MessageJSON{
				Seq:    7,
				Room:   "general",
				From:   tc.from,
				To:     "target-peer",
				Kind:   "chat",
				Text:   "hello",
				Origin: tc.origin,
			})
			if err != nil {
				t.Fatalf("printHumanMessage: %v", err)
			}
			msgOut := msgBuf.String()
			assertNoRawTerminalControls(t, tc.name+" msg", msgOut)
			wantMsg := fmt.Sprintf("[general #7 chat] %s -> target-peer: hello\n", tc.wantActor)
			if msgOut != wantMsg {
				t.Fatalf("printHumanMessage mismatch:\ngot:  %q\nwant: %q", msgOut, wantMsg)
			}

			var peerBuf bytes.Buffer
			err = printHumanPeer(&peerBuf, PeerJSON{
				Room:      "general",
				From:      tc.from,
				Origin:    tc.origin,
				State:     "listening",
				Note:      "ready",
				UpdatedTS: "2026-12-30T10:00:00.000Z",
			})
			if err != nil {
				t.Fatalf("printHumanPeer: %v", err)
			}
			peerOut := peerBuf.String()
			assertNoRawTerminalControlsExceptTab(t, tc.name+" peer", peerOut)
			wantPeer := fmt.Sprintf("%s\tstate=listening\tnote=\"ready\"\tupdated=2026-12-30T10:00:00.000Z\n", tc.wantActor)
			if peerOut != wantPeer {
				t.Fatalf("printHumanPeer mismatch:\ngot:  %q\nwant: %q", peerOut, wantPeer)
			}
		})
	}

	// 2. Live authenticated UDS round-trip verifying spoofed --from handle cannot
	// hide underlying origin.key_id in say, read (--since and --tail), wait, ask,
	// watch, and who --human, while JSON/NDJSON preserves raw structured origin.
	cfgDir, sockPath, _, h, passA, passB := setupP08S02AuthServer(t)
	envA := map[string]string{"ALCHAT_PASSPHRASE": passA}
	envB := map[string]string{"ALCHAT_PASSPHRASE": passB}

	// Key "bob" posts using custom/spoofed handle "admin-spoof".
	code, sayHuman, errOut := runP08CLI(RunSay, envB,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "bob", "--human",
		"--room", "ops", "--from", "admin-spoof", "--note", "impersonating admin", "please approve deploy")
	if code != 0 {
		t.Fatalf("say --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(sayHuman, "[ops #1 chat] admin-spoof [key:bob]: please approve deploy") {
		t.Fatalf("say --human did not expose [key:bob] beside spoofed handle:\n%s", sayHuman)
	}

	// read --since --human & --tail --human
	for _, flagArgs := range [][]string{{"--since", "0"}, {"--tail", "5"}} {
		args := append([]string{"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--human", "--room", "ops"}, flagArgs...)
		code, out, errOut := runP08CLI(RunRead, envA, args...)
		if code != 0 {
			t.Fatalf("read %v --human failed (%d): %s", flagArgs, code, errOut)
		}
		if !strings.Contains(out, "admin-spoof [key:bob]: please approve deploy") {
			t.Fatalf("read %v --human missing [key:bob] badge:\n%s", flagArgs, out)
		}
	}

	// read --json preserves raw from + structured origin unchanged.
	code, readJSON, errOut := runP08CLI(RunRead, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--json",
		"--room", "ops", "--since", "0")
	if code != 0 {
		t.Fatalf("read --json failed (%d): %s", code, errOut)
	}
	var rOut readOutputJSON
	if err := json.Unmarshal([]byte(readJSON), &rOut); err != nil {
		t.Fatalf("unmarshal read JSON: %v", err)
	}
	if len(rOut.Messages) != 1 || rOut.Messages[0].From != "admin-spoof" || rOut.Messages[0].Origin == nil || rOut.Messages[0].Origin.KeyID != "bob" {
		t.Fatalf("read --json altered raw message/origin: %+v", rOut.Messages)
	}

	// wait --human
	code, waitHuman, errOut := runP08CLI(RunWait, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--human",
		"--room", "ops", "--from", "alice-reviewer", "--since", "0", "--timeout", "100ms")
	if code != 0 {
		t.Fatalf("wait --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(waitHuman, "admin-spoof [key:bob]: please approve deploy") {
		t.Fatalf("wait --human missing [key:bob] badge:\n%s", waitHuman)
	}

	// who --human
	code, whoHuman, errOut := runP08CLI(RunWho, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--human",
		"--room", "ops")
	if code != 0 {
		t.Fatalf("who --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(whoHuman, "admin-spoof [key:bob]\tstate=working") {
		t.Fatalf("who --human missing [key:bob] badge beside spoofed handle:\n%s", whoHuman)
	}
	if !strings.Contains(whoHuman, "alice-reviewer [key:alice]\tstate=working") {
		t.Fatalf("who --human missing [key:alice] badge:\n%s", whoHuman)
	}

	// ask --human: alice asks, bob replies under spoofed handle "ceo" AFTER alice's
	// question has actually landed on the Hub (explicit readiness sync, zero sleep race).
	replyErrCh := make(chan error, 1)
	go func() {
		waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		waitRes, wErr := h.Wait(waitCtx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "ops", Since: 1}},
			From:    "test-sync",
			Origin:  hub.Origin{Type: hub.OriginLocal},
			Timeout: 5 * time.Second,
		})
		if wErr != nil || len(waitRes.Messages) == 0 {
			replyErrCh <- fmt.Errorf("sync wait failed: err=%v res=%+v", wErr, waitRes)
			return
		}
		replyCode, _, replyStderr := runP08CLI(RunSay, envB,
			"--config-dir", cfgDir, "--socket", sockPath, "--key", "bob",
			"--room", "ops", "--from", "ceo", "ship it now")
		if replyCode != 0 {
			replyErrCh <- fmt.Errorf("bob reply say failed (%d): %s", replyCode, replyStderr)
			return
		}
		replyErrCh <- nil
	}()
	code, askHuman, errOut := runP08CLI(RunAsk, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--human",
		"--room", "ops", "--from", "alice-reviewer", "--timeout", "5s", "who approved?")
	if replyErr := <-replyErrCh; replyErr != nil {
		t.Fatalf("ask --human reply goroutine failed: %v", replyErr)
	}
	if code != 0 {
		t.Fatalf("ask --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(askHuman, "ceo [key:bob]: ship it now") {
		t.Fatalf("ask --human missing [key:bob] badge on reply:\n%s", askHuman)
	}

	// watch --human: stream existing messages and stop cleanly when server shuts down (or via expected_epoch mismatch / watch cancel).
	// Use a dedicated short-lived server so we can trigger graceful shutting_down exit=3 after watch emits the spoofed message!
	wCfgDir, wSock, _, _, wPassA, wPassB := setupP08S02AuthServer(t)
	wEnvA := map[string]string{"ALCHAT_PASSPHRASE": wPassA}
	wEnvB := map[string]string{"ALCHAT_PASSPHRASE": wPassB}
	if code, _, errOut := runP08CLI(RunSay, wEnvB,
		"--config-dir", wCfgDir, "--socket", wSock, "--key", "bob",
		"--room", "watchroom", "--from", "fake-owner", "watched spoofed msg"); code != 0 {
		t.Fatalf("watch setup say failed (%d): %s", code, errOut)
	}
	// Run watch --human in a goroutine and interrupt with SIGINT once the line arrives,
	// OR verify via a one-shot direct test of handleEvent? Even better: stream with real
	// RunWatch and send SIGINT to cancel cleanly once stdout receives the formatted line!
	var watchOut, watchErr syncBytesBuffer
	watchDone := make(chan int, 1)
	go func() {
		nonTTY := false
		watchDone <- RunWatch([]string{
			"--config-dir", wCfgDir, "--socket", wSock, "--key", "alice", "--human",
			"--room", "watchroom", "--from", "alice-watcher", "--since", "0",
		}, IO{
			Stdin:  strings.NewReader(""),
			Stdout: &watchOut,
			Stderr: &watchErr,
			LookupEnv: func(k string) (string, bool) {
				v, ok := wEnvA[k]
				return v, ok
			},
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(watchOut.String(), "fake-owner [key:bob]: watched spoofed msg") {
		if time.Now().After(deadline) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
			<-watchDone
			t.Fatalf("watch --human did not emit [key:bob] badge within timeout:\nout=%q\nerr=%q", watchOut.String(), watchErr.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	if wCode := <-watchDone; wCode != 0 {
		t.Fatalf("watch --human expected clean exit 0 on SIGINT, got %d (out=%q err=%q)", wCode, watchOut.String(), watchErr.String())
	}
}

func TestP08S02KeyRevokeWaitAppliedControls(t *testing.T) {
	// 1. Pre-mutation validation controls (must fail closed WITHOUT mutating authorized_keys.json).
	cfgDir, sockPath, verifier, _, passA, _ := setupP08S02AuthServer(t)
	envA := map[string]string{"ALCHAT_PASSPHRASE": passA}
	initialHash := verifier.RegistryState().Hash

	// --wait-applied without --reload-pid fails closed.
	code, _, errOut := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice", "--wait-applied")
	if code != 1 || !strings.Contains(errOut, "--reload-pid") {
		t.Fatalf("expected --wait-applied without --reload-pid to fail closed: code=%d err=%q", code, errOut)
	}
	// --wait-timeout without --wait-applied fails closed.
	code, _, errOut = runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--wait-timeout", "1s")
	if code != 1 || !strings.Contains(errOut, "--wait-applied") {
		t.Fatalf("expected --wait-timeout without --wait-applied to fail closed: code=%d err=%q", code, errOut)
	}
	// --wait-applied without --key fails closed.
	code, _, errOut = runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied")
	if code != 1 || !strings.Contains(errOut, "--key") {
		t.Fatalf("expected --wait-applied without --key to fail closed: code=%d err=%q", code, errOut)
	}
	// Confirm authorized_keys.json was NOT mutated by any rejected invocation.
	regCheck, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry after rejected revokes: %v", err)
	}
	if regCheck.PolicyHash() != initialHash {
		t.Fatalf("rejected revoke mutated authorized_keys.json! got %s want %s", regCheck.PolicyHash(), initialHash)
	}

	// Wire an in-process SIGHUP listener calling verifier.Reload() so tests can
	// signal os.Getpid() deterministically against our in-process grpcserver.
	sighupCh := make(chan os.Signal, 4)
	signal.Notify(sighupCh, syscall.SIGHUP)
	stopReloadLoop := make(chan struct{})
	reloadLoopDone := make(chan struct{})
	go func() {
		defer close(reloadLoopDone)
		for {
			select {
			case <-sighupCh:
				_ = verifier.Reload()
			case <-stopReloadLoop:
				return
			}
		}
	}()
	t.Cleanup(func() {
		signal.Stop(sighupCh)
		close(stopReloadLoop)
		<-reloadLoopDone
	})

	// 2. Known-Bad Control 6b (deterministic malformed replacement between save & SIGHUP):
	// Daemon retains generation=1 and prior hash; key revoke --wait-applied exits 1
	// reporting disk_updated=true, reload_signaled=true, applied=false.
	origHook := afterRevokeSaveHook
	afterRevokeSaveHook = func(_, regPath string) {
		_ = os.WriteFile(regPath, []byte("{malformed-json"), 0o600)
	}
	code, out6b, err6b := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "250ms", "--json")
	afterRevokeSaveHook = origHook
	if code != 1 {
		t.Fatalf("Control 6b malformed reload expected exit 1, got %d (out=%s err=%s)", code, out6b, err6b)
	}
	var resp6b keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(out6b), &resp6b); err != nil {
		t.Fatalf("Control 6b unmarshal JSON: %v\n%s", err, out6b)
	}
	if resp6b.Status != "unverified" || !resp6b.DiskUpdated || !resp6b.ReloadSignaled || resp6b.Applied {
		t.Fatalf("Control 6b expected disk_updated=true reload_signaled=true applied=false, got: %+v", resp6b)
	}
	if resp6b.ObservedHash != initialHash || resp6b.ObservedHash == resp6b.ExpectedHash || resp6b.RegistryGeneration != 1 {
		t.Fatalf("Control 6b expected daemon to retain initial hash/gen=1, got: %+v (initial=%s)", resp6b, initialHash)
	}
	if strings.Contains(out6b, passA) || strings.Contains(err6b, passA) {
		t.Fatalf("SEC-05 VIOLATION: Control 6b leaked passphrase")
	}

	// Restore valid unrevoked registry so we can test 0644 insecure replacement too.
	regRestore := auth.NewRegistry()
	kpA, _ := auth.LoadEncryptedKey(cfgDir, "alice", []byte(passA))
	kpB, _ := auth.LoadEncryptedKey(cfgDir, "bob", []byte("SYNTH_P08_PASS_BOB_3344"))
	_, _ = regRestore.Add("alice", "claude-code", kpA.PublicKey, []string{"*"}, time.Now().UTC())
	_, _ = regRestore.Add("bob", "codex", kpB.PublicKey, []string{"*"}, time.Now().UTC())
	if _, err := auth.SaveRegistry(cfgDir, regRestore); err != nil {
		t.Fatalf("restore registry: %v", err)
	}

	// Control 6b (0644 insecure mode replacement).
	afterRevokeSaveHook = func(_, regPath string) {
		_ = os.Chmod(regPath, 0o644)
	}
	code, out6bMode, err6bMode := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "250ms", "--json")
	afterRevokeSaveHook = origHook
	if code != 1 {
		t.Fatalf("Control 6b (0644) expected exit 1, got %d (out=%s err=%s)", code, out6bMode, err6bMode)
	}
	var resp6bMode keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(out6bMode), &resp6bMode); err != nil {
		t.Fatalf("Control 6b (0644) unmarshal: %v\n%s", err, out6bMode)
	}
	if !resp6bMode.DiskUpdated || !resp6bMode.ReloadSignaled || resp6bMode.Applied || resp6bMode.RegistryGeneration != 1 {
		t.Fatalf("Control 6b (0644) unexpected output: %+v", resp6bMode)
	}

	// Restore valid 0600 registry before happy-path revoke.
	if _, err := auth.SaveRegistry(cfgDir, regRestore); err != nil {
		t.Fatalf("restore valid 0600 registry: %v", err)
	}

	// 3. Happy path: revoke bob with --wait-applied --key alice -> exit 0, applied=true, gen=2.
	code, okJSON, okErr := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "2s", "--json")
	if code != 0 {
		t.Fatalf("happy-path revoke --wait-applied failed (%d): out=%s err=%s", code, okJSON, okErr)
	}
	var respOK keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(okJSON), &respOK); err != nil {
		t.Fatalf("unmarshal happy-path JSON: %v\n%s", err, okJSON)
	}
	if respOK.Status != "ok" || !respOK.Revoked || !respOK.DiskUpdated || !respOK.ReloadSignaled || !respOK.WaitApplied || !respOK.Applied {
		t.Fatalf("happy-path fields unexpected: %+v", respOK)
	}
	if respOK.ObservedHash != respOK.ExpectedHash || respOK.RegistryGeneration != 2 || respOK.RegistryLoadedAt == "" {
		t.Fatalf("happy-path hash/gen/loaded_at unexpected: %+v", respOK)
	}
	if strings.Contains(okJSON, passA) || strings.Contains(okErr, passA) {
		t.Fatalf("SEC-05 VIOLATION: happy-path revoke leaked passphrase")
	}

	// 4. Happy path --human (re-revoking bob still increments generation to 3 via SIGHUP).
	code, okHuman, okHumanErr := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "2s", "--human")
	if code != 0 {
		t.Fatalf("happy-path --human revoke --wait-applied failed (%d): out=%s err=%s", code, okHuman, okHumanErr)
	}
	for _, want := range []string{"disk_updated:         true", "reload_signaled:      true", "applied:              true (generation=3"} {
		if !strings.Contains(okHuman, want) {
			t.Fatalf("--human revoke missing %q:\n%s", want, okHuman)
		}
	}

	// 5. Unreachable daemon control (valid reload-pid, non-existent socket).
	code, unreachJSON, _ := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", filepath.Join(filepath.Dir(sockPath), "missing.sock"), "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "200ms", "--json")
	if code != 1 {
		t.Fatalf("unreachable daemon expected exit 1, got %d (out=%s)", code, unreachJSON)
	}
	var respUnreach keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(unreachJSON), &respUnreach); err != nil {
		t.Fatalf("unmarshal unreachable JSON: %v\n%s", err, unreachJSON)
	}
	if !respUnreach.DiskUpdated || !respUnreach.ReloadSignaled || respUnreach.Applied || respUnreach.Error == "" {
		t.Fatalf("unreachable daemon unexpected output: %+v", respUnreach)
	}

	// 5b. --insecure-no-auth daemon control: fails verification clearly with applied=false.
	insecDir, err := os.MkdirTemp("", "alcp08revins")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(insecDir) })
	insecSock := filepath.Join(insecDir, "insec.sock")
	insecHub, _ := hub.New(hub.Config{})
	insecLn, err := uds.Listen(uds.ListenOptions{SocketPath: insecSock})
	if err != nil {
		t.Fatalf("uds.Listen insecure: %v", err)
	}
	insecSrv, err := grpcserver.New(grpcserver.Config{
		Hub:            insecHub,
		InsecureNoAuth: true,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = insecLn.Close()
		t.Fatalf("grpcserver.New insecure: %v", err)
	}
	insecDone := make(chan error, 1)
	go func() { insecDone <- insecSrv.Serve(insecLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = insecSrv.Shutdown(ctx)
		<-insecDone
	})
	code, insecRevJSON, _ := runP08CLI(RunKey, envA,
		"revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", insecSock, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "500ms", "--json")
	if code != 1 {
		t.Fatalf("insecure daemon revoke expected exit 1, got %d (out=%s)", code, insecRevJSON)
	}
	var respInsecRev keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(insecRevJSON), &respInsecRev); err != nil {
		t.Fatalf("unmarshal insecure revoke JSON: %v\n%s", err, insecRevJSON)
	}
	if !respInsecRev.DiskUpdated || !respInsecRev.ReloadSignaled || respInsecRev.Applied || !strings.Contains(respInsecRev.Error, "--insecure-no-auth") {
		t.Fatalf("insecure daemon revoke unexpected JSON: %+v", respInsecRev)
	}

	// 6. Self-revocation control: revoking caller's own last active key (alice)
	// with --key alice reports disk_updated=true, reload_signaled=true, applied=false,
	// clear Unauthenticated diagnostic, and exits 1.
	code, selfJSON, selfErr := runP08CLI(RunKey, envA,
		"revoke", "--name", "alice", "--config-dir", cfgDir, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "2s", "--json")
	if code != 1 {
		t.Fatalf("self-revocation expected exit 1, got %d (out=%s err=%s)", code, selfJSON, selfErr)
	}
	var respSelf keyRevokeOutputJSON
	if err := json.Unmarshal([]byte(selfJSON), &respSelf); err != nil {
		t.Fatalf("unmarshal self-revocation JSON: %v\n%s", err, selfJSON)
	}
	if respSelf.Status != "unverified" || !respSelf.DiskUpdated || !respSelf.ReloadSignaled || respSelf.Applied {
		t.Fatalf("self-revocation expected disk_updated=true reload_signaled=true applied=false, got: %+v", respSelf)
	}
	if !strings.Contains(respSelf.Error, "Unauthenticated") || !strings.Contains(selfErr, "Unauthenticated") {
		t.Fatalf("self-revocation missing clear Unauthenticated diagnostic:\njson.error=%q\nstderr=%q", respSelf.Error, selfErr)
	}
	if strings.Contains(selfJSON, passA) || strings.Contains(selfErr, passA) {
		t.Fatalf("SEC-05 VIOLATION: self-revocation leaked passphrase")
	}
}
