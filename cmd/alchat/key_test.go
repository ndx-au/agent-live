package main

import (
	"context"
	"encoding/json"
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
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestKeySubcommandsRealBinaryAndSIGHUPReload(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "k.sock")

	// Prepare 0600 passphrase files and a 0644 bad file for Known-Bad Control 3b.
	passA := "SYNTH_BIN_PASS_A_112233"
	passB := "SYNTH_BIN_PASS_B_445566"
	passNew := "SYNTH_BIN_PASS_NEW_778899"

	passFileA := filepath.Join(dir, "passA.txt")
	passFileNew := filepath.Join(dir, "passNew.txt")
	badPassFile := filepath.Join(dir, "bad0644.txt")
	if err := os.WriteFile(passFileA, []byte(passA+"\n"), 0o600); err != nil {
		t.Fatalf("write passFileA: %v", err)
	}
	if err := os.WriteFile(passFileNew, []byte(passNew+"\n"), 0o600); err != nil {
		t.Fatalf("write passFileNew: %v", err)
	}
	if err := os.WriteFile(badPassFile, []byte(passA+"\n"), 0o644); err != nil {
		t.Fatalf("write badPassFile: %v", err)
	}
	if err := os.Chmod(badPassFile, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}

	// Known-Bad Control 3b: real binary rejects 0644 ALCHAT_PASSPHRASE_FILE with exit 1 & zero echo.
	badCmd := exec.Command(bin, "key", "gen", "--name", "badkey", "--config-dir", cfgDir)
	badCmd.Env = append(os.Environ(), "ALCHAT_PASSPHRASE_FILE="+badPassFile)
	badOut, badErr := badCmd.CombinedOutput()
	if badErr == nil {
		t.Fatalf("3b: expected 0644 ALCHAT_PASSPHRASE_FILE to fail closed; output:\n%s", string(badOut))
	}
	if strings.Contains(string(badOut), passA) {
		t.Fatalf("3b SEC-05 VIOLATION: passphrase echoed in stderr/stdout:\n%s", string(badOut))
	}

	// Generate alice via ALCHAT_PASSPHRASE_FILE (0600).
	genA := exec.Command(bin, "key", "gen", "--name", "alice", "--harness", "claude-code", "--config-dir", cfgDir)
	genA.Env = append(os.Environ(), "ALCHAT_PASSPHRASE_FILE="+passFileA)
	outA, err := genA.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat key gen alice failed: %v\n%s", err, string(outA))
	}

	// Generate bob via ALCHAT_PASSPHRASE_FD=3 (real inherited pipe FD!).
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if _, err := wPipe.WriteString(passB + "\n"); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	_ = wPipe.Close()

	genB := exec.Command(bin, "key", "gen", "--name", "bob", "--harness", "codex", "--config-dir", cfgDir)
	genB.ExtraFiles = []*os.File{rPipe} // becomes FD 3 in child process
	genB.Env = append(os.Environ(), "ALCHAT_PASSPHRASE_FD=3")
	outB, err := genB.CombinedOutput()
	_ = rPipe.Close()
	if err != nil {
		t.Fatalf("alchat key gen bob via FD=3 failed: %v\n%s", err, string(outB))
	}

	// Verify export-pub and list via real binary.
	listOut, err := exec.Command(bin, "key", "list", "--config-dir", cfgDir).CombinedOutput()
	if err != nil {
		t.Fatalf("alchat key list failed: %v\n%s", err, string(listOut))
	}
	var listJSON struct {
		Status string               `json:"status"`
		Keys   []auth.AuthorizedKey `json:"keys"`
	}
	if err := json.Unmarshal(listOut, &listJSON); err != nil {
		t.Fatalf("parse key list json: %v\n%s", err, string(listOut))
	}
	if len(listJSON.Keys) != 2 {
		t.Fatalf("expected 2 keys in list, got %d", len(listJSON.Keys))
	}

	expOut, err := exec.Command(bin, "key", "export-pub", "--name", "alice", "--config-dir", cfgDir).CombinedOutput()
	if err != nil || !strings.Contains(string(expOut), `"key_id":"alice"`) {
		t.Fatalf("alchat key export-pub failed: err=%v out=%s", err, string(expOut))
	}

	// Re-encrypt alice via real binary `alchat key passwd`.
	pwCmd := exec.Command(bin, "key", "passwd", "--name", "alice", "--config-dir", cfgDir)
	pwCmd.Env = append(os.Environ(),
		"ALCHAT_PASSPHRASE_FILE="+passFileA,
		"ALCHAT_NEW_PASSPHRASE_FILE="+passFileNew,
	)
	pwOut, err := pwCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat key passwd failed: %v\n%s", err, string(pwOut))
	}
	if strings.Contains(string(pwOut), passA) || strings.Contains(string(pwOut), passNew) {
		t.Fatalf("SEC-05 VIOLATION: passwd output leaked passphrase:\n%s", string(pwOut))
	}

	// Start real alchat serve and verify `alchat key revoke --reload-pid` live SIGHUP reload.
	stderrBuf := &lockedBuffer{}
	serveCmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock, "--log-format", "json")
	serveCmd.Stderr = stderrBuf
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start alchat serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			_ = serveCmd.Wait()
		}
	})
	waitForServing(t, sock, 5*time.Second)

	bobKP, err := auth.LoadEncryptedKey(cfgDir, "bob", []byte(passB))
	if err != nil {
		t.Fatalf("LoadEncryptedKey bob: %v", err)
	}
	ccBob, err := grpcserver.DialUnix(sock, bobKP)
	if err != nil {
		t.Fatalf("DialUnix bob: %v", err)
	}
	defer ccBob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := agentlivev1.NewChatServiceClient(ccBob).Status(ctx, &agentlivev1.StatusRequest{}); err != nil {
		t.Fatalf("bob Status before revoke failed: %v", err)
	}

	revCmd := exec.Command(bin, "key", "revoke", "--name", "bob", "--config-dir", cfgDir, "--reload-pid", strconv.Itoa(serveCmd.Process.Pid))
	revOut, err := revCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat key revoke --reload-pid failed: %v\n%s", err, string(revOut))
	}
	if !strings.Contains(string(revOut), `"reload_signaled":true`) {
		t.Fatalf("expected reload_signaled=true, got: %s", string(revOut))
	}

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(stderrBuf.String(), "reloaded authorized_keys.json") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for SIGHUP reload log; stderr:\n%s", stderrBuf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}

	if _, err := agentlivev1.NewChatServiceClient(ccBob).Status(ctx, &agentlivev1.StatusRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bob Status after revoke+SIGHUP expected Unauthenticated, got %v", err)
	}

	// F04 real-binary regression: FIFO --cursor-file fails closed immediately (< 500ms, exit 1) without hanging.
	fifoPath := filepath.Join(dir, "cursor.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	fifoCtx, fifoCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer fifoCancel()
	fifoCmd := exec.CommandContext(fifoCtx, bin, "read", "--room", "dev", "--cursor-file", fifoPath, "--insecure-no-auth", "--socket", filepath.Join(dir, "none.sock"))
	fifoStart := time.Now()
	fifoOut, fifoErr := fifoCmd.CombinedOutput()
	fifoElapsed := time.Since(fifoStart)
	if fifoCtx.Err() != nil {
		t.Fatalf("F04: alchat read --cursor-file FIFO timed out after %s (hung)", fifoElapsed)
	}
	if fifoErr == nil {
		t.Fatalf("F04: expected FIFO --cursor-file to fail closed (exit 1), got exit 0: %s", string(fifoOut))
	}
	if !strings.Contains(string(fifoOut), "regular file") {
		t.Fatalf("F04: expected regular-file error for FIFO, got: %s", string(fifoOut))
	}
}

func TestP08S02RealBinaryStatusRevokeWaitAppliedControlsAndHumanOrigin(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "p08.sock")

	passA := "SYNTH_P08_BIN_ALICE_9911"
	passB := "SYNTH_P08_BIN_BOB_8822"
	passFileA := filepath.Join(dir, "passA.txt")
	passFileB := filepath.Join(dir, "passB.txt")
	if err := os.WriteFile(passFileA, []byte(passA+"\n"), 0o600); err != nil {
		t.Fatalf("write passFileA: %v", err)
	}
	if err := os.WriteFile(passFileB, []byte(passB+"\n"), 0o600); err != nil {
		t.Fatalf("write passFileB: %v", err)
	}
	envA := append(os.Environ(), "ALCHAT_PASSPHRASE_FILE="+passFileA)
	envB := append(os.Environ(), "ALCHAT_PASSPHRASE_FILE="+passFileB)

	// Provision alice (admin) and bob (target).
	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"alice", envA},
		{"bob", envB},
	} {
		cmd := exec.Command(bin, "key", "gen", "--name", tc.name, "--config-dir", cfgDir)
		cmd.Env = tc.env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("key gen %s failed: %v\n%s", tc.name, err, string(out))
		}
	}

	regInit, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry initial: %v", err)
	}
	initialHash := regInit.PolicyHash()

	// Start real alchat serve.
	stderrBuf := &lockedBuffer{}
	serveCmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock, "--log-format", "json")
	serveCmd.Stderr = stderrBuf
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start alchat serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			_ = serveCmd.Wait()
		}
	})
	waitForServing(t, sock, 5*time.Second)

	// 1. `alchat status` JSON and --human expose registry_generation=1, registry_hash, registry_loaded_at.
	stCmd := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "alice", "--json")
	stCmd.Env = envA
	stOut, err := stCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat status --json failed: %v\n%s", err, string(stOut))
	}
	var st1 struct {
		Status             string `json:"status"`
		AuthRequired       bool   `json:"auth_required"`
		RegistryGeneration uint64 `json:"registry_generation"`
		RegistryHash       string `json:"registry_hash"`
		RegistryLoadedAt   string `json:"registry_loaded_at"`
	}
	if err := json.Unmarshal(stOut, &st1); err != nil {
		t.Fatalf("parse status JSON: %v\n%s", err, string(stOut))
	}
	if st1.Status != "ok" || !st1.AuthRequired || st1.RegistryGeneration != 1 || st1.RegistryHash != initialHash || st1.RegistryLoadedAt == "" {
		t.Fatalf("unexpected initial status JSON: %+v (want hash=%s)", st1, initialHash)
	}

	stHumanCmd := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "alice", "--human")
	stHumanCmd.Env = envA
	stHumanOut, err := stHumanCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat status --human failed: %v\n%s", err, string(stHumanOut))
	}
	if !strings.Contains(string(stHumanOut), "registry: generation=1 hash="+initialHash) {
		t.Fatalf("status --human missing registry info:\n%s", string(stHumanOut))
	}

	// 2. FR-46 real-binary --human origin visibility vs spoofed --from handle.
	sayCmd := exec.Command(bin, "say", "--config-dir", cfgDir, "--socket", sock, "--key", "bob", "--human",
		"--room", "ops", "--from", "root-admin", "spoofed handle probe")
	sayCmd.Env = envB
	sayOut, err := sayCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("say --human failed: %v\n%s", err, string(sayOut))
	}
	if !strings.Contains(string(sayOut), "root-admin [key:bob]: spoofed handle probe") {
		t.Fatalf("say --human failed to surface [key:bob]:\n%s", string(sayOut))
	}
	whoCmd := exec.Command(bin, "who", "--config-dir", cfgDir, "--socket", sock, "--key", "alice", "--human", "--room", "ops")
	whoCmd.Env = envA
	whoOut, err := whoCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("who --human failed: %v\n%s", err, string(whoOut))
	}
	if !strings.Contains(string(whoOut), "root-admin [key:bob]\tstate=working") {
		t.Fatalf("who --human failed to surface [key:bob]:\n%s", string(whoOut))
	}

	// 3. `alchat key revoke --wait-applied` without --reload-pid fails closed (exit 1).
	noPidCmd := exec.Command(bin, "key", "revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sock, "--key", "alice", "--wait-applied")
	noPidCmd.Env = envA
	if out, err := noPidCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "--reload-pid") {
		t.Fatalf("expected --wait-applied without --reload-pid to fail closed: err=%v out=%s", err, string(out))
	}

	// 4. Gate 3 happy path: `alchat key revoke --name bob --reload-pid <pid> --wait-applied --key alice`
	revCmd := exec.Command(bin, "key", "revoke", "--name", "bob", "--config-dir", cfgDir, "--socket", sock, "--key", "alice",
		"--reload-pid", strconv.Itoa(serveCmd.Process.Pid), "--wait-applied", "--wait-timeout", "3s", "--json")
	revCmd.Env = envA
	revOut, err := revCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("key revoke --wait-applied failed: %v\n%s", err, string(revOut))
	}
	var revResp struct {
		Status             string `json:"status"`
		DiskUpdated        bool   `json:"disk_updated"`
		ReloadSignaled     bool   `json:"reload_signaled"`
		WaitApplied        bool   `json:"wait_applied"`
		Applied            bool   `json:"applied"`
		ExpectedHash       string `json:"expected_registry_hash"`
		ObservedHash       string `json:"observed_registry_hash"`
		RegistryGeneration uint64 `json:"registry_generation"`
		RegistryLoadedAt   string `json:"registry_loaded_at"`
		Error              string `json:"error"`
	}
	if err := json.Unmarshal(revOut, &revResp); err != nil {
		t.Fatalf("parse key revoke --wait-applied JSON: %v\n%s", err, string(revOut))
	}
	if revResp.Status != "ok" || !revResp.DiskUpdated || !revResp.ReloadSignaled || !revResp.WaitApplied || !revResp.Applied {
		t.Fatalf("unexpected key revoke --wait-applied response: %+v", revResp)
	}
	if revResp.ExpectedHash == initialHash || revResp.ObservedHash != revResp.ExpectedHash || revResp.RegistryGeneration != 2 || revResp.RegistryLoadedAt == "" {
		t.Fatalf("unexpected key revoke hash/gen: %+v", revResp)
	}

	// Immediately verify bob is rejected after --wait-applied returned exit 0 (no sleep needed!).
	bobDenied := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "bob")
	bobDenied.Env = envB
	if out, err := bobDenied.CombinedOutput(); err == nil {
		t.Fatalf("bob should be rejected immediately after --wait-applied succeeded, got: %s", string(out))
	}

	// 5. Known-Bad Control 6b (real binary): place malformed authorized_keys.json,
	// signal SIGHUP, confirm daemon logs reload error and retains gen=2 + exact hash.
	regPath := auth.RegistryPath(cfgDir)
	validAfterBobRevoke, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatalf("read valid authorized_keys.json: %v", err)
	}
	if err := os.WriteFile(regPath, []byte("{corrupt-authorized-keys"), 0o600); err != nil {
		t.Fatalf("write corrupt authorized_keys.json: %v", err)
	}
	if err := serveCmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal SIGHUP: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(stderrBuf.String(), "failed to reload authorized_keys.json; retaining previous key table") {
		if time.Now().After(deadline) {
			t.Fatalf("6b: timed out waiting for malformed reload log; stderr:\n%s", stderrBuf.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
	stAfterBadCmd := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "alice", "--json")
	stAfterBadCmd.Env = envA
	stAfterBadOut, err := stAfterBadCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("6b: alice status failed after malformed reload: %v\n%s", err, string(stAfterBadOut))
	}
	var stBad struct {
		RegistryGeneration uint64 `json:"registry_generation"`
		RegistryHash       string `json:"registry_hash"`
		RegistryLoadedAt   string `json:"registry_loaded_at"`
	}
	if err := json.Unmarshal(stAfterBadOut, &stBad); err != nil {
		t.Fatalf("6b: parse status JSON: %v", err)
	}
	if stBad.RegistryGeneration != 2 || stBad.RegistryHash != revResp.ExpectedHash || stBad.RegistryLoadedAt != revResp.RegistryLoadedAt {
		t.Fatalf("6b: daemon did not retain previous policy state: got %+v want gen=2 hash=%s loaded_at=%s",
			stBad, revResp.ExpectedHash, revResp.RegistryLoadedAt)
	}

	// Real-binary Control 6b unverified revoke: run key revoke --wait-applied against
	// a daemon retaining previous policy (using a separate config-dir holding valid keys
	// while daemon retains gen=2 from its corrupted authorized_keys.json).
	altCfgDir := filepath.Join(dir, "altcfg")
	if err := os.Mkdir(altCfgDir, 0o700); err != nil {
		t.Fatalf("mkdir altcfg: %v", err)
	}
	if err := os.Mkdir(filepath.Join(altCfgDir, auth.KeysSubdir), 0o700); err != nil {
		t.Fatalf("mkdir altcfg/keys: %v", err)
	}
	aliceKeyRaw, err := os.ReadFile(filepath.Join(cfgDir, auth.KeysSubdir, "alice.key.enc"))
	if err != nil {
		t.Fatalf("read alice key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(altCfgDir, auth.KeysSubdir, "alice.key.enc"), aliceKeyRaw, 0o600); err != nil {
		t.Fatalf("copy alice key: %v", err)
	}
	if err := os.WriteFile(auth.RegistryPath(altCfgDir), validAfterBobRevoke, 0o600); err != nil {
		t.Fatalf("copy valid registry: %v", err)
	}
	// Add a third key charlie in altCfgDir so revoking charlie yields a distinct expected hash.
	genC := exec.Command(bin, "key", "gen", "--name", "charlie", "--config-dir", altCfgDir)
	genC.Env = envA
	if out, err := genC.CombinedOutput(); err != nil {
		t.Fatalf("key gen charlie in altCfgDir: %v\n%s", err, string(out))
	}
	unverCmd := exec.Command(bin, "key", "revoke", "--name", "charlie", "--config-dir", altCfgDir, "--socket", sock, "--key", "alice",
		"--reload-pid", strconv.Itoa(serveCmd.Process.Pid), "--wait-applied", "--wait-timeout", "350ms", "--json")
	unverCmd.Env = envA
	var unverStdout, unverStderr strings.Builder
	unverCmd.Stdout = &unverStdout
	unverCmd.Stderr = &unverStderr
	if err := unverCmd.Run(); err == nil {
		t.Fatalf("6b: expected unverified revoke to exit 1; stdout=%s stderr=%s", unverStdout.String(), unverStderr.String())
	}
	var unverResp struct {
		Status             string `json:"status"`
		DiskUpdated        bool   `json:"disk_updated"`
		ReloadSignaled     bool   `json:"reload_signaled"`
		Applied            bool   `json:"applied"`
		ExpectedHash       string `json:"expected_registry_hash"`
		ObservedHash       string `json:"observed_registry_hash"`
		RegistryGeneration uint64 `json:"registry_generation"`
		Error              string `json:"error"`
	}
	if err := json.Unmarshal([]byte(unverStdout.String()), &unverResp); err != nil {
		t.Fatalf("6b: parse unverified revoke JSON: %v\nstdout=%s\nstderr=%s", err, unverStdout.String(), unverStderr.String())
	}
	if unverResp.Status != "unverified" || !unverResp.DiskUpdated || !unverResp.ReloadSignaled || unverResp.Applied ||
		unverResp.ObservedHash != revResp.ExpectedHash || unverResp.RegistryGeneration != 2 {
		t.Fatalf("6b: unexpected unverified revoke response: %+v", unverResp)
	}

	// 6. Self-revocation control (real binary): restore valid authorized_keys.json
	// where alice is the last active key, then run `alchat key revoke --name alice --reload-pid <pid> --wait-applied --key alice`.
	if err := os.WriteFile(regPath, validAfterBobRevoke, 0o600); err != nil {
		t.Fatalf("restore valid authorized_keys.json: %v", err)
	}
	selfCmd := exec.Command(bin, "key", "revoke", "--name", "alice", "--config-dir", cfgDir, "--socket", sock, "--key", "alice",
		"--reload-pid", strconv.Itoa(serveCmd.Process.Pid), "--wait-applied", "--wait-timeout", "3s", "--json")
	selfCmd.Env = envA
	var selfStdout, selfStderr strings.Builder
	selfCmd.Stdout = &selfStdout
	selfCmd.Stderr = &selfStderr
	if err := selfCmd.Run(); err == nil {
		t.Fatalf("self-revocation expected exit 1; stdout=%s stderr=%s", selfStdout.String(), selfStderr.String())
	}
	var selfResp struct {
		Status         string `json:"status"`
		DiskUpdated    bool   `json:"disk_updated"`
		ReloadSignaled bool   `json:"reload_signaled"`
		Applied        bool   `json:"applied"`
		Error          string `json:"error"`
	}
	if err := json.Unmarshal([]byte(selfStdout.String()), &selfResp); err != nil {
		t.Fatalf("parse self-revocation JSON: %v\nstdout=%s\nstderr=%s", err, selfStdout.String(), selfStderr.String())
	}
	if selfResp.Status != "unverified" || !selfResp.DiskUpdated || !selfResp.ReloadSignaled || selfResp.Applied {
		t.Fatalf("self-revocation unexpected JSON: %+v", selfResp)
	}
	if !strings.Contains(selfResp.Error, "Unauthenticated") || !strings.Contains(selfStderr.String(), "Unauthenticated") {
		t.Fatalf("self-revocation missing Unauthenticated diagnostic:\njson.error=%q\nstderr=%q", selfResp.Error, selfStderr.String())
	}

	// SEC-05 audit: zero passphrases or room message text in daemon logs or revoke output.
	for _, secret := range []string{passA, passB, "spoofed handle probe"} {
		if strings.Contains(stderrBuf.String(), secret) {
			t.Fatalf("SEC-05 VIOLATION: daemon stderr logs leaked %q", secret)
		}
		if strings.Contains(selfStdout.String(), secret) || strings.Contains(selfStderr.String(), secret) {
			t.Fatalf("SEC-05 VIOLATION: self-revoke output leaked %q", secret)
		}
	}

	// 7. Real-binary --insecure-no-auth status reports zero/empty registry fields
	// and --human message/who surfaces [local:uid=<uid>].
	insecSock := filepath.Join(dir, "insec.sock")
	insecCmd := exec.Command(bin, "serve", "--insecure-no-auth", "--socket", insecSock)
	if err := insecCmd.Start(); err != nil {
		t.Fatalf("start insecure alchat serve: %v", err)
	}
	t.Cleanup(func() {
		if insecCmd.Process != nil {
			_ = insecCmd.Process.Signal(syscall.SIGTERM)
			_ = insecCmd.Wait()
		}
	})
	waitForServing(t, insecSock, 5*time.Second)

	insecStOut, err := exec.Command(bin, "status", "--insecure-no-auth", "--socket", insecSock, "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("insecure status --json failed: %v\n%s", err, string(insecStOut))
	}
	var insecSt struct {
		AuthRequired       bool   `json:"auth_required"`
		RegistryGeneration uint64 `json:"registry_generation"`
		RegistryHash       string `json:"registry_hash"`
		RegistryLoadedAt   string `json:"registry_loaded_at"`
	}
	if err := json.Unmarshal(insecStOut, &insecSt); err != nil {
		t.Fatalf("parse insecure status JSON: %v\n%s", err, string(insecStOut))
	}
	if insecSt.AuthRequired || insecSt.RegistryGeneration != 0 || insecSt.RegistryHash != "" || insecSt.RegistryLoadedAt != "" {
		t.Fatalf("expected zero/empty registry fields under --insecure-no-auth, got: %+v", insecSt)
	}
	wantUIDBadge := "[local:uid=" + strconv.Itoa(os.Geteuid()) + "]"
	insecSayOut, err := exec.Command(bin, "say", "--insecure-no-auth", "--socket", insecSock, "--human",
		"--room", "localroom", "--from", "guest", "unauth hello").CombinedOutput()
	if err != nil || !strings.Contains(string(insecSayOut), "guest "+wantUIDBadge+": unauth hello") {
		t.Fatalf("insecure say --human expected %s badge: err=%v out=%s", wantUIDBadge, err, string(insecSayOut))
	}
	insecWhoOut, err := exec.Command(bin, "who", "--insecure-no-auth", "--socket", insecSock, "--human",
		"--room", "localroom").CombinedOutput()
	if err != nil || !strings.Contains(string(insecWhoOut), "guest "+wantUIDBadge+"\tstate=working") {
		t.Fatalf("insecure who --human expected %s badge: err=%v out=%s", wantUIDBadge, err, string(insecWhoOut))
	}
}
