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
