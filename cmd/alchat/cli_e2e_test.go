package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runAlchatCmd(t *testing.T, bin string, extraEnv []string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("exec %v failed unexpectedly: %v", args, err)
	return -1, stdout.String(), stderr.String()
}

func startDaemon(t *testing.T, bin, cfgDir, sock string, extraArgs ...string) (*exec.Cmd, *lockedBuffer, chan error) {
	t.Helper()
	args := append([]string{"serve", "--config-dir", cfgDir, "--socket", sock, "--log-format", "json", "--log-level", "debug", "--drain-timeout", "2s"}, extraArgs...)
	stderrBuf := &lockedBuffer{}
	cmd := exec.Command(bin, args...)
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
	waitForServing(t, sock, 5*time.Second)
	return cmd, stderrBuf, done
}

func writePassFile(t *testing.T, dir, name, pass string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(pass+"\n"), mode); err != nil {
		t.Fatalf("write pass file %s: %v", name, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod pass file %s: %v", name, err)
	}
	return p
}

// TestCLITwoLiaisonFullAuthenticatedE2E verifies P02 Exit Gates 1 and 2 using
// the real compiled alchat binary across two concurrent authenticated liaison
// sub-agent personas, all client & key subcommands, harness-safe exit codes,
// NDJSON watch streaming, SIGHUP live revocation, SIGTERM drain, and SEC-05 log hygiene.
func TestCLITwoLiaisonFullAuthenticatedE2E(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "e2e.sock")

	passA := "SYNTH_E2E_PASS_A_102938"
	passA2 := "SYNTH_E2E_PASS_A2_564738"
	passB := "SYNTH_E2E_PASS_B_918273"
	bodySentinel := "SYNTH_E2E_BODY_SENTINEL_7f6e5d4c"
	noteSentinel := "SYNTH_E2E_NOTE_SENTINEL_3b2a1908"

	passFileA := writePassFile(t, dir, "pa.txt", passA, 0o600)
	passFileA2 := writePassFile(t, dir, "pa2.txt", passA2, 0o600)
	passFileB := writePassFile(t, dir, "pb.txt", passB, 0o600)

	envA := []string{"ALCHAT_PASSPHRASE_FILE=" + passFileA}
	envB := []string{"ALCHAT_PASSPHRASE_FILE=" + passFileB}

	// 1. Generate two encrypted harness keypairs via `alchat key gen`.
	if code, _, errOut := runAlchatCmd(t, bin, envA, "",
		"key", "gen", "--name", "liaison-a", "--harness", "claude-code", "--config-dir", cfgDir); code != 0 {
		t.Fatalf("key gen liaison-a failed (code=%d): %s", code, errOut)
	}
	if code, _, errOut := runAlchatCmd(t, bin, envB, "",
		"key", "gen", "--name", "liaison-b", "--harness", "codex", "--config-dir", cfgDir); code != 0 {
		t.Fatalf("key gen liaison-b failed (code=%d): %s", code, errOut)
	}

	// 2. Start `alchat serve` in default authenticated mode.
	serveCmd, serveLogs, serveDone := startDaemon(t, bin, cfgDir, sock)

	// 3. `alchat status` (JSON & --human).
	code, out, errOut := runAlchatCmd(t, bin, envA, "",
		"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a")
	if code != 0 {
		t.Fatalf("status failed (code=%d): %s", code, errOut)
	}
	var stResp struct {
		Status       string   `json:"status"`
		EpochID      string   `json:"epoch_id"`
		AuthRequired bool     `json:"auth_required"`
		AuthMode     string   `json:"auth_mode"`
		Endpoints    []string `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(out), &stResp); err != nil {
		t.Fatalf("parse status json: %v\n%s", err, out)
	}
	if stResp.Status != "ok" || !stResp.AuthRequired || stResp.AuthMode != "ed25519" || stResp.EpochID == "" {
		t.Fatalf("unexpected status response: %+v", stResp)
	}
	if code, humanOut, errOut := runAlchatCmd(t, bin, envA, "",
		"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a", "--human"); code != 0 || !strings.Contains(humanOut, "auth=ed25519") {
		t.Fatalf("status --human failed: code=%d out=%q err=%q", code, humanOut, errOut)
	}

	// 4. `alchat say` inline with --to, --kind, --op-id (idempotent replay), --note, and multiline piped stdin.
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--to", "peer-b",
		"--kind", "status", "--op-id", "op-init-1", "--note", noteSentinel,
		bodySentinel)
	if code != 0 {
		t.Fatalf("say inline failed (code=%d): %s", code, errOut)
	}
	var say1 struct {
		Status       string `json:"status"`
		Deduplicated bool   `json:"deduplicated"`
		Message      struct {
			Seq    uint64 `json:"seq"`
			Kind   string `json:"kind"`
			To     string `json:"to"`
			Text   string `json:"text"`
			Origin struct {
				Type  string `json:"type"`
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(out), &say1); err != nil {
		t.Fatalf("parse say1: %v\n%s", err, out)
	}
	if say1.Status != "ok" || say1.Message.Seq != 1 || say1.Message.Kind != "status" || say1.Message.To != "peer-b" || say1.Message.Origin.KeyID != "liaison-a" {
		t.Fatalf("unexpected say1: %+v", say1)
	}

	// Duplicate op-id returns same seq with deduplicated=true.
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--op-id", "op-init-1", bodySentinel)
	if code != 0 || !strings.Contains(out, `"deduplicated":true`) || !strings.Contains(out, `"seq":1`) {
		t.Fatalf("dedup say failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Piped multiline stdin (no --stdin flag required when stdin is piped).
	multiline := "line one\nline two with \"quotes\"\nline three\n"
	code, out, errOut = runAlchatCmd(t, bin, envB, multiline,
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b",
		"--room", "dev-room", "--from", "peer-b", "--reply-to", "1")
	if code != 0 {
		t.Fatalf("say piped stdin failed (code=%d): %s", code, errOut)
	}
	if !strings.Contains(out, `"seq":2`) || !strings.Contains(out, `"reply_to":1`) || !strings.Contains(out, `line one\nline two with \"quotes\"\nline three`) {
		t.Fatalf("unexpected multiline say output: %s", out)
	}

	// 5. `alchat read` disambiguation: --since 0, --since latest, --tail 1, plus --cursor-file persistence.
	cursorA := filepath.Join(dir, "cursor-a.json")
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"read", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--since", "0", "--cursor-file", cursorA)
	if code != 0 || !strings.Contains(out, `"status":"ok"`) || !strings.Contains(out, `"next_seq":2`) {
		t.Fatalf("read --since 0 failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"read", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--since", "latest")
	if code != 0 || !strings.Contains(out, `"status":"ok"`) || !strings.Contains(out, `"messages":[]`) || !strings.Contains(out, `"next_seq":2`) {
		t.Fatalf("read --since latest unexpected: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"read", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--tail", "1")
	if code != 0 || !strings.Contains(out, `"seq":2`) || strings.Contains(out, bodySentinel) {
		t.Fatalf("read --tail 1 unexpected: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify explicit --epoch mismatch returns immediate reset + exit 3.
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--since", "0", "--epoch", "00000000000000000000000000000000", "--timeout", "10s")
	if code != 3 || !strings.Contains(out, `"status":"reset"`) || !strings.Contains(out, `"cursor_reset":true`) {
		t.Fatalf("wait --epoch mismatch expected exit 3 + reset, got code=%d out=%s err=%s", code, out, errOut)
	}

	// 6. Concurrent `alchat ask` (liaison-a) <-> reply `alchat say` (liaison-b).
	type cmdRes struct {
		code int
		out  string
		err  string
	}
	askCh := make(chan cmdRes, 1)
	go func() {
		c, o, e := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
			"--room", "dev-room", "--from", "peer-a", "--to", "peer-b",
			"--timeout", "5s", "--cursor-file", cursorA, "--note", "waiting for answer",
			"ready for cutover?")
		askCh <- cmdRes{c, o, e}
	}()

	// Wait until peer-a is actively listening in dev-room via `alchat who`.
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, whoOut, _ := runAlchatCmd(t, bin, envB, "",
			"who", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b", "--room", "dev-room")
		if c == 0 && strings.Contains(whoOut, `"from":"peer-a"`) && strings.Contains(whoOut, `"state":"listening"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for peer-a listening in who; last=%s", whoOut)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Liaison B replies to Liaison A's question (seq 3).
	code, _, errOut = runAlchatCmd(t, bin, envB, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b",
		"--room", "dev-room", "--from", "peer-b", "--to", "peer-a",
		"--kind", "decision", "--reply-to", "3", "approved for cutover")
	if code != 0 {
		t.Fatalf("liaison-b reply failed (code=%d): %s", code, errOut)
	}

	askRes := <-askCh
	if askRes.code != 0 {
		t.Fatalf("ask failed (code=%d): stderr=%s stdout=%s", askRes.code, askRes.err, askRes.out)
	}
	var askJSON struct {
		Status string `json:"status"`
		Posted struct {
			Message struct {
				Seq uint64 `json:"seq"`
			} `json:"message"`
		} `json:"posted"`
		Messages []struct {
			Seq  uint64 `json:"seq"`
			From string `json:"from"`
			Text string `json:"text"`
		} `json:"messages"`
		NextSeq uint64 `json:"next_seq"`
	}
	if err := json.Unmarshal([]byte(askRes.out), &askJSON); err != nil {
		t.Fatalf("parse ask json: %v\n%s", err, askRes.out)
	}
	if askJSON.Status != "ok" || askJSON.Posted.Message.Seq != 3 || len(askJSON.Messages) != 1 || askJSON.Messages[0].From != "peer-b" || askJSON.NextSeq != 4 {
		t.Fatalf("unexpected ask response: %+v", askJSON)
	}

	// 7. Multi-room `alchat wait --rooms room-alpha,room-beta` + cursor-file + exclude-self.
	multiCursor := filepath.Join(dir, "multi-cursor.json")
	if code, _, errOut := runAlchatCmd(t, bin, envB, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b",
		"--room", "room-alpha", "--from", "peer-b", "alpha ping"); code != 0 {
		t.Fatalf("say room-alpha failed: %s", errOut)
	}
	if code, _, errOut := runAlchatCmd(t, bin, envB, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b",
		"--room", "room-beta", "--from", "peer-b", "beta ping"); code != 0 {
		t.Fatalf("say room-beta failed: %s", errOut)
	}
	if code, _, errOut := runAlchatCmd(t, bin, envA, "",
		"say", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "room-alpha", "--from", "peer-a", "self message ignored"); code != 0 {
		t.Fatalf("say self room-alpha failed: %s", errOut)
	}

	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--rooms", "room-alpha,room-beta", "--from", "peer-a",
		"--since", "0", "--exclude-self", "--cursor-file", multiCursor, "--timeout", "1s")
	if code != 0 {
		t.Fatalf("multi-room wait failed (code=%d): %s", code, errOut)
	}
	var multiResp struct {
		Status   string `json:"status"`
		Messages []struct {
			Room string `json:"room"`
			From string `json:"from"`
			Text string `json:"text"`
		} `json:"messages"`
		Cursors map[string]struct {
			NextSeq uint64 `json:"next_seq"`
		} `json:"cursors"`
	}
	if err := json.Unmarshal([]byte(out), &multiResp); err != nil {
		t.Fatalf("parse multi-room wait: %v\n%s", err, out)
	}
	if multiResp.Status != "ok" || len(multiResp.Messages) != 2 || multiResp.Cursors["room-alpha"].NextSeq != 2 || multiResp.Cursors["room-beta"].NextSeq != 1 {
		t.Fatalf("unexpected multi-room wait: %+v", multiResp)
	}

	// 8. Gate 2: Harness-safe timeout exit codes (default 0, --strict-exit 2, --timeout-exit-code 42, --human).
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--since", "latest", "--timeout", "150ms")
	if code != 0 || !strings.Contains(out, `"status":"timeout"`) {
		t.Fatalf("Gate 2 default timeout: expected exit 0 + status:timeout, got code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--since", "latest", "--timeout", "150ms", "--strict-exit")
	if code != 2 || !strings.Contains(out, `"status":"timeout"`) {
		t.Fatalf("Gate 2 --strict-exit timeout: expected exit 2 + status:timeout, got code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--since", "latest", "--timeout", "150ms", "--timeout-exit-code", "42")
	if code != 42 || !strings.Contains(out, `"status":"timeout"`) {
		t.Fatalf("Gate 2 --timeout-exit-code 42: expected exit 42 + status:timeout, got code=%d out=%s err=%s", code, out, errOut)
	}
	code, humanOut, errOut := runAlchatCmd(t, bin, envA, "",
		"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a", "--since", "latest", "--timeout", "100ms", "--human")
	if code != 0 || !strings.Contains(humanOut, "status=timeout") {
		t.Fatalf("Gate 2 --human timeout: code=%d out=%q err=%q", code, humanOut, errOut)
	}

	// 9. `alchat watch` NDJSON streaming + cursor file advancement + clean SIGINT exit 0.
	watchCursor := filepath.Join(dir, "watch-cursor.json")
	watchCmd := exec.Command(bin, "watch",
		"--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b",
		"--rooms", "room-alpha,room-beta", "--from", "watcher-b",
		"--since", "0", "--cursor-file", watchCursor)
	watchCmd.Env = append(os.Environ(), envB...)
	watchStdout, err := watchCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("watch StdoutPipe: %v", err)
	}
	if err := watchCmd.Start(); err != nil {
		t.Fatalf("start watch: %v", err)
	}
	linesCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(watchStdout)
		for sc.Scan() {
			linesCh <- sc.Text()
		}
		close(linesCh)
	}()

	received := 0
	watchDeadline := time.After(4 * time.Second)
	for received < 3 {
		select {
		case line, ok := <-linesCh:
			if !ok {
				t.Fatalf("watch stream closed early after %d lines", received)
			}
			var ev struct {
				Status  string `json:"status"`
				Message struct {
					Room string `json:"room"`
					Seq  uint64 `json:"seq"`
				} `json:"message"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("invalid watch NDJSON line %q: %v", line, err)
			}
			if ev.Status != "ok" || ev.Message.Seq == 0 {
				t.Fatalf("unexpected watch event: %s", line)
			}
			received++
		case <-watchDeadline:
			t.Fatalf("timed out waiting for 3 watch NDJSON events (got %d)", received)
		}
	}
	_ = watchCmd.Process.Signal(syscall.SIGINT)
	if err := watchCmd.Wait(); err != nil {
		t.Fatalf("watch did not exit 0 on SIGINT: %v", err)
	}
	wcRaw, err := os.ReadFile(watchCursor)
	if err != nil || !strings.Contains(string(wcRaw), `"room-alpha": 2`) || !strings.Contains(string(wcRaw), `"room-beta": 1`) {
		t.Fatalf("watch cursor file not updated properly: err=%v content=%s", err, string(wcRaw))
	}

	// 10. `rooms`, `who --human`, `say --leave`, `leave`, `clear`, and ALCHAT_* env vars.
	if code, roomsOut, errOut := runAlchatCmd(t, bin, envA, "",
		"rooms", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a"); code != 0 || !strings.Contains(roomsOut, `"room":"dev-room"`) {
		t.Fatalf("rooms failed: code=%d out=%s err=%s", code, roomsOut, errOut)
	}
	// Verify `say --leave` clears peer-b presence immediately using ALCHAT_* env vars.
	envBFull := append([]string{}, envB...)
	envBFull = append(envBFull,
		"ALCHAT_CONFIG_DIR="+cfgDir,
		"ALCHAT_SOCKET="+sock,
		"ALCHAT_KEY=liaison-b",
		"ALCHAT_FROM=peer-b",
	)
	if code, _, errOut := runAlchatCmd(t, bin, envBFull, "",
		"say", "--room", "dev-room", "--leave", "signing off cleanly"); code != 0 {
		t.Fatalf("say --leave via ALCHAT_* env failed: code=%d err=%s", code, errOut)
	}
	if code, whoOut, errOut := runAlchatCmd(t, bin, envA, "",
		"who", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a", "--room", "dev-room"); code != 0 || strings.Contains(whoOut, `"from":"peer-b"`) {
		t.Fatalf("peer-b should be absent after say --leave: code=%d out=%s err=%s", code, whoOut, errOut)
	}
	if code, leaveOut, errOut := runAlchatCmd(t, bin, envA, "",
		"leave", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "dev-room", "--from", "peer-a"); code != 0 || !strings.Contains(leaveOut, `"removed":true`) {
		t.Fatalf("leave failed: code=%d out=%s err=%s", code, leaveOut, errOut)
	}
	if code, clearOut, errOut := runAlchatCmd(t, bin, envA, "",
		"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--room", "room-beta"); code != 0 || !strings.Contains(clearOut, `"cleared_rooms":1`) {
		t.Fatalf("clear --room failed: code=%d out=%s err=%s", code, clearOut, errOut)
	}
	if code, clearAllOut, errOut := runAlchatCmd(t, bin, envA, "",
		"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
		"--all"); code != 0 || !strings.Contains(clearAllOut, `"cleared_rooms":2`) {
		t.Fatalf("clear --all failed: code=%d out=%s err=%s", code, clearAllOut, errOut)
	}

	// 11. `key list|export-pub|passwd|revoke --reload-pid`.
	if code, out, errOut := runAlchatCmd(t, bin, nil, "",
		"key", "list", "--config-dir", cfgDir); code != 0 || !strings.Contains(out, `"liaison-a"`) || !strings.Contains(out, `"liaison-b"`) {
		t.Fatalf("key list failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := runAlchatCmd(t, bin, nil, "",
		"key", "export-pub", "--name", "liaison-a", "--config-dir", cfgDir); code != 0 || !strings.Contains(out, `"public_key_b64"`) {
		t.Fatalf("key export-pub failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, errOut := runAlchatCmd(t, bin, []string{
		"ALCHAT_PASSPHRASE_FILE=" + passFileA,
		"ALCHAT_NEW_PASSPHRASE_FILE=" + passFileA2,
	}, "", "key", "passwd", "--name", "liaison-a", "--config-dir", cfgDir); code != 0 {
		t.Fatalf("key passwd failed: code=%d err=%s", code, errOut)
	}
	// Old passphrase fails, new passphrase works against live daemon.
	if code, _, _ := runAlchatCmd(t, bin, envA, "",
		"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a"); code != 1 {
		t.Fatalf("old passphrase should fail after passwd, got exit %d", code)
	}
	envA2 := []string{"ALCHAT_PASSPHRASE_FILE=" + passFileA2}
	if code, _, errOut := runAlchatCmd(t, bin, envA2, "",
		"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a"); code != 0 {
		t.Fatalf("new passphrase should succeed after passwd: code=%d err=%s", code, errOut)
	}

	// Revoke liaison-b with live SIGHUP reload.
	if code, _, errOut := runAlchatCmd(t, bin, nil, "",
		"key", "revoke", "--name", "liaison-b", "--config-dir", cfgDir, "--reload-pid", strconv.Itoa(serveCmd.Process.Pid)); code != 0 {
		t.Fatalf("key revoke --reload-pid failed: code=%d err=%s", code, errOut)
	}
	deadline = time.Now().Add(3 * time.Second)
	for !strings.Contains(serveLogs.String(), "reloaded authorized_keys.json") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for SIGHUP reload")
		}
		time.Sleep(15 * time.Millisecond)
	}
	if code, _, _ := runAlchatCmd(t, bin, envB, "",
		"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-b"); code != 1 {
		t.Fatalf("revoked liaison-b should fail with exit 1, got %d", code)
	}

	// 12. Gate 2: SIGTERM wakes blocked CLI `wait` and `watch` with status="shutting_down" and exit 3.
	drainWaitCh := make(chan cmdRes, 1)
	go func() {
		c, o, e := runAlchatCmd(t, bin, envA2, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
			"--room", "drain-room", "--from", "drain-a", "--since", "0", "--timeout", "30s")
		drainWaitCh <- cmdRes{c, o, e}
	}()
	drainWatchCh := make(chan cmdRes, 1)
	go func() {
		c, o, e := runAlchatCmd(t, bin, envA2, "",
			"watch", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a",
			"--room", "drain-room", "--from", "drain-watch", "--since", "0")
		drainWatchCh <- cmdRes{c, o, e}
	}()

	deadline = time.Now().Add(3 * time.Second)
	for {
		c, sOut, _ := runAlchatCmd(t, bin, envA2, "",
			"status", "--config-dir", cfgDir, "--socket", sock, "--key", "liaison-a")
		if c == 0 && strings.Contains(sOut, `"active_waiters":2`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 active waiters; status=%s", sOut)
		}
		time.Sleep(25 * time.Millisecond)
	}

	_ = serveCmd.Process.Signal(syscall.SIGTERM)
	dw := <-drainWaitCh
	if dw.code != 3 || !strings.Contains(dw.out, `"status":"shutting_down"`) {
		t.Fatalf("SIGTERM wait: expected exit 3 + shutting_down, got code=%d out=%s err=%s", dw.code, dw.out, dw.err)
	}
	ds := <-drainWatchCh
	if ds.code != 3 || !strings.Contains(ds.out, `"status":"shutting_down"`) {
		t.Fatalf("SIGTERM watch: expected exit 3 + shutting_down, got code=%d out=%s err=%s", ds.code, ds.out, ds.err)
	}
	if err := <-serveDone; err != nil {
		t.Fatalf("alchat serve did not exit 0 on SIGTERM: %v", err)
	}

	// SEC-05 audit: zero message bodies, notes, or passphrases anywhere in daemon stderr logs.
	logs := serveLogs.String()
	for _, forbidden := range []string{bodySentinel, noteSentinel, passA, passA2, passB, "approved for cutover"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: forbidden sentinel %q leaked into daemon logs:\n%s", forbidden, logs)
		}
	}
}

// TestCLIKnownBadControls3aThrough3h executes all eight P02 Exit Gate 3
// known-bad controls (3a..3h) directly against the compiled alchat binary.
func TestCLIKnownBadControls3aThrough3h(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "kbc.sock")

	passA := "SYNTH_KBC_PASS_A_443322"
	passB := "SYNTH_KBC_PASS_B_556677"
	passFileA := writePassFile(t, dir, "pa.txt", passA, 0o600)
	passFileB := writePassFile(t, dir, "pb.txt", passB, 0o600)
	bad0644 := writePassFile(t, dir, "bad0644.txt", passA, 0o644)
	symPass := filepath.Join(dir, "sym-pass.txt")
	if err := os.Symlink(passFileA, symPass); err != nil {
		t.Fatalf("symlink passFileA: %v", err)
	}

	envA := []string{"ALCHAT_PASSPHRASE_FILE=" + passFileA}
	envB := []string{"ALCHAT_PASSPHRASE_FILE=" + passFileB}

	if code, _, errOut := runAlchatCmd(t, bin, envA, "",
		"key", "gen", "--name", "kbc-a", "--config-dir", cfgDir); code != 0 {
		t.Fatalf("key gen kbc-a: %s", errOut)
	}
	if code, _, errOut := runAlchatCmd(t, bin, envB, "",
		"key", "gen", "--name", "kbc-b", "--config-dir", cfgDir); code != 0 {
		t.Fatalf("key gen kbc-b: %s", errOut)
	}

	serve1, logs1, done1 := startDaemon(t, bin, cfgDir, sock)

	// --- Control 3a: Missing key and revoked key fail closed (exit 1). ---
	t.Run("3a_missing_and_revoked_key", func(t *testing.T) {
		code, _, errOut := runAlchatCmd(t, bin, nil, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc-room", "--from", "anon", "no key")
		if code != 1 {
			t.Fatalf("3a missing key: expected exit 1, got %d (stderr=%s)", code, errOut)
		}

		if c, _, e := runAlchatCmd(t, bin, nil, "",
			"key", "revoke", "--name", "kbc-b", "--config-dir", cfgDir, "--reload-pid", strconv.Itoa(serve1.Process.Pid)); c != 0 {
			t.Fatalf("revoke kbc-b: %s", e)
		}
		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(logs1.String(), "reloaded authorized_keys.json") {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for SIGHUP reload in 3a")
			}
			time.Sleep(15 * time.Millisecond)
		}
		code, _, errOut = runAlchatCmd(t, bin, envB, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-b",
			"--room", "kbc-room", "--from", "peer-b", "revoked attempt")
		if code != 1 {
			t.Fatalf("3a revoked key: expected exit 1, got %d (stderr=%s)", code, errOut)
		}
	})

	// --- Control 3b: 0644 and symlink ALCHAT_PASSPHRASE_FILE rejected fail-closed with zero echo. ---
	t.Run("3b_insecure_passphrase_file", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			path string
		}{
			{"mode_0644", bad0644},
			{"symlink", symPass},
		} {
			code, out, errOut := runAlchatCmd(t, bin, []string{"ALCHAT_PASSPHRASE_FILE=" + tc.path}, "",
				"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
				"--room", "kbc-room", "--from", "peer-a", "should not send")
			if code != 1 {
				t.Fatalf("3b (%s): expected exit 1, got %d", tc.name, code)
			}
			if strings.Contains(out, passA) || strings.Contains(errOut, passA) {
				t.Fatalf("3b (%s) SEC-05 VIOLATION: passphrase echoed", tc.name)
			}
		}
	})

	// --- Control 3c: `ask` never wakes on its own message (zero self-echo). ---
	t.Run("3c_ask_zero_self_echo", func(t *testing.T) {
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "solo-room", "--from", "peer-a", "--timeout", "250ms", "hello echo check?")
		if code != 0 {
			t.Fatalf("3c default ask timeout: expected exit 0, got %d (err=%s)", code, errOut)
		}
		var resp struct {
			Status   string        `json:"status"`
			Messages []interface{} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("3c parse json: %v\n%s", err, out)
		}
		if resp.Status != "timeout" || len(resp.Messages) != 0 {
			t.Fatalf("3c self-echo detected or wrong status: %s", out)
		}

		// Verify --strict-exit returns exit 2 on clean ask timeout too.
		code, out, _ = runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "solo-room", "--from", "peer-a", "--timeout", "200ms", "--strict-exit", "second echo check?")
		if code != 2 || !strings.Contains(out, `"status":"timeout"`) || !strings.Contains(out, `"messages":[]`) {
			t.Fatalf("3c --strict-exit: expected exit 2 + timeout, got code=%d out=%s", code, out)
		}
	})

	// --- Control 3d: `--only-to peer-b` suppresses unrelated chatter while advancing cursors. ---
	t.Run("3d_only_to_filter_and_cursor_advance", func(t *testing.T) {
		filterCursor := filepath.Join(dir, "filter-cursor.json")
		mustSay := func(to, text string) {
			args := []string{"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
				"--room", "filter-room", "--from", "peer-a"}
			if to != "" {
				args = append(args, "--to", to)
			}
			args = append(args, text)
			if c, _, e := runAlchatCmd(t, bin, envA, "", args...); c != 0 {
				t.Fatalf("mustSay(%q, %q) failed: %s", to, text, e)
			}
		}
		mustSay("peer-a", "msg 1 for peer-a")
		mustSay("", "msg 2 untargeted broadcast")
		mustSay("peer-b", "msg 3 targeted to peer-b")

		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "filter-room", "--from", "peer-b", "--since", "0",
			"--only-to", "peer-b", "--cursor-file", filterCursor, "--timeout", "200ms")
		if code != 0 {
			t.Fatalf("3d first wait failed: code=%d err=%s", code, errOut)
		}
		var w1 struct {
			Status   string `json:"status"`
			NextSeq  uint64 `json:"next_seq"`
			Messages []struct {
				Seq  uint64 `json:"seq"`
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &w1); err != nil {
			t.Fatalf("3d parse w1: %v\n%s", err, out)
		}
		if w1.Status != "ok" || len(w1.Messages) != 1 || w1.Messages[0].Seq != 3 || w1.NextSeq != 3 {
			t.Fatalf("3d expected only msg 3 with next_seq=3, got %+v", w1)
		}

		// Post two more unrelated messages; next wait must time out cleanly AND advance cursor to 5.
		mustSay("peer-a", "msg 4 for peer-a")
		mustSay("", "msg 5 broadcast")
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "filter-room", "--from", "peer-b",
			"--only-to", "peer-b", "--cursor-file", filterCursor, "--timeout", "150ms")
		if code != 0 {
			t.Fatalf("3d second wait failed: code=%d err=%s", code, errOut)
		}
		var w2 struct {
			Status   string        `json:"status"`
			NextSeq  uint64        `json:"next_seq"`
			Messages []interface{} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &w2); err != nil {
			t.Fatalf("3d parse w2: %v\n%s", err, out)
		}
		if w2.Status != "timeout" || len(w2.Messages) != 0 || w2.NextSeq != 5 {
			t.Fatalf("3d expected timeout with next_seq=5, got %+v", w2)
		}
		cfRaw, err := os.ReadFile(filterCursor)
		if err != nil || !strings.Contains(string(cfRaw), `"filter-room": 5`) {
			t.Fatalf("3d cursor file did not advance past skipped chatter: err=%v raw=%s", err, string(cfRaw))
		}

		// Verify --include-broadcast includes untargeted broadcasts alongside --only-to.
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "filter-room", "--from", "peer-b", "--since", "0",
			"--only-to", "peer-b", "--include-broadcast", "--timeout", "150ms")
		if code != 0 || !strings.Contains(out, "msg 2 untargeted broadcast") || !strings.Contains(out, "msg 3 targeted to peer-b") || strings.Contains(out, "msg 1 for peer-a") {
			t.Fatalf("3d --include-broadcast unexpected: code=%d out=%s err=%s", code, out, errOut)
		}
	})

	// --- Control 3e: Invalid flag combinations on read and clear fail closed (exit 1). ---
	t.Run("3e_invalid_flag_combinations", func(t *testing.T) {
		badCmds := [][]string{
			{"read", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "kbc-room", "--since", "0", "--tail", "5"},
			{"read", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "kbc-room"},
			{"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a"},
			{"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "kbc-room", "--all"},
			{"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "kbc-room", "--peer", "remote"},
			{"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "kbc-room", "--from", "peer-a", "--peer", "remote", "hi"},
		}
		for _, args := range badCmds {
			if code, _, _ := runAlchatCmd(t, bin, envA, "", args...); code != 1 {
				t.Fatalf("3e %v: expected exit 1, got %d", args, code)
			}
		}
	})

	// --- Control 3f: Secret guard blocks say & ask without echoing secret unless --allow-sensitive. ---
	t.Run("3f_secret_guard_say_and_ask", func(t *testing.T) {
		synthSecret := "ghp_" + "synthKBC0123456789ABCDEF"
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "secret-room", "--from", "peer-a", "token="+synthSecret)
		if code != 1 || !strings.Contains(errOut, "github_classic_token") {
			t.Fatalf("3f say: expected exit 1 naming github_classic_token, got code=%d err=%s", code, errOut)
		}
		if strings.Contains(out, synthSecret) || strings.Contains(errOut, synthSecret) {
			t.Fatalf("3f say SEC-05 VIOLATION: echoed synthetic secret")
		}

		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "secret-room", "--from", "peer-a", "--timeout", "100ms", "token="+synthSecret)
		if code != 1 || !strings.Contains(errOut, "github_classic_token") {
			t.Fatalf("3f ask: expected exit 1 naming github_classic_token, got code=%d err=%s", code, errOut)
		}
		if strings.Contains(out, synthSecret) || strings.Contains(errOut, synthSecret) {
			t.Fatalf("3f ask SEC-05 VIOLATION: echoed synthetic secret")
		}

		// Verify nothing was posted to secret-room on the daemon.
		c, readOut, _ := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "secret-room", "--since", "0")
		if c != 0 || !strings.Contains(readOut, `"messages":[]`) {
			t.Fatalf("3f: secret message must not reach daemon; read=%s", readOut)
		}

		// Repeating with --allow-sensitive succeeds cleanly.
		code, _, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "secret-room", "--from", "peer-a", "--allow-sensitive", "token="+synthSecret)
		if code != 0 {
			t.Fatalf("3f --allow-sensitive failed: code=%d err=%s", code, errOut)
		}
	})

	// --- Control 3h: SIGINT to blocked `alchat wait` drops listening presence promptly. ---
	t.Run("3h_sigint_drops_listening_presence", func(t *testing.T) {
		waitCmd := exec.Command(bin, "wait",
			"--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "sig-room", "--from", "sig-waiter", "--since", "latest", "--timeout", "30")
		waitCmd.Env = append(os.Environ(), envA...)
		if err := waitCmd.Start(); err != nil {
			t.Fatalf("3h start wait: %v", err)
		}
		waitDone := make(chan error, 1)
		go func() { waitDone <- waitCmd.Wait() }()

		deadline := time.Now().Add(3 * time.Second)
		for {
			c, whoOut, _ := runAlchatCmd(t, bin, envA, "",
				"who", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "sig-room")
			if c == 0 && strings.Contains(whoOut, `"from":"sig-waiter"`) && strings.Contains(whoOut, `"state":"listening"`) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("3h timed out waiting for sig-waiter listening; who=%s", whoOut)
			}
			time.Sleep(25 * time.Millisecond)
		}

		sigAt := time.Now()
		if err := waitCmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatalf("3h send SIGINT: %v", err)
		}
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
			t.Fatal("3h wait CLI did not exit promptly on SIGINT")
		}

		deadline = time.Now().Add(1 * time.Second)
		for {
			c, whoOut, _ := runAlchatCmd(t, bin, envA, "",
				"who", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a", "--room", "sig-room")
			if c == 0 && strings.Contains(whoOut, `"peers":[]`) {
				t.Logf("3h presence dropped in %s after SIGINT", time.Since(sigAt))
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("3h listening presence did not drop promptly (must not enter working lease); who=%s", whoOut)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	// --- Control 3g: Daemon restart causes `wait --cursor-file` to return <500ms with status=reset & exit 3. ---
	t.Run("3g_daemon_restart_cursor_reset", func(t *testing.T) {
		resetCursor := filepath.Join(dir, "reset-cursor.json")
		if c, _, e := runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "reset-room", "--from", "peer-a", "before restart"); c != 0 {
			t.Fatalf("3g pre-restart say: %s", e)
		}
		if c, _, e := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "reset-room", "--since", "0", "--cursor-file", resetCursor); c != 0 {
			t.Fatalf("3g establish cursor: %s", e)
		}
		beforeRestartCursor, err := os.ReadFile(resetCursor)
		if err != nil {
			t.Fatalf("3g read cursor before restart: %v", err)
		}

		// Restart daemon (SIGTERM -> fresh alchat serve with new epoch_id).
		_ = serve1.Process.Signal(syscall.SIGTERM)
		if err := <-done1; err != nil {
			t.Fatalf("3g stop daemon 1: %v", err)
		}
		serve2, _, done2 := startDaemon(t, bin, cfgDir, sock)
		defer func() {
			_ = serve2.Process.Signal(syscall.SIGTERM)
			<-done2
		}()

		start := time.Now()
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "reset-room", "--from", "peer-a", "--cursor-file", resetCursor, "--timeout", "30")
		elapsed := time.Since(start)
		t.Logf("3g wait --cursor-file after restart returned in %s (exit=%d)", elapsed, code)
		if elapsed > 500*time.Millisecond {
			t.Fatalf("3g wait after daemon restart took %s, expected < 500ms", elapsed)
		}
		if code != 3 || !strings.Contains(out, `"status":"reset"`) || !strings.Contains(out, `"cursor_reset":true`) {
			t.Fatalf("3g expected exit 3 + status=reset + cursor_reset=true, got code=%d out=%s err=%s", code, out, errOut)
		}

		// Verify reset did NOT overwrite resetCursor with stale data.
		afterResetCursor, err := os.ReadFile(resetCursor)
		if err != nil || !bytes.Equal(beforeRestartCursor, afterResetCursor) {
			t.Fatalf("3g cursor file must remain untouched on reset; before=%s after=%s", string(beforeRestartCursor), string(afterResetCursor))
		}

		// Explicit recovery via `read --tail 10 --cursor-file` adopts the new epoch cleanly.
		if c, _, e := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "reset-room", "--tail", "10", "--cursor-file", resetCursor); c != 0 {
			t.Fatalf("3g recovery read --tail failed: %s", e)
		}
		if c, out2, e := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "kbc-a",
			"--room", "reset-room", "--from", "peer-a", "--cursor-file", resetCursor, "--timeout", "100ms"); c != 0 || !strings.Contains(out2, `"status":"timeout"`) {
			t.Fatalf("3g post-recovery wait failed: code=%d out=%s err=%s", c, out2, e)
		}
	})
}

func TestCLIInsecureNoAuthOptOut(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	sock := filepath.Join(dir, "insec-cli.sock")

	serveCmd, _, done := startDaemon(t, bin, filepath.Join(dir, "unused-cfg"), sock, "--insecure-no-auth")
	defer func() {
		_ = serveCmd.Process.Signal(syscall.SIGTERM)
		<-done
	}()

	if code, out, errOut := runAlchatCmd(t, bin, nil, "",
		"say", "--socket", sock, "--insecure-no-auth", "--room", "dev", "--from", "local-a", "hello local dev"); code != 0 || !strings.Contains(out, `"seq":1`) {
		t.Fatalf("insecure say failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := runAlchatCmd(t, bin, nil, "",
		"status", "--socket", sock, "--insecure-no-auth"); code != 0 || !strings.Contains(out, `"auth_required":false`) {
		t.Fatalf("insecure status failed: code=%d out=%s err=%s", code, out, errOut)
	}
}
