//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

func TestClientConfigPrecedenceAndConflicts(t *testing.T) {
	dir := t.TempDir()
	cfgDirA := filepath.Join(dir, "cfg-a")
	cfgDirB := filepath.Join(dir, "cfg-b")
	cfgDirC := filepath.Join(dir, "cfg-c")
	sockFile := "/tmp/alchat-cli-from-json.sock"
	sockEnv := "/tmp/alchat-cli-from-env.sock"
	sockCLI := "/tmp/alchat-cli-from-cli.sock"

	if err := os.MkdirAll(cfgDirA, 0o700); err != nil {
		t.Fatalf("mkdir cfgDirA: %v", err)
	}
	// config.json includes both client fields and serve-only fields (max_rooms).
	cfgJSON := `{"config_dir":"` + cfgDirA + `","socket":"` + sockFile + `","insecure_no_auth":true,"max_rooms":64}`
	cfgPath := filepath.Join(dir, "custom-config.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	parse := func(args []string, env map[string]string) (resolvedClientConfig, error) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		var v clientFlagValues
		registerClientFlags(fs, &v, true)
		if err := fs.Parse(args); err != nil {
			return resolvedClientConfig{}, err
		}
		setFlags := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
		nonTTY := false
		return resolveClientConfig(v, setFlags, IO{
			LookupEnv: func(k string) (string, bool) {
				val, ok := env[k]
				return val, ok
			},
			HomeDir:   func() (string, error) { return dir, nil },
			IsWSL2:    func() bool { return false },
			StdoutTTY: &nonTTY,
		})
	}

	// Layer 1 (JSON config) overrides defaults.
	c, err := parse([]string{"--config", cfgPath}, nil)
	if err != nil {
		t.Fatalf("layer 1 config failed: %v", err)
	}
	if c.configDir != cfgDirA || c.socketPath != sockFile || !c.insecureNoAuth {
		t.Fatalf("unexpected layer 1 config: %+v", c)
	}

	// F02: Layer 2 ALCHAT_KEY overrides Layer 1 config.json insecure_no_auth=true.
	c, err = parse([]string{"--config", cfgPath}, map[string]string{
		"ALCHAT_KEY": "env-key",
	})
	if err != nil {
		t.Fatalf("F02 layer 2 ALCHAT_KEY over config.json insecure_no_auth failed: %v", err)
	}
	if c.keyID != "env-key" || c.insecureNoAuth {
		t.Fatalf("F02 expected ALCHAT_KEY to clear config.json insecure_no_auth, got %+v", c)
	}

	// Layer 2 (ALCHAT_* env) overrides JSON config.
	c, err = parse([]string{"--config", cfgPath}, map[string]string{
		"ALCHAT_CONFIG_DIR":       cfgDirB,
		"ALCHAT_SOCKET":           sockEnv,
		"ALCHAT_KEY":              "env-key",
		"ALCHAT_INSECURE_NO_AUTH": "false",
	})
	if err != nil {
		t.Fatalf("layer 2 env failed: %v", err)
	}
	if c.configDir != cfgDirB || c.socketPath != sockEnv || c.keyID != "env-key" || c.insecureNoAuth {
		t.Fatalf("unexpected layer 2 config: %+v", c)
	}

	// F02: Layer 2 conflict — ALCHAT_KEY + ALCHAT_INSECURE_NO_AUTH=true fails closed.
	if _, err := parse([]string{"--config", cfgPath}, map[string]string{
		"ALCHAT_KEY":              "env-key",
		"ALCHAT_INSECURE_NO_AUTH": "true",
	}); err == nil || !strings.Contains(err.Error(), "conflicting env") {
		t.Fatalf("F02 expected ALCHAT_KEY + ALCHAT_INSECURE_NO_AUTH=true conflict error, got %v", err)
	}

	// Layer 3 (CLI flags) overrides ALCHAT_* env and JSON config:
	// (a) CLI --key overrides Layer 2 ALCHAT_INSECURE_NO_AUTH=true and Layer 1 insecure_no_auth=true.
	c, err = parse([]string{
		"--config", cfgPath,
		"--config-dir", cfgDirC,
		"--socket", sockCLI,
		"--key", "cli-key",
	}, map[string]string{
		"ALCHAT_CONFIG_DIR":       cfgDirB,
		"ALCHAT_SOCKET":           sockEnv,
		"ALCHAT_INSECURE_NO_AUTH": "true",
	})
	if err != nil {
		t.Fatalf("layer 3 cli --key over env insecure_no_auth failed: %v", err)
	}
	if c.configDir != cfgDirC || c.socketPath != sockCLI || c.keyID != "cli-key" || c.insecureNoAuth {
		t.Fatalf("unexpected layer 3 config: %+v", c)
	}

	// (b) Layer 3 CLI --insecure-no-auth overrides Layer 2 ALCHAT_KEY.
	c, err = parse([]string{
		"--socket", sockCLI,
		"--insecure-no-auth",
	}, map[string]string{
		"ALCHAT_KEY": "env-key",
	})
	if err != nil {
		t.Fatalf("layer 3 cli --insecure-no-auth over ALCHAT_KEY failed: %v", err)
	}
	if !c.insecureNoAuth || c.socketPath != sockCLI {
		t.Fatalf("expected layer 3 --insecure-no-auth to override ALCHAT_KEY, got %+v", c)
	}

	// Direct CLI conflicts and empty overrides fail closed.
	badArgs := [][]string{
		{"--key", "alice", "--insecure-no-auth"},
		{"--json", "--human"},
		{"--config-dir", ""},
		{"--socket", "   "},
		{"--key", ""},
		{"--config", ""},
	}
	for _, args := range badArgs {
		if _, err := parse(args, nil); err == nil {
			t.Fatalf("expected error for args %v, got nil", args)
		}
	}

	// Env auth conflict fails closed.
	if _, err := parse(nil, map[string]string{
		"ALCHAT_AUTH":             "required",
		"ALCHAT_INSECURE_NO_AUTH": "true",
	}); err == nil {
		t.Fatal("expected env auth conflict to fail closed")
	}

	// Malformed JSON config fails closed.
	badJSONPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte(`{broken`), 0o600); err != nil {
		t.Fatalf("write bad.json: %v", err)
	}
	if _, err := parse([]string{"--config", badJSONPath}, nil); err == nil {
		t.Fatal("expected malformed config.json to fail closed")
	}

	// F02: ALCHAT_DIRECT_BROKER Layer 2 resolution, CLI override, validation, and --peer guard.
	brokerEnv := "/tmp/alchat-env-brk.sock"
	brokerCLI := "/tmp/alchat-cli-brk.sock"
	c, err = parse([]string{"--peer", "peer-b"}, map[string]string{
		"ALCHAT_DIRECT_BROKER": brokerEnv,
	})
	if err != nil {
		t.Fatalf("F02 ALCHAT_DIRECT_BROKER with --peer failed: %v", err)
	}
	if c.directBroker != brokerEnv || c.peer != "peer-b" {
		t.Fatalf("F02 unexpected ALCHAT_DIRECT_BROKER config: %+v", c)
	}

	c, err = parse([]string{"--peer", "peer-b", "--direct-broker", brokerCLI}, map[string]string{
		"ALCHAT_DIRECT_BROKER": brokerEnv,
	})
	if err != nil {
		t.Fatalf("F02 CLI --direct-broker over ALCHAT_DIRECT_BROKER failed: %v", err)
	}
	if c.directBroker != brokerCLI {
		t.Fatalf("F02 expected CLI --direct-broker %q to override env, got %q", brokerCLI, c.directBroker)
	}

	// ALCHAT_DIRECT_BROKER without --peer fails closed.
	if _, err := parse(nil, map[string]string{
		"ALCHAT_DIRECT_BROKER": brokerEnv,
	}); err == nil || !strings.Contains(err.Error(), "requires --peer") {
		t.Fatalf("F02 expected ALCHAT_DIRECT_BROKER without --peer to fail closed, got %v", err)
	}

	// ALCHAT_DIRECT_BROKER with invalid socket path (trailing slash, dot, or overlong) fails closed.
	for _, badBroker := range []string{"/tmp/brk/", ".", "/tmp/" + strings.Repeat("a", 104) + ".sock"} {
		if _, err := parse([]string{"--peer", "peer-b"}, map[string]string{
			"ALCHAT_DIRECT_BROKER": badBroker,
		}); err == nil {
			t.Fatalf("F02 expected invalid ALCHAT_DIRECT_BROKER %q to fail closed", badBroker)
		}
	}

	// CLI --direct-broker "" fails closed even when ALCHAT_DIRECT_BROKER is set.
	if _, err := parse([]string{"--peer", "peer-b", "--direct-broker", ""}, map[string]string{
		"ALCHAT_DIRECT_BROKER": brokerEnv,
	}); err == nil {
		t.Fatal("F02 expected empty --direct-broker to fail closed")
	}
}

func TestTimeoutSinceRoomsExitCodesAndStdinParsing(t *testing.T) {
	// parseWaitTimeout: plain seconds & Go durations.
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"30", 30 * time.Second},
		{"120", 120 * time.Second},
		{"0.5", 500 * time.Millisecond},
		{"300ms", 300 * time.Millisecond},
		{"2m", 2 * time.Minute},
		{"1m30s", 90 * time.Second},
	} {
		got, err := parseWaitTimeout(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseWaitTimeout(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "-1", "-5s", "NaN", "Inf", "abc"} {
		if _, err := parseWaitTimeout(bad); err == nil {
			t.Fatalf("parseWaitTimeout(%q): expected error", bad)
		}
	}

	// parseSinceSpec.
	if s, err := parseSinceSpec("0"); err != nil || s.since != 0 || s.fromLatest {
		t.Fatalf("parseSinceSpec(0): %+v %v", s, err)
	}
	if s, err := parseSinceSpec("42"); err != nil || s.since != 42 || s.fromLatest {
		t.Fatalf("parseSinceSpec(42): %+v %v", s, err)
	}
	if s, err := parseSinceSpec("latest"); err != nil || !s.fromLatest {
		t.Fatalf("parseSinceSpec(latest): %+v %v", s, err)
	}
	for _, bad := range []string{"", "-1", "abc"} {
		if _, err := parseSinceSpec(bad); err == nil {
			t.Fatalf("parseSinceSpec(%q): expected error", bad)
		}
	}

	// resolveRoomsSelection.
	if rs, err := resolveRoomsSelection("dev", true, "", false); err != nil || len(rs) != 1 || rs[0] != "dev" {
		t.Fatalf("single room failed: %v %v", rs, err)
	}
	if rs, err := resolveRoomsSelection("", false, "alpha,beta", true); err != nil || len(rs) != 2 {
		t.Fatalf("multi rooms failed: %v %v", rs, err)
	}
	if _, err := resolveRoomsSelection("a", true, "b,c", true); err == nil {
		t.Fatal("expected conflict for --room and --rooms")
	}
	if _, err := resolveRoomsSelection("", false, "", false); err == nil {
		t.Fatal("expected error when neither --room nor --rooms set")
	}
	if _, err := resolveRoomsSelection("", false, "a,a", true); err == nil {
		t.Fatal("expected error for duplicate room in --rooms")
	}
	if _, err := resolveRoomsSelection("", false, "../bad", true); err == nil {
		t.Fatal("expected error for invalid room slug")
	}

	// Exit codes (FR-18).
	if err := validateWaitExitFlags(true, true, 5); err == nil {
		t.Fatal("expected conflict between --strict-exit and --timeout-exit-code")
	}
	if err := validateWaitExitFlags(false, true, 256); err == nil {
		t.Fatal("expected error for --timeout-exit-code 256")
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_OK, false, false, -1); code != 0 {
		t.Fatalf("ok exit = %d, want 0", code)
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT, false, false, -1); code != 0 {
		t.Fatalf("default timeout exit = %d, want 0", code)
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT, true, false, -1); code != 2 {
		t.Fatalf("strict timeout exit = %d, want 2", code)
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT, false, true, 77); code != 77 {
		t.Fatalf("custom timeout exit = %d, want 77", code)
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET, false, false, -1); code != 3 {
		t.Fatalf("reset exit = %d, want 3", code)
	}
	if code := waitExitCode(agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN, false, false, -1); code != 3 {
		t.Fatalf("shutting_down exit = %d, want 3", code)
	}

	// readMessageText (inline, multiline stdin, conflicts).
	txt, err := readMessageText([]string{"hello", "world"}, false, IO{IsStdinTTY: func() bool { return true }})
	if err != nil || txt != "hello world" {
		t.Fatalf("inline text: %q %v", txt, err)
	}
	txt, err = readMessageText(nil, false, IO{
		Stdin:      strings.NewReader("line 1\nline 2\n"),
		IsStdinTTY: func() bool { return false },
	})
	if err != nil || txt != "line 1\nline 2" {
		t.Fatalf("piped multiline stdin: %q %v", txt, err)
	}
	if _, err := readMessageText([]string{"hi"}, true, IO{Stdin: strings.NewReader("other")}); err == nil {
		t.Fatal("expected error combining --stdin and positional text")
	}
	if _, err := readMessageText(nil, false, IO{IsStdinTTY: func() bool { return true }}); err == nil {
		t.Fatal("expected error when TTY stdin with no inline text")
	}
}

func TestReadAndClearValidationUnit(t *testing.T) {
	run := func(fn func([]string, IO) int, args ...string) (int, string) {
		var out, errBuf bytes.Buffer
		nonTTY := false
		code := fn(args, IO{
			Stdout:     &out,
			Stderr:     &errBuf,
			LookupEnv:  func(string) (string, bool) { return "", false },
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
		return code, errBuf.String()
	}

	// Known-Bad Control 3e unit checks.
	for _, tc := range []struct {
		name string
		fn   func([]string, IO) int
		args []string
	}{
		{"read_both_since_and_tail", RunRead, []string{"--room", "r", "--since", "0", "--tail", "5"}},
		{"read_neither", RunRead, []string{"--room", "r"}},
		{"read_tail_zero", RunRead, []string{"--room", "r", "--tail", "0"}},
		{"read_tail_negative", RunRead, []string{"--room", "r", "--tail", "-5"}},
		{"read_tail_maxint32_plus1_f03", RunRead, []string{"--room", "r", "--tail", "2147483648"}},
		{"read_tail_uint32_wrap_f03", RunRead, []string{"--room", "r", "--tail", "4294967296"}},
		{"read_limit_zero_f03", RunRead, []string{"--room", "r", "--since", "0", "--limit", "0"}},
		{"read_limit_maxint32_plus1_f03", RunRead, []string{"--room", "r", "--since", "0", "--limit", "2147483648"}},
		{"read_limit_uint32_wrap_f03", RunRead, []string{"--room", "r", "--since", "0", "--limit", "4294967297"}},
		{"wait_limit_zero_f03", RunWait, []string{"--room", "r", "--from", "a", "--since", "0", "--limit", "0"}},
		{"wait_limit_maxint32_plus1_f03", RunWait, []string{"--room", "r", "--from", "a", "--since", "0", "--limit", "2147483648"}},
		{"wait_limit_uint32_wrap_f03", RunWait, []string{"--room", "r", "--from", "a", "--since", "0", "--limit", "4294967297"}},
		{"ask_limit_zero_f03", RunAsk, []string{"--room", "r", "--from", "a", "--limit", "0", "hi"}},
		{"ask_limit_uint32_wrap_f03", RunAsk, []string{"--room", "r", "--from", "a", "--limit", "4294967297", "hi"}},
		{"read_tail_with_epoch", RunRead, []string{"--room", "r", "--tail", "5", "--epoch", "abc"}},
		{"read_tail_with_limit", RunRead, []string{"--room", "r", "--tail", "5", "--limit", "5"}},
		{"clear_neither", RunClear, []string{}},
		{"clear_both", RunClear, []string{"--room", "r", "--all"}},
		{"clear_empty_room_and_all", RunClear, []string{"--room", "", "--all"}},
		{"clear_peer", RunClear, []string{"--room", "r", "--peer", "remote"}},
		{"say_peer_m1", RunSay, []string{"--room", "r", "--from", "a", "--peer", "remote", "hello"}},
		{"wait_peer_m1", RunWait, []string{"--room", "r", "--from", "a", "--peer", "remote"}},
		{"status_peer_m1", RunStatus, []string{"--peer", "remote"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, errText := run(tc.fn, tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (stderr=%q)", tc.name, code, errText)
			}
		})
	}

	// F02: ALCHAT_DIRECT_BROKER must fail closed on disallowed commands (clear, leave, status)
	// and when --peer is omitted.
	runWithEnv := func(fn func([]string, IO) int, env map[string]string, args ...string) (int, string) {
		var out, errBuf bytes.Buffer
		nonTTY := false
		code := fn(args, IO{
			Stdout: &out,
			Stderr: &errBuf,
			LookupEnv: func(k string) (string, bool) {
				v, ok := env[k]
				return v, ok
			},
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
		return code, errBuf.String()
	}
	directEnv := map[string]string{"ALCHAT_DIRECT_BROKER": "/tmp/alchat-disallowed-brk.sock"}
	for _, tc := range []struct {
		name string
		fn   func([]string, IO) int
		args []string
	}{
		{"rooms_no_peer", RunRooms, []string{}},
		{"leave_disallowed", RunLeave, []string{"--room", "r", "--from", "a"}},
		{"clear_no_peer", RunClear, []string{"--room", "r"}},
		{"clear_with_peer", RunClear, []string{"--room", "r", "--peer", "peer-b"}},
		{"status_no_peer", RunStatus, []string{}},
		{"status_with_peer", RunStatus, []string{"--peer", "peer-b"}},
	} {
		t.Run("env_direct_broker_"+tc.name, func(t *testing.T) {
			code, errText := runWithEnv(tc.fn, directEnv, tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (stderr=%q)", tc.name, code, errText)
			}
		})
	}
}

type failAfterWritesWriter struct {
	buf     bytes.Buffer
	allow   int
	writes  int
	failErr error
}

func (w *failAfterWritesWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.allow {
		return 0, w.failErr
	}
	return w.buf.Write(p)
}

func TestWatchAndUnaryCursorPersistenceOrderF01(t *testing.T) {
	// Keep AF_UNIX socket path strictly < 104 bytes inside $TMPDIR.
	sockDir, err := os.MkdirTemp("", "alcf01")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s.sock")

	h, err := hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	ln, err := uds.Listen(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv, err := grpcserver.New(grpcserver.Config{
		Hub:            h,
		InsecureNoAuth: true,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("grpcserver.New: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-serveDone
	})

	nonTTY := false
	baseIO := func(out io.Writer, errBuf *bytes.Buffer) IO {
		return IO{
			Stdout:     out,
			Stderr:     errBuf,
			LookupEnv:  func(string) (string, bool) { return "", false },
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		}
	}

	// Post 5 messages (seq 1..5) to wroom.
	for i := 1; i <= 5; i++ {
		var out, errBuf bytes.Buffer
		code := RunSay([]string{
			"--socket", sockPath, "--insecure-no-auth",
			"--room", "wroom", "--from", "peer-a",
			"msg-" + string(rune('0'+i)),
		}, baseIO(&out, &errBuf))
		if code != 0 {
			t.Fatalf("seed say %d failed (code=%d): %s", i, code, errBuf.String())
		}
	}

	// 1. F01 watch mid-batch stdout EPIPE after line 1:
	//    must persist seq=1 (NOT batch-end 5!) and stop without advancing past unemitted lines.
	wCur := filepath.Join(sockDir, "wcur.json")
	wWriter := &failAfterWritesWriter{allow: 1, failErr: syscall.EPIPE}
	var wErr bytes.Buffer
	code := RunWatch([]string{
		"--socket", sockPath, "--insecure-no-auth",
		"--room", "wroom", "--from", "watcher", "--since", "0",
		"--cursor-file", wCur,
	}, baseIO(wWriter, &wErr))
	if code != 1 {
		t.Fatalf("watch with EPIPE on line 2: expected exit 1, got %d (stderr=%s)", code, wErr.String())
	}
	lines := strings.Split(strings.TrimSpace(wWriter.buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 emitted NDJSON line, got %d: %q", len(lines), wWriter.buf.String())
	}
	var ev1 struct {
		Status  string `json:"status"`
		Message struct {
			Seq  uint64 `json:"seq"`
			Text string `json:"text"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
		t.Fatalf("parse watch line 1: %v", err)
	}
	if ev1.Status != "ok" || ev1.Message.Seq != 1 || ev1.Message.Text != "msg-1" {
		t.Fatalf("unexpected watch line 1: %+v", ev1)
	}
	cf, existed, err := LoadCursorFile(wCur)
	if err != nil || !existed {
		t.Fatalf("LoadCursorFile(wCur): existed=%v err=%v", existed, err)
	}
	if cf.Cursors["wroom"] != 1 {
		t.Fatalf("F01 regression: cursor after line 1 = %d, want 1 (must NOT jump to batch-end 5)", cf.Cursors["wroom"])
	}

	// Resuming with --cursor-file delivers seq 2..5 without any message loss.
	var resumeOut, resumeErr bytes.Buffer
	code = RunRead([]string{
		"--socket", sockPath, "--insecure-no-auth",
		"--room", "wroom", "--cursor-file", wCur,
	}, baseIO(&resumeOut, &resumeErr))
	if code != 0 {
		t.Fatalf("resume read failed (code=%d): %s", code, resumeErr.String())
	}
	var resumed struct {
		Status   string `json:"status"`
		NextSeq  uint64 `json:"next_seq"`
		Messages []struct {
			Seq uint64 `json:"seq"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(resumeOut.Bytes(), &resumed); err != nil {
		t.Fatalf("parse resume read: %v\n%s", err, resumeOut.String())
	}
	if resumed.Status != "ok" || resumed.NextSeq != 5 || len(resumed.Messages) != 4 ||
		resumed.Messages[0].Seq != 2 || resumed.Messages[3].Seq != 5 {
		t.Fatalf("expected resumed messages 2..5, got %+v", resumed)
	}

	// 2. F01 watch failing on line 1 stdout write must NOT create/advance cursor file.
	wCur0 := filepath.Join(sockDir, "wcur0.json")
	wWriter0 := &failAfterWritesWriter{allow: 0, failErr: syscall.EPIPE}
	var wErr0 bytes.Buffer
	code = RunWatch([]string{
		"--socket", sockPath, "--insecure-no-auth",
		"--room", "wroom", "--from", "watcher", "--since", "0",
		"--cursor-file", wCur0,
	}, baseIO(wWriter0, &wErr0))
	if code != 1 {
		t.Fatalf("watch with EPIPE on line 1: expected exit 1, got %d", code)
	}
	if _, existed, err := LoadCursorFile(wCur0); err != nil || existed {
		t.Fatalf("watch line-1 EPIPE must not create cursor file: existed=%v err=%v", existed, err)
	}

	// 3. F01 unary commands (RunRead, RunWait, RunAsk) in BOTH JSON and --human mode
	//    must fail closed and leave --cursor-file untouched when stdout write fails.
	uCur := filepath.Join(sockDir, "unary-cur.json")
	if err := SaveCursorFile(uCur, &CursorFile{
		EpochID: h.EpochID(),
		Cursors: map[string]uint64{"wroom": 1},
	}); err != nil {
		t.Fatalf("seed uCur: %v", err)
	}
	beforeRaw, err := os.ReadFile(uCur)
	if err != nil {
		t.Fatalf("read uCur: %v", err)
	}

	cases := []struct {
		name string
		fn   func([]string, IO) int
		args []string
	}{
		{"read_json", RunRead, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--cursor-file", uCur}},
		{"read_human", RunRead, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--cursor-file", uCur, "--human"}},
		{"wait_json", RunWait, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--from", "w", "--cursor-file", uCur, "--timeout", "100ms"}},
		{"wait_human", RunWait, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--from", "w", "--cursor-file", uCur, "--timeout", "100ms", "--human"}},
		{"ask_json", RunAsk, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--from", "w", "--cursor-file", uCur, "--timeout", "50ms", "probe"}},
		{"ask_human", RunAsk, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "wroom", "--from", "w", "--cursor-file", uCur, "--timeout", "50ms", "--human", "probe"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fw := &failAfterWritesWriter{allow: 0, failErr: syscall.EPIPE}
			var eb bytes.Buffer
			if c := tc.fn(tc.args, baseIO(fw, &eb)); c != 1 {
				t.Fatalf("%s: expected exit 1 on stdout EPIPE, got %d (stderr=%s)", tc.name, c, eb.String())
			}
			afterRaw, err := os.ReadFile(uCur)
			if err != nil {
				t.Fatalf("%s: read uCur after error: %v", tc.name, err)
			}
			if !bytes.Equal(beforeRaw, afterRaw) {
				t.Fatalf("%s: cursor file advanced despite stdout write error!\nbefore=%s\nafter=%s", tc.name, string(beforeRaw), string(afterRaw))
			}
		})
	}
}
