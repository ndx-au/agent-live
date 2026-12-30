//go:build unix

package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
)

func TestClientConfigPrecedenceAndConflicts(t *testing.T) {
	dir := t.TempDir()
	cfgDirA := filepath.Join(dir, "cfg-a")
	cfgDirB := filepath.Join(dir, "cfg-b")
	cfgDirC := filepath.Join(dir, "cfg-c")
	sockFile := filepath.Join(dir, "from-json.sock")
	sockEnv := filepath.Join(dir, "from-env.sock")
	sockCLI := filepath.Join(dir, "from-cli.sock")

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

	// Layer 3 (CLI flags) overrides ALCHAT_* env and JSON config.
	c, err = parse([]string{
		"--config", cfgPath,
		"--config-dir", cfgDirC,
		"--socket", sockCLI,
		"--key", "cli-key",
	}, map[string]string{
		"ALCHAT_CONFIG_DIR":       cfgDirB,
		"ALCHAT_SOCKET":           sockEnv,
		"ALCHAT_KEY":              "env-key",
		"ALCHAT_INSECURE_NO_AUTH": "true",
	})
	if err != nil {
		t.Fatalf("layer 3 cli failed: %v", err)
	}
	if c.configDir != cfgDirC || c.socketPath != sockCLI || c.keyID != "cli-key" || c.insecureNoAuth {
		t.Fatalf("unexpected layer 3 config: %+v", c)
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
}
