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
	"sync/atomic"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

func TestP07S01EmptyPeerFailClosedBeforeDialing(t *testing.T) {
	// 1. Direct resolveClientConfig validation for empty/whitespace --peer.
	for _, rawPeer := range []string{"", "   ", "\t\n"} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		var v clientFlagValues
		registerClientFlags(fs, &v, true)
		if err := fs.Parse([]string{"--peer", rawPeer}); err != nil {
			t.Fatalf("fs.Parse(--peer %q): %v", rawPeer, err)
		}
		setFlags := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
		nonTTY := false
		_, err := resolveClientConfig(v, setFlags, IO{
			LookupEnv: func(string) (string, bool) { return "", false },
			HomeDir:   func() (string, error) { return t.TempDir(), nil },
			IsWSL2:    func() bool { return false },
			StdoutTTY: &nonTTY,
		})
		if err == nil || !strings.Contains(err.Error(), "--peer must be non-empty") {
			t.Fatalf("resolveClientConfig(--peer %q): expected '--peer must be non-empty', got %v", rawPeer, err)
		}
	}

	// 2. Every remote-capable subcommand rejects --peer "" and --peer "   " before dialing.
	// Use a live local hub and assert ZERO messages are posted and exit code is 1.
	sockDir, err := os.MkdirTemp("", "alcp07p")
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
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})

	run := func(fn func([]string, IO) int, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		nonTTY := false
		code := fn(args, IO{
			Stdin:      strings.NewReader(""),
			Stdout:     &out,
			Stderr:     &errBuf,
			LookupEnv:  func(string) (string, bool) { return "", false },
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
		return code, out.String(), errBuf.String()
	}

	cases := []struct {
		name string
		fn   func([]string, IO) int
		args []string
	}{
		{"say_empty_peer", RunSay, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", "", "hello"}},
		{"say_space_peer", RunSay, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", "   ", "hello"}},
		{"say_eq_empty_peer", RunSay, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer=", "hello"}},
		{"ask_empty_peer", RunAsk, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", "", "hello"}},
		{"ask_space_peer", RunAsk, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", "   ", "hello"}},
		{"wait_empty_peer", RunWait, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", ""}},
		{"watch_empty_peer", RunWatch, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--peer", "   "}},
		{"read_empty_peer", RunRead, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--since", "0", "--peer", ""}},
		{"rooms_empty_peer", RunRooms, []string{"--socket", sockPath, "--insecure-no-auth", "--peer", ""}},
		{"who_empty_peer", RunWho, []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--peer", "   "}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := run(tc.fn, tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (stdout=%q stderr=%q)", tc.name, code, out, errOut)
			}
			if !strings.Contains(errOut, "--peer must be non-empty") {
				t.Fatalf("%s: expected '--peer must be non-empty' in stderr, got %q", tc.name, errOut)
			}
		})
	}

	// Known-bad control 5a: zero messages posted locally.
	rooms := h.ListRooms()
	if len(rooms.Rooms) != 0 {
		t.Fatalf("empty --peer posted locally! rooms=%+v", rooms.Rooms)
	}
}

func TestP07S01RepeatedPeerFlagValidationF01(t *testing.T) {
	// Direct resolveClientConfig positive & negative coverage.
	resolve := func(args ...string) (resolvedClientConfig, error) {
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
			LookupEnv: func(string) (string, bool) { return "", false },
			HomeDir:   func() (string, error) { return t.TempDir(), nil },
			IsWSL2:    func() bool { return false },
			StdoutTTY: &nonTTY,
		})
	}

	// Positive: single valid --peer succeeds.
	cfg, err := resolve("--peer", "peer-b")
	if err != nil || cfg.peer != "peer-b" {
		t.Fatalf("single valid --peer failed: cfg=%+v err=%v", cfg, err)
	}

	// Negative: empty-first, whitespace-first, equality-empty-first, empty-last,
	// and conflicting/repeated non-empty --peer flags MUST all fail closed.
	badPeerFlags := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"empty_first", []string{"--peer", "", "--peer", "peer-b"}, "--peer must be non-empty"},
		{"whitespace_first", []string{"--peer", "   ", "--peer", "peer-b"}, "--peer must be non-empty"},
		{"eq_empty_first", []string{"--peer=", "--peer", "peer-b"}, "--peer must be non-empty"},
		{"empty_last", []string{"--peer", "peer-b", "--peer", ""}, "--peer must be non-empty"},
		{"whitespace_last", []string{"--peer", "peer-b", "--peer", "  \t "}, "--peer must be non-empty"},
		{"eq_empty_last", []string{"--peer", "peer-b", "--peer="}, "--peer must be non-empty"},
		{"repeated_distinct", []string{"--peer", "peer-a", "--peer", "peer-b"}, "--peer may only be specified once"},
		{"repeated_same", []string{"--peer", "peer-b", "--peer", "peer-b"}, "--peer may only be specified once"},
	}
	for _, tc := range badPeerFlags {
		t.Run("resolve_"+tc.name, func(t *testing.T) {
			if _, err := resolve(tc.args...); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("resolve(%v): want error containing %q, got %v", tc.args, tc.wantErr, err)
			}
		})
	}

	// Verify EVERY remote-capable command (say, ask, wait, watch, read, rooms, who)
	// fails closed pre-dial with ZERO dials on every repeated/empty --peer pattern.
	var dialCalls atomic.Int64
	origDial := dialChatFn
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		dialCalls.Add(1)
		return origDial(cfg, ioCfg)
	}
	t.Cleanup(func() { dialChatFn = origDial })

	remoteCmds := []struct {
		name   string
		fn     func([]string, IO) int
		prefix []string
		suffix []string
	}{
		{"say", RunSay, []string{"--insecure-no-auth", "--room", "repeat", "--from", "bot"}, []string{"repeat"}},
		{"ask", RunAsk, []string{"--insecure-no-auth", "--room", "repeat", "--from", "bot", "--timeout", "0"}, []string{"repeat"}},
		{"wait", RunWait, []string{"--insecure-no-auth", "--room", "repeat", "--from", "bot", "--since", "0", "--timeout", "0"}, nil},
		{"watch", RunWatch, []string{"--insecure-no-auth", "--room", "repeat", "--from", "bot", "--since", "0"}, nil},
		{"read", RunRead, []string{"--insecure-no-auth", "--room", "repeat", "--since", "0"}, nil},
		{"rooms", RunRooms, []string{"--insecure-no-auth"}, nil},
		{"who", RunWho, []string{"--insecure-no-auth", "--room", "repeat"}, nil},
	}

	for _, cmd := range remoteCmds {
		for _, tc := range badPeerFlags {
			t.Run(cmd.name+"_"+tc.name, func(t *testing.T) {
				before := dialCalls.Load()
				args := make([]string, 0, len(cmd.prefix)+len(tc.args)+len(cmd.suffix))
				args = append(args, cmd.prefix...)
				args = append(args, tc.args...)
				args = append(args, cmd.suffix...)

				var out, errBuf bytes.Buffer
				nonTTY := false
				code := cmd.fn(args, IO{
					Stdin:      strings.NewReader(""),
					Stdout:     &out,
					Stderr:     &errBuf,
					LookupEnv:  func(string) (string, bool) { return "", false },
					IsStdinTTY: func() bool { return false },
					StdoutTTY:  &nonTTY,
				})
				if code != 1 {
					t.Fatalf("%s %v: expected exit 1, got %d (out=%q err=%q)", cmd.name, tc.args, code, out.String(), errBuf.String())
				}
				if dialCalls.Load() != before {
					t.Fatalf("%s %v: F01 VIOLATION — dialed despite invalid --peer!", cmd.name, tc.args)
				}
				if !strings.Contains(errBuf.String(), tc.wantErr) {
					t.Fatalf("%s %v: stderr missing %q, got %q", cmd.name, tc.args, tc.wantErr, errBuf.String())
				}
			})
		}
	}
}

func TestP07S01MisplacedFlagsAndLiteralBoundaries(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "alcp07f")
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
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})

	run := func(fn func([]string, IO) int, stdinText string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		nonTTY := false
		code := fn(args, IO{
			Stdin:      strings.NewReader(stdinText),
			Stdout:     &out,
			Stderr:     &errBuf,
			LookupEnv:  func(string) (string, bool) { return "", false },
			IsStdinTTY: func() bool { return stdinText == "" },
			StdoutTTY:  &nonTTY,
		})
		return code, out.String(), errBuf.String()
	}

	// Known-bad controls: misplaced recognized alchat flags after positional text MUST fail closed with zero posts.
	badCases := []struct {
		name    string
		fn      func([]string, IO) int
		wantCmd string
		wantTok string
		args    []string
	}{
		{"say_trailing_peer", RunSay, "say", "--peer", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--peer", "remote"}},
		{"say_trailing_room_eq", RunSay, "say", "--room", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--room=other"}},
		{"say_trailing_single_dash_json", RunSay, "say", "-json", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "-json"}},
		{"say_trailing_double_dash_json", RunSay, "say", "--json", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--json"}},
		{"say_trailing_help", RunSay, "say", "--help", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--help"}},
		{"say_trailing_h", RunSay, "say", "-h", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "-h"}},
		{"say_trailing_single_dash_peer_eq", RunSay, "say", "-peer", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "-peer=remote"}},
		{"say_note_val_double_dash_not_terminator", RunSay, "say", "--peer", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "--note", "--", "hello", "--peer", "remote"}},
		{"say_double_dash_after_text_not_terminator", RunSay, "say", "--peer", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--", "--peer", "remote"}},
		{"ask_trailing_timeout", RunAsk, "ask", "--timeout", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--timeout", "120"}},
		{"ask_trailing_peer", RunAsk, "ask", "--peer", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--peer", "remote"}},
		{"ask_trailing_only_to_eq", RunAsk, "ask", "--only-to", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--only-to=bob"}},
		{"ask_trailing_strict_exit", RunAsk, "ask", "-strict-exit", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "-strict-exit"}},
		{"ask_trailing_help", RunAsk, "ask", "--help", []string{"--socket", sockPath, "--insecure-no-auth", "--room", "x", "--from", "bot", "hello", "--help"}},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := run(tc.fn, "", tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (stdout=%q stderr=%q)", tc.name, code, out, errOut)
			}
			wantFirst := "alchat " + tc.wantCmd + ": misplaced flag " + tc.wantTok + " after message text"
			if !strings.Contains(errOut, wantFirst) {
				t.Fatalf("%s: stderr missing %q, got %q", tc.name, wantFirst, errOut)
			}
			if !strings.Contains(errOut, "Place flags before the message, or use -- before literal text.") {
				t.Fatalf("%s: stderr missing actionable guidance, got %q", tc.name, errOut)
			}
		})
	}

	// Zero posts must have landed from any of the rejected invocations.
	if got := h.ListRooms().Rooms; len(got) != 0 {
		t.Fatalf("misplaced-flag invocations posted locally! rooms=%+v", got)
	}

	// Positive literal cases: quoted flag-like strings, explicit -- terminator, and --stdin.
	goodCases := []struct {
		name     string
		stdin    string
		args     []string
		wantText string
	}{
		{
			name:     "quoted_go_test_race",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "Ran go test --race"},
			wantText: "Ran go test --race",
		},
		{
			name:     "quoted_cursor_file",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "Pass --cursor-file"},
			wantText: "Pass --cursor-file",
		},
		{
			name:     "quoted_use_peer",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "Use --peer remote"},
			wantText: "Use --peer remote",
		},
		{
			name:     "quoted_second_arg_starts_with_peer_sentence",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "note:", "--peer remote is documented"},
			wantText: "note: --peer remote is documented",
		},
		{
			name:     "double_dash_leading_flag_sentence",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--", "--peer remote is documented"},
			wantText: "--peer remote is documented",
		},
		{
			name:     "unrecognized_flag_token",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "Ran", "go", "test", "--race"},
			wantText: "Ran go test --race",
		},
		{
			name:     "explicit_double_dash_terminator",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--", "hello", "--peer", "remote"},
			wantText: "hello --peer remote",
		},
		{
			name:     "bool_flag_before_double_dash",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--json", "--", "--room=other", "-json"},
			wantText: "--room=other -json",
		},
		{
			name:     "note_val_double_dash_then_terminator",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--note", "--", "--", "hello", "--peer", "remote"},
			wantText: "hello --peer remote",
		},
		{
			name:     "note_eq_double_dash_then_terminator",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--note=--", "--", "hello", "--peer", "remote"},
			wantText: "hello --peer remote",
		},
		{
			name:     "stdin_flag_like_lines",
			stdin:    "hello --peer remote\n--room=other -json\n",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "lit", "--from", "bot", "--stdin"},
			wantText: "hello --peer remote\n--room=other -json",
		},
	}

	for _, tc := range goodCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := run(RunSay, tc.stdin, tc.args...)
			if code != 0 {
				t.Fatalf("%s: expected exit 0, got %d (stdout=%q stderr=%q)", tc.name, code, out, errOut)
			}
			var resp struct {
				Status      string           `json:"status"`
				EpochID     string           `json:"epoch_id"`
				Destination *DestinationJSON `json:"destination"`
				Message     *MessageJSON     `json:"message"`
			}
			if err := json.Unmarshal([]byte(out), &resp); err != nil {
				t.Fatalf("%s: unmarshal JSON: %v\n%s", tc.name, err, out)
			}
			if resp.Status != "ok" || resp.EpochID == "" || resp.Message == nil {
				t.Fatalf("%s: incomplete say receipt: %+v", tc.name, resp)
			}
			if resp.Message.Text != tc.wantText {
				t.Fatalf("%s: delivered text = %q, want %q", tc.name, resp.Message.Text, tc.wantText)
			}
			if resp.Destination == nil || resp.Destination.Mode != "local" || resp.Destination.Peer != "" || resp.Destination.Via != "" {
				t.Fatalf("%s: unexpected local destination metadata: %+v", tc.name, resp.Destination)
			}
		})
	}

	// Verify ask with explicit -- and local destination receipt (both top-level and posted.destination).
	code, out, errOut := run(RunAsk, "",
		"--socket", sockPath, "--insecure-no-auth",
		"--room", "lit", "--from", "asker", "--timeout", "20ms",
		"--", "Check", "--timeout", "120",
	)
	if code != 0 {
		t.Fatalf("ask with -- failed (code=%d): out=%q err=%q", code, out, errOut)
	}
	var askResp struct {
		Status      string           `json:"status"`
		Destination *DestinationJSON `json:"destination"`
		Posted      *postedMetaJSON  `json:"posted"`
	}
	if err := json.Unmarshal([]byte(out), &askResp); err != nil {
		t.Fatalf("unmarshal ask JSON: %v\n%s", err, out)
	}
	if askResp.Status != "timeout" || askResp.Posted == nil || askResp.Posted.Message == nil {
		t.Fatalf("unexpected ask receipt: %+v", askResp)
	}
	if askResp.Posted.Message.Text != "Check --timeout 120" {
		t.Fatalf("ask posted text = %q, want %q", askResp.Posted.Message.Text, "Check --timeout 120")
	}
	if askResp.Destination == nil || askResp.Destination.Mode != "local" {
		t.Fatalf("ask top-level destination = %+v, want local", askResp.Destination)
	}
	if askResp.Posted.Destination == nil || askResp.Posted.Destination.Mode != "local" {
		t.Fatalf("ask posted.destination = %+v, want local", askResp.Posted.Destination)
	}

	// Verify --human output on say includes destination=local.
	code, out, errOut = run(RunSay, "",
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "lit", "--from", "bot", "human-check",
	)
	if code != 0 || !strings.Contains(out, "destination=local") {
		t.Fatalf("say --human destination check failed: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestP07S01LocalOnlyHelpAndFlagRejection(t *testing.T) {
	run := func(fn func([]string, IO) int, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		nonTTY := false
		code := fn(args, IO{
			Stdout:     &out,
			Stderr:     &errBuf,
			LookupEnv:  func(string) (string, bool) { return "", false },
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
		return code, out.String(), errBuf.String()
	}

	for _, tc := range []struct {
		name string
		fn   func([]string, IO) int
	}{
		{"clear", RunClear},
		{"status", RunStatus},
		{"leave", RunLeave},
	} {
		t.Run(tc.name+"_help_omits_peer_and_direct_broker", func(t *testing.T) {
			code, out, errOut := run(tc.fn, "--help")
			if code != 0 {
				t.Fatalf("%s --help: expected exit 0, got %d (err=%q)", tc.name, code, errOut)
			}
			combined := out + "\n" + errOut
			if strings.Contains(combined, "-peer") {
				t.Fatalf("%s --help must NOT advertise --peer:\n%s", tc.name, combined)
			}
			if strings.Contains(combined, "-direct-broker") {
				t.Fatalf("%s --help must NOT advertise --direct-broker:\n%s", tc.name, combined)
			}
		})

		t.Run(tc.name+"_rejects_peer_and_direct_broker_at_runtime", func(t *testing.T) {
			for _, badArgs := range [][]string{
				{"--peer", "remote"},
				{"--direct-broker", "/tmp/brk.sock"},
			} {
				code, _, errOut := run(tc.fn, badArgs...)
				if code != 1 {
					t.Fatalf("%s %v: expected exit 1, got %d (err=%q)", tc.name, badArgs, code, errOut)
				}
			}
		})
	}
}
