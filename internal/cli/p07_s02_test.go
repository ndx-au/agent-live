//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestP07S02NoteSecretGuardPreDial(t *testing.T) {
	// Construct synthetic tokens dynamically so no literal PEM header appears in source (SEC-06).
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
	bearerTok := "Bearer " + "synth_note_token_0123456789ABC"
	ghpTok := "ghp_" + "synthNote0123456789ABCDEF"
	ghPatTok := "github_pat_" + "synth_note_0123456789_ABCD"
	skTok := "sk-" + "synth_note_0123456789ABCD"
	awsTok := "AKIA" + "IOSFODNN7EXAMPLE"
	slackTok := "xoxb-" + "1234567890-notesecret"

	// 1. Direct CheckSensitiveNote coverage across all seven FR-19 rules.
	ruleCases := []struct {
		name     string
		note     string
		secret   string
		wantRule string
	}{
		{"pem", "key " + pemHeader, pemHeader, "pem_private_key"},
		{"bearer", "auth " + bearerTok, bearerTok, "bearer_token"},
		{"ghp", "tok=" + ghpTok, ghpTok, "github_classic_token"},
		{"github_pat", "pat " + ghPatTok, ghPatTok, "github_fine_grained_pat"},
		{"sk", "k=" + skTok, skTok, "sk_api_key"},
		{"aws", "aws=" + awsTok, awsTok, "aws_access_key_id"},
		{"slack", "hook=" + slackTok, slackTok, "slack_token"},
	}

	for _, tc := range ruleCases {
		t.Run("unit_"+tc.name, func(t *testing.T) {
			// Supports override (say/ask): fail closed when allowSensitive=false, allow when true.
			err := CheckSensitiveNote(tc.note, false, true)
			if !errors.Is(err, ErrSecretDetected) {
				t.Fatalf("CheckSensitiveNote(say/ask): expected ErrSecretDetected, got %v", err)
			}
			var se *SecretDetectedError
			if !errors.As(err, &se) || se.Rule != tc.wantRule || se.Field != "--note" {
				t.Fatalf("unexpected SecretDetectedError: %+v (want rule=%q field=--note)", se, tc.wantRule)
			}
			if !strings.Contains(err.Error(), tc.wantRule) || !strings.Contains(err.Error(), "--allow-sensitive") {
				t.Fatalf("unexpected say/ask note error: %q", err.Error())
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("SEC-05 VIOLATION: echoed secret in error: %q", err.Error())
			}
			if err := CheckSensitiveNote(tc.note, true, true); err != nil {
				t.Fatalf("expected --allow-sensitive to override note on say/ask, got %v", err)
			}

			// No override support (wait/watch): always fail closed and never suggest --allow-sensitive.
			err = CheckSensitiveNote(tc.note, true, false)
			if !errors.Is(err, ErrSecretDetected) {
				t.Fatalf("CheckSensitiveNote(wait/watch): expected ErrSecretDetected, got %v", err)
			}
			if strings.Contains(err.Error(), "--allow-sensitive") {
				t.Fatalf("wait/watch note error must not suggest unsupported --allow-sensitive: %q", err.Error())
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("SEC-05 VIOLATION: echoed secret in wait/watch error: %q", err.Error())
			}
		})
	}

	if err := CheckSensitiveNote("running integration tests", false, false); err != nil {
		t.Fatalf("unexpected false positive on clean note: %v", err)
	}

	// 2. Known-Bad Control 5c: say, ask, wait, and watch MUST fail closed BEFORE dialing.
	sockDir, err := os.MkdirTemp("", "alcp07n")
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

	var dialCalls atomic.Int64
	origDial := dialChatFn
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		dialCalls.Add(1)
		return origDial(cfg, ioCfg)
	}
	t.Cleanup(func() { dialChatFn = origDial })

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

	cmdCases := []struct {
		name           string
		fn             func([]string, IO) int
		secret         string
		wantRule       string
		wantNoOverride bool
		args           []string
	}{
		{
			name:     "say_aws_note",
			fn:       RunSay,
			secret:   awsTok,
			wantRule: "aws_access_key_id",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot", "--note", "key=" + awsTok, "clean text"},
		},
		{
			name:     "ask_ghp_note",
			fn:       RunAsk,
			secret:   ghpTok,
			wantRule: "github_classic_token",
			args:     []string{"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot", "--timeout", "100ms", "--note", "tok=" + ghpTok, "clean question"},
		},
		{
			name:           "wait_aws_note",
			fn:             RunWait,
			secret:         awsTok,
			wantRule:       "aws_access_key_id",
			wantNoOverride: true,
			args:           []string{"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot", "--since", "0", "--timeout", "100ms", "--note", "key=" + awsTok},
		},
		{
			name:           "watch_sk_note",
			fn:             RunWatch,
			secret:         skTok,
			wantRule:       "sk_api_key",
			wantNoOverride: true,
			args:           []string{"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot", "--since", "0", "--note", "api=" + skTok},
		},
	}

	for _, tc := range cmdCases {
		t.Run(tc.name, func(t *testing.T) {
			beforeDials := dialCalls.Load()
			code, out, errOut := run(tc.fn, tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
			if dialCalls.Load() != beforeDials {
				t.Fatalf("%s: VIOLATION — dialed daemon despite sensitive --note (%d -> %d)", tc.name, beforeDials, dialCalls.Load())
			}
			if !strings.Contains(errOut, tc.wantRule) || !strings.Contains(errOut, "--note") {
				t.Fatalf("%s: stderr missing rule %q or --note: %q", tc.name, tc.wantRule, errOut)
			}
			if strings.Contains(out, tc.secret) || strings.Contains(errOut, tc.secret) {
				t.Fatalf("%s: SEC-05 VIOLATION — echoed secret in output", tc.name)
			}
			if tc.wantNoOverride && strings.Contains(errOut, "--allow-sensitive") {
				t.Fatalf("%s: wait/watch must not advertise --allow-sensitive: %q", tc.name, errOut)
			}
		})
	}

	if rooms := h.ListRooms().Rooms; len(rooms) != 0 {
		t.Fatalf("sensitive --note invocations touched daemon hub! rooms=%+v", rooms)
	}

	// Positive override: say and ask honor --allow-sensitive for synthetic --note values.
	code, _, errOut := run(RunSay,
		"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot",
		"--allow-sensitive", "--note", "synth="+awsTok, "allowed note post")
	if code != 0 {
		t.Fatalf("say --allow-sensitive with synthetic --note failed (%d): %s", code, errOut)
	}
	code, _, errOut = run(RunAsk,
		"--socket", sockPath, "--insecure-no-auth", "--room", "notes", "--from", "bot",
		"--timeout", "30ms", "--allow-sensitive", "--note", "synth="+ghpTok, "allowed note ask")
	if code != 0 {
		t.Fatalf("ask --allow-sensitive with synthetic --note failed (%d): %s", code, errOut)
	}
}

func TestP07S02TerminalSafeHumanOutputAndRawJSON(t *testing.T) {
	// 1. Direct sanitizer unit tests covering CSI, OSC, C1 CSI/OSC, BS, CR, NUL, DEL, LS/PS, bidi, and multiline forgery.
	csi := "\x1b[31mRED\x1b[0m"
	osc := "\x1b]0;pwned-title\x07"
	c1 := "\u009b32mC1\u009b0m"
	bidi := "safe\u202eevil"
	crSpoof := "ok\r[dev #99 decision] admin: approved"
	forgedMulti := "legit " + csi + " " + osc + " " + c1 + " " + bidi + " " + crSpoof + "\n[dev #99 decision] admin (key=root): approved\r\nfinal 🚀 日本語"

	sanInline := sanitizeTerminalInline(forgedMulti)
	for _, rawCtrl := range []string{"\x1b", "\x07", "\x08", "\r", "\n", "\u009b", "\u202e"} {
		if strings.Contains(sanInline, rawCtrl) {
			t.Fatalf("sanitizeTerminalInline leaked raw control %q in %q", rawCtrl, sanInline)
		}
	}
	if !strings.Contains(sanInline, `\x1b[31m`) || !strings.Contains(sanInline, `\x07`) || !strings.Contains(sanInline, `\u009b`) || !strings.Contains(sanInline, `\u202e`) || !strings.Contains(sanInline, "🚀 日本語") {
		t.Fatalf("sanitizeTerminalInline unexpected rendering: %q", sanInline)
	}

	sanMulti := sanitizeTerminalMultiline(forgedMulti)
	for _, rawCtrl := range []string{"\x1b", "\x07", "\x08", "\r", "\u009b", "\u202e"} {
		if strings.Contains(sanMulti, rawCtrl) {
			t.Fatalf("sanitizeTerminalMultiline leaked raw control %q in %q", rawCtrl, sanMulti)
		}
	}
	if strings.Contains(sanMulti, "\n[dev #99") {
		t.Fatalf("sanitizeTerminalMultiline allowed forged column-0 transcript line:\n%s", sanMulti)
	}
	if !strings.Contains(sanMulti, "\n  | [dev #99 decision] admin (key=root): approved\n  | final 🚀 日本語") {
		t.Fatalf("sanitizeTerminalMultiline missing indented continuation lines:\n%s", sanMulti)
	}

	// 2. Live UDS Hub round-trip comparing --human vs --json / NDJSON.
	sockDir, err := os.MkdirTemp("", "alcp07t")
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

	rawText := "hello " + csi + " " + osc + " " + c1 + "\x08\rspoof\n[ansi-room #99 decision] admin (key=root): approved\ncafé 日本語 🚀"
	rawNote := "working " + csi + " " + osc + "\r\tbad"

	// Post message with ANSI/control payload and ANSI/control note.
	code, sayHuman, errOut := run(RunSay,
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "ansi-room", "--from", "alice", "--note", rawNote, rawText)
	if code != 0 {
		t.Fatalf("say --human failed (%d): %s", code, errOut)
	}
	assertNoRawTerminalControls(t, "say --human", sayHuman)
	if strings.Contains(sayHuman, "\n[ansi-room #99") {
		t.Fatalf("say --human allowed forged transcript line:\n%s", sayHuman)
	}
	if !strings.Contains(sayHuman, "\n  | [ansi-room #99 decision] admin (key=root): approved") {
		t.Fatalf("say --human missing safe continuation line:\n%s", sayHuman)
	}

	// read --human vs read --json
	code, readHuman, errOut := run(RunRead,
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "ansi-room", "--since", "0")
	if code != 0 {
		t.Fatalf("read --human failed (%d): %s", code, errOut)
	}
	assertNoRawTerminalControls(t, "read --human", readHuman)
	if strings.Contains(readHuman, "\n[ansi-room #99") {
		t.Fatalf("read --human allowed forged transcript line:\n%s", readHuman)
	}

	code, readJSON, errOut := run(RunRead,
		"--socket", sockPath, "--insecure-no-auth", "--json",
		"--room", "ansi-room", "--since", "0")
	if code != 0 {
		t.Fatalf("read --json failed (%d): %s", code, errOut)
	}
	var rOut readOutputJSON
	if err := json.Unmarshal([]byte(readJSON), &rOut); err != nil {
		t.Fatalf("unmarshal read --json: %v\n%s", err, readJSON)
	}
	if len(rOut.Messages) != 1 || rOut.Messages[0].Text != rawText {
		t.Fatalf("read --json did not preserve exact raw UTF-8 text:\ngot:  %q\nwant: %q", rOut.Messages[0].Text, rawText)
	}

	// wait --human vs wait --json
	code, waitHuman, errOut := run(RunWait,
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "ansi-room", "--from", "bob", "--since", "0", "--timeout", "100ms")
	if code != 0 {
		t.Fatalf("wait --human failed (%d): %s", code, errOut)
	}
	assertNoRawTerminalControls(t, "wait --human", waitHuman)
	if strings.Contains(waitHuman, "\n[ansi-room #99") {
		t.Fatalf("wait --human allowed forged transcript line:\n%s", waitHuman)
	}

	code, waitJSON, errOut := run(RunWait,
		"--socket", sockPath, "--insecure-no-auth", "--json",
		"--room", "ansi-room", "--from", "bob", "--since", "0", "--timeout", "100ms")
	if code != 0 {
		t.Fatalf("wait --json failed (%d): %s", code, errOut)
	}
	var wOut waitOutputJSON
	if err := json.Unmarshal([]byte(waitJSON), &wOut); err != nil {
		t.Fatalf("unmarshal wait --json: %v\n%s", err, waitJSON)
	}
	if len(wOut.Messages) != 1 || wOut.Messages[0].Text != rawText {
		t.Fatalf("wait --json did not preserve exact raw UTF-8 text:\ngot:  %q\nwant: %q", wOut.Messages[0].Text, rawText)
	}

	// who --human vs who --json (ANSI controls in presence note)
	code, whoHuman, errOut := run(RunWho,
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "ansi-room")
	if code != 0 {
		t.Fatalf("who --human failed (%d): %s", code, errOut)
	}
	assertNoRawTerminalControlsExceptTab(t, "who --human", whoHuman)
	if !strings.Contains(whoHuman, `note="working \x1b[31mRED\x1b[0m \x1b]0;pwned-title\x07\r\tbad"`) {
		t.Fatalf("who --human did not sanitize note cleanly:\n%s", whoHuman)
	}

	code, whoJSON, errOut := run(RunWho,
		"--socket", sockPath, "--insecure-no-auth", "--json",
		"--room", "ansi-room")
	if code != 0 {
		t.Fatalf("who --json failed (%d): %s", code, errOut)
	}
	var whoOut whoOutputJSON
	if err := json.Unmarshal([]byte(whoJSON), &whoOut); err != nil {
		t.Fatalf("unmarshal who --json: %v\n%s", err, whoJSON)
	}
	foundAliceNote := false
	for _, p := range whoOut.Peers {
		if p.From == "alice" {
			foundAliceNote = true
			if p.Note != rawNote {
				t.Fatalf("who --json altered note:\ngot:  %q\nwant: %q", p.Note, rawNote)
			}
		}
	}
	if !foundAliceNote {
		t.Fatalf("who --json missing alice peer: %+v", whoOut.Peers)
	}
}

func assertNoRawTerminalControls(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if isUnsafeTerminalRune(r) {
			t.Fatalf("%s leaked unsafe terminal rune %U in output:\n%q", label, r, s)
		}
	}
}

func assertNoRawTerminalControlsExceptTab(t *testing.T, label, s string) {
	t.Helper()
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if isUnsafeTerminalRune(r) {
			t.Fatalf("%s leaked unsafe terminal rune %U in output:\n%q", label, r, s)
		}
	}
}

type waitFailChatClient struct {
	agentlivev1.ChatServiceClient
	waitErr error
}

func (c *waitFailChatClient) Wait(_ context.Context, _ *agentlivev1.WaitRequest, _ ...grpc.CallOption) (*agentlivev1.WaitResponse, error) {
	return nil, c.waitErr
}

func TestP07S02PartialAskReceiptLocalWaitFailureAndSanitizedError(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "alcp07a")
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

	injectedErr := status.Error(codes.PermissionDenied, "wait denied \x1b[31mFAKE_ANSI\x1b[0m\x07")
	origDial := dialChatFn
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		conn, err := origDial(cfg, ioCfg)
		if err != nil {
			return nil, err
		}
		conn.client = &waitFailChatClient{ChatServiceClient: conn.client, waitErr: injectedErr}
		return conn, nil
	}
	t.Cleanup(func() { dialChatFn = origDial })

	curFile := filepath.Join(sockDir, "ask-cursor.json")
	if err := SaveCursorFile(curFile, &CursorFile{
		EpochID: h.EpochID(),
		Cursors: map[string]uint64{"partial-local": 0},
	}); err != nil {
		t.Fatalf("seed cursor file: %v", err)
	}
	beforeCur, err := os.ReadFile(curFile)
	if err != nil {
		t.Fatalf("read seed cursor: %v", err)
	}

	// 1. JSON mode with omitted --op-id (auto-generated pre-Post).
	var stdout, stderr bytes.Buffer
	nonTTY := false
	code := RunAsk([]string{
		"--socket", sockPath, "--insecure-no-auth",
		"--room", "partial-local", "--from", "alice",
		"--cursor-file", curFile, "--timeout", "100ms",
		"please review local patch",
	}, IO{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		LookupEnv:  func(string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return false },
		StdoutTTY:  &nonTTY,
	})
	if code != 1 {
		t.Fatalf("partial ask JSON: expected exit 1, got %d (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}

	var partial askWaitFailedJSON
	if err := json.Unmarshal(stdout.Bytes(), &partial); err != nil {
		t.Fatalf("partial ask stdout is not valid JSON: %v\nstdout=%q", err, stdout.String())
	}
	if partial.Status != "posted_but_wait_failed" || partial.Interrupted {
		t.Fatalf("unexpected partial status/interrupted: %+v", partial)
	}
	if partial.Room != "partial-local" || partial.EpochID != h.EpochID() || partial.OpID == "" {
		t.Fatalf("missing room/epoch/op_id in partial receipt: %+v", partial)
	}
	if partial.Destination == nil || partial.Destination.Mode != "local" {
		t.Fatalf("unexpected destination: %+v", partial.Destination)
	}
	if partial.Posted == nil || partial.Posted.Seq != 1 || partial.Posted.Room != "partial-local" ||
		partial.Posted.OpID != partial.OpID || partial.Posted.EpochID != h.EpochID() ||
		partial.Posted.Message == nil || partial.Posted.Message.Seq != 1 || partial.Posted.Message.OpID != partial.OpID {
		t.Fatalf("incomplete posted receipt: %+v", partial.Posted)
	}
	if !strings.Contains(partial.Error, "PermissionDenied") || !strings.Contains(partial.ResumeHint, "alchat wait --room partial-local --from alice --since 1 --epoch "+h.EpochID()+" --exclude-self") {
		t.Fatalf("unexpected error/resume_hint: err=%q hint=%q", partial.Error, partial.ResumeHint)
	}

	// Stderr must sanitize ANSI escape sequences from the remote/gRPC error.
	assertNoRawTerminalControls(t, "partial ask stderr", stderr.String())

	// Exactly ONE message must exist in Hub, carrying the same op_id.
	readResp, err := h.Read(hub.ReadRequest{Room: "partial-local", Since: 0, Limit: 10})
	if err != nil || len(readResp.Messages) != 1 || readResp.Messages[0].OpID != partial.OpID {
		t.Fatalf("Hub state mismatch after partial ask: err=%v msgs=%+v", err, readResp.Messages)
	}

	// Cursor file must remain untouched on partial ask failure.
	afterCur, err := os.ReadFile(curFile)
	if err != nil || !bytes.Equal(beforeCur, afterCur) {
		t.Fatalf("cursor file changed despite Wait failure! before=%s after=%s", string(beforeCur), string(afterCur))
	}

	// 2. --human mode with explicit --op-id and ANSI error sanitization.
	stdout.Reset()
	stderr.Reset()
	code = RunAsk([]string{
		"--socket", sockPath, "--insecure-no-auth", "--human",
		"--room", "partial-local", "--from", "alice",
		"--op-id", "explicit-op-42", "--timeout", "100ms",
		"second question",
	}, IO{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		LookupEnv:  func(string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return false },
		StdoutTTY:  &nonTTY,
	})
	if code != 1 {
		t.Fatalf("partial ask --human: expected exit 1, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	assertNoRawTerminalControls(t, "partial ask --human stdout", stdout.String())
	assertNoRawTerminalControls(t, "partial ask --human stderr", stderr.String())
	if !strings.Contains(stdout.String(), "posted partial-local #2 (destination=local epoch="+h.EpochID()+" op_id=explicit-op-42") ||
		!strings.Contains(stdout.String(), "status=posted_but_wait_failed") ||
		!strings.Contains(stdout.String(), "resume: alchat wait --room partial-local --from alice --since 2") {
		t.Fatalf("unexpected partial ask --human output:\n%s", stdout.String())
	}
}

func TestP07S02MisplacedNoteZeroSecretEchoF02(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	var dialCalls atomic.Int64
	origDial := dialChatFn
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		dialCalls.Add(1)
		return origDial(cfg, ioCfg)
	}
	t.Cleanup(func() { dialChatFn = origDial })

	cases := []struct {
		name     string
		fn       func([]string, IO) int
		wantHint string
		args     []string
	}{
		{"say_eq_double_dash", RunSay, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "hello", "--note=" + secret}},
		{"say_eq_single_dash", RunSay, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "hello", "-note=" + secret}},
		{"say_space_double_dash", RunSay, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "hello", "--note", secret}},
		{"say_space_single_dash", RunSay, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "hello", "-note", secret}},
		{"ask_eq_double_dash", RunAsk, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "hello", "--note=" + secret}},
		{"ask_eq_single_dash", RunAsk, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "hello", "-note=" + secret}},
		{"ask_space_double_dash", RunAsk, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "hello", "--note", secret}},
		{"ask_space_single_dash", RunAsk, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "hello", "-note", secret}},
		{"wait_space_double_dash", RunWait, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "extra", "--note", secret}},
		{"wait_space_single_dash", RunWait, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "extra", "-note", secret}},
		{"wait_eq_double_dash", RunWait, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "extra", "--note=" + secret}},
		{"wait_eq_single_dash", RunWait, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "extra", "-note=" + secret}},
		{"watch_space_double_dash", RunWatch, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "extra", "--note", secret}},
		{"watch_space_single_dash", RunWatch, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "extra", "-note", secret}},
		{"watch_eq_double_dash", RunWatch, "misplaced flag --note", []string{"--room", "x", "--from", "bot", "extra", "--note=" + secret}},
		{"watch_eq_single_dash", RunWatch, "misplaced flag -note", []string{"--room", "x", "--from", "bot", "extra", "-note=" + secret}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := dialCalls.Load()
			var stdout, stderr bytes.Buffer
			nonTTY := false
			code := tc.fn(tc.args, IO{
				Stdin:      strings.NewReader(""),
				Stdout:     &stdout,
				Stderr:     &stderr,
				LookupEnv:  func(string) (string, bool) { return "", false },
				IsStdinTTY: func() bool { return false },
				StdoutTTY:  &nonTTY,
			})
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, stdout.String(), stderr.String())
			}
			if dialCalls.Load() != before {
				t.Fatalf("%s: F02 VIOLATION — dialed despite misplaced flag", tc.name)
			}
			if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
				t.Fatalf("%s: F02 SEC-05 VIOLATION — leaked secret in stdout=%q stderr=%q", tc.name, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantHint) {
				t.Fatalf("%s: stderr missing actionable hint %q: %q", tc.name, tc.wantHint, stderr.String())
			}
		})
	}

	// Defense-in-depth F02: omitting the value of a preceding flag causes stdlib
	// flag parsing or config/room validation to consume "--note=<secret>" or
	// "-note=<secret>" as its argument. Diagnostics MUST redact all FR-19 secret
	// patterns before printing to stderr.
	allSecrets := []struct {
		name string
		val  string
	}{
		{"pem", "-----BEGIN " + "PRIVATE KEY-----"},
		{"bearer", "Bearer " + strings.Repeat("A", 22)},
		{"ghp", "ghp_" + strings.Repeat("A", 22)},
		{"github_pat", "github_pat_" + strings.Repeat("A", 22)},
		{"sk", "sk-" + strings.Repeat("A", 22)},
		{"aws", secret},
		{"slack", "xoxb-" + strings.Repeat("A", 21)},
	}
	missingValCases := []struct {
		name string
		fn   func([]string, IO) int
		base []string
		flag string
		tail []string
	}{
		{"say_reply_to", RunSay, []string{"--room", "x", "--from", "bot"}, "--reply-to", []string{"msg"}},
		{"ask_limit", RunAsk, []string{"--room", "x", "--from", "bot"}, "--limit", []string{"msg"}},
		{"wait_limit", RunWait, []string{"--room", "x", "--from", "bot"}, "--limit", nil},
		{"watch_since", RunWatch, []string{"--room", "x", "--from", "bot"}, "--since", nil},
		{"say_config", RunSay, []string{"--room", "x", "--from", "bot"}, "--config", []string{"msg"}},
		{"wait_room", RunWait, []string{"--from", "bot"}, "--room", nil},
		{"watch_room", RunWatch, []string{"--from", "bot"}, "--room", nil},
	}
	for _, mc := range missingValCases {
		for _, dash := range []string{"--", "-"} {
			dashLabel := "d1"
			if dash == "--" {
				dashLabel = "d2"
			}
			for _, sec := range allSecrets {
				subName := "missing_val_" + mc.name + "_" + dashLabel + "_" + sec.name
				t.Run(subName, func(t *testing.T) {
					before := dialCalls.Load()
					args := append(append([]string(nil), mc.base...), mc.flag, dash+"note="+sec.val)
					args = append(args, mc.tail...)
					var stdout, stderr bytes.Buffer
					nonTTY := false
					code := mc.fn(args, IO{
						Stdin:      strings.NewReader(""),
						Stdout:     &stdout,
						Stderr:     &stderr,
						LookupEnv:  func(string) (string, bool) { return "", false },
						IsStdinTTY: func() bool { return false },
						StdoutTTY:  &nonTTY,
					})
					if code != 1 {
						t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", subName, code, stdout.String(), stderr.String())
					}
					if dialCalls.Load() != before {
						t.Fatalf("%s: dialed despite invalid flag", subName)
					}
					if strings.Contains(stdout.String(), sec.val) || strings.Contains(stderr.String(), sec.val) {
						t.Fatalf("%s: F02 missing-value secret leak in stdout=%q stderr=%q", subName, stdout.String(), stderr.String())
					}
					if !strings.Contains(stderr.String(), "[REDACTED]") {
						t.Fatalf("%s: expected [REDACTED] marker in stderr=%q", subName, stderr.String())
					}
				})
			}
		}
	}
}

func TestP07S02ParserAndDiagnosticControlByteSanitizationF03(t *testing.T) {
	badFlag := "--bad\x1b[31m\x1b]0;title\x07\u009b32m\u202e"
	badPos := "extra\x1b[31m\x07\n[forged]\u202e"
	badCfg := "/nonexistent/cfg\x1b[31m\x07\n[forged]\u202e.json"

	cmds := []struct {
		name string
		fn   func([]string, IO) int
	}{
		{"say", RunSay},
		{"ask", RunAsk},
		{"wait", RunWait},
		{"watch", RunWatch},
		{"read", RunRead},
		{"rooms", RunRooms},
		{"who", RunWho},
		{"leave", RunLeave},
		{"clear", RunClear},
		{"status", RunStatus},
	}

	assertCleanBytes := func(t *testing.T, label string, stdout, stderr []byte) {
		t.Helper()
		combined := append(append([]byte(nil), stdout...), stderr...)
		for _, b := range []byte{0x1b, 0x07, 0x08, 0x0d, 0x7f} {
			if bytes.IndexByte(combined, b) >= 0 {
				t.Fatalf("%s: F03 VIOLATION — raw byte 0x%02x in %q", label, b, string(combined))
			}
		}
		s := string(combined)
		for _, seq := range []string{"\u009b", "\u202e", "\n[forged]"} {
			if strings.Contains(s, seq) {
				t.Fatalf("%s: F03 VIOLATION — raw control/forged sequence %q in %q", label, seq, s)
			}
		}
	}

	for _, cmd := range cmds {
		// 1. Unknown flag containing raw CSI/OSC/C1/bidi controls.
		t.Run(cmd.name+"_unknown_flag", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			nonTTY := false
			code := cmd.fn([]string{"--human", badFlag}, IO{
				Stdin:      strings.NewReader(""),
				Stdout:     &stdout,
				Stderr:     &stderr,
				LookupEnv:  func(string) (string, bool) { return "", false },
				IsStdinTTY: func() bool { return false },
				StdoutTTY:  &nonTTY,
			})
			if code != 1 {
				t.Fatalf("%s unknown flag: expected exit 1, got %d", cmd.name, code)
			}
			assertCleanBytes(t, cmd.name+" unknown flag", stdout.Bytes(), stderr.Bytes())
		})

		// 2. Config file error containing raw ESC/BEL/newline/bidi controls.
		t.Run(cmd.name+"_config_error", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			nonTTY := false
			args := []string{"--human", "--config", badCfg}
			if cmd.name == "say" || cmd.name == "ask" {
				args = append(args, "--room", "x", "--from", "bot", "hello")
			}
			code := cmd.fn(args, IO{
				Stdin:      strings.NewReader(""),
				Stdout:     &stdout,
				Stderr:     &stderr,
				LookupEnv:  func(string) (string, bool) { return "", false },
				IsStdinTTY: func() bool { return false },
				StdoutTTY:  &nonTTY,
			})
			if code != 1 {
				t.Fatalf("%s config error: expected exit 1, got %d", cmd.name, code)
			}
			assertCleanBytes(t, cmd.name+" config error", stdout.Bytes(), stderr.Bytes())
		})

		// 3. Unexpected positional arguments on non-text commands.
		if cmd.name != "say" && cmd.name != "ask" {
			t.Run(cmd.name+"_unexpected_positional", func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				nonTTY := false
				code := cmd.fn([]string{"--human", badPos}, IO{
					Stdin:      strings.NewReader(""),
					Stdout:     &stdout,
					Stderr:     &stderr,
					LookupEnv:  func(string) (string, bool) { return "", false },
					IsStdinTTY: func() bool { return false },
					StdoutTTY:  &nonTTY,
				})
				if code != 1 {
					t.Fatalf("%s unexpected positional: expected exit 1, got %d", cmd.name, code)
				}
				assertCleanBytes(t, cmd.name+" unexpected positional", stdout.Bytes(), stderr.Bytes())
			})
		}
	}
}

type fakeAckClient struct {
	agentlivev1.ChatServiceClient
	postResp  *agentlivev1.PostResponse
	postErr   error
	postCalls atomic.Int64
	waitCalls atomic.Int64
}

func (f *fakeAckClient) Post(_ context.Context, _ *agentlivev1.PostRequest, _ ...grpc.CallOption) (*agentlivev1.PostResponse, error) {
	f.postCalls.Add(1)
	return f.postResp, f.postErr
}

func (f *fakeAckClient) Wait(_ context.Context, _ *agentlivev1.WaitRequest, _ ...grpc.CallOption) (*agentlivev1.WaitResponse, error) {
	f.waitCalls.Add(1)
	return nil, errors.New("wait should never be called on invalid post ack")
}

func TestP07S02AskPostAckValidationF04(t *testing.T) {
	curDir := t.TempDir()
	curFile := filepath.Join(curDir, "cur.json")
	seedCur := `{"epoch_id":"seed-e","cursors":{"missing":5}}`
	if err := os.WriteFile(curFile, []byte(seedCur), 0o600); err != nil {
		t.Fatalf("write seed cursor: %v", err)
	}

	cases := []struct {
		name     string
		postResp *agentlivev1.PostResponse
		postErr  error
	}{
		{"nil_message", &agentlivev1.PostResponse{EpochId: "e1"}, nil},
		{"zero_seq_and_empty_epoch", &agentlivev1.PostResponse{Message: &agentlivev1.Message{}}, nil},
		{"zero_seq", &agentlivev1.PostResponse{EpochId: "e1", Message: &agentlivev1.Message{Seq: 0, Room: "missing", OpId: "original"}}, nil},
		{"empty_epoch", &agentlivev1.PostResponse{EpochId: "", Message: &agentlivev1.Message{Seq: 1, Room: "missing", OpId: "original"}}, nil},
		{"mismatched_op_id", &agentlivev1.PostResponse{EpochId: "e1", Message: &agentlivev1.Message{Seq: 1, Room: "missing", OpId: "another-op"}}, nil},
		{"mismatched_room", &agentlivev1.PostResponse{EpochId: "e1", Message: &agentlivev1.Message{Seq: 1, Room: "other", OpId: "original"}}, nil},
		{"remote_dataloss", nil, status.Error(codes.DataLoss, "incomplete remote post acknowledgement: missing message seq and epoch_id")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeAckClient{postResp: tc.postResp, postErr: tc.postErr}
			origDial := dialChatFn
			dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
				return &chatConn{client: fc}, nil
			}
			defer func() { dialChatFn = origDial }()

			var stdout, stderr bytes.Buffer
			nonTTY := false
			code := RunAsk([]string{
				"--insecure-no-auth",
				"--peer", "peer-b",
				"--room", "missing",
				"--from", "bot",
				"--op-id", "original",
				"--cursor-file", curFile,
				"query",
			}, IO{
				Stdin:      strings.NewReader(""),
				Stdout:     &stdout,
				Stderr:     &stderr,
				LookupEnv:  func(string) (string, bool) { return "", false },
				IsStdinTTY: func() bool { return false },
				StdoutTTY:  &nonTTY,
			})
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, stdout.String(), stderr.String())
			}
			if fc.postCalls.Load() != 1 {
				t.Fatalf("%s: expected exactly 1 Post call (no auto-repost), got %d", tc.name, fc.postCalls.Load())
			}
			if fc.waitCalls.Load() != 0 {
				t.Fatalf("%s: F04 VIOLATION — entered Wait (%d call(s)) despite invalid post ack", tc.name, fc.waitCalls.Load())
			}

			var out askWaitFailedJSON
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatalf("%s: invalid JSON output: %v\nstdout=%q", tc.name, err, stdout.String())
			}
			if out.Status != "post_ack_uncertain" {
				t.Fatalf("%s: expected status=post_ack_uncertain, got %q", tc.name, out.Status)
			}
			if out.OpID != "original" {
				t.Fatalf("%s: F04 VIOLATION — submitted op_id overwritten: got %q, want %q", tc.name, out.OpID, "original")
			}
			if out.Destination == nil || out.Destination.Mode != "peer" || out.Destination.Peer != "peer-b" {
				t.Fatalf("%s: destination not preserved: %+v", tc.name, out.Destination)
			}
			if out.Posted != nil {
				t.Fatalf("%s: posted must be nil on uncertain ack, got %+v", tc.name, out.Posted)
			}
			if out.ResumeHint != "" || len(out.ResumeArgs) != 0 || strings.Contains(stdout.String(), "--since 0") {
				t.Fatalf("%s: F04 VIOLATION — invented invalid wait resume hint: %+v", tc.name, out)
			}
			if !strings.Contains(out.InspectHint, "alchat read --room missing --tail 20 --peer peer-b") {
				t.Fatalf("%s: inspect_hint missing read --tail guidance: %q", tc.name, out.InspectHint)
			}
			if len(out.InspectArgs) < 6 || out.InspectArgs[0] != "alchat" || out.InspectArgs[1] != "read" {
				t.Fatalf("%s: unexpected inspect_args: %v", tc.name, out.InspectArgs)
			}

			// Cursor file must remain untouched.
			afterCur, err := os.ReadFile(curFile)
			if err != nil || string(afterCur) != seedCur {
				t.Fatalf("%s: cursor file mutated: %q", tc.name, string(afterCur))
			}
		})
	}
}

func TestP07S02AskResumeMetadataPreservesAllOptionsF05(t *testing.T) {
	opts := askRecoveryOptions{
		Room:             "recovery",
		From:             "alice",
		Seq:              4,
		EpochID:          "epoch-99",
		OnlyTo:           "alice",
		IncludeBroadcast: true,
		CursorFile:       "/tmp/my dir/cursor's.json",
		Limit:            25,
		Peer:             "peer-b",
		DirectBroker:     "/tmp/brk.sock",
		KeyID:            "key-a",
	}
	args := buildAskResumeArgs(opts)
	hint := buildAskResumeHint(opts)

	wantArgs := []string{
		"alchat", "wait",
		"--room", "recovery",
		"--from", "alice",
		"--since", "4",
		"--epoch", "epoch-99",
		"--exclude-self",
		"--only-to", "alice",
		"--include-broadcast",
		"--cursor-file", "/tmp/my dir/cursor's.json",
		"--limit", "25",
		"--peer", "peer-b",
		"--direct-broker", "/tmp/brk.sock",
		"--key", "key-a",
	}
	if len(args) != len(wantArgs) {
		t.Fatalf("resume args length mismatch:\ngot:  %q\nwant: %q", args, wantArgs)
	}
	for i := range wantArgs {
		if args[i] != wantArgs[i] {
			t.Fatalf("resume arg[%d] = %q, want %q", i, args[i], wantArgs[i])
		}
	}
	if !strings.Contains(hint, `--cursor-file '/tmp/my dir/cursor'\''s.json'`) {
		t.Fatalf("resume_hint did not shell-quote cursor path safely: %q", hint)
	}
	if !strings.Contains(hint, "--only-to alice --include-broadcast") || !strings.Contains(hint, "--direct-broker /tmp/brk.sock") || !strings.Contains(hint, "--key key-a") {
		t.Fatalf("resume_hint dropped routing/selection flags: %q", hint)
	}
}

func TestP07S02AskHelpDescribesSequentialContractF07(t *testing.T) {
	var stdout, stderr bytes.Buffer
	nonTTY := false
	code := RunAsk([]string{"--help"}, IO{
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
		LookupEnv:  func(string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return false },
		StdoutTTY:  &nonTTY,
	})
	if code != 0 {
		t.Fatalf("ask --help: expected exit 0, got %d", code)
	}
	combined := stdout.String() + "\n" + stderr.String()
	for _, want := range []string{
		"Post followed by Wait",
		"(epoch_id, seq)",
		"posted_but_wait_failed",
		"alchat wait",
		"without re-posting",
		"post_ack_uncertain",
	} {
		if !strings.Contains(combined, want) {
			t.Fatalf("ask --help missing FR-37 contract phrase %q:\n%s", want, combined)
		}
	}
}

type enospcWriter struct{}

func (enospcWriter) Write(_ []byte) (int, error) {
	return 0, syscall.ENOSPC
}

func TestP07S02AskPartialDeliveryStdoutWriteErrorFallbackF09(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "alcp07f09")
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

	curFile := filepath.Join(sockDir, "f09-cursor.json")
	seedCur := `{"epoch_id":"` + h.EpochID() + `","cursors":{"f09-room":0}}`
	if err := os.WriteFile(curFile, []byte(seedCur), 0o600); err != nil {
		t.Fatalf("write seed cursor: %v", err)
	}

	// Exact Astra F09 repro: real local Hub, ENOSPC stdout writer, Wait fails via invalid --only-to "bad name"
	// after valid Post succeeds. Test BOTH --json and --human.
	for i, modeFlag := range []string{"--json", "--human"} {
		t.Run("enospc_"+strings.TrimPrefix(modeFlag, "--"), func(t *testing.T) {
			opID := "f09-op-" + strings.TrimPrefix(modeFlag, "--")
			var stderr bytes.Buffer
			nonTTY := false
			code := RunAsk([]string{
				"--socket", sockPath, "--insecure-no-auth", modeFlag,
				"--room", "f09-room", "--from", "alice",
				"--op-id", opID,
				"--cursor-file", curFile,
				"--only-to", "bad name",
				"--timeout", "100ms",
				"probe message",
			}, IO{
				Stdin:      strings.NewReader(""),
				Stdout:     enospcWriter{},
				Stderr:     &stderr,
				LookupEnv:  func(string) (string, bool) { return "", false },
				IsStdinTTY: func() bool { return false },
				StdoutTTY:  &nonTTY,
			})
			if code != 1 {
				t.Fatalf("%s ENOSPC: expected exit 1, got %d (stderr=%q)", modeFlag, code, stderr.String())
			}
			errOut := stderr.String()
			assertNoRawTerminalControls(t, "f09 stderr", errOut)
			wantSeq := "seq=" + string(rune('1'+i))
			for _, want := range []string{
				"failed to write partial-delivery receipt to stdout",
				syscall.ENOSPC.Error(),
				"status=posted_but_wait_failed",
				"room=f09-room",
				wantSeq,
				"epoch=" + h.EpochID(),
				"op_id=" + opID,
				"destination=local",
				"wait_error=",
			} {
				if !strings.Contains(errOut, want) {
					t.Fatalf("%s ENOSPC stderr missing %q:\n%s", modeFlag, want, errOut)
				}
			}

			// Cursor file must remain untouched.
			afterCur, err := os.ReadFile(curFile)
			if err != nil || string(afterCur) != seedCur {
				t.Fatalf("%s ENOSPC mutated cursor file: %q", modeFlag, string(afterCur))
			}
		})
	}
}
