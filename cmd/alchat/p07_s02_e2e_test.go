//go:build unix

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
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
)

func TestP07S02NoteGuardHumanSafetyAndPartialAskE2E(t *testing.T) {
	bin := buildAlchatBinary(t)

	dir, err := os.MkdirTemp("", "p07s02-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDirA := filepath.Join(dir, "cfgA")
	sockA := filepath.Join(dir, "a.sock")
	sockB := filepath.Join(dir, "b.sock")
	brokerSock := filepath.Join(dir, "brk.sock")

	const testPassphrase = "p07s02-test-passphrase-secret"
	envA := append(os.Environ(), "ALCHAT_PASSPHRASE="+testPassphrase)

	if code, _, errOut := runAlchatCmd(t, bin, envA, "",
		"key", "gen", "--config-dir", cfgDirA, "--name", "key-a", "--harness", "codex", "--rooms", "*",
	); code != 0 {
		t.Fatalf("provision key-a failed (%d): %s", code, errOut)
	}

	daemonB := startP06RemoteDaemon(t, sockB)
	t.Cleanup(func() { daemonB.Stop(t) })
	broker := startMockNDXNetd(t, brokerSock, sockB)

	daemonA := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDirA,
		"--socket", sockA,
		"--log-format", "json",
		"--log-level", "info",
		"--ndx-broker-socket", brokerSock,
		"--peer-alias", "peer-b="+p06RemoteNDIStr,
	)
	waitSocketReady(t, sockA)
	var stopOnce sync.Once
	stopDaemonA := func() {
		stopOnce.Do(func() { daemonA.stop(t) })
	}
	t.Cleanup(stopDaemonA)

	// -----------------------------------------------------------------------
	// Known-Bad Control 5c (part 1): Synthetic secrets in --note on say, ask,
	// wait, and watch fail closed BEFORE dialing (exit 1, zero secret echo,
	// zero daemon posts, zero broker calls).
	// -----------------------------------------------------------------------
	t.Run("5c_note_secret_guard_pre_dial_local_and_peer", func(t *testing.T) {
		awsTok := "AKIA" + "IOSFODNN7EXAMPLE"
		ghpTok := "ghp_" + "synthE2E0123456789ABCDEF"
		skTok := "sk-" + "synthE2E0123456789ABCDEF"
		bearerTok := "Bearer " + "synth_e2e_token_0123456789AB"

		beforeCalls := broker.callCount.Load()
		cases := []struct {
			name           string
			secret         string
			wantRule       string
			wantNoOverride bool
			args           []string
		}{
			{
				name:     "say_local_aws",
				secret:   awsTok,
				wantRule: "aws_access_key_id",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5c", "--from", "bot", "--note", "k=" + awsTok, "clean text"},
			},
			{
				name:     "say_peer_ghp",
				secret:   ghpTok,
				wantRule: "github_classic_token",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b", "--room", "kbc5c", "--from", "bot", "--note", "t=" + ghpTok, "clean text"},
			},
			{
				name:     "ask_local_ghp",
				secret:   ghpTok,
				wantRule: "github_classic_token",
				args:     []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5c", "--from", "bot", "--timeout", "100ms", "--note", "t=" + ghpTok, "clean question"},
			},
			{
				name:     "ask_peer_aws",
				secret:   awsTok,
				wantRule: "aws_access_key_id",
				args:     []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b", "--room", "kbc5c", "--from", "bot", "--timeout", "100ms", "--note", "k=" + awsTok, "clean question"},
			},
			{
				name:           "wait_local_sk",
				secret:         skTok,
				wantRule:       "sk_api_key",
				wantNoOverride: true,
				args:           []string{"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5c", "--from", "bot", "--since", "0", "--timeout", "100ms", "--note", "api=" + skTok},
			},
			{
				name:           "watch_peer_bearer",
				secret:         bearerTok,
				wantRule:       "bearer_token",
				wantNoOverride: true,
				args:           []string{"watch", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b", "--room", "kbc5c", "--from", "bot", "--since", "0", "--note", bearerTok},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Intentionally omit passphrase env to prove guard fires BEFORE key unlock or dialing!
				code, out, errOut := runAlchatCmd(t, bin, nil, "", tc.args...)
				if code != 1 {
					t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
				}
				if !strings.Contains(errOut, tc.wantRule) || !strings.Contains(errOut, "--note") {
					t.Fatalf("%s: stderr missing rule %q or --note: %q", tc.name, tc.wantRule, errOut)
				}
				if strings.Contains(out, tc.secret) || strings.Contains(errOut, tc.secret) {
					t.Fatalf("%s: SEC-05 VIOLATION — echoed secret in output", tc.name)
				}
				if tc.wantNoOverride && strings.Contains(errOut, "--allow-sensitive") {
					t.Fatalf("%s: wait/watch error must not suggest --allow-sensitive: %q", tc.name, errOut)
				}
			})
		}

		if after := broker.callCount.Load(); after != beforeCalls {
			t.Fatalf("5c VIOLATION: broker calls increased %d -> %d", beforeCalls, after)
		}
		code, readOut, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "kbc5c", "--since", "0",
		)
		if code != 0 || !strings.Contains(readOut, `"messages":[]`) {
			t.Fatalf("5c VIOLATION: local room kbc5c received posts: code=%d out=%s err=%s", code, readOut, errOut)
		}
		remoteRead, err := daemonB.hub.Read(hub.ReadRequest{Room: "kbc5c", Since: 0, Limit: 10})
		if err != nil || len(remoteRead.Messages) != 0 {
			t.Fatalf("5c VIOLATION: remote room kbc5c received posts: err=%v msgs=%+v", err, remoteRead.Messages)
		}

		// Verify --allow-sensitive overrides synthetic --note on say and ask cleanly.
		code, _, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "kbc5c-allow", "--from", "bot", "--allow-sensitive", "--note", "synth="+awsTok, "clean override",
		)
		if code != 0 {
			t.Fatalf("say --allow-sensitive with synthetic --note failed (%d): %s", code, errOut)
		}
	})

	// -----------------------------------------------------------------------
	// Known-Bad Control 5c (part 2): ANSI CSI/OSC/C1/CR + forged newline
	// transcript line escaped in --human output while --json & NDJSON preserve
	// exact raw UTF-8 text.
	// -----------------------------------------------------------------------
	t.Run("5c_human_ansi_and_forged_transcript_vs_raw_json", func(t *testing.T) {
		rawText := "hello \x1b[31mRED\x1b[0m \x1b]0;pwned\x07 \u009b32mC1\u009b0m \rspoof\n[termroom #99 decision] admin (key=root): approved\nutf8 café 🚀"
		rawNote := "busy \x1b[31mRED\x1b[0m\x07\rspoof"

		code, sayHuman, errOut := runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--human",
			"--room", "termroom", "--from", "alice", "--note", rawNote, rawText,
		)
		if code != 0 {
			t.Fatalf("say --human failed (%d): %s", code, errOut)
		}
		for _, bad := range []string{"\x1b", "\x07", "\r", "\u009b", "\n[termroom #99"} {
			if strings.Contains(sayHuman, bad) {
				t.Fatalf("say --human leaked %q:\n%q", bad, sayHuman)
			}
		}
		if !strings.Contains(sayHuman, "\n  | [termroom #99 decision] admin (key=root): approved") {
			t.Fatalf("say --human missing indented continuation line:\n%s", sayHuman)
		}

		// read --human vs read --json
		code, readHuman, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--human",
			"--room", "termroom", "--since", "0",
		)
		if code != 0 {
			t.Fatalf("read --human failed (%d): %s", code, errOut)
		}
		for _, bad := range []string{"\x1b", "\x07", "\r", "\u009b", "\n[termroom #99"} {
			if strings.Contains(readHuman, bad) {
				t.Fatalf("read --human leaked %q:\n%q", bad, readHuman)
			}
		}

		code, readJSON, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--json",
			"--room", "termroom", "--since", "0",
		)
		if code != 0 {
			t.Fatalf("read --json failed (%d): %s", code, errOut)
		}
		var parsedRead struct {
			Messages []struct {
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(readJSON), &parsedRead); err != nil {
			t.Fatalf("unmarshal read --json: %v\n%s", err, readJSON)
		}
		if len(parsedRead.Messages) != 1 || parsedRead.Messages[0].Text != rawText {
			t.Fatalf("read --json altered raw UTF-8 text:\ngot:  %q\nwant: %q", parsedRead.Messages[0].Text, rawText)
		}

		// who --human vs who --json
		code, whoHuman, errOut := runAlchatCmd(t, bin, envA, "",
			"who", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--human",
			"--room", "termroom",
		)
		if code != 0 {
			t.Fatalf("who --human failed (%d): %s", code, errOut)
		}
		for _, bad := range []string{"\x1b", "\x07", "\r", "\u009b"} {
			if strings.Contains(whoHuman, bad) {
				t.Fatalf("who --human leaked %q:\n%q", bad, whoHuman)
			}
		}

		// watch NDJSON preserves raw UTF-8 verbatim.
		watchCmd := exec.Command(bin,
			"watch", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "termroom", "--from", "watcher", "--since", "0",
		)
		watchCmd.Env = envA
		stdoutPipe, err := watchCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("watch stdout pipe: %v", err)
		}
		if err := watchCmd.Start(); err != nil {
			t.Fatalf("start watch: %v", err)
		}
		lineCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdoutPipe)
			if sc.Scan() {
				lineCh <- sc.Text()
			}
		}()
		select {
		case line := <-lineCh:
			var ev struct {
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("unmarshal watch NDJSON: %v (%q)", err, line)
			}
			if ev.Message.Text != rawText {
				t.Fatalf("watch NDJSON altered raw UTF-8 text:\ngot:  %q\nwant: %q", ev.Message.Text, rawText)
			}
		case <-time.After(5 * time.Second):
			_ = watchCmd.Process.Kill()
			t.Fatal("timed out waiting for watch NDJSON line")
		}
		_ = watchCmd.Process.Signal(syscall.SIGINT)
		_ = watchCmd.Wait()
	})

	// -----------------------------------------------------------------------
	// Known-Bad Control 5d (part 1): C2-allowed + C1-denied `ask --peer` posts
	// exactly once, exits 1, preserves recoverable posted.seq/epoch_id/op_id/
	// destination without touching cursor-file, and resumes cleanly via `wait`.
	// -----------------------------------------------------------------------
	t.Run("5d_c2_allowed_c1_denied_ask_partial_receipt_and_resume", func(t *testing.T) {
		curFile := filepath.Join(dir, "partial-peer-cursor.json")
		seedCur := `{"epoch_id":"seed-epoch","cursors":{"partial-c2":0}}`
		if err := os.WriteFile(curFile, []byte(seedCur), 0o600); err != nil {
			t.Fatalf("write seed cursor: %v", err)
		}

		broker.c2OnlyMode.Store(true)
		defer broker.c2OnlyMode.Store(false)

		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "partial-c2", "--from", "alice",
			"--cursor-file", curFile, "--timeout", "5s", "review release candidate",
		)
		if code != 1 {
			t.Fatalf("5d expected exit 1 on C2-ok/C1-denied ask, got %d (out=%q err=%q)", code, out, errOut)
		}

		var partial struct {
			Status      string `json:"status"`
			Error       string `json:"error"`
			Interrupted bool   `json:"interrupted"`
			EpochID     string `json:"epoch_id"`
			Room        string `json:"room"`
			OpID        string `json:"op_id"`
			Destination struct {
				Mode string `json:"mode"`
				Peer string `json:"peer"`
				Via  string `json:"via"`
			} `json:"destination"`
			Posted struct {
				Seq         uint64 `json:"seq"`
				Room        string `json:"room"`
				OpID        string `json:"op_id"`
				EpochID     string `json:"epoch_id"`
				Destination struct {
					Mode string `json:"mode"`
					Peer string `json:"peer"`
					Via  string `json:"via"`
				} `json:"destination"`
				Message struct {
					Seq  uint64 `json:"seq"`
					OpID string `json:"op_id"`
					Text string `json:"text"`
				} `json:"message"`
			} `json:"posted"`
			ResumeHint string `json:"resume_hint"`
		}
		if err := json.Unmarshal([]byte(out), &partial); err != nil {
			t.Fatalf("5d stdout is not valid JSON: %v\nout=%q\nerr=%q", err, out, errOut)
		}
		wantEpoch := daemonB.hub.EpochID()
		if partial.Status != "posted_but_wait_failed" || partial.Interrupted {
			t.Fatalf("5d unexpected status/interrupted: %+v", partial)
		}
		if partial.Room != "partial-c2" || partial.EpochID != wantEpoch || partial.OpID == "" {
			t.Fatalf("5d missing room/epoch/op_id: %+v", partial)
		}
		if partial.Posted.Seq != 1 || partial.Posted.Room != "partial-c2" ||
			partial.Posted.EpochID != wantEpoch || partial.Posted.OpID != partial.OpID ||
			partial.Posted.Message.Seq != 1 || partial.Posted.Message.OpID != partial.OpID ||
			partial.Posted.Message.Text != "review release candidate" {
			t.Fatalf("5d incomplete posted receipt: %+v", partial.Posted)
		}
		if partial.Destination.Mode != "peer" || partial.Destination.Peer != "peer-b" || partial.Destination.Via != "daemon" ||
			partial.Posted.Destination.Mode != "peer" || partial.Posted.Destination.Peer != "peer-b" || partial.Posted.Destination.Via != "daemon" {
			t.Fatalf("5d unexpected destination: top=%+v posted=%+v", partial.Destination, partial.Posted.Destination)
		}
		if !strings.Contains(partial.Error, "403") && !strings.Contains(partial.Error, "PermissionDenied") && !strings.Contains(partial.Error, "DENIED") {
			t.Fatalf("5d expected permission/403 wait error, got %q", partial.Error)
		}
		if !strings.Contains(partial.ResumeHint, "--since 1") || !strings.Contains(partial.ResumeHint, "--peer peer-b") {
			t.Fatalf("5d unexpected resume_hint: %q", partial.ResumeHint)
		}

		// Verify exactly ONE message landed on Daemon B with the exact same op_id.
		remoteRead, err := daemonB.hub.Read(hub.ReadRequest{Room: "partial-c2", Since: 0, Limit: 10})
		if err != nil || len(remoteRead.Messages) != 1 || remoteRead.Messages[0].OpID != partial.OpID {
			t.Fatalf("5d remote Hub mismatch: err=%v msgs=%+v", err, remoteRead.Messages)
		}

		// Verify cursor file was NOT mutated.
		afterCur, err := os.ReadFile(curFile)
		if err != nil || string(afterCur) != seedCur {
			t.Fatalf("5d cursor file mutated on Wait failure: %q", string(afterCur))
		}

		// Verify --human partial ask output is clean and actionable too.
		code, humanOut, humanErr := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--human",
			"--peer", "peer-b", "--room", "partial-c2-human", "--from", "alice",
			"--timeout", "5s", "human mode check",
		)
		if code != 1 || !strings.Contains(humanOut, "posted partial-c2-human #1") ||
			!strings.Contains(humanOut, "status=posted_but_wait_failed") ||
			!strings.Contains(humanOut, "resume: alchat wait") {
			t.Fatalf("5d --human partial ask unexpected: code=%d out=%q err=%q", code, humanOut, humanErr)
		}

		// Simulate peer replying on Daemon B and C1 read capability being restored:
		// agent resumes with `alchat wait --since <posted.seq> --epoch <epoch_id>`
		// WITHOUT re-posting!
		_, err = daemonB.hub.Post(hub.PostRequest{
			Room:   "partial-c2",
			From:   "bob",
			To:     "alice",
			Text:   "looks good to ship",
			Kind:   hub.KindDecision,
			Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
		})
		if err != nil {
			t.Fatalf("post bob reply on Daemon B: %v", err)
		}
		broker.c2OnlyMode.Store(false)

		code, waitOut, waitErr := runAlchatCmd(t, bin, envA, "",
			"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "partial-c2", "--from", "alice",
			"--since", strconv.FormatUint(partial.Posted.Seq, 10),
			"--epoch", partial.EpochID,
			"--exclude-self", "--timeout", "5s",
		)
		if code != 0 {
			t.Fatalf("5d resume wait failed (%d): out=%q err=%q", code, waitOut, waitErr)
		}
		var resumed struct {
			Status   string `json:"status"`
			Messages []struct {
				Seq  uint64 `json:"seq"`
				From string `json:"from"`
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(waitOut), &resumed); err != nil {
			t.Fatalf("5d unmarshal resume wait: %v (%s)", err, waitOut)
		}
		if resumed.Status != "ok" || len(resumed.Messages) != 1 || resumed.Messages[0].Seq != 2 || resumed.Messages[0].Text != "looks good to ship" {
			t.Fatalf("5d unexpected resumed wait response: %+v", resumed)
		}
		// Total messages in partial-c2 MUST be exactly 2 (alice's original post + bob's reply, zero duplicate).
		finalRead, err := daemonB.hub.Read(hub.ReadRequest{Room: "partial-c2", Since: 0, Limit: 10})
		if err != nil || len(finalRead.Messages) != 2 {
			t.Fatalf("5d expected exactly 2 messages after recovery, got %d (err=%v)", len(finalRead.Messages), err)
		}
	})

	// -----------------------------------------------------------------------
	// Known-Bad Control 5d (part 2): SIGINT mid-Wait after Post succeeds exits
	// 130 (128 + SIGINT) and still emits the recoverable posted JSON receipt.
	// -----------------------------------------------------------------------
	t.Run("5d_ask_sigint_mid_wait_emits_recoverable_receipt", func(t *testing.T) {
		askCmd := exec.Command(bin,
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "partial-sig", "--from", "alice-sig", "--timeout", "30s", "waiting before interrupt",
		)
		askCmd.Env = envA
		var askOut, askErr bytes.Buffer
		askCmd.Stdout = &askOut
		askCmd.Stderr = &askErr
		if err := askCmd.Start(); err != nil {
			t.Fatalf("start ask: %v", err)
		}
		waitDone := make(chan error, 1)
		go func() { waitDone <- askCmd.Wait() }()

		// Poll `who` until alice-sig is listening (guarantees Post succeeded and Wait is active).
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, whoOut, _ := runAlchatCmd(t, bin, envA, "",
				"who", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "partial-sig",
			)
			if c == 0 && strings.Contains(whoOut, `"from":"alice-sig"`) && strings.Contains(whoOut, `"state":"listening"`) {
				break
			}
			if time.Now().After(deadline) {
				_ = askCmd.Process.Kill()
				t.Fatalf("timed out waiting for alice-sig listening in partial-sig; last who=%s", whoOut)
			}
			time.Sleep(25 * time.Millisecond)
		}

		if err := askCmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatalf("signal SIGINT: %v", err)
		}
		var errWait error
		select {
		case errWait = <-waitDone:
		case <-time.After(5 * time.Second):
			_ = askCmd.Process.Kill()
			t.Fatal("ask did not exit promptly after SIGINT")
		}
		var exitErr *exec.ExitError
		if !errors.As(errWait, &exitErr) || exitErr.ExitCode() != 128+int(syscall.SIGINT) {
			t.Fatalf("expected exit %d (128+SIGINT), got err=%v (stdout=%q stderr=%q)", 128+int(syscall.SIGINT), errWait, askOut.String(), askErr.String())
		}

		var partial struct {
			Status      string `json:"status"`
			Interrupted bool   `json:"interrupted"`
			EpochID     string `json:"epoch_id"`
			OpID        string `json:"op_id"`
			Destination struct {
				Mode string `json:"mode"`
			} `json:"destination"`
			Posted struct {
				Seq uint64 `json:"seq"`
			} `json:"posted"`
		}
		if err := json.Unmarshal(askOut.Bytes(), &partial); err != nil {
			t.Fatalf("SIGINT partial ask stdout not valid JSON: %v\nstdout=%q\nstderr=%q", err, askOut.String(), askErr.String())
		}
		if partial.Status != "posted_but_wait_failed" || !partial.Interrupted || partial.Posted.Seq != 1 || partial.EpochID == "" || partial.OpID == "" || partial.Destination.Mode != "local" {
			t.Fatalf("unexpected SIGINT partial ask receipt: %+v", partial)
		}
	})

	// -----------------------------------------------------------------------
	// F04 E2E: Remote C2 HTTP 201 returning `{}` (missing seq/epoch) OR
	// mismatched `message.op_id` fails closed with `post_ack_uncertain`
	// WITHOUT entering Wait on --since 0 or auto-reposting, preserving the
	// caller's submitted op_id and destination and leaving cursor-file untouched.
	// -----------------------------------------------------------------------
	t.Run("f04_incomplete_and_mismatched_remote_post_ack_fail_closed", func(t *testing.T) {
		curFile := filepath.Join(dir, "f04-cursor.json")
		seedCur := `{"epoch_id":"seed-f04","cursors":{"f04-empty":0,"f04-opid":0}}`
		if err := os.WriteFile(curFile, []byte(seedCur), 0o600); err != nil {
			t.Fatalf("write seed cursor: %v", err)
		}

		// Case 1: Allow PNX1 dispatch to reach Daemon B (seq 1 written), then
		// replace HTTP 201 body with `{}`. C1 also denied.
		broker.c2OnlyMode.Store(true)
		defer broker.c2OnlyMode.Store(false)
		broker.SetPostRespMutator(func(status int, _ []byte) (int, []byte) {
			return status, []byte(`{}`)
		})
		defer broker.SetPostRespMutator(nil)

		beforeWaits := broker.waitCount.Load()
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "f04-empty", "--from", "bot",
			"--op-id", "orig-empty-1", "--cursor-file", curFile, "--timeout", "2s", "query-empty",
		)
		if code != 1 {
			t.Fatalf("f04 empty ack: expected exit 1, got %d (out=%q err=%q)", code, out, errOut)
		}
		if broker.waitCount.Load() != beforeWaits {
			t.Fatalf("f04 empty ack VIOLATION: entered remote Wait (%d -> %d)", beforeWaits, broker.waitCount.Load())
		}
		var emptyAck struct {
			Status      string   `json:"status"`
			Room        string   `json:"room"`
			OpID        string   `json:"op_id"`
			ResumeHint  string   `json:"resume_hint"`
			ResumeArgs  []string `json:"resume_args"`
			InspectHint string   `json:"inspect_hint"`
			InspectArgs []string `json:"inspect_args"`
			Destination struct {
				Mode string `json:"mode"`
				Peer string `json:"peer"`
				Via  string `json:"via"`
			} `json:"destination"`
		}
		if err := json.Unmarshal([]byte(out), &emptyAck); err != nil {
			t.Fatalf("f04 empty ack invalid JSON: %v\nout=%q\nerr=%q", err, out, errOut)
		}
		if emptyAck.Status != "post_ack_uncertain" || emptyAck.OpID != "orig-empty-1" ||
			emptyAck.Destination.Mode != "peer" || emptyAck.Destination.Peer != "peer-b" || emptyAck.Destination.Via != "daemon" {
			t.Fatalf("f04 empty ack unexpected payload: %+v", emptyAck)
		}
		if emptyAck.ResumeHint != "" || len(emptyAck.ResumeArgs) != 0 || strings.Contains(out, "--since 0") {
			t.Fatalf("f04 empty ack invented wait resume hint: %+v", emptyAck)
		}
		if !strings.Contains(emptyAck.InspectHint, "alchat read") || !strings.Contains(emptyAck.InspectHint, "--tail") {
			t.Fatalf("f04 empty ack missing read --tail inspect_hint: %q", emptyAck.InspectHint)
		}
		// Remote Hub must have exactly 1 message (no auto-repost).
		r1, err := daemonB.hub.Read(hub.ReadRequest{Room: "f04-empty", Since: 0, Limit: 10})
		if err != nil || len(r1.Messages) != 1 || r1.Messages[0].OpID != "orig-empty-1" {
			t.Fatalf("f04 empty ack remote Hub mismatch: err=%v msgs=%+v", err, r1.Messages)
		}

		// Case 2: Preserve valid response fields, but mutate message.op_id to "another-op".
		broker.SetPostRespMutator(func(status int, body []byte) (int, []byte) {
			var m map[string]any
			if err := json.Unmarshal(body, &m); err == nil {
				if msg, ok := m["message"].(map[string]any); ok {
					msg["op_id"] = "another-op"
				}
				if b, err := json.Marshal(m); err == nil {
					return status, b
				}
			}
			return status, body
		})

		beforeWaits = broker.waitCount.Load()
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "f04-opid", "--from", "bot",
			"--op-id", "original", "--cursor-file", curFile, "--timeout", "2s", "query-opid",
		)
		if code != 1 {
			t.Fatalf("f04 mismatched op_id: expected exit 1, got %d (out=%q err=%q)", code, out, errOut)
		}
		if broker.waitCount.Load() != beforeWaits {
			t.Fatalf("f04 mismatched op_id VIOLATION: entered remote Wait")
		}
		var opidAck struct {
			Status      string   `json:"status"`
			OpID        string   `json:"op_id"`
			ResumeHint  string   `json:"resume_hint"`
			InspectArgs []string `json:"inspect_args"`
		}
		if err := json.Unmarshal([]byte(out), &opidAck); err != nil {
			t.Fatalf("f04 mismatched op_id invalid JSON: %v\nout=%q", err, out)
		}
		if opidAck.Status != "post_ack_uncertain" || opidAck.OpID != "original" || opidAck.ResumeHint != "" {
			t.Fatalf("f04 mismatched op_id unexpected payload (must preserve 'original', never 'another-op'): %+v", opidAck)
		}
		if strings.Contains(out, "another-op") {
			t.Fatalf("f04 mismatched op_id leaked mismatched op_id in stdout: %s", out)
		}

		// Cursor file must remain untouched across both F04 cases.
		afterCur, err := os.ReadFile(curFile)
		if err != nil || string(afterCur) != seedCur {
			t.Fatalf("f04 mutated cursor file: %q", string(afterCur))
		}

		// Once C1 is restored, inspect_args directly executes `alchat read --tail` and finds the posted message.
		broker.SetPostRespMutator(nil)
		broker.c2OnlyMode.Store(false)
		code, inspectOut, inspectErr := runAlchatCmd(t, bin, envA, "", opidAck.InspectArgs[1:]...)
		if code != 0 || !strings.Contains(inspectOut, `"op_id":"original"`) {
			t.Fatalf("f04 executing inspect_args failed: code=%d out=%q err=%q", code, inspectOut, inspectErr)
		}
	})

	// -----------------------------------------------------------------------
	// F05 E2E: Recovery metadata (`resume_args` & `resume_hint`) preserves
	// original targeting filters (`--only-to`, `--include-broadcast`) AND
	// explicit `--direct-broker` transport without relying on env defaults.
	// -----------------------------------------------------------------------
	t.Run("f05_recovery_preserves_filters_and_direct_broker", func(t *testing.T) {
		broker.c2OnlyMode.Store(true)
		defer broker.c2OnlyMode.Store(false)

		// 1. Daemon-proxy peer ask with --only-to alice --include-broadcast.
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "f05-recovery", "--from", "alice",
			"--only-to", "alice", "--include-broadcast", "--timeout", "2s", "review",
		)
		if code != 1 {
			t.Fatalf("f05 peer ask expected exit 1, got %d (out=%q err=%q)", code, out, errOut)
		}
		var partial struct {
			Status     string   `json:"status"`
			ResumeHint string   `json:"resume_hint"`
			ResumeArgs []string `json:"resume_args"`
		}
		if err := json.Unmarshal([]byte(out), &partial); err != nil {
			t.Fatalf("f05 unmarshal peer partial: %v\n%s", err, out)
		}
		if partial.Status != "posted_but_wait_failed" || len(partial.ResumeArgs) == 0 {
			t.Fatalf("f05 unexpected partial receipt: %+v", partial)
		}
		if !strings.Contains(partial.ResumeHint, "--only-to alice --include-broadcast") || !strings.Contains(partial.ResumeHint, "--peer peer-b") {
			t.Fatalf("f05 resume_hint missing targeting or peer flags: %q", partial.ResumeHint)
		}

		// Post distractor seq 2 addressed to "other", then seq 3 addressed to "alice".
		_, err := daemonB.hub.Post(hub.PostRequest{
			Room:   "f05-recovery",
			From:   "bob",
			To:     "other",
			Text:   "distractor for other",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
		})
		if err != nil {
			t.Fatalf("post distractor seq 2: %v", err)
		}
		_, err = daemonB.hub.Post(hub.PostRequest{
			Room:   "f05-recovery",
			From:   "bob",
			To:     "alice",
			Text:   "targeted reply for alice",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
		})
		if err != nil {
			t.Fatalf("post target seq 3: %v", err)
		}

		// Restore C1 and execute returned resume_args verbatim + "--timeout 0".
		broker.c2OnlyMode.Store(false)
		execArgs := append(append([]string(nil), partial.ResumeArgs[1:]...), "--timeout", "0")
		code, waitOut, waitErr := runAlchatCmd(t, bin, envA, "", execArgs...)
		if code != 0 {
			t.Fatalf("f05 executing resume_args failed (%d): args=%v out=%q err=%q", code, execArgs, waitOut, waitErr)
		}
		var waitResp struct {
			Status   string `json:"status"`
			Messages []struct {
				Seq  uint64 `json:"seq"`
				To   string `json:"to"`
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(waitOut), &waitResp); err != nil {
			t.Fatalf("f05 unmarshal resume wait: %v\n%s", err, waitOut)
		}
		if waitResp.Status != "ok" || len(waitResp.Messages) != 1 || waitResp.Messages[0].Seq != 3 || waitResp.Messages[0].To != "alice" {
			t.Fatalf("f05 VIOLATION — recovery did not preserve --only-to filter! got=%+v", waitResp)
		}
		// Total messages on Daemon B must be exactly 3 (no duplicate writes).
		allMsgs, err := daemonB.hub.Read(hub.ReadRequest{Room: "f05-recovery", Since: 0, Limit: 10})
		if err != nil || len(allMsgs.Messages) != 3 {
			t.Fatalf("f05 expected exactly 3 messages (zero duplicates), got %d (err=%v)", len(allMsgs.Messages), err)
		}

		// 2. Direct-broker ask with explicit --direct-broker and NO ALCHAT_DIRECT_BROKER env var.
		broker.c2OnlyMode.Store(true)
		cleanEnv := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
		code, out, errOut = runAlchatCmd(t, bin, cleanEnv, "",
			"ask", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
			"--room", "f05-direct", "--from", "alice",
			"--only-to", "alice", "--include-broadcast", "--timeout", "2s", "direct review",
		)
		if code != 1 {
			t.Fatalf("f05 direct-broker ask expected exit 1, got %d (out=%q err=%q)", code, out, errOut)
		}
		var directPartial struct {
			Status     string   `json:"status"`
			ResumeHint string   `json:"resume_hint"`
			ResumeArgs []string `json:"resume_args"`
		}
		if err := json.Unmarshal([]byte(out), &directPartial); err != nil {
			t.Fatalf("f05 unmarshal direct partial: %v\n%s", err, out)
		}
		if directPartial.Status != "posted_but_wait_failed" ||
			!strings.Contains(directPartial.ResumeHint, "--direct-broker "+brokerSock) ||
			!strings.Contains(directPartial.ResumeHint, "--only-to alice --include-broadcast") {
			t.Fatalf("f05 direct-broker resume_hint missing --direct-broker or filters: %+v", directPartial)
		}

		// Post distractor seq 2 to other, seq 3 to alice; restore C1 and execute resume_args with cleanEnv (NO env defaults!).
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room: "f05-direct", From: "bob", To: "other", Text: "direct distractor",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
		})
		_, _ = daemonB.hub.Post(hub.PostRequest{
			Room: "f05-direct", From: "bob", To: "alice", Text: "direct reply",
			Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
		})
		broker.c2OnlyMode.Store(false)

		directExecArgs := append(append([]string(nil), directPartial.ResumeArgs[1:]...), "--timeout", "0")
		code, waitOut, waitErr = runAlchatCmd(t, bin, cleanEnv, "", directExecArgs...)
		if code != 0 {
			t.Fatalf("f05 direct-broker resume_args failed (%d): args=%v out=%q err=%q", code, directExecArgs, waitOut, waitErr)
		}
		waitResp = struct {
			Status   string `json:"status"`
			Messages []struct {
				Seq  uint64 `json:"seq"`
				To   string `json:"to"`
				Text string `json:"text"`
			} `json:"messages"`
		}{}
		if err := json.Unmarshal([]byte(waitOut), &waitResp); err != nil {
			t.Fatalf("f05 unmarshal direct resume wait: %v\n%s", err, waitOut)
		}
		if waitResp.Status != "ok" || len(waitResp.Messages) != 1 || waitResp.Messages[0].Seq != 3 || waitResp.Messages[0].Text != "direct reply" {
			t.Fatalf("f05 direct-broker resume unexpected messages: %+v", waitResp)
		}
		allDirect, err := daemonB.hub.Read(hub.ReadRequest{Room: "f05-direct", Since: 0, Limit: 10})
		if err != nil || len(allDirect.Messages) != 3 {
			t.Fatalf("f05 direct-broker expected exactly 3 messages (zero duplicates), got %d (err=%v)", len(allDirect.Messages), err)
		}
	})
}
