//go:build unix

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
)

func TestP07S01CLIFlagBoundaryDestinationAndHelpE2E(t *testing.T) {
	bin := buildAlchatBinary(t)

	dir, err := os.MkdirTemp("", "p07s01-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDirA := filepath.Join(dir, "cfgA")
	sockA := filepath.Join(dir, "a.sock")
	sockB := filepath.Join(dir, "b.sock")
	brokerSock := filepath.Join(dir, "brk.sock")

	const testPassphrase = "p07s01-test-passphrase-secret"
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

	type destJSON struct {
		Mode string `json:"mode"`
		Peer string `json:"peer"`
		Via  string `json:"via"`
	}

	// -----------------------------------------------------------------------
	// Known-Bad Control 5a: Empty/whitespace --peer produces zero local posts
	// and zero broker calls.
	// -----------------------------------------------------------------------
	t.Run("5a_empty_peer_zero_posts_zero_broker_calls", func(t *testing.T) {
		beforeCalls := broker.callCount.Load()
		for _, tc := range []struct {
			wantErr string
			args    []string
		}{
			{"--peer must be non-empty", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "", "should-not-post"}},
			{"--peer must be non-empty", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "   ", "should-not-post"}},
			{"--peer must be non-empty", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "", "--peer", "peer-b", "repeat-empty-first"}},
			{"--peer must be non-empty", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer=", "--peer", "peer-b", "repeat-eq-empty-first"}},
			{"--peer must be non-empty", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "peer-b", "--peer", "", "repeat-empty-last"}},
			{"--peer may only be specified once", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "peer-a", "--peer", "peer-b", "repeat-two-peers"}},
			{"--peer must be non-empty", []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "", "--timeout", "100ms", "should-not-post"}},
			{"--peer must be non-empty", []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--peer", "   ", "--peer", "peer-b", "--timeout", "0", "repeat-space-first"}},
			{"--peer must be non-empty", []string{"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--since", "0", "--timeout", "0", "--peer", "", "--peer", "peer-b"}},
			{"--peer must be non-empty", []string{"watch", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--from", "bot", "--since", "0", "--peer=", "--peer", "peer-b"}},
			{"--peer must be non-empty", []string{"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--since", "0", "--peer", "   ", "--peer", "peer-b"}},
			{"--peer must be non-empty", []string{"rooms", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "", "--peer", "peer-b"}},
			{"--peer must be non-empty", []string{"who", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5a", "--peer", "peer-b", "--peer", ""}},
		} {
			code, out, errOut := runAlchatCmd(t, bin, envA, "", tc.args...)
			if code != 1 {
				t.Fatalf("5a %v: expected exit 1, got %d (out=%q err=%q)", tc.args, code, out, errOut)
			}
			if !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("5a %v: expected %q, got %q", tc.args, tc.wantErr, errOut)
			}
		}
		if after := broker.callCount.Load(); after != beforeCalls {
			t.Fatalf("5a VIOLATION: broker calls increased %d -> %d", beforeCalls, after)
		}
		// Verify zero local posts on Daemon A and zero remote posts on Daemon B.
		code, readOut, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "kbc5a", "--since", "0",
		)
		if code != 0 {
			t.Fatalf("read local kbc5a failed (%d): %s", code, errOut)
		}
		var localRead struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if err := json.Unmarshal([]byte(readOut), &localRead); err != nil {
			t.Fatalf("unmarshal local read: %v (%s)", err, readOut)
		}
		if len(localRead.Messages) != 0 {
			t.Fatalf("5a VIOLATION: local Hub received %d post(s) for empty --peer", len(localRead.Messages))
		}
		remoteRead, err := daemonB.hub.Read(hub.ReadRequest{Room: "kbc5a", Since: 0, Limit: 10})
		if err != nil || len(remoteRead.Messages) != 0 {
			t.Fatalf("5a VIOLATION: remote Hub received %d post(s) (err=%v)", len(remoteRead.Messages), err)
		}
	})

	// -----------------------------------------------------------------------
	// Known-Bad Control 5b: Misplaced recognized flags after positional text
	// fail closed with zero local posts and zero broker calls.
	// -----------------------------------------------------------------------
	t.Run("5b_misplaced_flags_zero_posts_zero_broker_calls", func(t *testing.T) {
		beforeCalls := broker.callCount.Load()
		for _, tc := range []struct {
			tok  string
			args []string
		}{
			{"--peer", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "--peer", "peer-b"}},
			{"--room", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "--room=other"}},
			{"-json", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "-json"}},
			{"--help", []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "--help"}},
			{"--timeout", []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "--timeout", "120"}},
			{"--peer", []string{"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "kbc5b", "--from", "bot", "hello", "--peer", "peer-b"}},
		} {
			code, out, errOut := runAlchatCmd(t, bin, envA, "", tc.args...)
			if code != 1 {
				t.Fatalf("5b %v: expected exit 1, got %d (out=%q err=%q)", tc.args, code, out, errOut)
			}
			if !strings.Contains(errOut, "misplaced flag "+tc.tok+" after message text") {
				t.Fatalf("5b %v: stderr missing misplaced flag diagnostic for %s: %q", tc.args, tc.tok, errOut)
			}
			if !strings.Contains(errOut, "Place flags before the message, or use -- before literal text.") {
				t.Fatalf("5b %v: stderr missing guidance: %q", tc.args, errOut)
			}
		}
		if after := broker.callCount.Load(); after != beforeCalls {
			t.Fatalf("5b VIOLATION: broker calls increased %d -> %d", beforeCalls, after)
		}
		code, readOut, errOut := runAlchatCmd(t, bin, envA, "",
			"read", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "kbc5b", "--since", "0",
		)
		if code != 0 {
			t.Fatalf("read local kbc5b failed (%d): %s", code, errOut)
		}
		var localRead struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if err := json.Unmarshal([]byte(readOut), &localRead); err != nil {
			t.Fatalf("unmarshal local kbc5b read: %v", err)
		}
		if len(localRead.Messages) != 0 {
			t.Fatalf("5b VIOLATION: local Hub received %d post(s) for misplaced flags", len(localRead.Messages))
		}
		remoteRead, err := daemonB.hub.Read(hub.ReadRequest{Room: "kbc5b", Since: 0, Limit: 10})
		if err != nil || len(remoteRead.Messages) != 0 {
			t.Fatalf("5b VIOLATION: remote Hub received %d post(s) (err=%v)", len(remoteRead.Messages), err)
		}
	})

	// -----------------------------------------------------------------------
	// Gate 2: Literal quoted strings, explicit -- terminator, and --stdin.
	// -----------------------------------------------------------------------
	t.Run("gate2_literal_quoted_double_dash_and_stdin", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			stdin    string
			args     []string
			wantText string
		}{
			{
				name:     "quoted_go_test_race",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "Ran go test --race"},
				wantText: "Ran go test --race",
			},
			{
				name:     "quoted_use_peer",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "Use --peer remote"},
				wantText: "Use --peer remote",
			},
			{
				name:     "double_dash_literal",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "--", "hello", "--peer", "remote"},
				wantText: "hello --peer remote",
			},
			{
				name:     "stdin_flag_lines",
				stdin:    "Line one --peer remote\nLine two --room=other -json\n",
				args:     []string{"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "--stdin"},
				wantText: "Line one --peer remote\nLine two --room=other -json",
			},
		} {
			code, out, errOut := runAlchatCmd(t, bin, envA, tc.stdin, tc.args...)
			if code != 0 {
				t.Fatalf("gate2 %s failed (%d): out=%q err=%q", tc.name, code, out, errOut)
			}
			var resp struct {
				Status      string   `json:"status"`
				Destination destJSON `json:"destination"`
				Message     struct {
					Text string `json:"text"`
				} `json:"message"`
			}
			if err := json.Unmarshal([]byte(out), &resp); err != nil {
				t.Fatalf("gate2 %s unmarshal: %v (%s)", tc.name, err, out)
			}
			if resp.Status != "ok" || resp.Message.Text != tc.wantText {
				t.Fatalf("gate2 %s: got status=%q text=%q, want ok / %q", tc.name, resp.Status, resp.Message.Text, tc.wantText)
			}
			if resp.Destination.Mode != "local" || resp.Destination.Peer != "" || resp.Destination.Via != "" {
				t.Fatalf("gate2 %s: unexpected destination: %+v", tc.name, resp.Destination)
			}
		}
	})

	// -----------------------------------------------------------------------
	// Gate 1: Effective destination metadata on local & remote say/ask receipts
	// (including direct-broker).
	// -----------------------------------------------------------------------
	t.Run("gate1_destination_receipts_local_daemon_peer_and_direct_broker", func(t *testing.T) {
		// 1. Local ask (deterministic responder waits for question before replying).
		localResponderDone := make(chan struct{})
		go func() {
			defer close(localResponderDone)
			code, _, _ := runAlchatCmd(t, bin, envA, "",
				"wait", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
				"--room", "dest-local", "--from", "peer-local", "--since", "0", "--timeout", "10s",
			)
			if code != 0 {
				return
			}
			_, _, _ = runAlchatCmd(t, bin, envA, "",
				"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
				"--room", "dest-local", "--from", "peer-local", "local-reply",
			)
		}()
		code, out, errOut := runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--room", "dest-local", "--from", "alice", "--timeout", "10s", "local-question",
		)
		<-localResponderDone
		if code != 0 {
			t.Fatalf("local ask failed (%d): out=%q err=%q", code, out, errOut)
		}
		var localAsk struct {
			Status      string   `json:"status"`
			EpochID     string   `json:"epoch_id"`
			Destination destJSON `json:"destination"`
			Posted      struct {
				EpochID     string   `json:"epoch_id"`
				Destination destJSON `json:"destination"`
				Message     struct {
					Seq  uint64 `json:"seq"`
					Text string `json:"text"`
				} `json:"message"`
			} `json:"posted"`
			Messages []struct {
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &localAsk); err != nil {
			t.Fatalf("unmarshal local ask: %v (%s)", err, out)
		}
		if localAsk.Status != "ok" || localAsk.Destination.Mode != "local" || localAsk.Posted.Destination.Mode != "local" ||
			localAsk.Posted.Message.Text != "local-question" || len(localAsk.Messages) != 1 || localAsk.Messages[0].Text != "local-reply" {
			t.Fatalf("unexpected local ask receipt: %+v", localAsk)
		}

		// 2. Remote say via local daemon proxy (--peer peer-b).
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dest-remote", "--from", "alice", "remote-via-daemon",
		)
		if code != 0 {
			t.Fatalf("remote say failed (%d): out=%q err=%q", code, out, errOut)
		}
		var remoteSay struct {
			Status      string   `json:"status"`
			Destination destJSON `json:"destination"`
			Message     struct {
				Text string `json:"text"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(out), &remoteSay); err != nil {
			t.Fatalf("unmarshal remote say: %v (%s)", err, out)
		}
		if remoteSay.Status != "ok" || remoteSay.Destination.Mode != "peer" ||
			remoteSay.Destination.Peer != "peer-b" || remoteSay.Destination.Via != "daemon" ||
			remoteSay.Message.Text != "remote-via-daemon" {
			t.Fatalf("unexpected remote say receipt: %+v", remoteSay)
		}

		// 3. Remote ask via local daemon proxy (--peer peer-b); deterministic responder waits for remote-question.
		remoteResponderDone := make(chan struct{})
		go func() {
			defer close(remoteResponderDone)
			waitCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := daemonB.hub.Wait(waitCtx, hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "dest-remote-ask", Since: 0}},
				From:    "host-b-agent",
				Origin:  hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
				Timeout: 10 * time.Second,
			})
			if err != nil || len(resp.Messages) == 0 {
				return
			}
			_, _ = daemonB.hub.Post(hub.PostRequest{
				Room:   "dest-remote-ask",
				From:   "host-b-agent",
				Text:   "remote-reply",
				Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid()), KeyID: "host-b"},
			})
		}()
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"ask", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a",
			"--peer", "peer-b", "--room", "dest-remote-ask", "--from", "alice", "--timeout", "10s", "remote-question",
		)
		<-remoteResponderDone
		if code != 0 {
			t.Fatalf("remote ask failed (%d): out=%q err=%q", code, out, errOut)
		}
		var remoteAsk struct {
			Status      string   `json:"status"`
			Destination destJSON `json:"destination"`
			Posted      struct {
				Destination destJSON `json:"destination"`
				Message     struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"posted"`
			Messages []struct {
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &remoteAsk); err != nil {
			t.Fatalf("unmarshal remote ask: %v (%s)", err, out)
		}
		if remoteAsk.Status != "ok" ||
			remoteAsk.Destination.Mode != "peer" || remoteAsk.Destination.Peer != "peer-b" || remoteAsk.Destination.Via != "daemon" ||
			remoteAsk.Posted.Destination.Mode != "peer" || remoteAsk.Posted.Destination.Peer != "peer-b" || remoteAsk.Posted.Destination.Via != "daemon" ||
			remoteAsk.Posted.Message.Text != "remote-question" || len(remoteAsk.Messages) != 1 || remoteAsk.Messages[0].Text != "remote-reply" {
			t.Fatalf("unexpected remote ask receipt: %+v", remoteAsk)
		}

		// 4. Remote say via --direct-broker (secondary escape hatch).
		code, out, errOut = runAlchatCmd(t, bin, envA, "",
			"say", "--direct-broker", brokerSock, "--peer", p06RemoteNDIStr,
			"--room", "dest-direct", "--from", "solo", "remote-via-direct",
		)
		if code != 0 {
			t.Fatalf("direct-broker say failed (%d): out=%q err=%q", code, out, errOut)
		}
		var directSay struct {
			Status      string   `json:"status"`
			Destination destJSON `json:"destination"`
		}
		if err := json.Unmarshal([]byte(out), &directSay); err != nil {
			t.Fatalf("unmarshal direct-broker say: %v (%s)", err, out)
		}
		if directSay.Status != "ok" || directSay.Destination.Mode != "peer" ||
			directSay.Destination.Peer != p06RemoteNDIStr || directSay.Destination.Via != "direct-broker" {
			t.Fatalf("unexpected direct-broker destination receipt: %+v", directSay)
		}
	})

	// -----------------------------------------------------------------------
	// Gate 3: Accurate --help & argument validation on clear, status, leave, version.
	// -----------------------------------------------------------------------
	t.Run("gate3_help_and_arg_parity", func(t *testing.T) {
		for _, sub := range []string{"clear", "status", "leave"} {
			code, out, errOut := runAlchatCmd(t, bin, envA, "", sub, "--help")
			if code != 0 {
				t.Fatalf("%s --help failed (%d): %s", sub, code, errOut)
			}
			combined := out + "\n" + errOut
			if strings.Contains(combined, "-peer") || strings.Contains(combined, "-direct-broker") {
				t.Fatalf("%s --help must omit --peer and --direct-broker:\n%s", sub, combined)
			}
		}

		beforeCalls := broker.callCount.Load()
		for _, args := range [][]string{
			{"clear", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--peer", "peer-b"},
			{"clear", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--direct-broker", brokerSock},
			{"status", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--peer", "peer-b"},
			{"status", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--direct-broker", brokerSock},
			{"leave", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "--peer", "peer-b"},
			{"leave", "--config-dir", cfgDirA, "--socket", sockA, "--key", "key-a", "--room", "lit", "--from", "bot", "--direct-broker", brokerSock},
		} {
			code, _, _ := runAlchatCmd(t, bin, envA, "", args...)
			if code != 1 {
				t.Fatalf("expected exit 1 for unsupported remote flag %v, got %d", args, code)
			}
		}
		if after := broker.callCount.Load(); after != beforeCalls {
			t.Fatalf("unsupported remote flag on clear/status/leave reached broker (%d -> %d)", beforeCalls, after)
		}

		for _, helpFlag := range []string{"--help", "-h"} {
			code, out, errOut := runAlchatCmd(t, bin, envA, "", "version", helpFlag)
			if code != 0 || !strings.Contains(out, "Usage: alchat version") {
				t.Fatalf("version %s: code=%d out=%q err=%q", helpFlag, code, out, errOut)
			}
		}
		code, _, errOut := runAlchatCmd(t, bin, envA, "", "version", "unexpected")
		if code != 1 || !strings.Contains(errOut, "unexpected positional arguments") {
			t.Fatalf("version unexpected: code=%d err=%q", code, errOut)
		}
	})
}
