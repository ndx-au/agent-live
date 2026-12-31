//go:build unix

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type interceptPostClient struct {
	agentlivev1.ChatServiceClient
	postFn func(ctx context.Context, in *agentlivev1.PostRequest, opts ...grpc.CallOption) (*agentlivev1.PostResponse, error)
}

func (c *interceptPostClient) Post(ctx context.Context, in *agentlivev1.PostRequest, opts ...grpc.CallOption) (*agentlivev1.PostResponse, error) {
	return c.postFn(ctx, in, opts...)
}

func TestP12S05DeliveredToClarityAndFrozenSayJSON(t *testing.T) {
	pass := "p12s05-passphrase"
	cfgDir, sockPath, _ := setupP09AuthServer(t, map[string]string{
		"codex":       pass,
		"claude-code": pass,
	})
	envA := map[string]string{auth.EnvPassphrase: pass}

	// Verify --help clarity on say and ask.
	for _, tc := range []struct {
		name string
		fn   func([]string, IO) int
	}{
		{"say", RunSay},
		{"ask", RunAsk},
	} {
		code, _, helpErr := runP09CLI(tc.fn, envA, "--help")
		if code != 0 {
			t.Fatalf("%s --help exit=%d stderr=%q", tc.name, code, helpErr)
		}
		if !strings.Contains(helpErr, "delivered_to") || !strings.Contains(helpErr, "listening") || !strings.Contains(helpErr, "deduplicated") {
			t.Fatalf("%s --help missing delivered_to semantics:\n%s", tc.name, helpErr)
		}
	}

	// Verify say --json preserves "delivered_to" with zero "listening_peers" alias,
	// and --human clarifies listening peers at accept / 0 on deduplicated replay.
	code, outJSON, errOut := runP09CLI(RunSay, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "clarity", "--op-id", "clarity-op-1", "--json", "hello world",
	)
	if code != 0 {
		t.Fatalf("say --json failed (%d): %s", code, errOut)
	}
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(outJSON), &rawMap); err != nil {
		t.Fatalf("unmarshal say json: %v", err)
	}
	if _, ok := rawMap["delivered_to"]; !ok {
		t.Fatalf("say --json missing delivered_to: %s", outJSON)
	}
	if _, bad := rawMap["listening_peers"]; bad {
		t.Fatalf("say --json must NOT emit listening_peers alias: %s", outJSON)
	}

	// Manual replay with same --op-id using --human shows delivered_to=0 clarification.
	code, outHuman, errOut := runP09CLI(RunSay, envA,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "clarity", "--op-id", "clarity-op-1", "--human", "hello world",
	)
	if code != 0 {
		t.Fatalf("say --human failed (%d): %s", code, errOut)
	}
	if !strings.Contains(outHuman, "delivered_to=0 (listening peers at accept; 0 on deduplicated replay)") || !strings.Contains(outHuman, "deduplicated=true") {
		t.Fatalf("say --human missing delivered_to clarification:\n%s", outHuman)
	}
}

func TestP12S05SayOpIDUncertainOutcomeRecoveryAndControl6e(t *testing.T) {
	pass := "p12s05-say-recovery"
	cfgDir, sockPath, h := setupP09AuthServer(t, map[string]string{
		"codex": pass,
	})

	// 1. Confirmed server rejection (InvalidArgument on bad op-id) MUST NOT emit post_ack_uncertain or uncertain:true.
	env := map[string]string{auth.EnvPassphrase: pass}
	code, outRej, errRej := runP09CLI(RunSay, env,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "say-rec", "--op-id", "invalid op id with spaces", "--json", "rejected",
	)
	if code != 1 {
		t.Fatalf("expected exit 1 on confirmed InvalidArgument, got %d", code)
	}
	if strings.Contains(outRej, "post_ack_uncertain") || strings.Contains(outRej, `"uncertain":true`) {
		t.Fatalf("confirmed server rejection must NOT emit uncertain recovery JSON:\nstdout=%s\nstderr=%s", outRej, errRej)
	}

	// 2. Control 6e.2: Confirmed PermissionDenied vs forced ambiguous post-dispatch failure on `say`:
	//    - PermissionDenied fails closed without uncertain JSON,
	//    - Unavailable post-dispatch makes EXACTLY 1 Post call (zero auto-retries),
	//    - emits structured JSON recovery with status=post_ack_uncertain, uncertain=true, op_id, room, destination,
	//    - manual retry with returned op_id deduplicates cleanly (still 1 message in Hub!).
	origDial := dialChatFn
	t.Cleanup(func() { dialChatFn = origDial })

	var rejectOnce atomic.Bool
	rejectOnce.Store(true)
	var postCalls atomic.Int32
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		realConn, err := origDial(cfg, ioCfg)
		if err != nil {
			return nil, err
		}
		realClient := realConn.client
		realConn.client = &interceptPostClient{
			ChatServiceClient: realClient,
			postFn: func(ctx context.Context, in *agentlivev1.PostRequest, opts ...grpc.CallOption) (*agentlivev1.PostResponse, error) {
				if rejectOnce.Swap(false) {
					return nil, status.Error(codes.PermissionDenied, "room not allowed")
				}
				if postCalls.Add(1) == 1 {
					// Simulate server committing message before transport drops post-dispatch.
					if _, postErr := realClient.Post(ctx, in, opts...); postErr != nil {
						return nil, postErr
					}
					return nil, status.Error(codes.Unavailable, "simulated post-dispatch transport drop")
				}
				return realClient.Post(ctx, in, opts...)
			},
		}
		return realConn, nil
	}

	code, permOut, permErr := runP09CLI(RunSay, env,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "say-rec", "--json", "denied payload",
	)
	if code != 1 || strings.Contains(permOut, "post_ack_uncertain") || strings.Contains(permOut, `"uncertain":true`) {
		t.Fatalf("PermissionDenied must not emit uncertain JSON: code=%d stdout=%s stderr=%s", code, permOut, permErr)
	}

	code, uncStdout, uncStderr := runP09CLI(RunSay, env,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "say-rec", "--json", "ambiguous post payload",
	)
	if code != 1 {
		t.Fatalf("expected exit 1 on uncertain say, got %d (stderr=%s)", code, uncStderr)
	}
	if calls := postCalls.Load(); calls != 1 {
		t.Fatalf("say MUST NEVER auto-retry: got %d Post calls, want 1", calls)
	}
	var unc sayUncertainJSON
	if err := json.Unmarshal([]byte(uncStdout), &unc); err != nil {
		t.Fatalf("unmarshal say uncertain JSON: %v\nraw:\n%s", err, uncStdout)
	}
	if unc.Status != "post_ack_uncertain" || !unc.Uncertain || unc.OpID == "" || unc.Room != "say-rec" || unc.Destination == nil || unc.Destination.Mode != "local" {
		t.Fatalf("unexpected uncertain recovery JSON: %+v", unc)
	}
	if !strings.Contains(uncStderr, unc.OpID) || !strings.Contains(uncStderr, "uncertain=true") {
		t.Fatalf("stderr missing structured recovery details: %s", uncStderr)
	}

	// Manual retry with the emitted op_id MUST deduplicate cleanly -> total messages in room == 1!
	code, retryOut, retryErr := runP09CLI(RunSay, env,
		"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "say-rec", "--op-id", unc.OpID, "--json", "ambiguous post payload",
	)
	if code != 0 {
		t.Fatalf("manual --op-id retry failed (%d): %s", code, retryErr)
	}
	var retryResp sayOutputJSON
	if err := json.Unmarshal([]byte(retryOut), &retryResp); err != nil {
		t.Fatalf("unmarshal retry JSON: %v", err)
	}
	if !retryResp.Deduplicated || retryResp.DeliveredTo != 0 || retryResp.Message == nil || retryResp.Message.Seq != 1 {
		t.Fatalf("manual --op-id retry did not deduplicate cleanly: %+v", retryResp)
	}
	if len(h.ListRooms().Rooms) != 1 || h.ListRooms().Rooms[0].Count != 1 {
		t.Fatalf("expected exactly 1 message in Hub after uncertain + manual retry, got %+v", h.ListRooms().Rooms)
	}
}

func TestP12S05BehavioralRegressionsAndControl6b(t *testing.T) {
	pass := "p12s05-behavioral-pass"
	cfgDir, sockPath, _ := setupP09AuthServer(t, map[string]string{
		"codex":       pass,
		"claude-code": pass,
		"hermes":      pass,
	})
	env := map[string]string{auth.EnvPassphrase: pass}

	t.Run("rapid_dual_250ms_replies", func(t *testing.T) {
		cursor := filepath.Join(t.TempDir(), "rapid.cursor.json")
		// Waiter blocks on room "rapid"; two peers send replies within ~250ms.
		var wg sync.WaitGroup
		wg.Add(1)
		var waitOut string
		var waitCode int
		go func() {
			defer wg.Done()
			waitCode, waitOut, _ = runP09CLI(RunWait, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
				"--from", "observer", "--room", "rapid", "--cursor-file", cursor,
				"--exclude-self", "--timeout", "3s", "--json",
			)
		}()
		time.Sleep(80 * time.Millisecond)
		for i, spec := range []struct {
			key  string
			from string
		}{
			{"claude-code", "peer-1"},
			{"hermes", "peer-2"},
		} {
			c, _, e := runP09CLI(RunSay, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", spec.key,
				"--from", spec.from, "--room", "rapid", "--json", fmt.Sprintf("reply-%d", i+1),
			)
			if c != 0 {
				t.Fatalf("say %s failed: %s", spec.from, e)
			}
			time.Sleep(50 * time.Millisecond)
		}
		wg.Wait()
		if waitCode != 0 {
			t.Fatalf("wait failed: code=%d out=%s", waitCode, waitOut)
		}
		var wr waitOutputJSON
		if err := json.Unmarshal([]byte(waitOut), &wr); err != nil {
			t.Fatalf("unmarshal wait: %v", err)
		}
		if len(wr.Messages) < 1 {
			t.Fatalf("expected at least 1 message in first wait")
		}
		// Drain remaining rapid message within 250ms via second wait on same cursor.
		total := len(wr.Messages)
		if total < 2 {
			c2, w2, e2 := runP09CLI(RunWait, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
				"--from", "observer", "--room", "rapid", "--cursor-file", cursor,
				"--exclude-self", "--timeout", "500ms", "--json",
			)
			if c2 != 0 {
				t.Fatalf("second wait failed (%d): %s", c2, e2)
			}
			var wr2 waitOutputJSON
			if err := json.Unmarshal([]byte(w2), &wr2); err != nil {
				t.Fatalf("unmarshal wait2: %v", err)
			}
			total += len(wr2.Messages)
		}
		if total != 2 {
			t.Fatalf("expected 2 rapid messages total, got %d", total)
		}
	})

	t.Run("busy_room_20_messages_only_to_targeting", func(t *testing.T) {
		cursor := filepath.Join(t.TempDir(), "busy.cursor.json")
		for i := 1; i <= 20; i++ {
			target := "other-peer"
			if i == 7 || i == 19 {
				target = "liaison-a"
			}
			c, _, e := runP09CLI(RunSay, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", "hermes",
				"--from", "chatter", "--to", target, "--room", "busy", "--json", fmt.Sprintf("msg-%02d", i),
			)
			if c != 0 {
				t.Fatalf("say busy %d failed: %s", i, e)
			}
		}
		code, wOut, wErr := runP09CLI(RunWait, env,
			"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
			"--from", "liaison-a", "--room", "busy", "--cursor-file", cursor,
			"--exclude-self", "--only-to", "liaison-a", "--timeout", "1s", "--json",
		)
		if code != 0 {
			t.Fatalf("busy wait failed (%d): %s", code, wErr)
		}
		var wr waitOutputJSON
		if err := json.Unmarshal([]byte(wOut), &wr); err != nil {
			t.Fatalf("unmarshal busy wait: %v", err)
		}
		if len(wr.Messages) != 2 || wr.Messages[0].Seq != 7 || wr.Messages[1].Seq != 19 {
			t.Fatalf("expected targeted seq [7, 19], got %+v", wr.Messages)
		}
		if wr.NextSeq == nil || *wr.NextSeq != 20 {
			t.Fatalf("expected next_seq to advance past msg 20, got %v", wr.NextSeq)
		}
	})

	t.Run("multi_batch_post_rename_echo_handling", func(t *testing.T) {
		cursor := filepath.Join(t.TempDir(), "rename.cursor.json")
		// Peer codex posts 3 messages as old-name, then leaves & renames to new-name,
		// while claude-code also posts 1 message interleaved.
		for i := 1; i <= 3; i++ {
			c, _, e := runP09CLI(RunSay, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
				"--from", "old-name", "--room", "rename-room", "--json", fmt.Sprintf("old-%d", i),
			)
			if c != 0 {
				t.Fatalf("old-name post %d: %s", i, e)
			}
		}
		if c, _, e := runP09CLI(RunLeave, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "old-name", "--room", "rename-room"); c != 0 {
			t.Fatalf("leave old-name: %s", e)
		}
		if c, _, e := runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "claude-code", "--from", "peer-b", "--room", "rename-room", "--json", "real-peer-msg"); c != 0 {
			t.Fatalf("peer-b post: %s", e)
		}
		if c, _, e := runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "new-name", "--kind", "status", "--room", "rename-room", "--json", "Renamed handle"); c != 0 {
			t.Fatalf("new-name post: %s", e)
		}

		// Multi-batch catchup (--limit 2 per wait) inspecting origin.key_id + old-name across ALL batches.
		var keptFromPeers []MessageJSON
		for round := 0; round < 3; round++ {
			c, wOut, wErr := runP09CLI(RunWait, env,
				"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
				"--from", "new-name", "--room", "rename-room", "--cursor-file", cursor,
				"--exclude-self", "--limit", "2", "--timeout", "300ms", "--json",
			)
			if c != 0 {
				t.Fatalf("rename wait round %d failed: %s", round, wErr)
			}
			var wr waitOutputJSON
			if err := json.Unmarshal([]byte(wOut), &wr); err != nil {
				t.Fatalf("unmarshal round %d: %v", round, err)
			}
			for _, m := range wr.Messages {
				isOwnPriorHandle := m.From == "old-name" && m.Origin != nil && m.Origin.KeyID == "codex"
				if !isOwnPriorHandle {
					keptFromPeers = append(keptFromPeers, m)
				}
			}
			if !wr.HasMore {
				break
			}
		}
		if len(keptFromPeers) != 1 || keptFromPeers[0].From != "peer-b" {
			t.Fatalf("expected only peer-b message after filtering multi-batch prior-handle echoes, got %+v", keptFromPeers)
		}
	})

	t.Run("concurrent_shared_key_sibling_liaisons", func(t *testing.T) {
		curA := filepath.Join(t.TempDir(), "sib-a.cursor.json")
		curB := filepath.Join(t.TempDir(), "sib-b.cursor.json")
		// Both siblings share key_id "codex", using distinct --from ("sib-a", "sib-b") + --exclude-self.
		if c, _, e := runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "sib-a", "--room", "siblings", "--json", "hello from sib-a"); c != 0 {
			t.Fatalf("sib-a say: %s", e)
		}
		if c, _, e := runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "sib-b", "--room", "siblings", "--json", "hello from sib-b"); c != 0 {
			t.Fatalf("sib-b say: %s", e)
		}
		cA, outA, errA := runP09CLI(RunWait, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "sib-a", "--room", "siblings", "--cursor-file", curA, "--exclude-self", "--timeout", "500ms", "--json")
		cB, outB, errB := runP09CLI(RunWait, env, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--from", "sib-b", "--room", "siblings", "--cursor-file", curB, "--exclude-self", "--timeout", "500ms", "--json")
		if cA != 0 || cB != 0 {
			t.Fatalf("sibling waits failed: A=(%d,%s) B=(%d,%s)", cA, errA, cB, errB)
		}
		var wrA, wrB waitOutputJSON
		_ = json.Unmarshal([]byte(outA), &wrA)
		_ = json.Unmarshal([]byte(outB), &wrB)
		if len(wrA.Messages) != 1 || wrA.Messages[0].From != "sib-b" {
			t.Fatalf("sib-a expected only sib-b message, got %+v", wrA.Messages)
		}
		if len(wrB.Messages) != 1 || wrB.Messages[0].From != "sib-a" {
			t.Fatalf("sib-b expected only sib-a message, got %+v", wrB.Messages)
		}
	})

	t.Run("control_6b_liaison_shutting_down_single_probe_clean_exit", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "alc6b")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		cDir := filepath.Join(dir, "cfg")
		if err := os.Mkdir(cDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sPath := filepath.Join(dir, "live.sock")
		reg := auth.NewRegistry()
		provisionTestKey(t, cDir, "codex", "codex", pass, reg)
		verifier, err := auth.NewVerifierFromDir(cDir, auth.VerifierConfig{})
		if err != nil {
			t.Fatal(err)
		}
		hh, err := hub.New(hub.Config{})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := uds.Listen(uds.ListenOptions{SocketPath: sPath})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := grpcserver.New(grpcserver.Config{
			Hub:       hh,
			Verifier:  verifier,
			Version:   "0.1.0-6b",
			Endpoints: []string{"unix://" + sPath},
			Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			_ = ln.Close()
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(ln) }()

		waitResCh := make(chan struct {
			code int
			out  string
		}, 1)
		cursor := filepath.Join(dir, "c.json")
		go func() {
			code, out, _ := runP09CLI(RunWait, env,
				"--config-dir", cDir, "--socket", sPath, "--key", "codex",
				"--room", "ops", "--cursor-file", cursor, "--timeout", "10s", "--json",
			)
			waitResCh <- struct {
				code int
				out  string
			}{code, out}
		}()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hh.Health().ActiveWaiters > 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if hh.Health().ActiveWaiters == 0 {
			t.Fatal("waiter never registered on Hub")
		}

		// Trigger graceful daemon shutdown -> waiter MUST receive status: shutting_down (exit 3).
		hh.Shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-served

		res := <-waitResCh
		if res.code != 3 {
			t.Fatalf("expected wait exit 3 on shutting_down, got %d (out=%s)", res.code, res.out)
		}
		var wr waitOutputJSON
		if err := json.Unmarshal([]byte(res.out), &wr); err != nil {
			t.Fatalf("unmarshal wait shutting_down: %v", err)
		}
		if wr.Status != "shutting_down" {
			t.Fatalf("status = %q, want shutting_down", wr.Status)
		}

		// Documented Control 6b sequence: probe `alchat status` ONCE; daemon stays down -> clean exit (no spin!).
		statusCode, _, statusErr := runP09CLI(RunStatus, env, "--config-dir", cDir, "--socket", sPath, "--key", "codex", "--json")
		if statusCode == 0 {
			t.Fatalf("expected status probe against stopped daemon to fail")
		}
		if !strings.Contains(statusErr, "dial") && !strings.Contains(statusErr, "no such file") && !strings.Contains(statusErr, "connect") {
			t.Fatalf("unexpected status error on stopped daemon: %s", statusErr)
		}
	})
}
