//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
)

func TestP08S01CursorContinuityOverflowRotationAndAlphaCompatE2E(t *testing.T) {
	bin := buildAlchatBinary(t)

	dir, err := os.MkdirTemp("", "p08s01-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "live.sock")
	const testPassphrase = "p08s01-cursor-test-passphrase"
	env := append(os.Environ(), "ALCHAT_PASSPHRASE="+testPassphrase)

	if code, _, errOut := runAlchatCmd(t, bin, env, "",
		"key", "gen", "--config-dir", cfgDir, "--name", "cursor-a", "--harness", "codex", "--rooms", "*",
	); code != 0 {
		t.Fatalf("provision key cursor-a failed (%d): %s", code, errOut)
	}

	kp, err := auth.LoadEncryptedKey(cfgDir, "cursor-a", []byte(testPassphrase))
	if err != nil {
		t.Fatalf("LoadEncryptedKey: %v", err)
	}

	daemon := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDir,
		"--socket", sock,
		"--max-rooms", "3",
		"--room-idle-ttl", "250ms",
		"--log-format", "json",
		"--log-level", "info",
	)
	waitSocketReady(t, sock)
	var stopOnce sync.Once
	t.Cleanup(func() {
		stopOnce.Do(func() { daemon.stop(t) })
	})

	cc, err := grpcserver.DialUnix(sock, kp)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	client := agentlivev1.NewChatServiceClient(cc)

	postViaGRPC := func(t *testing.T, room, from, text string, leave bool) *agentlivev1.PostResponse {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := client.Post(ctx, &agentlivev1.PostRequest{
			Room:  room,
			From:  from,
			Text:  text,
			Leave: leave,
		})
		if err != nil {
			t.Fatalf("gRPC Post(room=%s): %v", room, err)
		}
		return resp
	}

	getStatus := func(t *testing.T) (epochID string, activeWaiters uint32) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := client.Status(ctx, &agentlivev1.StatusRequest{})
		if err != nil {
			t.Fatalf("gRPC Status: %v", err)
		}
		return st.GetEpochId(), st.GetActiveWaiters()
	}

	waitForActiveWaiters := func(t *testing.T, statusFn func() (string, uint32), want uint32) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			_, active := statusFn()
			if active >= want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		_, active := statusFn()
		t.Fatalf("timed out waiting for active_waiters >= %d (got %d)", want, active)
	}

	// Snapshot config-dir file entries before room activity to verify FR-02 zero
	// daemon persistence of deleted-room high-water marks.
	listDirNames := func(t *testing.T, root string) map[string]struct{} {
		t.Helper()
		out := make(map[string]struct{})
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			out[rel] = struct{}{}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
		return out
	}
	cfgFilesBefore := listDirNames(t, cfgDir)

	// -----------------------------------------------------------------------
	// Gate 1: Clear + recreate 50-message no-gap cursor continuity & clear --all
	// -----------------------------------------------------------------------
	t.Run("gate1_clear_recreate_50_messages_no_gap", func(t *testing.T) {
		const room = "alpha-room"
		for i := 1; i <= 42; i++ {
			resp := postViaGRPC(t, room, "producer", fmt.Sprintf("pre-clear-%d", i), true)
			if resp.GetMessage().GetSeq() != uint64(i) {
				t.Fatalf("pre-clear msg %d got seq %d", i, resp.GetMessage().GetSeq())
			}
		}

		curPath := filepath.Join(dir, "gate1-cursor.json")
		code, out, errOut := runAlchatCmd(t, bin, env, "",
			"read", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room, "--since", "0", "--cursor-file", curPath,
		)
		if code != 0 {
			t.Fatalf("initial read --cursor-file failed (%d): out=%s err=%s", code, out, errOut)
		}
		var saved struct {
			EpochID string            `json:"epoch_id"`
			Cursors map[string]uint64 `json:"cursors"`
		}
		rawCur, err := os.ReadFile(curPath)
		if err != nil {
			t.Fatalf("read cursor file: %v", err)
		}
		if err := json.Unmarshal(rawCur, &saved); err != nil {
			t.Fatalf("parse cursor file: %v", err)
		}
		if saved.EpochID == "" || saved.Cursors[room] != 42 {
			t.Fatalf("unexpected initial cursor file: %+v", saved)
		}

		// Clear the room via real CLI.
		if code, out, errOut := runAlchatCmd(t, bin, env, "",
			"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room,
		); code != 0 || !strings.Contains(out, `"cleared_rooms":1`) {
			t.Fatalf("clear --room failed (%d): out=%s err=%s", code, out, errOut)
		}

		// Recreate with 50 new messages (49 via signed gRPC + final via CLI say).
		for i := 1; i <= 49; i++ {
			resp := postViaGRPC(t, room, "producer", fmt.Sprintf("recreated-%d", i), true)
			wantSeq := uint64(42 + i)
			if resp.GetMessage().GetSeq() != wantSeq {
				t.Fatalf("recreated msg %d got seq %d, want %d", i, resp.GetMessage().GetSeq(), wantSeq)
			}
		}
		if code, out, errOut := runAlchatCmd(t, bin, env, "",
			"say", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room, "--from", "producer", "--leave", "recreated-50",
		); code != 0 || !strings.Contains(out, `"seq":92`) {
			t.Fatalf("recreated-50 say failed (%d): out=%s err=%s", code, out, errOut)
		}

		// Epoch-bearing wait with --cursor-file MUST receive all 50 messages (43..92) with zero gaps.
		code, out, errOut = runAlchatCmd(t, bin, env, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room, "--from", "consumer", "--cursor-file", curPath, "--timeout", "2s",
		)
		if code != 0 {
			t.Fatalf("wait after clear+recreate failed (%d): out=%s err=%s", code, out, errOut)
		}
		var waitResp struct {
			Status      string `json:"status"`
			EpochID     string `json:"epoch_id"`
			OldestSeq   uint64 `json:"oldest_seq"`
			LatestSeq   uint64 `json:"latest_seq"`
			NextSeq     uint64 `json:"next_seq"`
			Evicted     bool   `json:"evicted"`
			CursorReset bool   `json:"cursor_reset"`
			Messages    []struct {
				Seq  uint64 `json:"seq"`
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &waitResp); err != nil {
			t.Fatalf("unmarshal wait resp: %v (%s)", err, out)
		}
		if waitResp.Status != "ok" || waitResp.EpochID != saved.EpochID ||
			waitResp.Evicted || waitResp.CursorReset ||
			waitResp.OldestSeq != 43 || waitResp.LatestSeq != 92 || waitResp.NextSeq != 92 ||
			len(waitResp.Messages) != 50 {
			t.Fatalf("unexpected wait response after clear+recreate: status=%q epoch=%q evicted=%v reset=%v oldest=%d latest=%d next=%d len=%d",
				waitResp.Status, waitResp.EpochID, waitResp.Evicted, waitResp.CursorReset,
				waitResp.OldestSeq, waitResp.LatestSeq, waitResp.NextSeq, len(waitResp.Messages))
		}
		for i, m := range waitResp.Messages {
			wantSeq := uint64(43 + i)
			wantText := fmt.Sprintf("recreated-%d", i+1)
			if m.Seq != wantSeq || m.Text != wantText {
				t.Fatalf("message[%d] = (seq=%d text=%q), want (seq=%d text=%q)", i, m.Seq, m.Text, wantSeq, wantText)
			}
		}

		// Verify clear --all also preserves high-water mark when recreated.
		if code, out, errOut := runAlchatCmd(t, bin, env, "",
			"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a", "--all",
		); code != 0 || !strings.Contains(out, `"cleared_rooms":1`) {
			t.Fatalf("clear --all failed (%d): out=%s err=%s", code, out, errOut)
		}
		afterAll := postViaGRPC(t, room, "producer", "after-clear-all", true)
		if afterAll.GetMessage().GetSeq() != 93 || afterAll.GetEpochId() != saved.EpochID {
			t.Fatalf("after clear --all got seq=%d epoch=%q, want seq=93 epoch=%q",
				afterAll.GetMessage().GetSeq(), afterAll.GetEpochId(), saved.EpochID)
		}

		// Clean up room before next subtest and confirm FR-02 zero daemon disk persistence.
		if code, _, errOut := runAlchatCmd(t, bin, env, "",
			"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a", "--all",
		); code != 0 {
			t.Fatalf("cleanup clear --all failed (%d): %s", code, errOut)
		}
		cfgFilesAfter := listDirNames(t, cfgDir)
		if len(cfgFilesAfter) != len(cfgFilesBefore) {
			t.Fatalf("FR-02 VIOLATION: daemon created files in config dir: before=%v after=%v", cfgFilesBefore, cfgFilesAfter)
		}
	})

	// -----------------------------------------------------------------------
	// Gate 1 (idle reap): Room idle-reaped under max_rooms pressure recreates
	// at last_seq + 1 with zero silent gaps.
	// -----------------------------------------------------------------------
	t.Run("gate1_idle_reap_recreate_no_gap", func(t *testing.T) {
		const room = "reap-room"
		for i := 1; i <= 10; i++ {
			postViaGRPC(t, room, "producer", fmt.Sprintf("pre-reap-%d", i), true)
		}
		curPath := filepath.Join(dir, "reap-cursor.json")
		if code, out, errOut := runAlchatCmd(t, bin, env, "",
			"read", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room, "--since", "0", "--cursor-file", curPath,
		); code != 0 {
			t.Fatalf("save reap cursor failed (%d): out=%s err=%s", code, out, errOut)
		}
		epochBefore, _ := getStatus(t)

		// Wait past --room-idle-ttl=250ms, then create 3 distinct filler rooms to
		// force lazy idle reap of reap-room under --max-rooms=3.
		time.Sleep(350 * time.Millisecond)
		for i := 1; i <= 3; i++ {
			postViaGRPC(t, fmt.Sprintf("fill-%d", i), "filler", "fill", true)
		}

		// Confirm reap-room is no longer active.
		code, roomsOut, errOut := runAlchatCmd(t, bin, env, "",
			"rooms", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
		)
		if code != 0 || strings.Contains(roomsOut, `"`+room+`"`) {
			t.Fatalf("expected %s to be idle-reaped, code=%d rooms=%s err=%s", room, code, roomsOut, errOut)
		}

		// Free one active room slot (clear fill-1) and recreate reap-room.
		// Note: deletedHighWater now tracks alpha-room, reap-room, fill-1 (3 <= max_rooms=3 -> same epoch!).
		if code, _, errOut := runAlchatCmd(t, bin, env, "",
			"clear", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a", "--room", "fill-1",
		); code != 0 {
			t.Fatalf("clear fill-1 failed (%d): %s", code, errOut)
		}
		for i := 1; i <= 5; i++ {
			resp := postViaGRPC(t, room, "producer", fmt.Sprintf("post-reap-%d", i), true)
			wantSeq := uint64(10 + i)
			if resp.GetMessage().GetSeq() != wantSeq {
				t.Fatalf("post-reap msg %d got seq %d, want %d (epoch=%s)", i, resp.GetMessage().GetSeq(), wantSeq, resp.GetEpochId())
			}
		}

		code, out, errOut := runAlchatCmd(t, bin, env, "",
			"wait", "--config-dir", cfgDir, "--socket", sock, "--key", "cursor-a",
			"--room", room, "--from", "consumer", "--cursor-file", curPath, "--timeout", "2s",
		)
		if code != 0 {
			t.Fatalf("wait after idle reap+recreate failed (%d): out=%s err=%s", code, out, errOut)
		}
		var resp struct {
			Status      string `json:"status"`
			EpochID     string `json:"epoch_id"`
			Evicted     bool   `json:"evicted"`
			CursorReset bool   `json:"cursor_reset"`
			Messages    []struct {
				Seq  uint64 `json:"seq"`
				Text string `json:"text"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("unmarshal reap wait: %v (%s)", err, out)
		}
		if resp.Status != "ok" || resp.EpochID != epochBefore || resp.Evicted || resp.CursorReset || len(resp.Messages) != 5 {
			t.Fatalf("unexpected idle-reap wait response: %+v", resp)
		}
		for i, m := range resp.Messages {
			if m.Seq != uint64(11+i) || m.Text != fmt.Sprintf("post-reap-%d", i+1) {
				t.Fatalf("reap msg[%d] = %+v, want seq %d", i, m, 11+i)
			}
		}
	})

	// -----------------------------------------------------------------------
	// Gate 2 & Known-Bad Control 6f: Alpha cursor-file compatibility, overflow
	// atomic epoch_id rotation preserving live rooms & waking live wait/watch
	// (exit 3, cursor file untouched), and bare numeric since compatibility.
	// -----------------------------------------------------------------------
	t.Run("gate2_control6f_alpha_cursor_compat_and_overflow_epoch_rotation", func(t *testing.T) {
		// Clear all previous rooms so we start this subtest cleanly under a fresh
		// daemon with a deterministic high-water table state.
		dir2, err := os.MkdirTemp("", "p08s01-ovf-")
		if err != nil {
			t.Fatalf("mkdtemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir2) })

		sock2 := filepath.Join(dir2, "live.sock")
		daemon2 := startP04Daemon(t, bin, nil,
			"--config-dir", cfgDir,
			"--socket", sock2,
			"--max-rooms", "3",
			"--log-format", "json",
			"--log-level", "info",
		)
		waitSocketReady(t, sock2)
		var stop2 sync.Once
		t.Cleanup(func() {
			stop2.Do(func() { daemon2.stop(t) })
		})

		cc2, err := grpcserver.DialUnix(sock2, kp)
		if err != nil {
			t.Fatalf("DialUnix daemon2: %v", err)
		}
		t.Cleanup(func() { _ = cc2.Close() })
		cli2 := agentlivev1.NewChatServiceClient(cc2)

		post2 := func(room, from, text string, leave bool) *agentlivev1.PostResponse {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r, err := cli2.Post(ctx, &agentlivev1.PostRequest{Room: room, From: from, Text: text, Leave: leave})
			if err != nil {
				t.Fatalf("post2(%s): %v", room, err)
			}
			return r
		}
		status2 := func() (string, uint32) {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			st, err := cli2.Status(ctx, &agentlivev1.StatusRequest{})
			if err != nil {
				t.Fatalf("status2: %v", err)
			}
			return st.GetEpochId(), st.GetActiveWaiters()
		}

		// Seed live-room (5 msgs) and alpha-compat-room (42 msgs).
		for i := 1; i <= 5; i++ {
			post2("live-room", "seed", fmt.Sprintf("live-%d", i), true)
		}
		for i := 1; i <= 42; i++ {
			post2("alpha-compat-room", "seed", fmt.Sprintf("compat-%d", i), true)
		}
		oldEpoch, _ := status2()

		// Control 6f (part 1): Write an exact unmodified Alpha-format 0600 cursor fixture.
		alphaFixturePath := filepath.Join(dir2, "alpha-fixture.json")
		alphaFixtureBytes := []byte(fmt.Sprintf("{\n  \"epoch_id\": %q,\n  \"cursors\": {\n    \"alpha-compat-room\": 42\n  }\n}\n", oldEpoch))
		if err := os.WriteFile(alphaFixturePath, alphaFixtureBytes, 0o600); err != nil {
			t.Fatalf("write alpha fixture: %v", err)
		}
		if code, out, errOut := runAlchatCmd(t, bin, env, "",
			"read", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a",
			"--room", "alpha-compat-room", "--cursor-file", alphaFixturePath,
		); code != 0 || !strings.Contains(out, `"status":"ok"`) || !strings.Contains(out, `"next_seq":42`) {
			t.Fatalf("6f Alpha fixture read against matching live daemon failed (%d): out=%s err=%s", code, out, errOut)
		}
		// Re-write exact fixture bytes and snapshot SHA-256 before overflow rotation.
		if err := os.WriteFile(alphaFixturePath, alphaFixtureBytes, 0o600); err != nil {
			t.Fatalf("rewrite alpha fixture: %v", err)
		}
		alphaDigestBefore := sha256.Sum256(alphaFixtureBytes)

		// Prepare cursor files for live wait and live watch on live-room at seq=5.
		liveWaitCur := filepath.Join(dir2, "live-wait.json")
		liveWatchCur := filepath.Join(dir2, "live-watch.json")
		liveCurBytes := []byte(fmt.Sprintf("{\n  \"epoch_id\": %q,\n  \"cursors\": {\n    \"live-room\": 5\n  }\n}\n", oldEpoch))
		if err := os.WriteFile(liveWaitCur, liveCurBytes, 0o600); err != nil {
			t.Fatalf("write live-wait cursor: %v", err)
		}
		if err := os.WriteFile(liveWatchCur, liveCurBytes, 0o600); err != nil {
			t.Fatalf("write live-watch cursor: %v", err)
		}
		liveWaitDigestBefore := sha256.Sum256(liveCurBytes)
		liveWatchDigestBefore := sha256.Sum256(liveCurBytes)

		// Start live real-binary `alchat wait --cursor-file` and `alchat watch --cursor-file` on live-room.
		type procRes struct {
			code   int
			stdout string
			stderr string
		}
		runAsyncCLI := func(args ...string) <-chan procRes {
			ch := make(chan procRes, 1)
			go func() {
				var outBuf, errBuf bytes.Buffer
				cmd := exec.Command(bin, args...)
				cmd.Env = env
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
				err := cmd.Run()
				code := 0
				if err != nil {
					if ee, ok := err.(*exec.ExitError); ok {
						code = ee.ExitCode()
					} else {
						code = -1
					}
				}
				ch <- procRes{code: code, stdout: outBuf.String(), stderr: errBuf.String()}
			}()
			return ch
		}

		waitCh := runAsyncCLI(
			"wait", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a",
			"--room", "live-room", "--from", "live-waiter", "--cursor-file", liveWaitCur, "--timeout", "30s",
		)
		watchCh := runAsyncCLI(
			"watch", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a",
			"--room", "live-room", "--from", "live-watcher", "--cursor-file", liveWatchCur,
		)

		// Explicit readiness synchronization: wait until both CLI subscribers are
		// registered in the live daemon (no brittle wall-clock setup sleep).
		waitForActiveWaiters(t, status2, 2)

		// Clear alpha-compat-room (deletedHighWater=1), then churn churn-1, churn-2 (deletedHighWater=3 == max_rooms),
		// then churn-3 (4th distinct deleted room > max_rooms=3 -> triggers atomic epoch_id rotation!).
		if code, _, errOut := runAlchatCmd(t, bin, env, "",
			"clear", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a", "--room", "alpha-compat-room",
		); code != 0 {
			t.Fatalf("clear alpha-compat-room failed (%d): %s", code, errOut)
		}
		for i := 1; i <= 3; i++ {
			churnRoom := fmt.Sprintf("churn-%d", i)
			post2(churnRoom, "churner", fmt.Sprintf("msg-%d", i), true)
			if code, _, errOut := runAlchatCmd(t, bin, env, "",
				"clear", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a", "--room", churnRoom,
			); code != 0 {
				t.Fatalf("clear %s failed (%d): %s", churnRoom, code, errOut)
			}
			if i < 3 {
				ep, _ := status2()
				if ep != oldEpoch {
					t.Fatalf("epoch rotated prematurely at churn-%d: got %q, want %q", i, ep, oldEpoch)
				}
			}
		}

		newEpoch, _ := status2()
		if newEpoch == "" || newEpoch == oldEpoch {
			t.Fatalf("expected epoch_id rotation after exceeding max_rooms=3 deleted rooms, still %q", newEpoch)
		}

		// Verify live wait woke immediately with exit 3, status="reset", cursor_reset=true, new epoch, cursor file untouched.
		select {
		case res := <-waitCh:
			var wr struct {
				Status      string `json:"status"`
				EpochID     string `json:"epoch_id"`
				CursorReset bool   `json:"cursor_reset"`
				LatestSeq   uint64 `json:"latest_seq"`
				NextSeq     uint64 `json:"next_seq"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &wr); err != nil {
				t.Fatalf("unmarshal live wait reset: %v (code=%d out=%q err=%q)", err, res.code, res.stdout, res.stderr)
			}
			if res.code != 3 || wr.Status != "reset" || !wr.CursorReset || wr.EpochID != newEpoch || wr.LatestSeq != 5 || wr.NextSeq != 5 {
				t.Fatalf("live wait overflow reset mismatch: code=%d resp=%+v wantEpoch=%q err=%q", res.code, wr, newEpoch, res.stderr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("live wait did not wake on overflow epoch rotation")
		}
		gotWaitBytes, err := os.ReadFile(liveWaitCur)
		if err != nil || sha256.Sum256(gotWaitBytes) != liveWaitDigestBefore {
			t.Fatalf("live-wait cursor file was mutated on reset: err=%v before=%q after=%q", err, string(liveCurBytes), string(gotWaitBytes))
		}

		// Verify live watch woke immediately with exit 3, status="reset", cursor_reset=true, new epoch, cursor file untouched.
		select {
		case res := <-watchCh:
			var we struct {
				Status      string `json:"status"`
				EpochID     string `json:"epoch_id"`
				CursorReset bool   `json:"cursor_reset"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(res.stdout)), &we); err != nil {
				t.Fatalf("unmarshal live watch reset: %v (code=%d out=%q err=%q)", err, res.code, res.stdout, res.stderr)
			}
			if res.code != 3 || we.Status != "reset" || !we.CursorReset || we.EpochID != newEpoch {
				t.Fatalf("live watch overflow reset mismatch: code=%d resp=%+v wantEpoch=%q err=%q", res.code, we, newEpoch, res.stderr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("live watch did not wake on overflow epoch rotation")
		}
		gotWatchBytes, err := os.ReadFile(liveWatchCur)
		if err != nil || sha256.Sum256(gotWatchBytes) != liveWatchDigestBefore {
			t.Fatalf("live-watch cursor file was mutated on reset: err=%v before=%q after=%q", err, string(liveCurBytes), string(gotWatchBytes))
		}

		// Verify live-room survived overflow rotation completely intact and advances monotonically to seq=6.
		p6 := post2("live-room", "seed", "live-6-after-rotation", true)
		if p6.GetMessage().GetSeq() != 6 || p6.GetEpochId() != newEpoch {
			t.Fatalf("live-room post after overflow rotation got seq=%d epoch=%q, want seq=6 epoch=%q",
				p6.GetMessage().GetSeq(), p6.GetEpochId(), newEpoch)
		}

		// Control 6f (part 2): Old-epoch Alpha cursor fixture fails closed (exit 3) on read/wait/watch with zero file mutation.
		for _, subArgs := range [][]string{
			{"read", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a", "--room", "alpha-compat-room", "--cursor-file", alphaFixturePath},
			{"wait", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a", "--room", "alpha-compat-room", "--from", "reader", "--cursor-file", alphaFixturePath, "--timeout", "5s"},
			{"watch", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a", "--room", "alpha-compat-room", "--from", "watcher", "--cursor-file", alphaFixturePath},
		} {
			code, out, errOut := runAlchatCmd(t, bin, env, "", subArgs...)
			var resp struct {
				Status      string `json:"status"`
				EpochID     string `json:"epoch_id"`
				CursorReset bool   `json:"cursor_reset"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); err != nil {
				t.Fatalf("6f %s unmarshal failed: %v (code=%d out=%q err=%q)", subArgs[0], err, code, out, errOut)
			}
			if code != 3 || resp.Status != "reset" || !resp.CursorReset || resp.EpochID != newEpoch {
				t.Fatalf("6f %s old-epoch Alpha cursor: code=%d resp=%+v want exit 3 reset epoch=%q", subArgs[0], code, resp, newEpoch)
			}
			afterBytes, err := os.ReadFile(alphaFixturePath)
			if err != nil || sha256.Sum256(afterBytes) != alphaDigestBefore {
				t.Fatalf("6f %s mutated Alpha cursor file on reset!", subArgs[0])
			}
		}

		// Bare numeric --since without --epoch / --cursor-file preserves best-effort semantics.
		code, out, errOut := runAlchatCmd(t, bin, env, "",
			"wait", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a",
			"--room", "live-room", "--from", "bare-reader", "--since", "5", "--timeout", "1s",
		)
		if code != 0 || !strings.Contains(out, `"status":"ok"`) || !strings.Contains(out, `"live-6-after-rotation"`) {
			t.Fatalf("bare numeric --since wait failed (%d): out=%s err=%s", code, out, errOut)
		}
		code, out, errOut = runAlchatCmd(t, bin, env, "",
			"read", "--config-dir", cfgDir, "--socket", sock2, "--key", "cursor-a",
			"--room", "live-room", "--since", "0",
		)
		if code != 0 || !strings.Contains(out, `"oldest_seq":1`) || !strings.Contains(out, `"latest_seq":6`) {
			t.Fatalf("bare numeric --since read on live-room failed (%d): out=%s err=%s", code, out, errOut)
		}
	})
}
