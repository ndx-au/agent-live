package hub_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
)

type fakeTimer struct {
	clock    *fakeClock
	deadline time.Time
	ch       chan time.Time
	stopped  bool
}

func (ft *fakeTimer) C() <-chan time.Time { return ft.ch }

func (ft *fakeTimer) Stop() bool {
	ft.clock.mu.Lock()
	defer ft.clock.mu.Unlock()
	wasActive := !ft.stopped
	ft.stopped = true
	return wasActive
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	if cond() {
		return
	}
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		<-ticker.C
		if cond() {
			return
		}
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}

func (fc *fakeClock) Now() time.Time {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.now
}

func (fc *fakeClock) NewTimer(d time.Duration) hub.Timer {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	ft := &fakeTimer{
		clock:    fc,
		deadline: fc.now.Add(d),
		ch:       make(chan time.Time, 1),
	}
	if d <= 0 {
		ft.stopped = true
		ft.ch <- fc.now
		return ft
	}
	fc.timers = append(fc.timers, ft)
	return ft
}

func (fc *fakeClock) Advance(d time.Duration) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.now = fc.now.Add(d)
	remaining := fc.timers[:0]
	for _, ft := range fc.timers {
		if ft.stopped {
			continue
		}
		if !fc.now.Before(ft.deadline) {
			ft.stopped = true
			select {
			case ft.ch <- fc.now:
			default:
			}
		} else {
			remaining = append(remaining, ft)
		}
	}
	fc.timers = remaining
}

func (fc *fakeClock) PendingTimers() int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	n := 0
	for _, ft := range fc.timers {
		if !ft.stopped {
			n++
		}
	}
	return n
}

func localOrigin(uid uint32, pid uint32, keyID string) hub.Origin {
	p := pid
	return hub.Origin{Type: hub.OriginLocal, UID: uid, PID: &p, KeyID: keyID}
}

func newTestHub(t *testing.T, cfg hub.Config) (*hub.Hub, *fakeClock) {
	t.Helper()
	fc := newFakeClock(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC))
	cfg.Clock = fc
	cfg.DisableBackgroundReaper = true
	h, err := hub.New(cfg)
	if err != nil {
		t.Fatalf("hub.New failed: %v", err)
	}
	t.Cleanup(h.Shutdown)
	return h, fc
}

func TestEpochAndValidation(t *testing.T) {
	h, _ := newTestHub(t, hub.Config{MaxMsgBytes: 64})

	// Per-boot 128-bit lowercase hex epoch_id (32 hex chars).
	epoch := h.EpochID()
	if len(epoch) != 32 || epoch != strings.ToLower(epoch) {
		t.Fatalf("invalid epoch_id format: %q", epoch)
	}
	if _, err := hex.DecodeString(epoch); err != nil {
		t.Fatalf("epoch_id not valid hex: %v", err)
	}
	// Two hubs get distinct random epochs.
	h2, _ := newTestHub(t, hub.Config{})
	if h2.EpochID() == epoch {
		t.Fatalf("two hubs generated identical epoch_id %q", epoch)
	}

	// Config hard-cap enforcement.
	if _, err := hub.New(hub.Config{MaxMsgBytes: hub.HardMaxMsgBytes + 1}); !errors.Is(err, hub.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for MaxMsgBytes > hard cap, got %v", err)
	}
	if _, err := hub.New(hub.Config{WorkingLease: hub.HardMaxWorkingLease + time.Second}); !errors.Is(err, hub.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for WorkingLease > hard cap, got %v", err)
	}

	// Known-bad room slugs (Gate 4b).
	badRooms := []string{
		"",
		"../escape",
		"a..b",
		"..",
		".leading-dot",
		"-leading-dash",
		"_leading-under",
		"a/b",
		"UPPER",
		"has space",
		"tab\there",
		strings.Repeat("a", 65),
	}
	for _, r := range badRooms {
		_, err := h.Post(hub.PostRequest{
			Room:   r,
			From:   "agent-a",
			Text:   "hello",
			Origin: localOrigin(1000, 1, "codex"),
		})
		if !errors.Is(err, hub.ErrInvalidArgument) {
			t.Errorf("Post(room=%q): got err=%v, want ErrInvalidArgument", r, err)
		}
	}

	// Valid edge-case room slugs: 1-char and 64-char.
	for _, r := range []string{"a", "0", "proj.v1_alpha-2", strings.Repeat("z", 64)} {
		if err := hub.ValidateRoom(r); err != nil {
			t.Errorf("ValidateRoom(%q) unexpectedly failed: %v", r, err)
		}
	}

	// Known-bad text, kind, handle, op_id, note, origin (Gate 4b).
	badPosts := []struct {
		name    string
		req     hub.PostRequest
		wantErr error
	}{
		{
			name:    "empty text",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "whitespace only text",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "   \n\t  ", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "invalid utf-8 text",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: string([]byte{0xff, 0xfe, 'a'}), Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "oversized text (> max_msg_bytes)",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: strings.Repeat("x", 65), Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrMessageTooLarge,
		},
		{
			name:    "invalid kind",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "hi", Kind: "bogus", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "invalid from handle",
			req:     hub.PostRequest{Room: "alpha", From: "bad handle", Text: "hi", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "invalid to handle",
			req:     hub.PostRequest{Room: "alpha", From: "a", To: "bad/to", Text: "hi", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "invalid op_id",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "hi", OpID: "bad space", Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "oversized note (> 120 bytes)",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "hi", Note: strings.Repeat("n", 121), Origin: localOrigin(1000, 1, "k")},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "missing origin type",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "hi"},
			wantErr: hub.ErrInvalidArgument,
		},
		{
			name:    "ndx_ip without device_id",
			req:     hub.PostRequest{Room: "alpha", From: "a", Text: "hi", Origin: hub.Origin{Type: hub.OriginNdxIP}},
			wantErr: hub.ErrInvalidArgument,
		},
	}
	for _, tc := range badPosts {
		if _, err := h.Post(tc.req); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// Verify none of the rejected posts mutated Hub state.
	if snap := h.Health(); snap.ActiveRooms != 0 || snap.BufferedMessages != 0 || snap.BufferedBytes != 0 {
		t.Fatalf("invalid posts mutated hub state: %+v", snap)
	}
}

func TestPerRoomSeqEvictionResetAndReadVsTail(t *testing.T) {
	h, fc := newTestHub(t, hub.Config{
		MaxMsgsPerRoom: 3,
	})
	origin := localOrigin(1000, 123, "codex")

	// Independent per-room monotonic seq starting at 1.
	for i := 1; i <= 5; i++ {
		resp, err := h.Post(hub.PostRequest{
			Room:   "alpha",
			From:   "alice",
			Text:   fmt.Sprintf("alpha-%d", i),
			Origin: origin,
		})
		if err != nil {
			t.Fatalf("Post alpha-%d: %v", i, err)
		}
		if resp.Message.Seq != uint64(i) {
			t.Fatalf("alpha seq = %d, want %d", resp.Message.Seq, i)
		}
		if resp.Message.Kind != hub.KindChat {
			t.Fatalf("default kind = %q, want chat", resp.Message.Kind)
		}
		if len(resp.Message.TS) != len(hub.TimestampFormat) || !strings.HasSuffix(resp.Message.TS, "Z") {
			t.Fatalf("unexpected ts format: %q", resp.Message.TS)
		}
		fc.Advance(10 * time.Millisecond)
	}
	bResp, err := h.Post(hub.PostRequest{
		Room:   "beta",
		From:   "bob",
		Text:   "beta-1",
		Kind:   hub.KindDecision,
		Origin: origin,
	})
	if err != nil {
		t.Fatalf("Post beta-1: %v", err)
	}
	if bResp.Message.Seq != 1 {
		t.Fatalf("beta seq = %d, want 1 (independent of alpha)", bResp.Message.Seq)
	}

	// Ring for alpha holds [3, 4, 5], oldest=3, latest=5.
	// Read(since=0, limit=2) MUST return [3, 4] (oldest-to-newest, NOT tail [4, 5]!).
	r0, err := h.Read(hub.ReadRequest{Room: "alpha", Since: 0, Limit: 2})
	if err != nil {
		t.Fatalf("Read(since=0): %v", err)
	}
	if r0.Status != hub.StatusOK || r0.Evicted || r0.CursorReset || !r0.HasMore {
		t.Fatalf("unexpected Read(since=0) metadata: %+v", r0)
	}
	if r0.OldestSeq != 3 || r0.LatestSeq != 5 || r0.NextSeq != 4 {
		t.Fatalf("unexpected seqs: oldest=%d latest=%d next=%d", r0.OldestSeq, r0.LatestSeq, r0.NextSeq)
	}
	if len(r0.Messages) != 2 || r0.Messages[0].Seq != 3 || r0.Messages[1].Seq != 4 {
		t.Fatalf("Read(since=0, limit=2) returned %+v, want seqs [3, 4]", r0.Messages)
	}

	// Tail(limit=2) MUST return [4, 5] (most recent 2, oldest-to-newest).
	tl, err := h.Tail(hub.TailRequest{Room: "alpha", Limit: 2})
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(tl.Messages) != 2 || tl.Messages[0].Seq != 4 || tl.Messages[1].Seq != 5 || tl.NextSeq != 5 {
		t.Fatalf("Tail(limit=2) returned %+v, want seqs [4, 5]", tl.Messages)
	}

	// Eviction boundary: since=1 (< oldest-1 = 2) -> evicted=true; since=2 -> evicted=false.
	rEv, err := h.Read(hub.ReadRequest{Room: "alpha", Since: 1})
	if err != nil {
		t.Fatalf("Read(since=1): %v", err)
	}
	if !rEv.Evicted || rEv.CursorReset || len(rEv.Messages) != 3 {
		t.Fatalf("Read(since=1) want evicted=true len=3, got %+v", rEv)
	}
	rNoEv, err := h.Read(hub.ReadRequest{Room: "alpha", Since: 2})
	if err != nil {
		t.Fatalf("Read(since=2): %v", err)
	}
	if rNoEv.Evicted || len(rNoEv.Messages) != 3 {
		t.Fatalf("Read(since=2) want evicted=false len=3, got %+v", rNoEv)
	}

	// Immediate 0ms cursor_reset when since > latest_seq (FR-05).
	start := time.Now()
	wReset, err := h.Wait(context.Background(), hub.WaitRequest{
		Rooms:   []hub.RoomCursor{{Room: "alpha", Since: 99}},
		From:    "alice",
		Timeout: 30 * time.Second,
		Origin:  origin,
	})
	if err != nil {
		t.Fatalf("Wait(since>latest): %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("Wait(since>latest) blocked instead of immediate 0ms return")
	}
	if wReset.Status != hub.StatusReset || !wReset.CursorReset || wReset.NextSeq != 5 {
		t.Fatalf("Wait(since>latest) got %+v, want status=reset cursor_reset=true next_seq=5", wReset)
	}

	// Immediate 0ms reset on expected_epoch mismatch (FR-05).
	wEpoch, err := h.Wait(context.Background(), hub.WaitRequest{
		Rooms:         []hub.RoomCursor{{Room: "alpha", Since: 5}},
		From:          "alice",
		ExpectedEpoch: "00000000000000000000000000000000",
		Timeout:       30 * time.Second,
		Origin:        origin,
	})
	if err != nil {
		t.Fatalf("Wait(expected_epoch mismatch): %v", err)
	}
	if wEpoch.Status != hub.StatusReset || !wEpoch.CursorReset {
		t.Fatalf("Wait(epoch mismatch) got %+v, want status=reset cursor_reset=true", wEpoch)
	}
}

func TestMultiRoomWaitFilteringAndByteBudget(t *testing.T) {
	// Small response_max_bytes (450 B): fits 2 short messages (~175 B each) for
	// include_broadcast check, while 150-byte payload messages (~310 B each) in
	// the budget room force multi-page has_more=true pagination.
	h, fc := newTestHub(t, hub.Config{
		ResponseMaxBytes: 450,
	})
	originA := localOrigin(1000, 1, "agent-a")
	originB := localOrigin(1000, 2, "agent-b")

	// Start multi-room Wait on room-a and room-b with exclude_from=agent-b, only_to=agent-b.
	waitDone := make(chan hub.WaitResponse, 1)
	waitErr := make(chan error, 1)
	go func() {
		resp, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:       []hub.RoomCursor{{Room: "room-a", Since: 0}, {Room: "room-b", Since: 0}},
			From:        "agent-b",
			Timeout:     30 * time.Second,
			ExcludeFrom: "agent-b",
			OnlyTo:      "agent-b",
			Origin:      originB,
		})
		if err != nil {
			waitErr <- err
			return
		}
		waitDone <- resp
	}()

	// Wait until waiter is registered.
	deadline := time.Now().Add(2 * time.Second)
	for h.Health().ActiveWaiters == 0 {
		if time.Now().After(deadline) {
			t.Fatal("waiter never registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 1. Self-post from agent-b targeting agent-b -> must be excluded (not wake waiter).
	if _, err := h.Post(hub.PostRequest{Room: "room-a", From: "agent-b", To: "agent-b", Text: "self echo", Origin: originB}); err != nil {
		t.Fatal(err)
	}
	// 2. Post to someone else (agent-c) -> must be excluded by only_to.
	if _, err := h.Post(hub.PostRequest{Room: "room-a", From: "agent-a", To: "agent-c", Text: "for c", Origin: originA}); err != nil {
		t.Fatal(err)
	}
	// 3. Untargeted broadcast (include_broadcast=false) -> must be excluded by only_to.
	if _, err := h.Post(hub.PostRequest{Room: "room-b", From: "agent-a", Text: "broadcast", Origin: originA}); err != nil {
		t.Fatal(err)
	}

	select {
	case r := <-waitDone:
		t.Fatalf("waiter woke unexpectedly on filtered messages: %+v", r)
	case err := <-waitErr:
		t.Fatalf("waiter errored: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	// 4. Targeted message on room-b -> MUST wake waiter and advance room-a's next_seq past skipped msgs!
	pResp, err := h.Post(hub.PostRequest{Room: "room-b", From: "agent-a", To: "agent-b", Text: "ping b", Origin: originA})
	if err != nil {
		t.Fatal(err)
	}
	if pResp.DeliveredTo != 1 {
		t.Fatalf("delivered_to = %d, want 1", pResp.DeliveredTo)
	}

	select {
	case err := <-waitErr:
		t.Fatalf("waiter errored: %v", err)
	case r := <-waitDone:
		if r.Status != hub.StatusOK || len(r.Messages) != 1 || r.Messages[0].Text != "ping b" {
			t.Fatalf("unexpected wait response: %+v", r)
		}
		if r.Cursors["room-a"].NextSeq != 2 {
			t.Fatalf("room-a next_seq = %d, want 2 (must advance past skipped msgs)", r.Cursors["room-a"].NextSeq)
		}
		if r.Cursors["room-b"].NextSeq != 2 {
			t.Fatalf("room-b next_seq = %d, want 2", r.Cursors["room-b"].NextSeq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not wake on matching targeted message")
	}

	// Verify include_broadcast=true includes untargeted messages alongside only_to.
	wBroadcast, err := h.Wait(context.Background(), hub.WaitRequest{
		Rooms:            []hub.RoomCursor{{Room: "room-b", Since: 0}},
		From:             "agent-b",
		Timeout:          0,
		OnlyTo:           "agent-b",
		IncludeBroadcast: true,
		Origin:           originB,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(wBroadcast.Messages) != 2 {
		t.Fatalf("include_broadcast=true returned %d msgs, want 2 (broadcast + targeted)", len(wBroadcast.Messages))
	}

	// Verify response_max_bytes caps batch size and sets has_more=true with exact pagination.
	for i := 1; i <= 5; i++ {
		if _, err := h.Post(hub.PostRequest{
			Room:   "budget",
			From:   "agent-a",
			Text:   strings.Repeat(fmt.Sprintf("%d", i), 160),
			Origin: originA,
		}); err != nil {
			t.Fatal(err)
		}
		fc.Advance(time.Millisecond)
	}
	var collected []uint64
	var since uint64
	for step := 0; step < 10; step++ {
		resp, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "budget", Since: since}},
			From:    "agent-b",
			Timeout: 0,
			Origin:  originB,
		})
		if err != nil {
			t.Fatal(err)
		}
		if step == 0 && !resp.HasMore {
			t.Fatalf("expected has_more=true on byte-budgeted batch, got %+v", resp)
		}
		for _, m := range resp.Messages {
			collected = append(collected, m.Seq)
		}
		since = resp.NextSeq
		if !resp.HasMore {
			break
		}
	}
	if len(collected) != 5 || collected[0] != 1 || collected[4] != 5 {
		t.Fatalf("paginated collection = %v, want [1 2 3 4 5]", collected)
	}
}

func TestIdempotencyLRUAuthAndUnauthLoopback(t *testing.T) {
	h, fc := newTestHub(t, hub.Config{OpIDLRUPerRoom: 3})
	localA := localOrigin(1000, 10, "codex")
	ndxPeer := hub.Origin{Type: hub.OriginNdxIP, DeviceID: "ndi:1111111111111111111111111111111111111111111111111111111111111111"}
	loopAuth := hub.Origin{Type: hub.OriginLoopback, KeyID: "claude-code"}
	loopUnauth := hub.Origin{Type: hub.OriginLoopback}

	// 1. Authenticated local origin deduplicates on (origin_principal, op_id) even if `from` changes.
	p1, err := h.Post(hub.PostRequest{Room: "dedup", From: "alice", Text: "first", OpID: "op-1", Origin: localA})
	if err != nil {
		t.Fatal(err)
	}
	fc.Advance(5 * time.Second)

	// Start a waiter to prove idempotent replay fires ZERO extra wakeups.
	woke := make(chan hub.WaitResponse, 1)
	waitErr := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		r, err := h.Wait(ctx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "dedup", Since: p1.Message.Seq}},
			From:    "watcher",
			Timeout: 30 * time.Second,
			Origin:  localOrigin(1000, 99, "pi"),
		})
		if err != nil {
			waitErr <- err
			return
		}
		woke <- r
	}()
	waitUntil(t, 2*time.Second, "dedup waiter active", func() bool { return h.Health().ActiveWaiters > 0 })

	p1Dup, err := h.Post(hub.PostRequest{Room: "dedup", From: "alice-renamed", Text: "modified", OpID: "op-1", Origin: localA})
	if err != nil {
		t.Fatal(err)
	}
	if !p1Dup.Deduplicated || p1Dup.DeliveredTo != 0 {
		t.Fatalf("expected deduplicated=true delivered_to=0, got %+v", p1Dup)
	}
	if p1Dup.Message.Seq != p1.Message.Seq || p1Dup.Message.TS != p1.Message.TS || p1Dup.Message.Text != "first" {
		t.Fatalf("replay returned altered message: got %+v, want %+v", p1Dup.Message, p1.Message)
	}
	select {
	case r := <-woke:
		t.Fatalf("idempotent replay fired duplicate wakeup: %+v", r)
	case <-time.After(40 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-waitErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dedup waiter after cancel: got %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dedup waiter did not exit after cancel")
	}

	// 2. Authenticated ndx_ip and loopback origins deduplicate on (origin_principal, op_id) regardless of `from`.
	pn1, err := h.Post(hub.PostRequest{Room: "dedup", From: "r1", Text: "remote", OpID: "op-r", Origin: ndxPeer})
	if err != nil {
		t.Fatal(err)
	}
	pn2, err := h.Post(hub.PostRequest{Room: "dedup", From: "r2", Text: "remote-2", OpID: "op-r", Origin: ndxPeer})
	if err != nil {
		t.Fatal(err)
	}
	if !pn2.Deduplicated || pn2.Message.Seq != pn1.Message.Seq {
		t.Fatalf("ndx_ip replay failed to deduplicate across different from handles")
	}

	pl1, err := h.Post(hub.PostRequest{Room: "dedup", From: "l1", Text: "loop-auth", OpID: "op-la", Origin: loopAuth})
	if err != nil {
		t.Fatal(err)
	}
	pl2, err := h.Post(hub.PostRequest{Room: "dedup", From: "l2", Text: "loop-auth-2", OpID: "op-la", Origin: loopAuth})
	if err != nil {
		t.Fatal(err)
	}
	if !pl2.Deduplicated || pl2.Message.Seq != pl1.Message.Seq {
		t.Fatalf("authenticated loopback replay failed to deduplicate across different from handles")
	}

	// 3. Unauthenticated loopback deduplicates on (origin, from, op_id): distinct `from` do NOT collide.
	u1, err := h.Post(hub.PostRequest{Room: "loop-room", From: "client-a", Text: "from a", OpID: "shared-op", Origin: loopUnauth})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := h.Post(hub.PostRequest{Room: "loop-room", From: "client-b", Text: "from b", OpID: "shared-op", Origin: loopUnauth})
	if err != nil {
		t.Fatal(err)
	}
	if u2.Deduplicated || u2.Message.Seq == u1.Message.Seq {
		t.Fatalf("unauthenticated loopback collided across distinct from handles: u1=%+v u2=%+v", u1, u2)
	}
	u1Dup, err := h.Post(hub.PostRequest{Room: "loop-room", From: "client-a", Text: "retry a", OpID: "shared-op", Origin: loopUnauth})
	if err != nil {
		t.Fatal(err)
	}
	if !u1Dup.Deduplicated || u1Dup.Message.Seq != u1.Message.Seq {
		t.Fatalf("unauthenticated loopback failed to deduplicate same (origin, from, op_id)")
	}

	// 4. LRU eviction past op_id_lru_per_room=3.
	for i := 1; i <= 4; i++ {
		if _, err := h.Post(hub.PostRequest{
			Room:   "lru",
			From:   "alice",
			Text:   fmt.Sprintf("m-%d", i),
			OpID:   fmt.Sprintf("k-%d", i),
			Origin: localA,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// k-1 was evicted when k-4 was added (cap=3 -> retains k-2, k-3, k-4).
	evictedReplay, err := h.Post(hub.PostRequest{Room: "lru", From: "alice", Text: "m-1-again", OpID: "k-1", Origin: localA})
	if err != nil {
		t.Fatal(err)
	}
	if evictedReplay.Deduplicated || evictedReplay.Message.Seq != 5 {
		t.Fatalf("expected evicted op_id k-1 to create new seq 5, got %+v", evictedReplay)
	}
	// k-4 should still be in LRU.
	keptReplay, err := h.Post(hub.PostRequest{Room: "lru", From: "alice", Text: "m-4-dup", OpID: "k-4", Origin: localA})
	if err != nil {
		t.Fatal(err)
	}
	if !keptReplay.Deduplicated || keptReplay.Message.Seq != 4 {
		t.Fatalf("expected k-4 to deduplicate to seq 4, got %+v", keptReplay)
	}
}

func TestTwoPhasePresenceStateMachineAndRemoteFR14(t *testing.T) {
	h, fc := newTestHub(t, hub.Config{
		WorkingLease:    60 * time.Second,
		TimeoutGrace:    10 * time.Second,
		MaxPeersPerRoom: 2,
	})
	originA := localOrigin(1000, 1, "codex")
	originB := localOrigin(1000, 2, "claude-code")
	originC := localOrigin(1000, 3, "pi")

	// 1. Active Wait -> listening (with note).
	waitDone := make(chan hub.WaitResponse, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "pres", Since: 0}},
			From:    "alice",
			Note:    "reviewing PR",
			Timeout: 30 * time.Second,
			Origin:  originA,
		})
		if err == nil {
			waitDone <- r
		}
	}()
	waitUntil(t, 2*time.Second, "alice listening waiter active", func() bool { return h.Health().ActiveWaiters > 0 })

	who1, err := h.Who("pres")
	if err != nil {
		t.Fatal(err)
	}
	if len(who1.Peers) != 1 || who1.Peers[0].State != hub.PresenceListening || who1.Peers[0].Note != "reviewing PR" {
		t.Fatalf("expected alice listening with note, got %+v", who1.Peers)
	}

	// 2. Clean Wait delivery -> transitions alice to working (60s soft TTL lease).
	// Post by bob puts bob into working too and reports delivered_to=1.
	pResp, err := h.Post(hub.PostRequest{Room: "pres", From: "bob", Text: "update", Note: "pushing", Origin: originB})
	if err != nil {
		t.Fatal(err)
	}
	if pResp.DeliveredTo != 1 {
		t.Fatalf("delivered_to = %d, want 1", pResp.DeliveredTo)
	}
	wResp := <-waitDone
	if wResp.Status != hub.StatusOK {
		t.Fatalf("wait status = %q, want ok", wResp.Status)
	}

	who2, err := h.Who("pres")
	if err != nil {
		t.Fatal(err)
	}
	if len(who2.Peers) != 2 || who2.Peers[0].State != hub.PresenceWorking || who2.Peers[1].State != hub.PresenceWorking {
		t.Fatalf("expected alice & bob working, got %+v", who2.Peers)
	}

	// Verify max_peers_per_room=2 rejects 3rd peer on Wait.
	if _, err := h.Wait(context.Background(), hub.WaitRequest{
		Rooms:   []hub.RoomCursor{{Room: "pres", Since: 1}},
		From:    "charlie",
		Timeout: 5 * time.Second,
		Origin:  originC,
	}); !errors.Is(err, hub.ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted for 3rd peer, got %v", err)
	}

	// Refresh bob's working lease at t=40s via Post; alice expires at t=60s while bob lives until t=100s.
	fc.Advance(40 * time.Second)
	if _, err := h.Post(hub.PostRequest{Room: "pres", From: "bob", Text: "still working", Origin: originB}); err != nil {
		t.Fatal(err)
	}
	fc.Advance(25 * time.Second) // t=65s: alice expired, bob alive
	who3, err := h.Who("pres")
	if err != nil {
		t.Fatal(err)
	}
	if len(who3.Peers) != 1 || who3.Peers[0].From != "bob" {
		t.Fatalf("expected only bob alive at t=65s, got %+v", who3.Peers)
	}

	// 3. Explicit Leave removes bob immediately.
	lv, err := h.Leave(hub.LeaveRequest{Room: "pres", From: "bob", Origin: originB})
	if err != nil || !lv.Removed {
		t.Fatalf("Leave failed: resp=%+v err=%v", lv, err)
	}
	who4, _ := h.Who("pres")
	if len(who4.Peers) != 0 {
		t.Fatalf("expected 0 peers after Leave, got %+v", who4.Peers)
	}

	// 4. Clean 0-msg Wait timeout -> reconnecting grace (10s) -> expires at +10s.
	waitTO := make(chan hub.WaitResponse, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "pres", Since: 2}},
			From:    "alice",
			Timeout: 5 * time.Second,
			Origin:  originA,
		})
		if err == nil {
			waitTO <- r
		}
	}()
	waitUntil(t, 2*time.Second, "timeout wait timer pending", func() bool { return fc.PendingTimers() > 0 })
	fc.Advance(5 * time.Second)
	toResp := <-waitTO
	if toResp.Status != hub.StatusTimeout {
		t.Fatalf("expected timeout status, got %+v", toResp)
	}
	who5, _ := h.Who("pres")
	if len(who5.Peers) != 1 || who5.Peers[0].State != hub.PresenceReconnecting {
		t.Fatalf("expected alice reconnecting after clean timeout, got %+v", who5.Peers)
	}
	fc.Advance(10 * time.Second)
	who6, _ := h.Who("pres")
	if len(who6.Peers) != 0 {
		t.Fatalf("expected alice expired after 10s reconnecting grace, got %+v", who6.Peers)
	}

	// 5. Abrupt context cancel mid-wait -> immediate removal (NO working lease, NO grace).
	abruptCtx, abort := context.WithCancel(context.Background())
	abruptErr := make(chan error, 1)
	go func() {
		_, err := h.Wait(abruptCtx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "pres", Since: 2}},
			From:    "alice",
			Timeout: 30 * time.Second,
			Origin:  originA,
		})
		abruptErr <- err
	}()
	waitUntil(t, 2*time.Second, "abrupt cancel waiter active", func() bool { return h.Health().ActiveWaiters > 0 })
	abort()
	if err := <-abruptErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	who7, _ := h.Who("pres")
	if len(who7.Peers) != 0 {
		t.Fatalf("abrupt cancel must immediately remove presence, got %+v", who7.Peers)
	}

	// 6. Post with kind=handoff or Leave=true removes presence immediately.
	if _, err := h.Post(hub.PostRequest{Room: "pres", From: "alice", Text: "working now", Origin: originA}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Post(hub.PostRequest{Room: "pres", From: "alice", Text: "done", Kind: hub.KindHandoff, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	if whoH, _ := h.Who("pres"); len(whoH.Peers) != 0 {
		t.Fatalf("kind=handoff must immediately remove presence, got %+v", whoH.Peers)
	}

	if _, err := h.Post(hub.PostRequest{Room: "pres", From: "bob", Text: "working", Origin: originB}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Post(hub.PostRequest{Room: "pres", From: "bob", Text: "bye", Leave: true, Origin: originB}); err != nil {
		t.Fatal(err)
	}
	if whoL, _ := h.Who("pres"); len(whoL.Peers) != 0 {
		t.Fatalf("Leave=true must immediately remove presence, got %+v", whoL.Peers)
	}

	// 7. FR-14: remote ndx_ip Wait without `from` uses device_id + most recent posted `from` in that room.
	remoteOrigin := hub.Origin{Type: hub.OriginNdxIP, DeviceID: "ndi:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if _, err := h.Post(hub.PostRequest{Room: "remote-room", From: "remote-liaison", Text: "hello", Leave: true, Origin: remoteOrigin}); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel := context.WithCancel(context.Background())
	defer rCancel()
	rDone := make(chan error, 1)
	go func() {
		_, err := h.Wait(rCtx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "remote-room", Since: 1}},
			From:    "", // omitted in PNX1 GET /wait path
			Timeout: 30 * time.Second,
			Origin:  remoteOrigin,
		})
		rDone <- err
	}()
	waitUntil(t, 2*time.Second, "remote ndx_ip waiter active", func() bool { return h.Health().ActiveWaiters > 0 })
	whoR, err := h.Who("remote-room")
	if err != nil {
		t.Fatal(err)
	}
	if len(whoR.Peers) != 1 || whoR.Peers[0].From != "remote-liaison" || whoR.Peers[0].Origin.DeviceID != remoteOrigin.DeviceID {
		t.Fatalf("FR-14 remote attribution mismatch: %+v", whoR.Peers)
	}
	rCancel()
	select {
	case err := <-rDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("remote waiter after cancel: got %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("remote waiter did not exit after cancel")
	}
}

func TestKnownBadControlsBoundsReapThenFailClosed(t *testing.T) {
	// Gate 4a (1): max_rooms exhaustion fails closed after idle reap without evicting active neighbors.
	t.Run("max_rooms_reap_then_fail_closed", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{
			MaxRooms:     2,
			RoomIdleTTL:  1 * time.Hour,
			WorkingLease: 1 * time.Minute,
		})
		origin := localOrigin(1000, 1, "codex")

		if _, err := h.Post(hub.PostRequest{Room: "room-1", From: "a", Text: "keep-1", Leave: true, Origin: origin}); err != nil {
			t.Fatal(err)
		}
		fc.Advance(30 * time.Minute)
		if _, err := h.Post(hub.PostRequest{Room: "room-2", From: "b", Text: "keep-2", Leave: true, Origin: origin}); err != nil {
			t.Fatal(err)
		}

		// Both rooms are active (within 1h idle TTL) -> 3rd room MUST fail closed.
		if _, err := h.Post(hub.PostRequest{Room: "room-3", From: "c", Text: "blocked", Origin: origin}); !errors.Is(err, hub.ErrResourceExhausted) {
			t.Fatalf("expected ErrResourceExhausted when max_rooms active, got %v", err)
		}
		// Confirm neighbor rooms 1 and 2 are completely untouched.
		r1, _ := h.Read(hub.ReadRequest{Room: "room-1"})
		r2, _ := h.Read(hub.ReadRequest{Room: "room-2"})
		if len(r1.Messages) != 1 || r1.Messages[0].Text != "keep-1" || len(r2.Messages) != 1 || r2.Messages[0].Text != "keep-2" {
			t.Fatalf("neighbor rooms were mutated on max_rooms failure: r1=%+v r2=%+v", r1.Messages, r2.Messages)
		}

		// Advance clock 31m -> room-1 is idle 61m (>= 1h TTL) while room-2 is idle 31m (< 1h).
		// Lazy reap must reclaim room-1 and permit room-3 while keeping room-2 intact!
		fc.Advance(31 * time.Minute)
		if _, err := h.Post(hub.PostRequest{Room: "room-3", From: "c", Text: "allowed-after-reap", Origin: origin}); err != nil {
			t.Fatalf("expected room-3 to succeed after idle reap of room-1, got %v", err)
		}
		rooms := h.ListRooms()
		if len(rooms.Rooms) != 2 || rooms.Rooms[0].Room != "room-2" || rooms.Rooms[1].Room != "room-3" {
			t.Fatalf("unexpected rooms after lazy reap: %+v", rooms.Rooms)
		}
	})

	// Gate 4a (2): max_total_bytes exhaustion fails closed after idle reap without evicting active neighbors.
	t.Run("max_total_bytes_reap_then_fail_closed", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{
			MaxRooms:      10,
			MaxTotalBytes: 600,
			RoomIdleTTL:   1 * time.Hour,
			WorkingLease:  1 * time.Minute,
		})
		origin := localOrigin(1000, 1, "codex")

		// Each ~180-byte text message accounts to ~350 bytes (fits 1, second exceeds 600).
		if _, err := h.Post(hub.PostRequest{Room: "active-a", From: "a", Text: strings.Repeat("A", 200), Leave: true, Origin: origin}); err != nil {
			t.Fatal(err)
		}
		// Posting to active-b would push total > 600 while active-a is NOT idle -> MUST fail closed.
		if _, err := h.Post(hub.PostRequest{Room: "active-b", From: "b", Text: strings.Repeat("B", 200), Leave: true, Origin: origin}); !errors.Is(err, hub.ErrResourceExhausted) {
			t.Fatalf("expected ErrResourceExhausted on max_total_bytes breach, got %v", err)
		}
		// Verify active-a was NOT evicted.
		ra, _ := h.Read(hub.ReadRequest{Room: "active-a"})
		if len(ra.Messages) != 1 || ra.Messages[0].Text != strings.Repeat("A", 200) {
			t.Fatalf("active neighbor room evicted on max_total_bytes failure: %+v", ra.Messages)
		}

		// Advance past RoomIdleTTL -> lazy reap reclaims active-a, allowing active-b to succeed.
		fc.Advance(61 * time.Minute)
		if _, err := h.Post(hub.PostRequest{Room: "active-b", From: "b", Text: strings.Repeat("B", 200), Leave: true, Origin: origin}); err != nil {
			t.Fatalf("expected active-b to succeed after idle reap freed bytes, got %v", err)
		}
		if h.Health().ActiveRooms != 1 {
			t.Fatalf("expected 1 active room after reap, got %d", h.Health().ActiveRooms)
		}
	})
}

func TestClearWatchAndShutdownDrain(t *testing.T) {
	h, _ := newTestHub(t, hub.Config{})
	origin := localOrigin(1000, 1, "codex")

	// Clear validation: requires either room or all=true, not both and not neither.
	if _, err := h.Clear(hub.ClearRequest{}); !errors.Is(err, hub.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty Clear, got %v", err)
	}
	if _, err := h.Clear(hub.ClearRequest{Room: "a", All: true}); !errors.Is(err, hub.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for room+all Clear, got %v", err)
	}

	if _, err := h.Post(hub.PostRequest{Room: "r1", From: "a", Text: "m1", Origin: origin}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Post(hub.PostRequest{Room: "r2", From: "a", Text: "m2", Origin: origin}); err != nil {
		t.Fatal(err)
	}

	// Watch receives initial message, live message, and cursor_reset when room is cleared.
	events := make(chan hub.WatchEvent, 8)
	watchErr := make(chan error, 1)
	go func() {
		watchErr <- h.Watch(context.Background(), hub.WatchRequest{
			Rooms:  []hub.RoomCursor{{Room: "r1", Since: 0}},
			From:   "watcher",
			Origin: localOrigin(1000, 2, "claude-code"),
		}, func(ev hub.WatchEvent) error {
			events <- ev
			return nil
		})
	}()

	ev1 := <-events
	if ev1.Status != hub.StatusOK || ev1.Message == nil || ev1.Message.Text != "m1" {
		t.Fatalf("unexpected first watch event: %+v", ev1)
	}
	if _, err := h.Post(hub.PostRequest{Room: "r1", From: "a", Text: "m1-live", Origin: origin}); err != nil {
		t.Fatal(err)
	}
	ev2 := <-events
	if ev2.Status != hub.StatusOK || ev2.Message == nil || ev2.Message.Text != "m1-live" {
		t.Fatalf("unexpected second watch event: %+v", ev2)
	}

	// Clear r1 -> watcher receives reset and exits cleanly.
	clr, err := h.Clear(hub.ClearRequest{Room: "r1"})
	if err != nil || clr.ClearedRooms != 1 || clr.ClearedMessages != 2 {
		t.Fatalf("unexpected Clear result: resp=%+v err=%v", clr, err)
	}
	ev3 := <-events
	if ev3.Status != hub.StatusReset || !ev3.CursorReset {
		t.Fatalf("expected reset watch event on Clear, got %+v", ev3)
	}
	if err := <-watchErr; err != nil {
		t.Fatalf("watch exited with error: %v", err)
	}

	// Shutdown wakes blocked Wait and Watch callers immediately with status=shutting_down.
	waitDone := make(chan hub.WaitResponse, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "r2", Since: 1}},
			From:    "waiter",
			Timeout: 60 * time.Second,
			Origin:  origin,
		})
		if err == nil {
			waitDone <- r
		}
	}()
	watchShutdown := make(chan hub.WatchEvent, 2)
	watchSDDone := make(chan error, 1)
	go func() {
		watchSDDone <- h.Watch(context.Background(), hub.WatchRequest{
			Rooms:  []hub.RoomCursor{{Room: "r2", Since: 1}},
			From:   "watcher2",
			Origin: localOrigin(1000, 3, "pi"),
		}, func(ev hub.WatchEvent) error {
			watchShutdown <- ev
			return nil
		})
	}()

	waitUntil(t, 2*time.Second, "2 shutdown waiters active", func() bool { return h.Health().ActiveWaiters >= 2 })
	h.Shutdown()

	select {
	case wr := <-waitDone:
		if wr.Status != hub.StatusShuttingDown {
			t.Fatalf("Wait on Shutdown got status=%q, want shutting_down", wr.Status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not wake on Shutdown")
	}

	select {
	case we := <-watchShutdown:
		if we.Status != hub.StatusShuttingDown {
			t.Fatalf("Watch on Shutdown got status=%q, want shutting_down", we.Status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not wake on Shutdown")
	}
	if err := <-watchSDDone; err != nil {
		t.Fatalf("Watch returned err on Shutdown: %v", err)
	}

	// New Post after Shutdown must fail closed with ErrShuttingDown.
	if _, err := h.Post(hub.PostRequest{Room: "r2", From: "a", Text: "after", Origin: origin}); !errors.Is(err, hub.ErrShuttingDown) {
		t.Fatalf("Post after Shutdown got %v, want ErrShuttingDown", err)
	}
}

func TestMixedSizeByteBudgetPreservesOrderWaitAndWatch(t *testing.T) {
	originA := localOrigin(1000, 1, "agent-a")
	originB := localOrigin(1000, 2, "agent-b")

	// Regression test for F01 (exact pass-1 repro: 150B, 150B, tiny under ResponseMaxBytes=550).
	t.Run("single_room_large_large_tiny_550", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{ResponseMaxBytes: 550})
		posts := []string{
			strings.Repeat("a", 150),
			strings.Repeat("b", 150),
			"tiny-msg-3",
		}
		for _, text := range posts {
			if _, err := h.Post(hub.PostRequest{Room: "mixed", From: "agent-a", Text: text, Origin: originA}); err != nil {
				t.Fatal(err)
			}
			fc.Advance(time.Millisecond)
		}

		var gotWait []uint64
		var since uint64
		for step := 0; step < 10; step++ {
			resp, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "mixed", Since: since}},
				From:    "agent-b",
				Timeout: 0,
				Origin:  originB,
			})
			if err != nil {
				t.Fatalf("Wait step %d: %v", step, err)
			}
			if step == 0 {
				if len(resp.Messages) != 1 || resp.Messages[0].Seq != 1 || resp.NextSeq != 1 || !resp.HasMore {
					t.Fatalf("Wait step 0 got msgs=%v next_seq=%d has_more=%v, want seqs=[1] next_seq=1 has_more=true",
						resp.Messages, resp.NextSeq, resp.HasMore)
				}
			}
			for _, m := range resp.Messages {
				gotWait = append(gotWait, m.Seq)
			}
			since = resp.NextSeq
			if !resp.HasMore {
				break
			}
		}
		if fmt.Sprint(gotWait) != "[1 2 3]" {
			t.Fatalf("Wait collected seqs %v, want [1 2 3]", gotWait)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var gotWatch []uint64
		err := h.Watch(ctx, hub.WatchRequest{
			Rooms:  []hub.RoomCursor{{Room: "mixed", Since: 0}},
			From:   "watcher",
			Origin: originB,
		}, func(ev hub.WatchEvent) error {
			if ev.Status != hub.StatusOK || ev.Message == nil {
				return fmt.Errorf("unexpected watch event: %+v", ev)
			}
			gotWatch = append(gotWatch, ev.Message.Seq)
			if len(gotWatch) == 3 {
				cancel()
			}
			return nil
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Watch error: %v", err)
		}
		if fmt.Sprint(gotWatch) != "[1 2 3]" {
			t.Fatalf("Watch emitted seqs %v, want [1 2 3]", gotWatch)
		}
	})

	// Regression test for F01 ([small, large, small] where small+small fits but small+large exceeds budget).
	t.Run("single_room_small_large_small", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{ResponseMaxBytes: 500})
		posts := []string{
			"small-1",
			strings.Repeat("L", 220),
			"small-3",
		}
		for _, text := range posts {
			if _, err := h.Post(hub.PostRequest{Room: "sls", From: "agent-a", Text: text, Origin: originA}); err != nil {
				t.Fatal(err)
			}
			fc.Advance(time.Millisecond)
		}

		var gotWait []uint64
		var since uint64
		wantSteps := []struct {
			seq     uint64
			hasMore bool
		}{
			{1, true},
			{2, true},
			{3, false},
		}
		for step, want := range wantSteps {
			resp, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "sls", Since: since}},
				From:    "agent-b",
				Timeout: 0,
				Origin:  originB,
			})
			if err != nil {
				t.Fatalf("Wait step %d: %v", step, err)
			}
			if len(resp.Messages) != 1 || resp.Messages[0].Seq != want.seq || resp.NextSeq != want.seq || resp.HasMore != want.hasMore {
				t.Fatalf("Wait step %d got len=%d seqs=%v next=%d has_more=%v, want seq=[%d] next=%d has_more=%v",
					step, len(resp.Messages), resp.Messages, resp.NextSeq, resp.HasMore, want.seq, want.seq, want.hasMore)
			}
			gotWait = append(gotWait, resp.Messages[0].Seq)
			since = resp.NextSeq
		}
		if fmt.Sprint(gotWait) != "[1 2 3]" {
			t.Fatalf("Wait collected %v, want [1 2 3]", gotWait)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var gotWatch []uint64
		err := h.Watch(ctx, hub.WatchRequest{
			Rooms:  []hub.RoomCursor{{Room: "sls", Since: 0}},
			From:   "watcher",
			Origin: originB,
		}, func(ev hub.WatchEvent) error {
			if ev.Status != hub.StatusOK || ev.Message == nil {
				return fmt.Errorf("unexpected watch event: %+v", ev)
			}
			gotWatch = append(gotWatch, ev.Message.Seq)
			if len(gotWatch) == 3 {
				cancel()
			}
			return nil
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Watch error: %v", err)
		}
		if fmt.Sprint(gotWatch) != "[1 2 3]" {
			t.Fatalf("Watch emitted %v, want [1 2 3]", gotWatch)
		}
	})

	// Regression test for F01 multi-room mixed-size pagination & Watch preserving global arrival order.
	t.Run("multi_room_mixed_size_wait_and_watch", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{ResponseMaxBytes: 600})
		type item struct {
			room string
			from string
			text string
		}
		// Arrival order: x:1 (small), y:1 (small), x:2 (filtered), x:3 (large -> overflows), y:2 (small), x:4 (small).
		// With ResponseMaxBytes=600: x:1 (~188B) + y:1 (~188B) = 376B; + y:2 (~188B) = 564B <= 600B,
		// whereas + x:3 (~400B) = 776B > 600B. Batch 0 MUST stop at x:3 and NOT jump ahead to y:2 or x:4!
		items := []item{
			{"room-x", "agent-a", "x1-small"},
			{"room-y", "agent-a", "y1-small"},
			{"room-x", "agent-b", "x2-self-filtered"},
			{"room-x", "agent-a", strings.Repeat("X", 220)},
			{"room-y", "agent-a", "y2-small"},
			{"room-x", "agent-a", "x4-small"},
		}
		for _, it := range items {
			orig := originA
			if it.from == "agent-b" {
				orig = originB
			}
			if _, err := h.Post(hub.PostRequest{Room: it.room, From: it.from, Text: it.text, Origin: orig}); err != nil {
				t.Fatal(err)
			}
			fc.Advance(time.Millisecond)
		}

		wantOrder := []string{"room-x:1", "room-y:1", "room-x:3", "room-y:2", "room-x:4"}
		cursors := []hub.RoomCursor{{Room: "room-x", Since: 0}, {Room: "room-y", Since: 0}}
		var gotWait []string
		for step := 0; step < 10; step++ {
			resp, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:       cursors,
				From:        "agent-b",
				ExcludeFrom: "agent-b",
				Timeout:     0,
				Origin:      originB,
			})
			if err != nil {
				t.Fatalf("multi-room Wait step %d: %v", step, err)
			}
			if step == 0 {
				if !resp.HasMore || !resp.Cursors["room-x"].HasMore || !resp.Cursors["room-y"].HasMore {
					t.Fatalf("step 0 expected has_more=true for both rooms, got %+v", resp.Cursors)
				}
				if resp.Cursors["room-x"].NextSeq != 1 || resp.Cursors["room-y"].NextSeq != 1 {
					t.Fatalf("step 0 unexpected cursors: %+v", resp.Cursors)
				}
			}
			for _, m := range resp.Messages {
				gotWait = append(gotWait, fmt.Sprintf("%s:%d", m.Room, m.Seq))
			}
			cursors[0].Since = resp.Cursors["room-x"].NextSeq
			cursors[1].Since = resp.Cursors["room-y"].NextSeq
			if !resp.HasMore {
				break
			}
		}
		if fmt.Sprint(gotWait) != fmt.Sprint(wantOrder) {
			t.Fatalf("multi-room Wait order = %v, want %v", gotWait, wantOrder)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var gotWatch []string
		err := h.Watch(ctx, hub.WatchRequest{
			Rooms:       []hub.RoomCursor{{Room: "room-x", Since: 0}, {Room: "room-y", Since: 0}},
			From:        "agent-b",
			ExcludeFrom: "agent-b",
			Origin:      originB,
		}, func(ev hub.WatchEvent) error {
			if ev.Status != hub.StatusOK || ev.Message == nil {
				return fmt.Errorf("unexpected watch event: %+v", ev)
			}
			gotWatch = append(gotWatch, fmt.Sprintf("%s:%d", ev.Message.Room, ev.Message.Seq))
			if len(gotWatch) == len(wantOrder) {
				cancel()
			}
			return nil
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("multi-room Watch error: %v", err)
		}
		if fmt.Sprint(gotWatch) != fmt.Sprint(wantOrder) {
			t.Fatalf("multi-room Watch order = %v, want %v", gotWatch, wantOrder)
		}
	})
}

func TestWaitClearConcurrentWithTimerExpiry(t *testing.T) {
	// Black-box regression check for F04: racing Hub.Clear with timer expiry
	// must always return StatusReset (never StatusTimeout with stale NextSeq).
	origin := localOrigin(1000, 1, "codex")
	for iter := 0; iter < 50; iter++ {
		h, fc := newTestHub(t, hub.Config{})
		if _, err := h.Post(hub.PostRequest{Room: "clr", From: "alice", Text: "seed", Origin: origin}); err != nil {
			t.Fatal(err)
		}
		done := make(chan hub.WaitResponse, 1)
		errCh := make(chan error, 1)
		go func() {
			r, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "clr", Since: 1}},
				From:    "bob",
				Timeout: 5 * time.Second,
				Origin:  localOrigin(1000, 2, "claude-code"),
			})
			if err != nil {
				errCh <- err
				return
			}
			done <- r
		}()
		waitUntil(t, 2*time.Second, "clear-vs-timer waiter pending", func() bool { return fc.PendingTimers() > 0 })
		// Advance timer and Clear concurrently so timer.C() and w.notify both race.
		if _, err := h.Clear(hub.ClearRequest{Room: "clr"}); err != nil {
			t.Fatal(err)
		}
		fc.Advance(5 * time.Second)
		select {
		case err := <-errCh:
			t.Fatalf("iter %d: Wait errored: %v", iter, err)
		case resp := <-done:
			if resp.Status != hub.StatusReset || !resp.CursorReset || resp.NextSeq != 0 {
				t.Fatalf("iter %d: expected StatusReset cursor_reset=true next_seq=0, got status=%q cursor_reset=%v next_seq=%d",
					iter, resp.Status, resp.CursorReset, resp.NextSeq)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: Wait timed out", iter)
		}
		h.Shutdown()
	}
}

func TestHighWaterRoomRecreationClearAndIdleReap(t *testing.T) {
	originA := localOrigin(1000, 1, "codex")
	originB := localOrigin(1000, 2, "claude-code")

	t.Run("clear_room_and_clear_all_recreation_continuity_and_eviction", func(t *testing.T) {
		h, _ := newTestHub(t, hub.Config{MaxRooms: 8})
		epoch0 := h.EpochID()

		for i := 1; i <= 42; i++ {
			if _, err := h.Post(hub.PostRequest{Room: "proj", From: "alice", Text: fmt.Sprintf("old-%d", i), Leave: true, Origin: originA}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.Clear(hub.ClearRequest{Room: "proj"}); err != nil {
			t.Fatal(err)
		}
		if h.EpochID() != epoch0 {
			t.Fatalf("single Clear within max_rooms must not rotate epoch")
		}
		// Post 50 messages to recreated room: must receive seq 43..92.
		for i := 1; i <= 50; i++ {
			resp, err := h.Post(hub.PostRequest{Room: "proj", From: "alice", Text: fmt.Sprintf("new-%d", i), Leave: true, Origin: originA})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Message.Seq != uint64(42+i) || resp.EpochID != epoch0 {
				t.Fatalf("recreated msg %d got seq=%d epoch=%q, want seq=%d epoch=%q", i, resp.Message.Seq, resp.EpochID, 42+i, epoch0)
			}
		}
		// Cursor at since=42 (caught up before clear) gets all 50 with evicted=false.
		r42, err := h.Read(hub.ReadRequest{Room: "proj", Since: 42, ExpectedEpoch: epoch0})
		if err != nil || r42.Status != hub.StatusOK || r42.Evicted || r42.CursorReset || len(r42.Messages) != 50 || r42.NextSeq != 92 {
			t.Fatalf("Read(since=42) got err=%v status=%q evicted=%v reset=%v len=%d next=%d", err, r42.Status, r42.Evicted, r42.CursorReset, len(r42.Messages), r42.NextSeq)
		}
		// Cursor at since=10 (missed 11..42 prior to deletion) gets all 50 with evicted=true.
		r10, err := h.Read(hub.ReadRequest{Room: "proj", Since: 10, ExpectedEpoch: epoch0})
		if err != nil || r10.Status != hub.StatusOK || !r10.Evicted || r10.CursorReset || len(r10.Messages) != 50 || r10.NextSeq != 92 {
			t.Fatalf("Read(since=10) expected evicted=true len=50, got err=%v status=%q evicted=%v reset=%v len=%d", err, r10.Status, r10.Evicted, r10.CursorReset, len(r10.Messages))
		}

		// Second room + Clear(All=true) preserves high-water marks for both rooms.
		for i := 1; i <= 15; i++ {
			if _, err := h.Post(hub.PostRequest{Room: "ops", From: "alice", Text: "ops", Leave: true, Origin: originA}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.Clear(hub.ClearRequest{All: true}); err != nil {
			t.Fatal(err)
		}
		pProj, err := h.Post(hub.PostRequest{Room: "proj", From: "alice", Text: "after-all-proj", Leave: true, Origin: originA})
		if err != nil || pProj.Message.Seq != 93 || pProj.EpochID != epoch0 {
			t.Fatalf("proj after Clear(All) got seq=%d epoch=%q err=%v, want seq=93", pProj.Message.Seq, pProj.EpochID, err)
		}
		pOps, err := h.Post(hub.PostRequest{Room: "ops", From: "alice", Text: "after-all-ops", Leave: true, Origin: originA})
		if err != nil || pOps.Message.Seq != 16 || pOps.EpochID != epoch0 {
			t.Fatalf("ops after Clear(All) got seq=%d epoch=%q err=%v, want seq=16", pOps.Message.Seq, pOps.EpochID, err)
		}
	})

	t.Run("explicit_and_lazy_idle_reap_recreation_continuity", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{
			MaxRooms:     2,
			RoomIdleTTL:  1 * time.Hour,
			WorkingLease: 1 * time.Minute,
		})
		epoch0 := h.EpochID()

		// 1. Explicit ReapIdle at seq=42 -> recreate with 50 msgs -> seq 43..92.
		for i := 1; i <= 42; i++ {
			if _, err := h.Post(hub.PostRequest{Room: "idle-a", From: "alice", Text: fmt.Sprintf("m-%d", i), Leave: true, Origin: originA}); err != nil {
				t.Fatal(err)
			}
		}
		fc.Advance(61 * time.Minute)
		if reaped := h.ReapIdle(); reaped != 1 {
			t.Fatalf("ReapIdle = %d, want 1", reaped)
		}
		for i := 1; i <= 50; i++ {
			resp, err := h.Post(hub.PostRequest{Room: "idle-a", From: "alice", Text: fmt.Sprintf("reap-new-%d", i), Leave: true, Origin: originA})
			if err != nil || resp.Message.Seq != uint64(42+i) {
				t.Fatalf("post after ReapIdle %d: resp=%+v err=%v", i, resp, err)
			}
		}
		w, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:         []hub.RoomCursor{{Room: "idle-a", Since: 42}},
			From:          "bob",
			ExpectedEpoch: epoch0,
			Timeout:       0,
			Origin:        originB,
		})
		if err != nil || w.Status != hub.StatusOK || w.Evicted || w.CursorReset || len(w.Messages) != 50 || w.NextSeq != 92 {
			t.Fatalf("Wait after ReapIdle+recreate: err=%v status=%q evicted=%v reset=%v len=%d next=%d", err, w.Status, w.Evicted, w.CursorReset, len(w.Messages), w.NextSeq)
		}

		// 2. Lazy idle reap under max_rooms pressure preserves high-water mark.
		fc.Advance(30 * time.Minute)
		for i := 1; i <= 7; i++ {
			if _, err := h.Post(hub.PostRequest{Room: "idle-b", From: "alice", Text: "b", Leave: true, Origin: originA}); err != nil {
				t.Fatal(err)
			}
		}
		fc.Advance(31 * time.Minute) // idle-a is idle 61m (>= 1h), idle-b is idle 31m (< 1h)
		// Posting to idle-c lazily reaps idle-a (seq=92 recorded in deletedHighWater).
		if _, err := h.Post(hub.PostRequest{Room: "idle-c", From: "alice", Text: "c", Leave: true, Origin: originA}); err != nil {
			t.Fatalf("Post idle-c after lazy reap: %v", err)
		}
		fc.Advance(31 * time.Minute) // idle-b is now idle 62m (>= 1h), idle-c is 31m
		// Recreating idle-a lazily reaps idle-b (deletedHighWater={idle-a:92, idle-b:7}, len=2<=MaxRooms),
		// then recreates idle-a at seq=93 and consumes idle-a's high-water entry!
		recreated, err := h.Post(hub.PostRequest{Room: "idle-a", From: "alice", Text: "back", Leave: true, Origin: originA})
		if err != nil || recreated.Message.Seq != 93 || recreated.EpochID != epoch0 {
			t.Fatalf("lazy max_rooms reap recreate got seq=%d epoch=%q err=%v, want seq=93 epoch=%q", recreated.Message.Seq, recreated.EpochID, err, epoch0)
		}
	})

	t.Run("lazy_max_total_bytes_reap_target_room_preserves_seq", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{
			MaxRooms:      4,
			MaxTotalBytes: 600,
			RoomIdleTTL:   1 * time.Hour,
			WorkingLease:  1 * time.Minute,
		})
		epoch0 := h.EpochID()

		if _, err := h.Post(hub.PostRequest{Room: "big", From: "alice", Text: strings.Repeat("A", 200), Leave: true, Origin: originA}); err != nil {
			t.Fatal(err)
		}
		// Advance past TTL so "big" itself is idle when a second big post triggers max_total_bytes lazy reap.
		fc.Advance(61 * time.Minute)
		resp, err := h.Post(hub.PostRequest{Room: "big", From: "alice", Text: strings.Repeat("B", 200), Leave: true, Origin: originA})
		if err != nil {
			t.Fatalf("post after self-reap: %v", err)
		}
		if resp.Message.Seq != 2 || resp.EpochID != epoch0 {
			t.Fatalf("expected seq=2 under same epoch after lazy max_total_bytes self-reap, got seq=%d epoch=%q", resp.Message.Seq, resp.EpochID)
		}
	})
}

func TestOverflowEpochRotationPreservesLiveRoomsAndWakesWaiters(t *testing.T) {
	h, fc := newTestHub(t, hub.Config{
		MaxRooms:     3,
		RoomIdleTTL:  1 * time.Minute,
		WorkingLease: 10 * time.Second,
		TimeoutGrace: 5 * time.Second,
	})
	originA := localOrigin(1000, 1, "codex")
	originB := localOrigin(1000, 2, "claude-code")
	originC := localOrigin(1000, 3, "pi")
	originD := localOrigin(1000, 4, "hermes")
	originE := localOrigin(1000, 5, "antigravity")

	for i := 1; i <= 5; i++ {
		if _, err := h.Post(hub.PostRequest{Room: "live", From: "alice", Text: fmt.Sprintf("live-%d", i), Leave: true, Origin: originA}); err != nil {
			t.Fatal(err)
		}
	}
	epoch1 := h.EpochID()

	// Start 4 active subscribers on "live":
	// 1. Epoch-bearing Wait (ExpectedEpoch=epoch1) -> must wake immediately with StatusReset.
	// 2. Epoch-bearing Watch (ExpectedEpoch=epoch1) -> must emit StatusReset and exit.
	// 3. Bare-numeric Wait (ExpectedEpoch="") -> preserves best-effort semantics and receives seq 6.
	// 4. Bare-numeric Watch (ExpectedEpoch="") -> preserves best-effort semantics and receives seq 6.
	epochWaitCh := make(chan hub.WaitResponse, 1)
	epochWaitErr := make(chan error, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:         []hub.RoomCursor{{Room: "live", Since: 5}},
			From:          "epoch-waiter",
			ExpectedEpoch: epoch1,
			Timeout:       30 * time.Second,
			Origin:        originB,
		})
		if err != nil {
			epochWaitErr <- err
			return
		}
		epochWaitCh <- r
	}()

	epochWatchEvs := make(chan hub.WatchEvent, 4)
	epochWatchErr := make(chan error, 1)
	go func() {
		epochWatchErr <- h.Watch(context.Background(), hub.WatchRequest{
			Rooms:         []hub.RoomCursor{{Room: "live", Since: 5}},
			From:          "epoch-watcher",
			ExpectedEpoch: epoch1,
			Origin:        originC,
		}, func(ev hub.WatchEvent) error {
			epochWatchEvs <- ev
			return nil
		})
	}()

	bareWaitCh := make(chan hub.WaitResponse, 1)
	bareWaitErr := make(chan error, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "live", Since: 5}},
			From:    "bare-waiter",
			Timeout: 30 * time.Second,
			Origin:  originD,
		})
		if err != nil {
			bareWaitErr <- err
			return
		}
		bareWaitCh <- r
	}()

	bareWatchCtx, bareWatchCancel := context.WithCancel(context.Background())
	defer bareWatchCancel()
	bareWatchEvs := make(chan hub.WatchEvent, 4)
	bareWatchErr := make(chan error, 1)
	go func() {
		bareWatchErr <- h.Watch(bareWatchCtx, hub.WatchRequest{
			Rooms:  []hub.RoomCursor{{Room: "live", Since: 5}},
			From:   "bare-watcher",
			Origin: originE,
		}, func(ev hub.WatchEvent) error {
			bareWatchEvs <- ev
			return nil
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for h.Health().ActiveWaiters < 4 {
		if time.Now().After(deadline) {
			t.Fatalf("expected 4 active waiters, got %d", h.Health().ActiveWaiters)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Delete 3 distinct rooms (reaches MaxRooms=3 without rotating yet).
	for i := 1; i <= 3; i++ {
		name := fmt.Sprintf("churn-%d", i)
		if _, err := h.Post(hub.PostRequest{Room: name, From: "alice", Text: "x", Leave: true, Origin: originA}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Clear(hub.ClearRequest{Room: name}); err != nil {
			t.Fatal(err)
		}
		if h.EpochID() != epoch1 {
			t.Fatalf("epoch rotated prematurely at churn-%d", i)
		}
	}

	// Delete 4th distinct room (> MaxRooms=3) -> triggers atomic overflow epoch_id rotation!
	if _, err := h.Post(hub.PostRequest{Room: "churn-4", From: "alice", Text: "x", Leave: true, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	clrResp, err := h.Clear(hub.ClearRequest{Room: "churn-4"})
	if err != nil {
		t.Fatal(err)
	}
	epoch2 := h.EpochID()
	if len(epoch2) != 32 || epoch2 != strings.ToLower(epoch2) || epoch2 == epoch1 || clrResp.EpochID != epoch2 {
		t.Fatalf("expected fresh 128-bit hex epoch_id distinct from %q, got hub=%q clear=%q", epoch1, epoch2, clrResp.EpochID)
	}
	if _, err := hex.DecodeString(epoch2); err != nil {
		t.Fatalf("rotated epoch_id not valid hex: %v", err)
	}

	// 1. Epoch-bearing Wait must wake immediately with StatusReset and new epoch_id.
	select {
	case err := <-epochWaitErr:
		t.Fatalf("epoch Wait errored: %v", err)
	case r := <-epochWaitCh:
		if r.Status != hub.StatusReset || !r.CursorReset || r.EpochID != epoch2 || r.LatestSeq != 5 || r.NextSeq != 5 {
			t.Fatalf("epoch Wait mismatch: %+v (want reset epoch=%q latest=5 next=5)", r, epoch2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("epoch Wait did not wake on overflow epoch rotation")
	}

	// 2. Epoch-bearing Watch must emit StatusReset with new epoch_id and exit cleanly.
	select {
	case ev := <-epochWatchEvs:
		if ev.Status != hub.StatusReset || !ev.CursorReset || ev.EpochID != epoch2 {
			t.Fatalf("epoch Watch event mismatch: %+v (want reset epoch=%q)", ev, epoch2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("epoch Watch did not emit reset on overflow epoch rotation")
	}
	if err := <-epochWatchErr; err != nil {
		t.Fatalf("epoch Watch returned error: %v", err)
	}

	// 3. Live room "live" and its sequences 1..5 MUST be completely preserved!
	liveRead, err := h.Read(hub.ReadRequest{Room: "live", Since: 0, ExpectedEpoch: epoch2})
	if err != nil || liveRead.Status != hub.StatusOK || len(liveRead.Messages) != 5 || liveRead.OldestSeq != 1 || liveRead.LatestSeq != 5 {
		t.Fatalf("live room damaged by overflow rotation: err=%v resp=%+v", err, liveRead)
	}

	// 4. Bare-numeric Wait & Watch must NOT have reset; posting seq=6 delivers cleanly under epoch2.
	p6, err := h.Post(hub.PostRequest{Room: "live", From: "alice", Text: "live-6", Leave: true, Origin: originA})
	if err != nil || p6.Message.Seq != 6 || p6.EpochID != epoch2 {
		t.Fatalf("Post live-6 mismatch: err=%v resp=%+v", err, p6)
	}
	select {
	case err := <-bareWaitErr:
		t.Fatalf("bare Wait errored: %v", err)
	case r := <-bareWaitCh:
		if r.Status != hub.StatusOK || r.CursorReset || r.EpochID != epoch2 || len(r.Messages) != 1 || r.Messages[0].Seq != 6 {
			t.Fatalf("bare Wait mismatch: %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bare Wait did not receive live-6")
	}
	select {
	case ev := <-bareWatchEvs:
		if ev.Status != hub.StatusOK || ev.CursorReset || ev.EpochID != epoch2 || ev.Message == nil || ev.Message.Seq != 6 {
			t.Fatalf("bare Watch mismatch: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bare Watch did not receive live-6")
	}
	bareWatchCancel()
	<-bareWatchErr

	// 5. Stale epoch1 Read/Tail/Wait/Watch fail closed immediately with StatusReset.
	if r, err := h.Read(hub.ReadRequest{Room: "live", Since: 5, ExpectedEpoch: epoch1}); err != nil || r.Status != hub.StatusReset || !r.CursorReset || r.EpochID != epoch2 {
		t.Fatalf("stale Read mismatch: err=%v resp=%+v", err, r)
	}
	if r, err := h.Tail(hub.TailRequest{Room: "live", Limit: 5, ExpectedEpoch: epoch1}); err != nil || r.Status != hub.StatusReset || !r.CursorReset || r.EpochID != epoch2 {
		t.Fatalf("stale Tail mismatch: err=%v resp=%+v", err, r)
	}

	// 6. Overflow triggered via ReapIdle() also rotates epoch, preserves live room, and wakes epoch-bearing waiter.
	reapWaitCh := make(chan hub.WaitResponse, 1)
	reapWaitErr := make(chan error, 1)
	go func() {
		r, err := h.Wait(context.Background(), hub.WaitRequest{
			Rooms:         []hub.RoomCursor{{Room: "live", Since: 6}},
			From:          "reap-epoch-waiter",
			ExpectedEpoch: epoch2,
			Timeout:       10 * time.Minute,
			Origin:        originB,
		})
		if err != nil {
			reapWaitErr <- err
			return
		}
		reapWaitCh <- r
	}()
	waitUntil(t, 2*time.Second, "reap overflow waiter active", func() bool { return h.Health().ActiveWaiters > 0 })
	// Create 2 idle rooms + reap (2 entries), then 2 more idle rooms + reap (4 > MaxRooms=3 -> rotates!).
	// Each advance is 2m (> RoomIdleTTL=1m) while total elapsed 4m stays well below Wait's 10m timeout.
	for batch := 0; batch < 2; batch++ {
		for j := 0; j < 2; j++ {
			name := fmt.Sprintf("reap-ovf-%d-%d", batch, j)
			if _, err := h.Post(hub.PostRequest{Room: name, From: "alice", Text: "idle", Leave: true, Origin: originA}); err != nil {
				t.Fatal(err)
			}
		}
		fc.Advance(2 * time.Minute)
		if reaped := h.ReapIdle(); reaped != 2 {
			t.Fatalf("ReapIdle batch %d = %d, want 2", batch, reaped)
		}
	}
	epoch3 := h.EpochID()
	if epoch3 == epoch2 {
		t.Fatalf("expected ReapIdle overflow to rotate epoch from %q", epoch2)
	}
	select {
	case err := <-reapWaitErr:
		t.Fatalf("ReapIdle overflow Wait errored: %v", err)
	case r := <-reapWaitCh:
		if r.Status != hub.StatusReset || !r.CursorReset || r.EpochID != epoch3 || r.LatestSeq != 6 {
			t.Fatalf("ReapIdle overflow Wait mismatch: %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not wake on ReapIdle overflow rotation")
	}
	// Confirm live room still exists intact after ReapIdle overflow rotation.
	if liveAfter, err := h.Read(hub.ReadRequest{Room: "live", Since: 0, ExpectedEpoch: epoch3}); err != nil || len(liveAfter.Messages) != 6 {
		t.Fatalf("live room not preserved across ReapIdle overflow rotation: err=%v resp=%+v", err, liveAfter)
	}
}

func TestActiveHandleAntiSpoofingFR46AndControl6e(t *testing.T) {
	originA := localOrigin(1000, 101, "codex")
	originASameOtherPID := localOrigin(1000, 202, "codex")
	originBDiffKey := localOrigin(1000, 303, "claude-code")
	originBDiffKeyOtherUID := localOrigin(1001, 405, "claude-code")
	originLoopA := hub.Origin{Type: hub.OriginLoopback, KeyID: "codex"}
	originLoopB := hub.Origin{Type: hub.OriginLoopback, KeyID: "claude-code"}
	originNdx1 := hub.Origin{Type: hub.OriginNdxIP, DeviceID: "ndi:1111111111111111111111111111111111111111111111111111111111111111"}
	originNdx2 := hub.Origin{Type: hub.OriginNdxIP, DeviceID: "ndi:2222222222222222222222222222222222222222222222222222222222222222"}
	originUnauthLocal := localOrigin(1000, 505, "")
	originUnauthLoop := hub.Origin{Type: hub.OriginLoopback}

	assertAllOpsRejected := func(t *testing.T, h *hub.Hub, room, handle string, holder hub.Origin, wantState hub.PresenceState, wantMsgs int, attackers []hub.Origin) {
		t.Helper()
		for idx, attacker := range attackers {
			opID := fmt.Sprintf("spoof-op-%d-%s", idx, wantState)
			// 1. Post (normal, with op_id, with Leave=true, with Kind=handoff)
			for _, pReq := range []hub.PostRequest{
				{Room: room, From: handle, Text: "spoofed", OpID: opID, Origin: attacker},
				{Room: room, From: handle, Text: "spoofed-leave", Leave: true, Origin: attacker},
				{Room: room, From: handle, Text: "spoofed-handoff", Kind: hub.KindHandoff, Origin: attacker},
			} {
				if _, err := h.Post(pReq); !errors.Is(err, hub.ErrHandleInUse) {
					t.Fatalf("state=%s attacker=%+v Post(%+v): got err=%v, want ErrHandleInUse", wantState, attacker, pReq.Kind, err)
				}
			}
			// 2. Single-room Wait and multi-room Wait (must leave zero partial presence in free-room!)
			if _, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: room, Since: 0}},
				From:    handle,
				Timeout: 100 * time.Millisecond,
				Origin:  attacker,
			}); !errors.Is(err, hub.ErrHandleInUse) {
				t.Fatalf("state=%s attacker=%+v Wait single-room: got err=%v, want ErrHandleInUse", wantState, attacker, err)
			}
			if _, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "free-room", Since: 0}, {Room: room, Since: 0}},
				From:    handle,
				Timeout: 100 * time.Millisecond,
				Origin:  attacker,
			}); !errors.Is(err, hub.ErrHandleInUse) {
				t.Fatalf("state=%s attacker=%+v Wait multi-room: got err=%v, want ErrHandleInUse", wantState, attacker, err)
			}
			if whoFree, err := h.Who("free-room"); err != nil || len(whoFree.Peers) != 0 {
				t.Fatalf("multi-room rejected Wait leaked presence into free-room: err=%v peers=%+v", err, whoFree.Peers)
			}
			// 3. Single-room and multi-room Watch (must emit zero events!)
			emitted := 0
			if err := h.Watch(context.Background(), hub.WatchRequest{
				Rooms:  []hub.RoomCursor{{Room: "free-room", Since: 0}, {Room: room, Since: 0}},
				From:   handle,
				Origin: attacker,
			}, func(hub.WatchEvent) error {
				emitted++
				return nil
			}); !errors.Is(err, hub.ErrHandleInUse) || emitted != 0 {
				t.Fatalf("state=%s attacker=%+v Watch: got err=%v emitted=%d, want ErrHandleInUse / 0", wantState, attacker, err, emitted)
			}
			// 4. Leave (must fail closed without removing holder's presence!)
			if _, err := h.Leave(hub.LeaveRequest{Room: room, From: handle, Origin: attacker}); !errors.Is(err, hub.ErrHandleInUse) {
				t.Fatalf("state=%s attacker=%+v Leave: got err=%v, want ErrHandleInUse", wantState, attacker, err)
			}
		}

		// Verify holder's presence is completely untouched and not duplicated, and no spoofed messages landed.
		who, err := h.Who(room)
		if err != nil {
			t.Fatal(err)
		}
		if len(who.Peers) != 1 || who.Peers[0].From != handle || who.Peers[0].State != wantState ||
			who.Peers[0].Origin.KeyID != holder.KeyID || who.Peers[0].Origin.DeviceID != holder.DeviceID || who.Peers[0].Origin.UID != holder.UID {
			t.Fatalf("holder presence altered during cross-origin spoof attempts: got %+v, want single %s peer for %+v", who.Peers, wantState, holder)
		}
		rd, err := h.Read(hub.ReadRequest{Room: room, Since: 0})
		if err != nil || len(rd.Messages) != wantMsgs {
			t.Fatalf("room messages altered by spoof attempts: got %d want %d (err=%v)", len(rd.Messages), wantMsgs, err)
		}
	}

	attackersAgainstA := []hub.Origin{originBDiffKey, originBDiffKeyOtherUID, originLoopB, originNdx1, originUnauthLocal, originUnauthLoop}

	t.Run("working_listening_reconnecting_reject_cross_origin_and_no_dedup_pollution", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{
			WorkingLease: 60 * time.Second,
			TimeoutGrace: 10 * time.Second,
		})

		// (a) working state (via Post)
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "alice", Text: "legit-1", Note: "coding", Origin: originA}); err != nil {
			t.Fatal(err)
		}
		assertAllOpsRejected(t, h, "r1", "alice", originA, hub.PresenceWorking, 1, attackersAgainstA)

		// Verify rejected Post with OpID="spoof-op-0-working" did NOT pollute dedup LRU!
		legitB, err := h.Post(hub.PostRequest{Room: "r1", From: "bob", Text: "legit-bob", OpID: "spoof-op-0-working", Origin: originBDiffKey})
		if err != nil || legitB.Deduplicated || legitB.Message.Seq != 2 {
			t.Fatalf("rejected spoof Post polluted dedup cache: err=%v resp=%+v", err, legitB)
		}
		if _, err := h.Leave(hub.LeaveRequest{Room: "r1", From: "bob", Origin: originBDiffKey}); err != nil {
			t.Fatal(err)
		}

		// (b) listening state (via active blocking Wait)
		waitDone := make(chan hub.WaitResponse, 1)
		waitCtx, waitCancel := context.WithCancel(context.Background())
		defer waitCancel()
		go func() {
			r, err := h.Wait(waitCtx, hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "r1", Since: 2}},
				From:    "alice",
				Timeout: 30 * time.Second,
				Origin:  originASameOtherPID,
			})
			if err == nil {
				waitDone <- r
			}
		}()
		waitUntil(t, 2*time.Second, "FR-46 listening waiter active", func() bool { return h.Health().ActiveWaiters > 0 })
		assertAllOpsRejected(t, h, "r1", "alice", originA, hub.PresenceListening, 2, attackersAgainstA)
		select {
		case unexpected := <-waitDone:
			t.Fatalf("spoof Post woke active listener: %+v", unexpected)
		default:
		}

		// (c) reconnecting state (via clean 0-msg Wait timeout)
		fc.Advance(30 * time.Second)
		toResp := <-waitDone
		if toResp.Status != hub.StatusTimeout {
			t.Fatalf("expected timeout, got %+v", toResp)
		}
		assertAllOpsRejected(t, h, "r1", "alice", originA, hub.PresenceReconnecting, 2, attackersAgainstA)

		// After reconnecting grace expires (+10s), alice is immediately usable by originBDiffKey!
		fc.Advance(10 * time.Second)
		takeover, err := h.Post(hub.PostRequest{Room: "r1", From: "alice", Text: "after-expiry", Origin: originBDiffKey})
		if err != nil || takeover.Message.Seq != 3 {
			t.Fatalf("expected handle available after reconnecting expiry, got err=%v resp=%+v", err, takeover)
		}
	})

	t.Run("empty_room_active_listener_blocks_spoof_without_creating_room", func(t *testing.T) {
		h, _ := newTestHub(t, hub.Config{})
		waitCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		waitDone := make(chan hub.WaitResponse, 1)
		waitErr := make(chan error, 1)
		go func() {
			r, err := h.Wait(waitCtx, hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "empty-room", Since: 0}},
				From:    "alice",
				Timeout: 30 * time.Second,
				Origin:  originA,
			})
			if err != nil {
				waitErr <- err
				return
			}
			waitDone <- r
		}()
		waitUntil(t, 2*time.Second, "empty-room waiter active", func() bool { return h.Health().ActiveWaiters > 0 })
		if _, err := h.Post(hub.PostRequest{Room: "empty-room", From: "alice", Text: "spoof", Origin: originBDiffKey}); !errors.Is(err, hub.ErrHandleInUse) {
			t.Fatalf("expected ErrHandleInUse in empty room, got %v", err)
		}
		if rooms := h.ListRooms(); len(rooms.Rooms) != 0 {
			t.Fatalf("rejected spoof Post created empty room: %+v", rooms.Rooms)
		}
		select {
		case r := <-waitDone:
			t.Fatalf("spoof Post woke listener in empty room: %+v", r)
		default:
		}
		// Abrupt cancel immediately drops presence -> handle becomes usable immediately!
		cancel()
		select {
		case err := <-waitErr:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("empty-room waiter after cancel: got %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("empty-room waiter did not exit after cancel")
		}
		waitUntil(t, 2*time.Second, "empty-room waiter cleared", func() bool { return h.Health().ActiveWaiters == 0 })
		if _, err := h.Post(hub.PostRequest{Room: "empty-room", From: "alice", Text: "now-free", Origin: originBDiffKey}); err != nil {
			t.Fatalf("expected handle available immediately after abrupt disconnect, got %v", err)
		}
	})

	t.Run("remote_ndx_ip_loopback_and_anonymous_fr14_waiters", func(t *testing.T) {
		h, _ := newTestHub(t, hub.Config{})

		// Remote ndx_ip peer 1 holds "remote-h" -> rejected for peer 2, local, loopback, and unauth.
		if _, err := h.Post(hub.PostRequest{Room: "fed", From: "remote-h", Text: "hi", Origin: originNdx1}); err != nil {
			t.Fatal(err)
		}
		assertAllOpsRejected(t, h, "fed", "remote-h", originNdx1, hub.PresenceWorking, 1,
			[]hub.Origin{originNdx2, originA, originLoopA, originUnauthLocal})
		// Same ndx_ip peer 1 succeeds.
		if _, err := h.Post(hub.PostRequest{Room: "fed", From: "remote-h", Text: "hi-2", Origin: originNdx1}); err != nil {
			t.Fatalf("same ndx_ip peer failed: %v", err)
		}

		// Authenticated loopback holds "lb-h" -> different key rejected, same KeyID over local allowed.
		if _, err := h.Post(hub.PostRequest{Room: "lb", From: "lb-h", Text: "from-tcp", Origin: originLoopA}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "lb", From: "lb-h", Text: "spoof", Origin: originLoopB}); !errors.Is(err, hub.ErrHandleInUse) {
			t.Fatalf("different loopback key expected ErrHandleInUse, got %v", err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "lb", From: "lb-h", Text: "spoof-local", Origin: originBDiffKey}); !errors.Is(err, hub.ErrHandleInUse) {
			t.Fatalf("different local key against loopback holder expected ErrHandleInUse, got %v", err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "lb", From: "lb-h", Text: "same-key-uds", Origin: originA}); err != nil {
			t.Fatalf("same KeyID bridging loopback->local must succeed, got %v", err)
		}

		// Two distinct ndx_ip peers with empty From="" (FR-14 anonymous waits) must NOT collide.
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		err1 := make(chan error, 1)
		err2 := make(chan error, 1)
		go func() {
			_, err := h.Wait(ctx1, hub.WaitRequest{Rooms: []hub.RoomCursor{{Room: "anon-fed", Since: 0}}, Timeout: 5 * time.Second, Origin: originNdx1})
			err1 <- err
		}()
		go func() {
			_, err := h.Wait(ctx2, hub.WaitRequest{Rooms: []hub.RoomCursor{{Room: "anon-fed", Since: 0}}, Timeout: 5 * time.Second, Origin: originNdx2})
			err2 <- err
		}()
		deadline := time.Now().Add(2 * time.Second)
		for h.Health().ActiveWaiters < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("expected 2 anonymous ndx_ip waiters, got %d", h.Health().ActiveWaiters)
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel1()
		cancel2()
		if err := <-err1; !errors.Is(err, context.Canceled) {
			t.Fatalf("anon waiter 1 err=%v, want context.Canceled", err)
		}
		if err := <-err2; !errors.Is(err, context.Canceled) {
			t.Fatalf("anon waiter 2 err=%v, want context.Canceled", err)
		}
	})

	t.Run("legitimate_same_origin_multi_handle_different_room_and_release", func(t *testing.T) {
		h, fc := newTestHub(t, hub.Config{WorkingLease: 60 * time.Second})

		// Same origin A holds two distinct handles concurrently in room "r1" across varying PIDs.
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-1", Text: "one", Origin: originA}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-2", Text: "two", Origin: originASameOtherPID}); err != nil {
			t.Fatal(err)
		}
		// Same origin A can also Post/Wait/Leave under al-neon-1 with a new PID.
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-1", Text: "one-again", Origin: originASameOtherPID}); err != nil {
			t.Fatal(err)
		}
		// Different origin B CAN use "al-neon-1" in a DIFFERENT room "r2" simultaneously!
		if _, err := h.Post(hub.PostRequest{Room: "r2", From: "al-neon-1", Text: "other-room", Origin: originBDiffKey}); err != nil {
			t.Fatalf("handle reservation must be per-room, got %v", err)
		}

		// Explicit Leave releases al-neon-1 in r1 while keeping al-neon-2 reserved!
		if lv, err := h.Leave(hub.LeaveRequest{Room: "r1", From: "al-neon-1", Origin: originASameOtherPID}); err != nil || !lv.Removed {
			t.Fatalf("Leave al-neon-1: resp=%+v err=%v", lv, err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-1", Text: "b-takes-1", Origin: originBDiffKey}); err != nil {
			t.Fatalf("expected al-neon-1 usable after Leave, got %v", err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-2", Text: "b-blocked-2", Origin: originBDiffKey}); !errors.Is(err, hub.ErrHandleInUse) {
			t.Fatalf("al-neon-2 must remain reserved, got %v", err)
		}

		// Working lease expiry releases al-neon-2.
		fc.Advance(61 * time.Second)
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "al-neon-2", Text: "b-takes-2", Origin: originBDiffKey}); err != nil {
			t.Fatalf("expected al-neon-2 usable after working lease expiry, got %v", err)
		}

		// Post with Leave=true and Kind=handoff release handle immediately.
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "temp-a", Text: "bye", Leave: true, Origin: originA}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "temp-a", Text: "handoff", Kind: hub.KindHandoff, Origin: originBDiffKey}); err != nil {
			t.Fatalf("expected temp-a usable after Leave=true post, got %v", err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "r1", From: "temp-a", Text: "reclaimed", Origin: originA}); err != nil {
			t.Fatalf("expected temp-a usable after handoff post, got %v", err)
		}
	})

	t.Run("credential_centric_principal_reflexivity_symmetry_transitivity_and_uid_provenance", func(t *testing.T) {
		// Verify ADR 0002 strictly reflexive, symmetric, and transitive equivalence
		// across local(uid=1000, key=a), local(uid=1001, key=a), loopback(key=a),
		// vs distinct principals local(uid=1000, key=b) and ndx_ip(dev1), while
		// preserving origin.UID in stamped message and presence provenance.
		localU1000A := localOrigin(1000, 11, "a")
		localU1001A := localOrigin(1001, 12, "a")
		loopA := hub.Origin{Type: hub.OriginLoopback, KeyID: "a"}
		localU1000B := localOrigin(1000, 13, "b")
		loopB := hub.Origin{Type: hub.OriginLoopback, KeyID: "b"}

		sameClassA := []struct {
			name   string
			origin hub.Origin
		}{
			{"local_u1000_a", localU1000A},
			{"local_u1001_a", localU1001A},
			{"loopback_a", loopA},
		}
		distinctFromA := []struct {
			name   string
			origin hub.Origin
		}{
			{"local_u1000_b", localU1000B},
			{"loopback_b", loopB},
			{"ndx_dev1", originNdx1},
		}

		// Every ordered pair within {local(1000,a), local(1001,a), loopback(a)} succeeds
		// (reflexive, symmetric, transitive) and rejects every distinct principal.
		for _, holder := range sameClassA {
			h, _ := newTestHub(t, hub.Config{})
			pHold, err := h.Post(hub.PostRequest{Room: "eq", From: "shared-key-handle", Text: "hold", Origin: holder.origin})
			if err != nil {
				t.Fatalf("holder %s initial Post failed: %v", holder.name, err)
			}
			if pHold.Message.Origin.UID != holder.origin.UID || pHold.Message.Origin.KeyID != "a" {
				t.Fatalf("holder %s provenance mismatch: %+v", holder.name, pHold.Message.Origin)
			}

			for _, peer := range sameClassA {
				pPeer, err := h.Post(hub.PostRequest{Room: "eq", From: "shared-key-handle", Text: "peer-" + peer.name, Origin: peer.origin})
				if err != nil {
					t.Fatalf("same credential class (%s -> %s) must succeed, got %v", holder.name, peer.name, err)
				}
				if pPeer.Message.Origin.UID != peer.origin.UID || pPeer.Message.Origin.Type != peer.origin.Type || pPeer.Message.Origin.KeyID != "a" {
					t.Fatalf("peer %s provenance not preserved: got %+v, want type=%s uid=%d key=a", peer.name, pPeer.Message.Origin, peer.origin.Type, peer.origin.UID)
				}
			}
			for _, other := range distinctFromA {
				if _, err := h.Post(hub.PostRequest{Room: "eq", From: "shared-key-handle", Text: "spoof", Origin: other.origin}); !errors.Is(err, hub.ErrHandleInUse) {
					t.Fatalf("distinct principal (%s -> %s) Post expected ErrHandleInUse, got %v", holder.name, other.name, err)
				}
				if _, err := h.Leave(hub.LeaveRequest{Room: "eq", From: "shared-key-handle", Origin: other.origin}); !errors.Is(err, hub.ErrHandleInUse) {
					t.Fatalf("distinct principal (%s -> %s) Leave expected ErrHandleInUse, got %v", holder.name, other.name, err)
				}
			}
		}

		// Symmetry in reverse: key "b" or ndx_ip holding the handle blocks every member of class "a".
		for _, holder := range distinctFromA {
			h, _ := newTestHub(t, hub.Config{})
			if _, err := h.Post(hub.PostRequest{Room: "eq-rev", From: "h", Text: "hold", Origin: holder.origin}); err != nil {
				t.Fatalf("holder %s Post failed: %v", holder.name, err)
			}
			for _, caller := range sameClassA {
				if _, err := h.Post(hub.PostRequest{Room: "eq-rev", From: "h", Text: "blocked", Origin: caller.origin}); !errors.Is(err, hub.ErrHandleInUse) {
					t.Fatalf("reverse (%s -> %s) Post expected ErrHandleInUse, got %v", holder.name, caller.name, err)
				}
			}
		}
	})

	t.Run("unauthenticated_insecure_no_auth_preserves_best_effort", func(t *testing.T) {
		h, _ := newTestHub(t, hub.Config{})
		if _, err := h.Post(hub.PostRequest{Room: "insec", From: "shared", Text: "from-local-unauth", Origin: originUnauthLocal}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Post(hub.PostRequest{Room: "insec", From: "shared", Text: "from-loop-unauth", Origin: originUnauthLoop}); err != nil {
			t.Fatalf("unauthenticated origins must preserve best-effort semantics, got %v", err)
		}
		if _, err := h.Leave(hub.LeaveRequest{Room: "insec", From: "shared", Origin: originUnauthLoop}); err != nil {
			t.Fatalf("unauthenticated Leave failed: %v", err)
		}
	})
}
