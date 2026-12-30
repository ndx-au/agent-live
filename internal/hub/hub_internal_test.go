package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type syncTimer struct {
	ch      chan time.Time
	stopped bool
}

func (st *syncTimer) C() <-chan time.Time { return st.ch }
func (st *syncTimer) Stop() bool {
	was := !st.stopped
	st.stopped = true
	return was
}

type syncTimerClock struct {
	mu      sync.Mutex
	now     time.Time
	created chan *syncTimer
}

func (c *syncTimerClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *syncTimerClock) NewTimer(time.Duration) Timer {
	st := &syncTimer{ch: make(chan time.Time)} // unbuffered: send completes only once Wait selects case <-timer.C()
	c.created <- st
	return st
}

// TestWaitTimerExpiryConcurrentClearReturnsReset deterministically exercises F04:
// Wait selects case <-timer.C() while a concurrent Clear removes the watched room
// before Wait acquires h.mu. Wait MUST return StatusReset (CursorReset=true, NextSeq=0)
// rather than StatusTimeout with a stale NextSeq.
func TestWaitTimerExpiryConcurrentClearReturnsReset(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clk := &syncTimerClock{
		now:     base,
		created: make(chan *syncTimer, 1),
	}
	h, err := New(Config{
		Clock:                   clk,
		DisableBackgroundReaper: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.Shutdown()

	p := uint32(1)
	origin := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "codex"}
	if _, err := h.Post(PostRequest{Room: "clr", From: "alice", Text: "seed", Origin: origin}); err != nil {
		t.Fatal(err)
	}

	done := make(chan WaitResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := h.Wait(context.Background(), WaitRequest{
			Rooms:   []RoomCursor{{Room: "clr", Since: 1}},
			From:    "bob",
			Timeout: 5 * time.Second,
			Origin:  Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "claude-code"},
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- resp
	}()

	st := <-clk.created

	// Hold h.mu, fire the unbuffered timer channel so Wait deterministically enters
	// case <-timer.C() and blocks on h.mu.Lock(), then clear room "clr" under h.mu
	// (mirroring Hub.Clear racing with timer expiry) before releasing h.mu.
	h.mu.Lock()
	clk.mu.Lock()
	clk.now = base.Add(5 * time.Second)
	fireAt := clk.now
	clk.mu.Unlock()

	st.ch <- fireAt

	h.clearLocked(ClearRequest{Room: "clr"})
	h.mu.Unlock()

	select {
	case err := <-errCh:
		t.Fatalf("Wait returned error: %v", err)
	case resp := <-done:
		if resp.Status != StatusReset || !resp.CursorReset || resp.NextSeq != 0 || resp.LatestSeq != 0 {
			t.Fatalf("timer expiry after concurrent Clear got status=%q cursor_reset=%v next_seq=%d latest_seq=%d, want status=reset cursor_reset=true next_seq=0",
				resp.Status, resp.CursorReset, resp.NextSeq, resp.LatestSeq)
		}
		cs := resp.Cursors["clr"]
		if !cs.CursorReset || cs.NextSeq != 0 || cs.LatestSeq != 0 {
			t.Fatalf("cursor state mismatch: %+v", cs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return")
	}

	who, err := h.Who("clr")
	if err != nil {
		t.Fatal(err)
	}
	foundBob := false
	for _, peer := range who.Peers {
		if peer.From == "bob" {
			foundBob = true
			if peer.State != PresenceReconnecting {
				t.Fatalf("expected bob in reconnecting grace after reset, got %+v", peer)
			}
		}
	}
	if !foundBob {
		t.Fatalf("expected bob in Who(clr) peers, got %+v", who.Peers)
	}
}

// TestKnownBadControl6a_BypassingHighWaterReproducesSilentLoss implements P08
// Known-Bad Control 6a:
//   - Passing path: clearing a room at seq=42 retains a bounded in-memory
//     high-water mark so 50 recreated messages receive seq 43..92 under the
//     same epoch_id and an epoch-bearing cursor (since=42) receives all 50
//     messages with zero gaps and evicted=false.
//   - Known-bad control: explicitly bypassing deletedHighWater tracking after
//     Clear causes the recreated room to restart at seq=1 under the SAME
//     epoch_id, causing since=42 to silently drop messages 1..42 (0 messages
//     returned after 42 posts; only 8 of 50 returned after 50 posts, with
//     evicted=false and cursor_reset=false).
func TestKnownBadControl6a_BypassingHighWaterReproducesSilentLoss(t *testing.T) {
	p := uint32(1)
	origin := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "codex"}

	// 1. Implemented passing path.
	hGood, err := New(Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("New good hub: %v", err)
	}
	defer hGood.Shutdown()

	epochGood := hGood.EpochID()
	for i := 1; i <= 42; i++ {
		resp, err := hGood.Post(PostRequest{Room: "alpha", From: "alice", Text: fmt.Sprintf("pre-%d", i), Leave: true, Origin: origin})
		if err != nil || resp.Message.Seq != uint64(i) {
			t.Fatalf("good pre-clear post %d: resp=%+v err=%v", i, resp, err)
		}
	}
	if _, err := hGood.Clear(ClearRequest{Room: "alpha"}); err != nil {
		t.Fatalf("good clear: %v", err)
	}
	hGood.mu.Lock()
	hw := hGood.deletedHighWater["alpha"]
	hGood.mu.Unlock()
	if hw != 42 || hGood.EpochID() != epochGood {
		t.Fatalf("expected deletedHighWater[alpha]=42 under unchanged epoch, got hw=%d epoch=%q", hw, hGood.EpochID())
	}
	for i := 1; i <= 50; i++ {
		resp, err := hGood.Post(PostRequest{Room: "alpha", From: "alice", Text: fmt.Sprintf("recreated-%d", i), Leave: true, Origin: origin})
		if err != nil {
			t.Fatalf("good recreate post %d: %v", i, err)
		}
		if resp.Message.Seq != uint64(42+i) {
			t.Fatalf("good recreate post %d seq=%d, want %d", i, resp.Message.Seq, 42+i)
		}
	}
	hGood.mu.Lock()
	_, stillTracked := hGood.deletedHighWater["alpha"]
	hGood.mu.Unlock()
	if stillTracked {
		t.Fatal("recreating alpha must consume its deletedHighWater entry")
	}

	goodRead, err := hGood.Read(ReadRequest{Room: "alpha", Since: 42, ExpectedEpoch: epochGood})
	if err != nil {
		t.Fatalf("good Read: %v", err)
	}
	if goodRead.Status != StatusOK || goodRead.Evicted || goodRead.CursorReset ||
		goodRead.OldestSeq != 43 || goodRead.LatestSeq != 92 || goodRead.NextSeq != 92 ||
		len(goodRead.Messages) != 50 {
		t.Fatalf("good Read mismatch: status=%q evicted=%v reset=%v oldest=%d latest=%d next=%d len=%d",
			goodRead.Status, goodRead.Evicted, goodRead.CursorReset, goodRead.OldestSeq, goodRead.LatestSeq, goodRead.NextSeq, len(goodRead.Messages))
	}
	for i, m := range goodRead.Messages {
		if m.Seq != uint64(43+i) || m.Text != fmt.Sprintf("recreated-%d", i+1) {
			t.Fatalf("good Read msg[%d] = (seq=%d text=%q), want (seq=%d text=recreated-%d)", i, m.Seq, m.Text, 43+i, i+1)
		}
	}
	goodWait, err := hGood.Wait(context.Background(), WaitRequest{
		Rooms:         []RoomCursor{{Room: "alpha", Since: 42}},
		From:          "reader",
		ExpectedEpoch: epochGood,
		Timeout:       0,
		Origin:        origin,
	})
	if err != nil || goodWait.Status != StatusOK || goodWait.Evicted || goodWait.CursorReset || len(goodWait.Messages) != 50 || goodWait.NextSeq != 92 {
		t.Fatalf("good Wait mismatch: err=%v status=%q evicted=%v reset=%v len=%d next=%d",
			err, goodWait.Status, goodWait.Evicted, goodWait.CursorReset, len(goodWait.Messages), goodWait.NextSeq)
	}

	// 2. Known-bad control (6a): bypass deletedHighWater tracking after Clear.
	hBad, err := New(Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("New bad hub: %v", err)
	}
	defer hBad.Shutdown()

	epochBad := hBad.EpochID()
	for i := 1; i <= 42; i++ {
		if _, err := hBad.Post(PostRequest{Room: "alpha", From: "alice", Text: fmt.Sprintf("pre-%d", i), Leave: true, Origin: origin}); err != nil {
			t.Fatalf("bad pre-clear post %d: %v", i, err)
		}
	}
	if _, err := hBad.Clear(ClearRequest{Room: "alpha"}); err != nil {
		t.Fatalf("bad clear: %v", err)
	}
	// Intentionally bypass deleted-room high-water tracking while keeping epoch_id unchanged.
	hBad.mu.Lock()
	delete(hBad.deletedHighWater, "alpha")
	hBad.mu.Unlock()

	for i := 1; i <= 42; i++ {
		resp, err := hBad.Post(PostRequest{Room: "alpha", From: "alice", Text: fmt.Sprintf("recreated-%d", i), Leave: true, Origin: origin})
		if err != nil {
			t.Fatalf("bad recreate post %d: %v", i, err)
		}
		if resp.Message.Seq != uint64(i) || resp.EpochID != epochBad {
			t.Fatalf("6a control expected seq restart at %d under same epoch, got seq=%d epoch=%q", i, resp.Message.Seq, resp.EpochID)
		}
	}
	// With 42 recreated messages (seq 1..42) under the same epoch, since=42 sees ZERO messages and times out!
	badWait42, err := hBad.Wait(context.Background(), WaitRequest{
		Rooms:         []RoomCursor{{Room: "alpha", Since: 42}},
		From:          "reader",
		ExpectedEpoch: epochBad,
		Timeout:       0,
		Origin:        origin,
	})
	if err != nil || badWait42.Status != StatusTimeout || badWait42.Evicted || badWait42.CursorReset || len(badWait42.Messages) != 0 {
		t.Fatalf("6a control (42 recreated msgs) expected silent timeout with 0 msgs, got err=%v resp=%+v", err, badWait42)
	}

	// Post 8 more messages (total 50 recreated msgs, seq 1..50 under same epoch).
	for i := 43; i <= 50; i++ {
		if _, err := hBad.Post(PostRequest{Room: "alpha", From: "alice", Text: fmt.Sprintf("recreated-%d", i), Leave: true, Origin: origin}); err != nil {
			t.Fatalf("bad recreate post %d: %v", i, err)
		}
	}
	badRead50, err := hBad.Read(ReadRequest{Room: "alpha", Since: 42, ExpectedEpoch: epochBad})
	if err != nil {
		t.Fatalf("bad Read: %v", err)
	}
	if badRead50.Status != StatusOK || badRead50.Evicted || badRead50.CursorReset || len(badRead50.Messages) != 8 || badRead50.Messages[0].Text != "recreated-43" {
		t.Fatalf("6a control (50 recreated msgs) expected silent drop of 42 msgs (returning only 8 starting at recreated-43), got %+v", badRead50)
	}
	t.Logf("Control 6a verified: implemented path delivered 50/50 messages (seq 43..92, evicted=false); bypassed control restarted at seq=1 under same epoch and silently dropped 42/50 messages (returned only 8, evicted=false, cursor_reset=false)")
}

// TestHighWaterInternalBoundsMaxConsumeAndDistinctEpoch verifies internal
// invariants: bounded <= max_rooms capacity, max(existing, latestSeq) updates,
// zero-seq suppression, failed-Post preservation of deletedHighWater, and
// distinct-epoch retry when randRead collides with the prior epoch.
func TestHighWaterInternalBoundsMaxConsumeAndDistinctEpoch(t *testing.T) {
	origRand := randRead
	t.Cleanup(func() { randRead = origRand })

	// 1. Verify generateEpochID retries until candidate != prev.
	prevRaw := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}
	prevHex := hex.EncodeToString(prevRaw)
	nextRaw := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	nextHex := hex.EncodeToString(nextRaw)
	calls := 0
	randRead = func(b []byte) (int, error) {
		calls++
		if calls == 1 {
			return copy(b, prevRaw), nil
		}
		return copy(b, nextRaw), nil
	}
	got, err := generateEpochID(prevHex)
	if err != nil || got != nextHex || calls != 2 {
		t.Fatalf("generateEpochID retry mismatch: got=%q err=%v calls=%d (want %q, 2 calls)", got, err, calls, nextHex)
	}
	randRead = rand.Read

	// 2. Verify max(existing, latestSeq), latestSeq==0 skip, and non-consumption on failed Post.
	h, err := New(Config{MaxRooms: 2, DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.Shutdown()

	p := uint32(1)
	originA := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "codex"}
	originB := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "claude-code"}

	epoch0 := h.EpochID()
	h.mu.Lock()
	h.recordDeletedRoomsLocked([]deletedRoomRecord{
		{name: "zero-room", latestSeq: 0},
		{name: "r1", latestSeq: 10},
		{name: "r2", latestSeq: 20},
	})
	if len(h.deletedHighWater) != 2 || h.deletedHighWater["r1"] != 10 || h.deletedHighWater["r2"] != 20 || h.epochID != epoch0 {
		h.mu.Unlock()
		t.Fatalf("unexpected deletedHighWater after initial insert: %v epoch=%q", h.deletedHighWater, h.epochID)
	}
	if _, hasZero := h.deletedHighWater["zero-room"]; hasZero {
		h.mu.Unlock()
		t.Fatal("latestSeq==0 room must not be tracked")
	}
	// Updating already-tracked r1 with higher and lower seqs takes max without overflowing MaxRooms=2.
	h.recordDeletedRoomsLocked([]deletedRoomRecord{{name: "r1", latestSeq: 15}, {name: "r2", latestSeq: 5}})
	if len(h.deletedHighWater) != 2 || h.deletedHighWater["r1"] != 15 || h.deletedHighWater["r2"] != 20 || h.epochID != epoch0 {
		h.mu.Unlock()
		t.Fatalf("expected max(existing, seq) without rotation, got %v epoch=%q", h.deletedHighWater, h.epochID)
	}
	h.mu.Unlock()

	// Fill MaxRooms=2 with active rooms live-1 and live-2 so posting to r1 fails closed with ErrResourceExhausted.
	if _, err := h.Post(PostRequest{Room: "live-1", From: "alice", Text: "a", Leave: true, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Post(PostRequest{Room: "live-2", From: "alice", Text: "b", Leave: true, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Post(PostRequest{Room: "r1", From: "alice", Text: "blocked", Origin: originA}); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted, got %v", err)
	}
	// Verify r1 high-water mark was NOT consumed on ErrResourceExhausted.
	h.mu.Lock()
	if h.deletedHighWater["r1"] != 15 {
		h.mu.Unlock()
		t.Fatalf("failed max_rooms Post consumed deletedHighWater[r1]: %v", h.deletedHighWater)
	}
	h.mu.Unlock()

	// Free one room slot by clearing live-2, which overflows deletedHighWater (r1, r2 + live-2 > 2 -> rotates epoch!).
	if _, err := h.Clear(ClearRequest{Room: "live-2"}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	if h.epochID == epoch0 || len(h.deletedHighWater) != 0 {
		h.mu.Unlock()
		t.Fatalf("expected overflow rotation and empty deletedHighWater, got epoch=%q map=%v", h.epochID, h.deletedHighWater)
	}
	h.mu.Unlock()

	// Verify ErrHandleInUse rejection also does NOT consume deletedHighWater.
	if _, err := h.Post(PostRequest{Room: "guarded", From: "alice", Text: "seed", Origin: originA}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Clear(ClearRequest{Room: "guarded"}); err != nil {
		t.Fatal(err)
	}
	// originA still holds active working presence for "alice" in "guarded"; originB fails closed.
	if _, err := h.Post(PostRequest{Room: "guarded", From: "alice", Text: "spoof", Origin: originB}); !errors.Is(err, ErrHandleInUse) {
		t.Fatalf("expected ErrHandleInUse, got %v", err)
	}
	h.mu.Lock()
	if h.deletedHighWater["guarded"] != 1 {
		h.mu.Unlock()
		t.Fatalf("ErrHandleInUse Post consumed deletedHighWater[guarded]: %v", h.deletedHighWater)
	}
	h.mu.Unlock()
}

// TestWaitTimerExpiryConcurrentOverflowRotationReturnsReset deterministically
// proves that if an epoch-bearing Wait enters case <-timer.C() while a
// concurrent overflow rotation rotates epoch_id under h.mu, Wait returns
// StatusReset (CursorReset=true, new epoch_id) rather than StatusTimeout.
func TestWaitTimerExpiryConcurrentOverflowRotationReturnsReset(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clk := &syncTimerClock{
		now:     base,
		created: make(chan *syncTimer, 1),
	}
	h, err := New(Config{
		MaxRooms:                2,
		Clock:                   clk,
		DisableBackgroundReaper: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer h.Shutdown()

	p := uint32(1)
	originA := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "codex"}
	originB := Origin{Type: OriginLocal, UID: 1000, PID: &p, KeyID: "claude-code"}

	if _, err := h.Post(PostRequest{Room: "live", From: "alice", Text: "keep", Leave: true, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	// Fill deletedHighWater to MaxRooms=2 without rotating yet.
	for _, r := range []string{"d1", "d2"} {
		if _, err := h.Post(PostRequest{Room: r, From: "alice", Text: "x", Leave: true, Origin: originA}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Clear(ClearRequest{Room: r}); err != nil {
			t.Fatal(err)
		}
	}
	// Stage d3 to trigger overflow on Clear.
	if _, err := h.Post(PostRequest{Room: "d3", From: "alice", Text: "x", Leave: true, Origin: originA}); err != nil {
		t.Fatal(err)
	}
	oldEpoch := h.EpochID()

	done := make(chan WaitResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := h.Wait(context.Background(), WaitRequest{
			Rooms:         []RoomCursor{{Room: "live", Since: 1}},
			From:          "bob",
			ExpectedEpoch: oldEpoch,
			Timeout:       5 * time.Second,
			Origin:        originB,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- resp
	}()

	st := <-clk.created

	// Hold h.mu, fire timer so Wait enters case <-timer.C() and blocks on h.mu,
	// then trigger overflow Clear(d3) under h.mu before releasing h.mu.
	h.mu.Lock()
	clk.mu.Lock()
	clk.now = base.Add(5 * time.Second)
	fireAt := clk.now
	clk.mu.Unlock()

	st.ch <- fireAt
	h.clearLocked(ClearRequest{Room: "d3"})
	newEpoch := h.epochID
	h.mu.Unlock()

	if newEpoch == oldEpoch {
		t.Fatalf("expected overflow epoch rotation, still %q", newEpoch)
	}
	select {
	case err := <-errCh:
		t.Fatalf("Wait returned error: %v", err)
	case resp := <-done:
		if resp.Status != StatusReset || !resp.CursorReset || resp.EpochID != newEpoch || resp.LatestSeq != 1 || resp.NextSeq != 1 {
			t.Fatalf("timer expiry after overflow rotation got status=%q reset=%v epoch=%q latest=%d next=%d, want reset epoch=%q latest=1 next=1",
				resp.Status, resp.CursorReset, resp.EpochID, resp.LatestSeq, resp.NextSeq, newEpoch)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return")
	}
}

// TestAuthenticatedHandleOwnerEquivalenceRelation verifies that
// authenticatedPrincipalKey and sameAuthenticatedHandleOwner form a strict
// equivalence relation (reflexive, symmetric, and transitive) across all
// authenticated origins while preserving unauthenticated best-effort behavior.
func TestAuthenticatedHandleOwnerEquivalenceRelation(t *testing.T) {
	p1, p2 := uint32(101), uint32(202)
	authOrigins := []struct {
		name    string
		origin  Origin
		wantKey string
	}{
		{"local_u1000_a", Origin{Type: OriginLocal, UID: 1000, PID: &p1, KeyID: "a"}, "key:a"},
		{"local_u1001_a", Origin{Type: OriginLocal, UID: 1001, PID: &p2, KeyID: "a"}, "key:a"},
		{"loopback_a", Origin{Type: OriginLoopback, KeyID: "a"}, "key:a"},
		{"local_u1000_b", Origin{Type: OriginLocal, UID: 1000, PID: &p1, KeyID: "b"}, "key:b"},
		{"loopback_b", Origin{Type: OriginLoopback, KeyID: "b"}, "key:b"},
		{"ndx_dev1", Origin{Type: OriginNdxIP, DeviceID: "ndi:1111111111111111111111111111111111111111111111111111111111111111"}, "ndx_ip:ndi:1111111111111111111111111111111111111111111111111111111111111111"},
		{"ndx_dev2", Origin{Type: OriginNdxIP, DeviceID: "ndi:2222222222222222222222222222222222222222222222222222222222222222"}, "ndx_ip:ndi:2222222222222222222222222222222222222222222222222222222222222222"},
	}
	unauthOrigins := []Origin{
		{Type: OriginLocal, UID: 1000, PID: &p1},
		{Type: OriginLoopback},
	}

	// Verify canonical keys and reflexivity.
	for _, x := range authOrigins {
		k, ok := x.origin.authenticatedPrincipalKey()
		if !ok || k != x.wantKey {
			t.Fatalf("%s authenticatedPrincipalKey() = (%q, %v), want (%q, true)", x.name, k, ok, x.wantKey)
		}
		if !sameAuthenticatedHandleOwner(x.origin, x.origin) {
			t.Fatalf("reflexivity violated for %s", x.name)
		}
		for _, u := range unauthOrigins {
			if sameAuthenticatedHandleOwner(x.origin, u) {
				t.Fatalf("unauthenticated caller %+v must not match authenticated holder %s", u, x.name)
			}
			if !sameAuthenticatedHandleOwner(u, x.origin) {
				t.Fatalf("unauthenticated holder %+v must preserve best-effort semantics for %s", u, x.name)
			}
		}
	}

	// Exhaustive symmetry & transitivity across all pairs and triples of authenticated origins.
	for _, x := range authOrigins {
		for _, y := range authOrigins {
			xy := sameAuthenticatedHandleOwner(x.origin, y.origin)
			yx := sameAuthenticatedHandleOwner(y.origin, x.origin)
			if xy != yx {
				t.Fatalf("symmetry violated for (%s, %s): xy=%v yx=%v", x.name, y.name, xy, yx)
			}
			wantXY := x.wantKey == y.wantKey
			if xy != wantXY {
				t.Fatalf("sameAuthenticatedHandleOwner(%s, %s) = %v, want %v", x.name, y.name, xy, wantXY)
			}
			for _, z := range authOrigins {
				yz := sameAuthenticatedHandleOwner(y.origin, z.origin)
				xz := sameAuthenticatedHandleOwner(x.origin, z.origin)
				if xy && yz && !xz {
					t.Fatalf("transitivity violated for (%s, %s, %s): xy=%v yz=%v xz=%v", x.name, y.name, z.name, xy, yz, xz)
				}
			}
		}
	}
}
