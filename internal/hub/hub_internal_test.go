package hub

import (
	"context"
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
