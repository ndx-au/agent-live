package hub_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
)

func TestHubConcurrencyRaceAndZeroGoroutineLeaks(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	h, err := hub.New(hub.Config{
		MaxRooms:       32,
		MaxMsgsPerRoom: 50,
		RoomIdleTTL:    200 * time.Millisecond,
		ReapInterval:   25 * time.Millisecond,
		WorkingLease:   150 * time.Millisecond,
		TimeoutGrace:   50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	rooms := []string{"alpha", "beta", "gamma", "delta"}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	// Concurrent posters across rooms (including op_id retries).
	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(100+id), fmt.Sprintf("poster-%d", id))
			for i := 0; i < 40; i++ {
				room := rooms[(id+i)%len(rooms)]
				opID := ""
				if i%4 == 0 {
					opID = fmt.Sprintf("op-%d-%d", id, i/4)
				}
				_, _ = h.Post(hub.PostRequest{
					Room:   room,
					From:   fmt.Sprintf("poster-%d", id),
					Text:   fmt.Sprintf("msg %d from %d", i, id),
					OpID:   opID,
					Origin: orig,
				})
				if i%10 == 0 {
					_, _ = h.Leave(hub.LeaveRequest{Room: room, From: fmt.Sprintf("poster-%d", id), Origin: orig})
				}
			}
		}(p)
	}

	// Concurrent multi-room waiters (some completing, some timing out, some cancelled).
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(200+id), fmt.Sprintf("waiter-%d", id))
			cursors := []hub.RoomCursor{
				{Room: rooms[id%len(rooms)], Since: 0},
				{Room: rooms[(id+1)%len(rooms)], Since: 0},
			}
			for iter := 0; iter < 10; iter++ {
				wCtx, wCancel := context.WithTimeout(ctx, 40*time.Millisecond)
				resp, err := h.Wait(wCtx, hub.WaitRequest{
					Rooms:       cursors,
					From:        fmt.Sprintf("waiter-%d", id),
					Timeout:     30 * time.Millisecond,
					ExcludeFrom: fmt.Sprintf("poster-%d", id%2),
					Origin:      orig,
				})
				wCancel()
				if err != nil {
					continue
				}
				if resp.Status == hub.StatusShuttingDown {
					return
				}
				for i := range cursors {
					if cs, ok := resp.Cursors[cursors[i].Room]; ok {
						cursors[i].Since = cs.NextSeq
					}
				}
			}
		}(w)
	}

	// Concurrent streaming watchers + readers + reapers.
	for s := 0; s < 4; s++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(300+id), fmt.Sprintf("watcher-%d", id))
			wCtx, wCancel := context.WithTimeout(ctx, 120*time.Millisecond)
			defer wCancel()
			_ = h.Watch(wCtx, hub.WatchRequest{
				Rooms:  []hub.RoomCursor{{Room: rooms[id%len(rooms)], Since: 0}},
				From:   fmt.Sprintf("watcher-%d", id),
				Origin: orig,
			}, func(ev hub.WatchEvent) error {
				if ev.Status == hub.StatusShuttingDown {
					return nil
				}
				return nil
			})
		}(s)
	}

	// Concurrent Read / Tail / ListRooms / Who / Health / ReapIdle.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			room := rooms[i%len(rooms)]
			_, _ = h.Read(hub.ReadRequest{Room: room, Since: 0, Limit: 10})
			_, _ = h.Tail(hub.TailRequest{Room: room, Limit: 5})
			_ = h.ListRooms()
			_, _ = h.Who(room)
			_ = h.Health()
			_ = h.ReapIdle()
			time.Sleep(2 * time.Millisecond)
		}
	}()

	wg.Wait()
	cancel()

	// Exercise Shutdown wakeup under live concurrent waiters.
	var sdWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		sdWG.Add(1)
		go func(id int) {
			defer sdWG.Done()
			resp, err := h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "alpha", FromLatest: true}},
				From:    fmt.Sprintf("sd-%d", id),
				Timeout: 30 * time.Second,
				Origin:  localOrigin(1000, uint32(400+id), "sd"),
			})
			if err != nil {
				t.Errorf("shutdown waiter %d returned err: %v", id, err)
			} else if resp.Status != hub.StatusShuttingDown {
				t.Errorf("shutdown waiter %d status=%q, want shutting_down", id, resp.Status)
			}
		}(i)
	}
	sdDeadline := time.Now().Add(2 * time.Second)
	for h.Health().ActiveWaiters < 4 {
		if time.Now().After(sdDeadline) {
			t.Fatalf("timed out waiting for 4 shutdown waiters, got %d", h.Health().ActiveWaiters)
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.Shutdown()
	sdWG.Wait()

	if snap := h.Health(); snap.ActiveWaiters != 0 || !snap.ShuttingDown {
		t.Fatalf("post-shutdown health unexpected: %+v", snap)
	}

	// Verify no goroutines leaked (background reaper and all waiters exited).
	deadline := time.Now().Add(1 * time.Second)
	for runtime.NumGoroutine() > baseGoroutines+2 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak suspected: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// TestHighWaterOverflowRotationAndHandleReservationRace exercises concurrent
// room churn, clear/clear-all/reap overflow epoch rotations, epoch-bearing and
// bare-numeric Wait/Watch loops, and cross-origin FR-46 handle contention under
// -race with zero goroutine leaks.
func TestHighWaterOverflowRotationAndHandleReservationRace(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	h, err := hub.New(hub.Config{
		MaxRooms:       4,
		MaxMsgsPerRoom: 32,
		RoomIdleTTL:    20 * time.Millisecond,
		ReapInterval:   10 * time.Millisecond,
		WorkingLease:   40 * time.Millisecond,
		TimeoutGrace:   20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	// 1. Seed a live room that remains active across churn & overflow rotations.
	originLive := localOrigin(1000, 10, "live-key")
	if _, err := h.Post(hub.PostRequest{Room: "live-keep", From: "keeper", Text: "seed", Origin: originLive}); err != nil {
		t.Fatal(err)
	}

	// 2. Churn goroutines: create, post, clear single rooms, clear-all, and reap
	// across distinct room names to trigger repeated overflow epoch_id rotations.
	for c := 0; c < 3; c++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(20+id), fmt.Sprintf("churn-key-%d", id))
			for i := 0; i < 30; i++ {
				room := fmt.Sprintf("churn-%d-%d", id, i%8)
				_, _ = h.Post(hub.PostRequest{
					Room:   room,
					From:   fmt.Sprintf("churner-%d", id),
					Text:   fmt.Sprintf("c-%d-%d", id, i),
					Leave:  true,
					Origin: orig,
				})
				if i%2 == 0 {
					_, _ = h.Clear(hub.ClearRequest{Room: room})
				}
				if i%11 == 0 {
					_ = h.ReapIdle()
				}
			}
		}(c)
	}

	// 3. Concurrent epoch-bearing Wait and Watch loops observing overflow rotations.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(50+id), fmt.Sprintf("wait-key-%d", id))
			for iter := 0; iter < 15; iter++ {
				ep := h.EpochID()
				wCtx, wCancel := context.WithTimeout(ctx, 25*time.Millisecond)
				resp, err := h.Wait(wCtx, hub.WaitRequest{
					Rooms:         []hub.RoomCursor{{Room: "live-keep", FromLatest: true}},
					From:          fmt.Sprintf("ep-waiter-%d", id),
					ExpectedEpoch: ep,
					Timeout:       20 * time.Millisecond,
					Origin:        orig,
				})
				wCancel()
				if err != nil {
					continue
				}
				if resp.Status == hub.StatusReset && !resp.CursorReset {
					t.Errorf("Wait returned StatusReset without CursorReset=true: %+v", resp)
				}
			}
		}(w)
	}

	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			orig := localOrigin(1000, uint32(70+id), fmt.Sprintf("watch-key-%d", id))
			for iter := 0; iter < 8; iter++ {
				ep := h.EpochID()
				wCtx, wCancel := context.WithTimeout(ctx, 25*time.Millisecond)
				_ = h.Watch(wCtx, hub.WatchRequest{
					Rooms:         []hub.RoomCursor{{Room: "live-keep", FromLatest: true}},
					From:          fmt.Sprintf("ep-watcher-%d", id),
					ExpectedEpoch: ep,
					Origin:        orig,
				}, func(ev hub.WatchEvent) error {
					if ev.EpochID == "" {
						t.Errorf("WatchEvent emitted empty epoch_id: %+v", ev)
					}
					return nil
				})
				wCancel()
			}
		}(s)
	}

	// 4. Concurrent FR-46 active-handle anti-spoofing contention:
	// originA holds "contested" (plus concurrent handles "multi-1", "multi-2") and
	// periodically releases via Leave; originB concurrently attempts Post/Wait/Watch/Leave
	// against "contested" and verifies only nil or ErrHandleInUse/ErrResourceExhausted.
	originA := localOrigin(1000, 90, "owner-a")
	originB := localOrigin(1000, 91, "contender-b")
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = h.Post(hub.PostRequest{Room: "live-keep", From: "contested", Text: "a", Origin: originA})
			_, _ = h.Post(hub.PostRequest{Room: "live-keep", From: "multi-1", Text: "m1", Origin: originA})
			_, _ = h.Post(hub.PostRequest{Room: "live-keep", From: "multi-2", Text: "m2", Origin: originA})
			if i%5 == 0 {
				_, _ = h.Leave(hub.LeaveRequest{Room: "live-keep", From: "contested", Origin: originA})
			}
		}
		_, _ = h.Leave(hub.LeaveRequest{Room: "live-keep", From: "contested", Origin: originA})
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, err := h.Post(hub.PostRequest{Room: "live-keep", From: "contested", Text: "b", OpID: fmt.Sprintf("b-op-%d", i), Origin: originB})
			if err != nil && !errors.Is(err, hub.ErrHandleInUse) && !errors.Is(err, hub.ErrResourceExhausted) {
				t.Errorf("unexpected contender Post error: %v", err)
			}
			_, err = h.Wait(context.Background(), hub.WaitRequest{
				Rooms:   []hub.RoomCursor{{Room: "live-keep", FromLatest: true}},
				From:    "contested",
				Timeout: 0,
				Origin:  originB,
			})
			if err != nil && !errors.Is(err, hub.ErrHandleInUse) && !errors.Is(err, hub.ErrResourceExhausted) {
				t.Errorf("unexpected contender Wait error: %v", err)
			}
			_, err = h.Leave(hub.LeaveRequest{Room: "live-keep", From: "contested", Origin: originB})
			if err != nil && !errors.Is(err, hub.ErrHandleInUse) {
				t.Errorf("unexpected contender Leave error: %v", err)
			}
		}
	}()

	// 5. Concurrent readers of EpochID / Read / Tail / ListRooms / Who / Health.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ep := h.EpochID()
			if len(ep) != 32 {
				t.Errorf("invalid EpochID length %d (%q)", len(ep), ep)
			}
			_, _ = h.Read(hub.ReadRequest{Room: "live-keep", Since: 0, ExpectedEpoch: ep})
			_, _ = h.Tail(hub.TailRequest{Room: "live-keep", Limit: 5, ExpectedEpoch: ep})
			_ = h.ListRooms()
			_, _ = h.Who("live-keep")
			_ = h.Health()
		}
	}()

	wg.Wait()
	cancel()
	h.Shutdown()

	deadline := time.Now().Add(1 * time.Second)
	for runtime.NumGoroutine() > baseGoroutines+2 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak suspected after overflow/handle race test: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}
