package hub_test

import (
	"context"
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
	for h.Health().ActiveWaiters < 4 {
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
