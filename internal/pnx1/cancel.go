package pnx1

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrTrailingData indicates that unexpected bytes arrived on an open PNX1
// request stream after the request frame ended.
var ErrTrailingData = errors.New("pnx1: unexpected trailing data on request stream")

// WatchCancellation continuously monitors conn after ReadRequest completes and
// returns a child context that is canceled immediately if the peer closes its
// write half (EOF), resets or closes the socket, or sends any unexpected
// trailing bytes.
//
// Callers must always invoke stop to terminate the watcher goroutine cleanly
// without leaking. Calling stop is idempotent, safe from concurrent goroutines,
// and only touches the read deadline of conn so subsequent response writes and
// CloseWrite remain unaffected.
func WatchCancellation(parent context.Context, conn net.Conn) (context.Context, func()) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancelCause(parent)
	stopWatch := watchStream(conn, cancel)

	var once sync.Once
	stop := func() {
		once.Do(func() {
			stopWatch()
			cancel(nil)
		})
	}
	return ctx, stop
}

// WatchCancel continuously monitors conn after ReadRequest completes and
// invokes cancel immediately if the peer closes its write half (EOF), resets or
// closes the socket, or sends any unexpected trailing bytes.
//
// The returned stop function terminates the watcher goroutine cleanly without
// closing conn or affecting writes.
func WatchCancel(conn net.Conn, cancel context.CancelFunc) (stop func()) {
	return watchStream(conn, func(error) {
		if cancel != nil {
			cancel()
		}
	})
}

func watchStream(conn net.Conn, onCancel func(error)) func() {
	if conn == nil {
		return func() {}
	}
	var stopped atomic.Bool
	done := make(chan struct{})

	go func() {
		defer close(done)
		var buf [1]byte
		for {
			if stopped.Load() {
				return
			}
			n, err := conn.Read(buf[:])
			if stopped.Load() {
				return
			}
			if n > 0 {
				if onCancel != nil {
					onCancel(ErrTrailingData)
				}
				return
			}
			if err != nil {
				if onCancel != nil {
					onCancel(err)
				}
				return
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			stopped.Store(true)
			_ = conn.SetReadDeadline(time.Unix(1, 0))
			<-done
			_ = conn.SetReadDeadline(time.Time{})
		})
	}
}
