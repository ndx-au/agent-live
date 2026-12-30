package httpcompat

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
)

// limitListener wraps a net.Listener and strictly enforces max_connections
// fail-closed: once saturated, excess accepted connections are closed
// immediately without blocking Accept() or risking shutdown deadlocks.
type limitListener struct {
	net.Listener
	maxConns int
	sem      chan struct{}
	active   atomic.Int64
	rejected atomic.Uint64
	logger   *slog.Logger
}

func newLimitListener(ln net.Listener, maxConns int, logger *slog.Logger) *limitListener {
	return &limitListener{
		Listener: ln,
		maxConns: maxConns,
		sem:      make(chan struct{}, maxConns),
		logger:   logger,
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			l.active.Add(1)
			return &trackedConn{Conn: conn, parent: l}, nil
		default:
			l.rejected.Add(1)
			if l.logger != nil {
				l.logger.Warn("http connection rejected: max_connections limit reached",
					"max_connections", l.maxConns,
					"active_connections", l.active.Load(),
				)
			}
			_ = conn.Close()
		}
	}
}

func (l *limitListener) ActiveConnections() int {
	return int(l.active.Load())
}

func (l *limitListener) RejectedConnections() uint64 {
	return l.rejected.Load()
}

type trackedConn struct {
	net.Conn
	parent *limitListener
	once   sync.Once
}

// Unwrap exposes the underlying net.Conn so uds.ExtractPeerCred can inspect
// the *net.UnixConn for kernel peer credentials.
func (c *trackedConn) Unwrap() net.Conn {
	return c.Conn
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.parent.active.Add(-1)
		<-c.parent.sem
	})
	return err
}
