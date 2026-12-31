package httpcompat

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

// Default operational bounds for the HTTP/1.1 JSON + SSE compatibility server.
const (
	DefaultMaxConnections    = 256
	DefaultMaxBodyBytes      = 64 * 1024 // 64 KiB raw HTTP JSON request cap
	DefaultReadHeaderTimeout = 10 * time.Second
	DefaultIdleTimeout       = 60 * time.Second
	DefaultMaxHeaderBytes    = 16 * 1024
	DefaultKeepaliveInterval = 15 * time.Second
	DefaultWaitTimeout       = 30 * time.Second

	SSEEventMessage      = "message"
	SSEEventEvicted      = "evicted"
	SSEEventReset        = "reset"
	SSEEventShuttingDown = "shutting_down"
	SSEEventError        = "error"
)

// Config configures an opt-in HTTP/1.1 JSON + SSE compatibility server.
// Ed25519 request authentication is REQUIRED by default (InsecureNoAuth: false);
// disabling it requires explicitly setting InsecureNoAuth: true.
type Config struct {
	Hub               *hub.Hub
	Verifier          *auth.Verifier
	InsecureNoAuth    bool
	PeerPolicy        uds.PeerPolicy
	MetricsHandler    http.Handler // optional; GET /v1/metrics returns 503 when nil
	MaxConnections    int
	MaxBodyBytes      int64
	MaxNoteBytes      int
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	KeepaliveInterval time.Duration
	WaitTimeout       time.Duration
	Version           string
	Logger            *slog.Logger
}

// HealthResponse is the JSON body served by GET /v1/health (OPS-03).
// It never includes message bodies, peer notes, or key material.
type HealthResponse struct {
	OK               bool   `json:"ok"`
	Status           string `json:"status"`
	EpochID          string `json:"epoch_id"`
	Version          string `json:"version"`
	AuthRequired     bool   `json:"auth_required"`
	AuthMode         string `json:"auth_mode"`
	ActiveRooms      int    `json:"active_rooms"`
	BufferedMessages uint64 `json:"buffered_messages"`
	BufferedBytes    int    `json:"buffered_bytes"`
	ActiveWaiters    int    `json:"active_waiters"`
	ActivePeers      int    `json:"active_peers"`
	EvictionsTotal   uint64 `json:"evictions_total"`
	DedupHitsTotal   uint64 `json:"dedup_hits_total"`
	UptimeMS         int64  `json:"uptime_ms"`
}

// PostBody is the strict JSON request payload for POST /v1/rooms/{room}/messages.
// Origin is intentionally excluded so callers cannot spoof server-stamped attribution.
type PostBody struct {
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	Text    string          `json:"text"`
	Kind    hub.MessageKind `json:"kind,omitempty"`
	ReplyTo uint64          `json:"reply_to,omitempty"`
	OpID    string          `json:"op_id,omitempty"`
	Note    string          `json:"note,omitempty"`
	Leave   bool            `json:"leave,omitempty"`
}

type connPeerCtxKey struct{}

type connPeer struct {
	originType hub.OriginType
	cred       uds.PeerCred
	hasCred    bool
	err        error
}

// Server serves the minimal v1 HTTP/1.1 JSON and SSE compatibility surface over
// fail-closed loopback TCP and/or hardened AF_UNIX UDS listeners.
type Server struct {
	cfg      Config
	hub      *hub.Hub
	verifier *auth.Verifier
	logger   *slog.Logger
	httpSrv  *http.Server

	baseCtx    context.Context
	cancelBase context.CancelFunc

	shuttingDown atomic.Bool

	mu        sync.Mutex
	listeners []*limitListener
}

// New constructs a configured HTTP/1.1 + SSE compatibility Server. It fails
// closed if Hub is nil or if default-ON auth is enabled without a Verifier.
func New(cfg Config) (*Server, error) {
	if cfg.Hub == nil {
		return nil, errors.New("httpcompat: hub is required")
	}
	if !cfg.InsecureNoAuth && cfg.Verifier == nil {
		return nil, errors.New("httpcompat: auth verifier is required when authentication is enabled")
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	if cfg.MaxConnections < 1 {
		return nil, fmt.Errorf("httpcompat: max_connections must be >= 1, got %d", cfg.MaxConnections)
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxBodyBytes < 1 {
		return nil, fmt.Errorf("httpcompat: max_body_bytes must be >= 1, got %d", cfg.MaxBodyBytes)
	}
	if cfg.MaxNoteBytes == 0 {
		cfg.MaxNoteBytes = hub.DefaultMaxNoteBytes
	}
	if cfg.MaxNoteBytes < 1 {
		return nil, fmt.Errorf("httpcompat: max_note_bytes must be >= 1, got %d", cfg.MaxNoteBytes)
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if cfg.WaitTimeout <= 0 {
		cfg.WaitTimeout = DefaultWaitTimeout
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	// Copy peer policy slices so caller mutations cannot affect running server.
	policy := cfg.PeerPolicy.Clone()
	if policy.OnDeny == nil && cfg.Logger != nil {
		logger := cfg.Logger
		policy.OnDeny = func(d uds.PeerDenial) {
			logger.Warn("af_unix peer rejected by peer_policy",
				"transport", "http_unix",
				"peer_uid", d.Cred.UID,
				"peer_gid", d.Cred.GID,
				"allow_uids", d.AllowedUIDs,
				"allow_gids", d.AllowedGIDs,
				"supplementary_checked", d.SupplementaryChecked,
				"supplementary_error", d.SupplementaryError,
				"reason", d.Reason,
			)
		}
	}
	cfg.PeerPolicy = policy

	baseCtx, cancelBase := context.WithCancel(context.Background())

	s := &Server{
		cfg:        cfg,
		hub:        cfg.Hub,
		verifier:   cfg.Verifier,
		logger:     cfg.Logger,
		baseCtx:    baseCtx,
		cancelBase: cancelBase,
	}

	if cfg.InsecureNoAuth {
		s.logger.Warn("http compatibility authentication disabled via --insecure-no-auth; local/loopback callers can access chat rooms without Ed25519 keys")
	}

	s.httpSrv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		// ReadTimeout and WriteTimeout MUST remain 0 so long-lived /wait
		// (up to max_local_wait) and /stream SSE connections are not aborted.
		IdleTimeout:    cfg.IdleTimeout,
		MaxHeaderBytes: DefaultMaxHeaderBytes,
		ErrorLog:       slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
		BaseContext: func(net.Listener) context.Context {
			return s.baseCtx
		},
		ConnContext: s.connContext,
	}

	return s, nil
}

// AuthRequired reports whether default-ON Ed25519 authentication is enforced.
func (s *Server) AuthRequired() bool {
	return !s.cfg.InsecureNoAuth
}

// Handler returns the HTTP handler for the compatibility routes.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// Serve accepts HTTP/1.1 connections on ln (bounded by MaxConnections) until
// stopped. It verifies defense-in-depth that ln is either an AF_UNIX listener
// or bound strictly to a loopback TCP address before serving.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("httpcompat: listener is nil")
	}
	if err := validateListenerAddr(ln.Addr()); err != nil {
		return err
	}

	limited := newLimitListener(ln, s.cfg.MaxConnections, s.logger)
	s.mu.Lock()
	if s.shuttingDown.Load() {
		s.mu.Unlock()
		_ = limited.Close()
		return nil
	}
	s.listeners = append(s.listeners, limited)
	s.mu.Unlock()

	s.logger.Info("http compatibility server listening",
		"endpoint", ln.Addr().String(),
		"network", ln.Addr().Network(),
		"auth_required", s.AuthRequired(),
		"max_connections", s.cfg.MaxConnections,
		"epoch_id", s.hub.EpochID(),
	)

	err := s.httpSrv.Serve(limited)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ActiveConnections returns the number of currently open connections across all
// listeners served by this Server.
func (s *Server) ActiveConnections() int {
	s.mu.Lock()
	lns := append([]*limitListener(nil), s.listeners...)
	s.mu.Unlock()
	total := 0
	for _, ln := range lns {
		total += ln.ActiveConnections()
	}
	return total
}

// RejectedConnections returns the cumulative count of connections rejected by
// max_connections across all listeners served by this Server.
func (s *Server) RejectedConnections() uint64 {
	s.mu.Lock()
	lns := append([]*limitListener(nil), s.listeners...)
	s.mu.Unlock()
	var total uint64
	for _, ln := range lns {
		total += ln.RejectedConnections()
	}
	return total
}

// Shutdown transitions /v1/health to 503 shutting_down, calls Hub.Shutdown() so
// all blocked /wait and /stream SSE clients wake immediately with shutting_down,
// drains in-flight HTTP requests up to ctx's deadline, falls back to Close() if
// the deadline expires, and ensures every underlying listener is closed cleanly
// (including inode-verified unlink for AF_UNIX sockets).
func (s *Server) Shutdown(ctx context.Context) error {
	if s.shuttingDown.Swap(true) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	start := time.Now()
	// Wake all blocked /wait and /stream callers cleanly before draining HTTP.
	s.hub.Shutdown()

	err := s.httpSrv.Shutdown(ctx)
	forced := false
	if err != nil {
		forced = true
		s.logger.Warn("http graceful drain deadline exceeded; forcing close",
			"drain_ms", time.Since(start).Milliseconds(),
		)
		s.cancelBase()
		_ = s.httpSrv.Close()
	} else {
		s.cancelBase()
	}

	s.mu.Lock()
	lns := append([]*limitListener(nil), s.listeners...)
	s.mu.Unlock()
	for _, ln := range lns {
		_ = ln.Close()
	}

	s.logger.Info("http compatibility server stopped",
		"forced", forced,
		"drain_ms", time.Since(start).Milliseconds(),
	)
	if forced {
		return err
	}
	return nil
}

func (s *Server) connContext(ctx context.Context, c net.Conn) context.Context {
	peer := s.inspectConnPeer(c)
	return context.WithValue(ctx, connPeerCtxKey{}, peer)
}

func (s *Server) inspectConnPeer(c net.Conn) connPeer {
	if c == nil {
		return connPeer{err: ErrUnsupportedTransport}
	}

	// Check for AF_UNIX connection (possibly wrapped in trackedConn).
	if isUnixConn(c) {
		cred, err := uds.ExtractPeerCred(c)
		if err != nil {
			return connPeer{err: err}
		}
		if !s.cfg.PeerPolicy.EvaluateAndNotify(cred) {
			return connPeer{
				err: fmt.Errorf("%w: uid=%d gid=%d", uds.ErrUnauthorizedPeer, cred.UID, cred.GID),
			}
		}
		return connPeer{
			originType: hub.OriginLocal,
			cred:       cred,
			hasCred:    true,
		}
	}

	// Check for loopback TCP connection.
	if remote := c.RemoteAddr(); remote != nil {
		if tcpAddr, ok := remote.(*net.TCPAddr); ok {
			if tcpAddr.Zone != "" {
				return connPeer{err: fmt.Errorf("%w: remote peer has non-empty zone", ErrNonLoopbackAddress)}
			}
			ip, valid := netip.AddrFromSlice(tcpAddr.IP)
			if valid {
				ip = ip.Unmap()
			}
			if valid && isStrictLoopbackIP(ip) {
				return connPeer{originType: hub.OriginLoopback}
			}
			return connPeer{err: fmt.Errorf("%w: remote peer is not loopback", ErrNonLoopbackAddress)}
		}
		if isLoopbackRemoteAddr(remote.String()) {
			return connPeer{originType: hub.OriginLoopback}
		}
		return connPeer{err: fmt.Errorf("%w: remote peer is not loopback", ErrNonLoopbackAddress)}
	}

	return connPeer{err: ErrUnsupportedTransport}
}

func isUnixConn(c net.Conn) bool {
	type unwrapper interface {
		Unwrap() net.Conn
	}
	cur := c
	for depth := 0; depth < 16 && cur != nil; depth++ {
		if _, ok := cur.(*net.UnixConn); ok {
			return true
		}
		u, ok := cur.(unwrapper)
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	if addr := c.LocalAddr(); addr != nil && (addr.Network() == "unix" || addr.Network() == "unixpacket") {
		return true
	}
	return false
}

func peerFromRequest(r *http.Request) connPeer {
	if p, ok := r.Context().Value(connPeerCtxKey{}).(connPeer); ok {
		return p
	}
	// Fallback only when Handler().ServeHTTP is invoked directly without Serve().
	if isLoopbackRemoteAddr(r.RemoteAddr) {
		return connPeer{originType: hub.OriginLoopback}
	}
	return connPeer{err: fmt.Errorf("%w: missing transport peer context", ErrNonLoopbackAddress)}
}

func buildOrigin(peer connPeer, keyID string) hub.Origin {
	if peer.originType == hub.OriginLocal {
		cred := peer.cred.Clone()
		return hub.Origin{
			Type:  hub.OriginLocal,
			UID:   cred.UID,
			PID:   cred.PID,
			KeyID: keyID,
		}
	}
	return hub.Origin{
		Type:  hub.OriginLoopback,
		KeyID: keyID,
	}
}
