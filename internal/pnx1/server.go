//go:build unix

package pnx1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

// Default operational bounds for the isolated PNX1 ingress server.
const (
	DefaultMaxConnections       = 256
	DefaultRequestReadTimeout   = 5 * time.Second
	DefaultResponseWriteTimeout = 5 * time.Second
	DefaultResponseMaxBytes     = hub.DefaultResponseMaxBytes // 512 KiB (< 1 MiB PNX1 ceiling)
	WaitMarginMS                = 2000
	MaxWaitMS                   = 20000

	maxRequestBudgetMS = 60000
	maxEchoRequestID   = 256
)

// Sentinel errors returned by Server configuration and ingress config parsing.
var (
	ErrPeerPolicyRequired = errors.New("pnx1: ingress peer policy requires at least one allowed UID or GID")
	ErrIngressConfig      = errors.New("pnx1: invalid ndx-ip ingress config")
)

// ServerConfig configures an isolated PNX1 Unix-stream ingress server (FR-25..FR-29, SEC-04).
type ServerConfig struct {
	Hub                  *hub.Hub
	PeerPolicy           uds.PeerPolicy
	AllowPeers           []string
	MaxConnections       int
	RequestReadTimeout   time.Duration
	ResponseWriteTimeout time.Duration
	ResponseMaxBytes     int
	Logger               *slog.Logger
}

type connState struct {
	conn    net.Conn
	reading bool
}

// Server serves capability-separated C1/C2 agent-live Hub routes over an
// isolated AF_UNIX PNX1 listener fed by ndx-netd --ingress.
type Server struct {
	cfg        ServerConfig
	hub        *hub.Hub
	allowPeers map[string]struct{}
	logger     *slog.Logger

	sem      chan struct{}
	active   atomic.Int64
	rejected atomic.Uint64

	forceCtx    context.Context
	forceCancel context.CancelFunc

	mu           sync.Mutex
	ln           net.Listener
	serving      bool
	shuttingDown bool
	conns        map[net.Conn]*connState
	connWG       sync.WaitGroup
}

// NewServer validates cfg fail-closed and constructs a PNX1 ingress Server.
// It requires a non-nil Hub, an explicit ingress PeerPolicy (at least one
// AllowedUID or AllowedGID so ingress never silently inherits local user
// access), and valid canonical ndi: device IDs in AllowPeers.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Hub == nil {
		return nil, errors.New("pnx1: hub is required")
	}
	if len(cfg.PeerPolicy.AllowedUIDs) == 0 && len(cfg.PeerPolicy.AllowedGIDs) == 0 {
		return nil, ErrPeerPolicyRequired
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	if cfg.MaxConnections < 1 {
		return nil, fmt.Errorf("pnx1: max_connections must be >= 1, got %d", cfg.MaxConnections)
	}
	if cfg.RequestReadTimeout == 0 {
		cfg.RequestReadTimeout = DefaultRequestReadTimeout
	}
	if cfg.RequestReadTimeout < 0 {
		return nil, fmt.Errorf("pnx1: request_read_timeout must be > 0, got %s", cfg.RequestReadTimeout)
	}
	if cfg.ResponseWriteTimeout == 0 {
		cfg.ResponseWriteTimeout = DefaultResponseWriteTimeout
	}
	if cfg.ResponseWriteTimeout < 0 {
		return nil, fmt.Errorf("pnx1: response_write_timeout must be > 0, got %s", cfg.ResponseWriteTimeout)
	}
	if cfg.ResponseMaxBytes == 0 {
		cfg.ResponseMaxBytes = DefaultResponseMaxBytes
	}
	if cfg.ResponseMaxBytes < 1 || cfg.ResponseMaxBytes > MaxResponse {
		return nil, fmt.Errorf("pnx1: response_max_bytes must be in [1, %d], got %d", MaxResponse, cfg.ResponseMaxBytes)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	// Defensively clone peer policy slices so caller mutations cannot alter enforcement.
	cfg.PeerPolicy = cfg.PeerPolicy.Clone()
	if cfg.PeerPolicy.OnDeny == nil && cfg.Logger != nil {
		logger := cfg.Logger
		cfg.PeerPolicy.OnDeny = func(d uds.PeerDenial) {
			logger.Warn("pnx1 connection rejected: unauthorized peer credentials",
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

	allowPeers := make(map[string]struct{}, len(cfg.AllowPeers))
	for _, raw := range cfg.AllowPeers {
		canonical, err := ParseDeviceID(raw)
		if err != nil {
			return nil, fmt.Errorf("pnx1: invalid allow_peer %q: %w", raw, err)
		}
		allowPeers[canonical] = struct{}{}
	}
	cfg.AllowPeers = append([]string(nil), cfg.AllowPeers...)

	forceCtx, forceCancel := context.WithCancel(context.Background())

	return &Server{
		cfg:         cfg,
		hub:         cfg.Hub,
		allowPeers:  allowPeers,
		logger:      cfg.Logger,
		sem:         make(chan struct{}, cfg.MaxConnections),
		forceCtx:    forceCtx,
		forceCancel: forceCancel,
		conns:       make(map[net.Conn]*connState),
	}, nil
}

// Serve accepts connections on ln (typically a hardened *uds.Listener) until
// Shutdown is called or ln encounters a fatal accept error.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("pnx1: listener is nil")
	}

	s.mu.Lock()
	if s.shuttingDown {
		s.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	if s.serving {
		s.mu.Unlock()
		return errors.New("pnx1: server already serving")
	}
	s.ln = ln
	s.serving = true
	s.mu.Unlock()

	s.logger.Info("pnx1 ingress server listening",
		"endpoint", ln.Addr().String(),
		"max_connections", s.cfg.MaxConnections,
		"allow_peers_count", len(s.allowPeers),
		"epoch_id", s.hub.EpochID(),
	)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isShuttingDown() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		select {
		case s.sem <- struct{}{}:
			s.mu.Lock()
			if s.shuttingDown {
				s.mu.Unlock()
				<-s.sem
				_ = conn.Close()
				return nil
			}
			state := &connState{conn: conn, reading: true}
			s.conns[conn] = state
			s.connWG.Add(1)
			s.active.Add(1)
			s.mu.Unlock()

			go func() {
				defer func() {
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
					s.active.Add(-1)
					<-s.sem
					s.connWG.Done()
				}()
				s.handleConn(conn, state)
			}()
		default:
			s.rejected.Add(1)
			s.logger.Warn("pnx1 connection rejected: max_connections limit reached",
				"max_connections", s.cfg.MaxConnections,
				"active_connections", s.active.Load(),
			)
			_ = conn.Close()
		}
	}
}

func (s *Server) isShuttingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shuttingDown
}

// ActiveConnections returns the count of currently open PNX1 connections.
func (s *Server) ActiveConnections() int {
	return int(s.active.Load())
}

// RejectedConnections returns the count of connections rejected due to MaxConnections.
func (s *Server) RejectedConnections() uint64 {
	return s.rejected.Load()
}

// Shutdown stops accepting new connections, aborts idle pre-frame connections,
// shuts down the shared Hub so all blocked PNX1 Wait handlers wake cleanly with
// status "shutting_down", drains in-flight exchanges up to ctx's deadline, and
// closes the listener (triggering inode-verified unlink for *uds.Listener).
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.shuttingDown {
		s.mu.Unlock()
		return nil
	}
	s.shuttingDown = true
	ln := s.ln
	idleConns := make([]net.Conn, 0, len(s.conns))
	for c, st := range s.conns {
		if st.reading {
			idleConns = append(idleConns, c)
		}
	}
	s.mu.Unlock()

	start := time.Now()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range idleConns {
		_ = c.Close()
	}

	// Wake all blocked Hub.Wait handlers so they emit HTTP 200 status="shutting_down".
	s.hub.Shutdown()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.connWG.Wait()
	}()

	var forced bool
	select {
	case <-done:
	case <-ctx.Done():
		forced = true
		s.logger.Warn("pnx1 graceful drain deadline exceeded; forcing connection close",
			"drain_ms", time.Since(start).Milliseconds(),
		)
		s.forceCancel()
		s.mu.Lock()
		rem := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			rem = append(rem, c)
		}
		s.mu.Unlock()
		for _, c := range rem {
			_ = c.Close()
		}
		<-done
	}

	s.forceCancel()
	s.logger.Info("pnx1 ingress server stopped",
		"forced", forced,
		"drain_ms", time.Since(start).Milliseconds(),
	)
	return nil
}

func (s *Server) handleConn(conn net.Conn, state *connState) {
	defer func() { _ = conn.Close() }()

	// SEC-03 / SEC-04: Enforce dedicated ndx-netd kernel peer credentials BEFORE
	// reading a single byte from the stream.
	cred, err := uds.ExtractPeerCred(conn)
	if err != nil {
		s.logger.Warn("pnx1 connection rejected: peer credentials unavailable",
			"error", err.Error(),
		)
		return
	}
	if !s.cfg.PeerPolicy.EvaluateAndNotify(cred) {
		return
	}

	// Read exactly one PNX1 request frame with a bounded header/body read timeout.
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.RequestReadTimeout))
	meta, body, err := ReadRequest(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		if !s.isShuttingDown() {
			s.logger.Warn("pnx1 invalid request frame",
				"peer_uid", cred.UID,
				"error", err.Error(),
			)
		}
		return
	}

	s.mu.Lock()
	if s.shuttingDown {
		// Shutdown may already have begun closing pre-frame connections.
		s.mu.Unlock()
		return
	}
	state.reading = false
	s.mu.Unlock()

	start := time.Now()

	// Continuously monitor the open request stream for peer EOF/RST or trailing bytes.
	watchCtx, stopWatch := WatchCancellation(s.forceCtx, conn)
	defer stopWatch()

	reqCtx := watchCtx
	var cancelBudget context.CancelFunc
	if meta.RemainingMS > WaitMarginMS {
		budgetMS := meta.RemainingMS
		if budgetMS > maxRequestBudgetMS {
			budgetMS = maxRequestBudgetMS
		}
		reqCtx, cancelBudget = context.WithTimeout(watchCtx, time.Duration(budgetMS)*time.Millisecond)
		defer cancelBudget()
	}

	// Defense-in-depth --allow-peer check BEFORE touching Hub (FR-29).
	if len(s.allowPeers) > 0 {
		if _, allowed := s.allowPeers[meta.Peer.DeviceID]; !allowed {
			stopWatch()
			respMeta, respBody := s.buildErrorResponse(meta, 403, "forbidden", "peer device_id is not allowlisted")
			s.writeFinalResponse(conn, meta, respMeta, respBody, start, dispatchLogInfo{
				errorCode: "peer_not_allowlisted",
			})
			return
		}
	}

	respMeta, respBody, logInfo, aborted := s.dispatch(reqCtx, meta, body)
	peerCanceled := watchCtx.Err() != nil
	cancelCause := context.Cause(watchCtx)
	if cancelCause == nil && aborted {
		cancelCause = reqCtx.Err()
	}
	stopWatch()

	// If the peer closed/reset the stream or sent trailing bytes mid-dispatch,
	// do not write a response onto the canceled stream.
	if aborted || peerCanceled {
		causeStr := "canceled"
		if cancelCause != nil {
			causeStr = cancelCause.Error()
		}
		s.logger.Info("pnx1 request canceled by peer stream",
			"peer_device_id", meta.Peer.DeviceID,
			"service", meta.Service.Name,
			"consequence", meta.Service.Consequence,
			"method", meta.Request.Method,
			"path", meta.Request.Path,
			"room", logInfo.room,
			"cause", causeStr,
			"duration_ms", time.Since(start).Milliseconds(),
		)
		return
	}

	s.writeFinalResponse(conn, meta, respMeta, respBody, start, logInfo)
}

func (s *Server) writeFinalResponse(conn net.Conn, reqMeta RequestMeta, respMeta ResponseMeta, respBody []byte, start time.Time, info dispatchLogInfo) {
	if len(respBody) > MaxResponse {
		respMeta, respBody = s.buildErrorResponse(reqMeta, 500, "response_too_large", "serialized response exceeds PNX1 1 MiB ceiling")
		info.errorCode = "response_too_large"
	}

	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.ResponseWriteTimeout))
	writeErr := WriteResponseAndCloseWrite(conn, respMeta, respBody)
	_ = conn.SetWriteDeadline(time.Time{})

	// SEC-05: Structured logging strictly excludes message text, peer note, and credentials.
	attrs := []any{
		"peer_device_id", reqMeta.Peer.DeviceID,
		"service", reqMeta.Service.Name,
		"consequence", reqMeta.Service.Consequence,
		"method", reqMeta.Request.Method,
		"path", reqMeta.Request.Path,
		"status", respMeta.Status,
		"response_bytes", len(respBody),
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if info.room != "" {
		attrs = append(attrs, "room", info.room)
	}
	if info.seq > 0 {
		attrs = append(attrs, "seq", info.seq)
	}
	if info.deduplicated {
		attrs = append(attrs, "deduplicated", true)
	}
	if info.waitStatus != "" {
		attrs = append(attrs, "wait_status", info.waitStatus)
	}
	if info.errorCode != "" {
		attrs = append(attrs, "error_code", info.errorCode)
	}
	if writeErr != nil {
		attrs = append(attrs, "write_error", writeErr.Error())
		s.logger.Warn("pnx1 response write failed", attrs...)
		return
	}
	if respMeta.Status >= 400 {
		s.logger.Warn("pnx1 request rejected", attrs...)
		return
	}
	s.logger.Info("pnx1 request completed", attrs...)
}

// ClampWaitMS computes the bounded wait duration in milliseconds per FR-29:
//   - If remainingMS <= 2000: returns 0 (non-blocking 0ms poll).
//   - Otherwise: returns min(timeoutMS, remainingMS - 2000, 20000).
func ClampWaitMS(timeoutMS, remainingMS uint64) uint64 {
	if remainingMS <= WaitMarginMS {
		return 0
	}
	budget := remainingMS - WaitMarginMS
	if budget > MaxWaitMS {
		budget = MaxWaitMS
	}
	if timeoutMS < budget {
		return timeoutMS
	}
	return budget
}

// IngressRoute matches upstream github.com/ndx-au/ndx-ip ingress.Route.
type IngressRoute struct {
	Service
	Target            string  `json:"target"`
	ExpectedTargetUID *uint32 `json:"expected_target_uid,omitempty"`
}

// ParseIngressConfig validates an ndx-netd ingress JSON configuration strictly
// matching upstream github.com/ndx-au/ndx-ip ingress.ParseConfig (zero nulls,
// zero unknown or duplicate keys, valid C1/C2 services, distinct overlay ports,
// absolute clean non-NUL target socket paths < 104 bytes).
func ParseIngressConfig(data []byte) ([]IngressRoute, error) {
	if err := validateIngressJSONTokens(data); err != nil {
		return nil, err
	}

	var cfg struct {
		Services []IngressRoute `json:"services"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIngressConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing content", ErrIngressConfig)
	}
	if len(cfg.Services) == 0 {
		return nil, fmt.Errorf("%w: ingress requires at least one service", ErrIngressConfig)
	}

	usedPorts := make(map[uint16]bool, len(cfg.Services))
	for i, r := range cfg.Services {
		if !r.Service.Valid() {
			return nil, fmt.Errorf("%w: service[%d] %q violates PNX1 service invariants", ErrIngressConfig, i, r.Name)
		}
		if usedPorts[r.Port] {
			return nil, fmt.Errorf("%w: duplicate overlay port %d", ErrIngressConfig, r.Port)
		}
		if !filepath.IsAbs(r.Target) || filepath.Clean(r.Target) != r.Target || strings.ContainsRune(r.Target, 0) {
			return nil, fmt.Errorf("%w: service[%d] target %q must be a clean absolute path without NUL", ErrIngressConfig, i, r.Target)
		}
		if len(r.Target) >= uds.MaxSunPathLen {
			return nil, fmt.Errorf("%w: service[%d] target %q exceeds portable sun_path limit (< %d bytes)", ErrIngressConfig, i, r.Target, uds.MaxSunPathLen)
		}
		usedPorts[r.Port] = true
	}
	return cfg.Services, nil
}

// validateIngressJSONTokens rejects any JSON null token, non-canonical key
// casing, duplicate object keys, or unknown keys anywhere in an ingress config.
func validateIngressJSONTokens(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	top, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIngressConfig, err)
	}
	if d, ok := top.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: root must be a JSON object", ErrIngressConfig)
	}

	seenTop := make(map[string]bool)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrIngressConfig, err)
		}
		key, ok := kTok.(string)
		if !ok || key != "services" {
			return fmt.Errorf("%w: unknown top-level key %v", ErrIngressConfig, kTok)
		}
		if seenTop[key] {
			return fmt.Errorf("%w: duplicate top-level key %q", ErrIngressConfig, key)
		}
		seenTop[key] = true

		arrStart, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrIngressConfig, err)
		}
		if arrStart == nil {
			return fmt.Errorf("%w: invalid null in ingress config", ErrIngressConfig)
		}
		if d, ok := arrStart.(json.Delim); !ok || d != '[' {
			return fmt.Errorf("%w: services must be an array", ErrIngressConfig)
		}

		for dec.More() {
			if err := validateIngressRouteObject(dec); err != nil {
				return err
			}
		}
		endArr, err := dec.Token()
		if err != nil || endArr != json.Delim(']') {
			return fmt.Errorf("%w: unterminated services array", ErrIngressConfig)
		}
	}

	endObj, err := dec.Token()
	if err != nil || endObj != json.Delim('}') {
		return fmt.Errorf("%w: unterminated root object", ErrIngressConfig)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected trailing token", ErrIngressConfig)
	}
	return nil
}

func validateIngressRouteObject(dec *json.Decoder) error {
	start, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIngressConfig, err)
	}
	if start == nil {
		return fmt.Errorf("%w: invalid null in ingress config", ErrIngressConfig)
	}
	if d, ok := start.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: service entry must be an object", ErrIngressConfig)
	}

	seen := make(map[string]bool)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrIngressConfig, err)
		}
		key, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("%w: expected string key", ErrIngressConfig)
		}
		switch key {
		case "name", "action", "consequence", "port", "protocol", "target", "expected_target_uid":
		default:
			return fmt.Errorf("%w: unknown service key %q", ErrIngressConfig, key)
		}
		if seen[key] {
			return fmt.Errorf("%w: duplicate service key %q", ErrIngressConfig, key)
		}
		seen[key] = true

		val, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrIngressConfig, err)
		}
		if val == nil {
			return fmt.Errorf("%w: invalid null for key %q", ErrIngressConfig, key)
		}
		if _, isDelim := val.(json.Delim); isDelim {
			return fmt.Errorf("%w: unexpected nested structure for key %q", ErrIngressConfig, key)
		}
	}

	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return fmt.Errorf("%w: unterminated service object", ErrIngressConfig)
	}
	return nil
}
