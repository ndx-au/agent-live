package grpcserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
)

// Default server bounds matching PRD Section 5 & FR-22.
const (
	DefaultMaxConnections   = 256
	DefaultKeepaliveTime    = 15 * time.Second
	DefaultKeepaliveTimeout = 5 * time.Second
	DefaultKeepaliveMinTime = 5 * time.Second
	DefaultMaxRecvMsgBytes  = 1 * 1024 * 1024
)

// TransportMode selects the listener transport handled by a gRPC Server.
type TransportMode string

const (
	// TransportUnix hosts gRPC over a hardened AF_UNIX Unix domain socket with
	// kernel peer-credential verification (default).
	TransportUnix TransportMode = "unix"
	// TransportLoopbackTCP hosts gRPC over a fail-closed loopback TCP listener
	// (127.0.0.0/8 or [::1]) with loopback peer verification (FR-23, SEC-01).
	TransportLoopbackTCP TransportMode = "loopback_tcp"
)

// Config configures a local AF_UNIX or opt-in loopback TCP gRPC server for
// agentlive.v1.ChatService. Authentication is REQUIRED by default
// (InsecureNoAuth: false); disabling Ed25519 request verification requires
// explicitly setting InsecureNoAuth: true.
type Config struct {
	Hub              *hub.Hub
	Verifier         *auth.Verifier
	InsecureNoAuth   bool
	Transport        TransportMode
	PeerPolicy       uds.PeerPolicy
	MaxConnections   int
	KeepaliveTime    time.Duration
	KeepaliveTimeout time.Duration
	KeepaliveMinTime time.Duration
	SkipHubShutdown  bool
	Version          string
	Endpoints        []string
	Logger           *slog.Logger
	BrokerProxy      *BrokerProxyConfig
}

// Server hosts agentlive.v1.ChatService and grpc.health.v1.Health over an
// AF_UNIX listener with peercred verification, default-ON Ed25519 auth,
// connection limits, HTTP/2 keepalives, and graceful shutting_down drain.
type Server struct {
	cfg         Config
	hub         *hub.Hub
	verifier    *auth.Verifier
	logger      *slog.Logger
	brokerProxy *BrokerProxy
	grpcSrv     *grpc.Server
	healthSrv   *health.Server

	mu         sync.Mutex
	limitedLn  *limitListener
	shuttingDn bool
}

// New constructs a configured gRPC Server. It fails closed if Hub is nil or if
// default-ON auth is active without a Verifier.
func New(cfg Config) (*Server, error) {
	if cfg.Hub == nil {
		return nil, errors.New("grpcserver: hub is required")
	}
	if !cfg.InsecureNoAuth && cfg.Verifier == nil {
		return nil, errors.New("grpcserver: auth verifier is required when authentication is enabled")
	}
	if cfg.Transport == "" {
		cfg.Transport = TransportUnix
	}
	switch cfg.Transport {
	case TransportUnix, TransportLoopbackTCP:
	default:
		return nil, fmt.Errorf("grpcserver: unsupported transport mode %q", cfg.Transport)
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	if cfg.MaxConnections < 1 {
		return nil, fmt.Errorf("grpcserver: max_connections must be >= 1, got %d", cfg.MaxConnections)
	}
	if cfg.KeepaliveTime <= 0 {
		cfg.KeepaliveTime = DefaultKeepaliveTime
	}
	if cfg.KeepaliveTimeout <= 0 {
		cfg.KeepaliveTimeout = DefaultKeepaliveTimeout
	}
	if cfg.KeepaliveMinTime <= 0 {
		cfg.KeepaliveMinTime = DefaultKeepaliveMinTime
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.Endpoints = append([]string(nil), cfg.Endpoints...)

	var brokerProxy *BrokerProxy
	if cfg.BrokerProxy != nil && cfg.BrokerProxy.Client != nil {
		var err error
		brokerProxy, err = NewBrokerProxy(*cfg.BrokerProxy)
		if err != nil {
			return nil, err
		}
	}

	s := &Server{
		cfg:         cfg,
		hub:         cfg.Hub,
		verifier:    cfg.Verifier,
		logger:      cfg.Logger,
		brokerProxy: brokerProxy,
		healthSrv:   health.NewServer(),
	}

	if cfg.InsecureNoAuth {
		if cfg.Transport == TransportLoopbackTCP {
			s.logger.Warn("authentication disabled via --insecure-no-auth; any local process on loopback TCP can access chat rooms without Ed25519 keys")
		} else {
			s.logger.Warn("authentication disabled via --insecure-no-auth; any allowed local UID can access chat rooms without Ed25519 keys")
		}
	}

	policy := cfg.PeerPolicy.Clone()
	if policy.OnDeny == nil && s.logger != nil {
		logger := s.logger
		policy.OnDeny = func(d uds.PeerDenial) {
			logger.Warn("af_unix peer rejected by peer_policy",
				"transport", cfg.Transport,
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

	creds := uds.NewServerCredentials(policy)
	if cfg.Transport == TransportLoopbackTCP {
		creds = newLoopbackServerCredentials()
	}

	s.grpcSrv = grpc.NewServer(
		grpc.Creds(creds),
		grpc.MaxRecvMsgSize(DefaultMaxRecvMsgBytes),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    cfg.KeepaliveTime,
			Timeout: cfg.KeepaliveTimeout,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             cfg.KeepaliveMinTime,
			PermitWithoutStream: true,
		}),
		grpc.ChainUnaryInterceptor(s.unaryAuthAndLogInterceptor),
		grpc.ChainStreamInterceptor(s.streamAuthAndLogInterceptor),
	)

	agentlivev1.RegisterChatServiceServer(s.grpcSrv, &chatService{server: s})
	s.healthSrv.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	s.healthSrv.SetServingStatus(agentlivev1.ChatService_ServiceDesc.ServiceName, grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s.grpcSrv, s.healthSrv)

	return s, nil
}

// AuthRequired reports whether Ed25519 request authentication is enforced.
func (s *Server) AuthRequired() bool {
	return !s.cfg.InsecureNoAuth
}

// Transport reports the server's configured transport mode.
func (s *Server) Transport() TransportMode {
	return s.cfg.Transport
}

// Serve accepts connections on ln (bounded by MaxConnections) until stopped.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("grpcserver: listener is nil")
	}
	if s.cfg.Transport == TransportLoopbackTCP && !isLoopbackTCPAddr(ln.Addr()) {
		return fmt.Errorf("%w: listener %v is not a loopback TCP address", ErrNonLoopbackAddr, ln.Addr())
	}
	limited := newLimitListener(ln, s.cfg.MaxConnections, s.logger)
	s.mu.Lock()
	if s.shuttingDn {
		s.mu.Unlock()
		_ = limited.Close()
		return nil
	}
	s.limitedLn = limited
	s.mu.Unlock()

	s.logger.Info("grpc server listening",
		"transport", string(s.cfg.Transport),
		"endpoint", ln.Addr().String(),
		"auth_required", s.AuthRequired(),
		"max_connections", s.cfg.MaxConnections,
		"epoch_id", s.hub.EpochID(),
	)

	err := s.grpcSrv.Serve(limited)
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}

// ActiveConnections returns the number of currently open connections.
func (s *Server) ActiveConnections() int {
	s.mu.Lock()
	ln := s.limitedLn
	s.mu.Unlock()
	if ln == nil {
		return 0
	}
	return ln.ActiveConnections()
}

// RejectedConnections returns the count of connections rejected by max_connections.
func (s *Server) RejectedConnections() uint64 {
	s.mu.Lock()
	ln := s.limitedLn
	s.mu.Unlock()
	if ln == nil {
		return 0
	}
	return ln.RejectedConnections()
}

// Shutdown marks grpc.health.v1.Health NOT_SERVING, shuts down the Hub so all
// blocked Wait and Watch callers receive RESPONSE_STATUS_SHUTTING_DOWN, drains
// in-flight RPCs up to ctx's deadline, falls back to Stop() if needed, and
// ensures the underlying listener is closed cleanly (inode-verified unlink).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	already := s.shuttingDn
	s.shuttingDn = true
	ln := s.limitedLn
	s.mu.Unlock()
	if already {
		return nil
	}

	start := time.Now()
	s.healthSrv.Shutdown()
	if !s.cfg.SkipHubShutdown {
		s.hub.Shutdown()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.grpcSrv.GracefulStop()
	}()

	var forced bool
	select {
	case <-done:
	case <-ctx.Done():
		forced = true
		s.logger.Warn("graceful drain deadline exceeded; forcing grpc server stop",
			"drain_ms", time.Since(start).Milliseconds(),
		)
		s.grpcSrv.Stop()
		<-done
	}

	if ln != nil {
		_ = ln.Close()
	}

	s.logger.Info("grpc server stopped",
		"forced", forced,
		"drain_ms", time.Since(start).Milliseconds(),
	)
	return nil
}
