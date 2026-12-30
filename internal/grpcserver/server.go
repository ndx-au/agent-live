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

// Config configures a local AF_UNIX gRPC server for agentlive.v1.ChatService.
// Authentication is REQUIRED by default (InsecureNoAuth: false); disabling
// Ed25519 request verification requires explicitly setting InsecureNoAuth: true.
type Config struct {
	Hub              *hub.Hub
	Verifier         *auth.Verifier
	InsecureNoAuth   bool
	PeerPolicy       uds.PeerPolicy
	MaxConnections   int
	KeepaliveTime    time.Duration
	KeepaliveTimeout time.Duration
	KeepaliveMinTime time.Duration
	Version          string
	Endpoints        []string
	Logger           *slog.Logger
}

// Server hosts agentlive.v1.ChatService and grpc.health.v1.Health over an
// AF_UNIX listener with peercred verification, default-ON Ed25519 auth,
// connection limits, HTTP/2 keepalives, and graceful shutting_down drain.
type Server struct {
	cfg       Config
	hub       *hub.Hub
	verifier  *auth.Verifier
	logger    *slog.Logger
	grpcSrv   *grpc.Server
	healthSrv *health.Server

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

	s := &Server{
		cfg:       cfg,
		hub:       cfg.Hub,
		verifier:  cfg.Verifier,
		logger:    cfg.Logger,
		healthSrv: health.NewServer(),
	}

	if cfg.InsecureNoAuth {
		s.logger.Warn("authentication disabled via --insecure-no-auth; any allowed local UID can access chat rooms without Ed25519 keys")
	}

	s.grpcSrv = grpc.NewServer(
		grpc.Creds(uds.NewServerCredentials(cfg.PeerPolicy)),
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

// Serve accepts connections on ln (bounded by MaxConnections) until stopped.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("grpcserver: listener is nil")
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
	s.hub.Shutdown()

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
