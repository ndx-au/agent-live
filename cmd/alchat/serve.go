package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/cli"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/metrics"
	"github.com/ndx-au/agent-live/internal/platform"
	"github.com/ndx-au/agent-live/internal/pnx1"
	"github.com/ndx-au/agent-live/internal/uds"
)

func runServe(args []string, stdout, stderr io.Writer) int {
	cfg, err := config.LoadServeConfig(args, config.LoadOptions{
		FlagOutput: stderr,
	})
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "alchat serve: invalid configuration: %s\n", cli.SanitizeError(err))
		return 1
	}

	logger := newServeLogger(stderr, cfg.LogFormat, cfg.LogLevel)

	// SEC-01: Enforce fail-closed default-ON Ed25519 startup BEFORE binding any
	// socket. The daemon reads ONLY authorized_keys.json (never keys/*.key.enc).
	var verifier *auth.Verifier
	if !cfg.InsecureNoAuth {
		verifier, err = auth.NewVerifierFromDir(cfg.ConfigDir, auth.VerifierConfig{
			NonceCacheMax: cfg.AuthNonceCacheMax,
		})
		if err != nil {
			logger.Error("refusing to start without valid authorized_keys.json",
				"config_dir", cfg.ConfigDir,
				"error", err.Error(),
			)
			fmt.Fprintf(stderr, "alchat serve: authentication is required by default, but failed to load %s: %v\n"+
				"Run 'alchat init' or 'alchat key gen' to create authorized keys, or pass --insecure-no-auth explicitly for unauthenticated local use.\n",
				auth.RegistryPath(cfg.ConfigDir), err)
			return 1
		}
		if verifier.ActiveKeyCount() == 0 {
			logger.Error("refusing to start with zero active keys in authorized_keys.json",
				"config_dir", cfg.ConfigDir,
			)
			fmt.Fprintf(stderr, "alchat serve: %s contains zero active (non-revoked) keys.\n"+
				"Run 'alchat init' or 'alchat key gen' to authorize a harness key, or pass --insecure-no-auth explicitly.\n",
				auth.RegistryPath(cfg.ConfigDir))
			return 1
		}
	}

	// ADR 0001 / Section 1.1: Wire GOMEMLIMIT cleanly without clobbering an
	// explicit GOMEMLIMIT environment variable when --memory-limit is unset.
	if memLim, apply := config.EffectiveMemoryLimit(cfg, os.LookupEnv); apply {
		debug.SetMemoryLimit(memLim)
	}
	effectiveMemLimit := debug.SetMemoryLimit(-1)

	h, err := hub.New(cfg.Hub)
	if err != nil {
		logger.Error("failed to initialize hub", "error", err.Error())
		fmt.Fprintf(stderr, "alchat serve: hub init failed: %v\n", err)
		return 1
	}

	// Acquire AF_UNIX listener: honor service-manager socket activation
	// (systemd LISTEN_FDS or macOS launchd FD handoff) before self-binding.
	var (
		ln               *uds.Listener
		activationSource = "self"
		activationName   string
	)
	activated, err := platform.ActivateSocket(platform.ActivateOptions{})
	if err != nil {
		h.Shutdown()
		logger.Error("socket activation failed", "error", err.Error())
		fmt.Fprintf(stderr, "alchat serve: socket activation failed: %v\n", err)
		return 1
	}
	if activated != nil {
		ln = activated.Listener
		activationSource = activated.Source
		activationName = activated.Name
	} else {
		ln, err = uds.Listen(uds.ListenOptions{
			SocketPath:  cfg.SocketPath,
			SharedGroup: cfg.SharedGroup,
			SocketMode:  cfg.SocketMode,
		})
		if err != nil {
			h.Shutdown()
			logger.Error("failed to bind hardened AF_UNIX socket",
				"socket", cfg.SocketPath,
				"error", err.Error(),
			)
			fmt.Fprintf(stderr, "alchat serve: bind %s failed: %v\n", cfg.SocketPath, err)
			return 1
		}
	}

	// Primary listener is acquired. From here every failure path MUST close
	// every already-bound listener (inode-verified unlink for owned UDS paths)
	// so no orphaned sockets are left behind.
	ts := &transportSet{primary: ln}
	failStartup := func(msg string, err error) int {
		ts.closeAll()
		h.Shutdown()
		logger.Error(msg, "error", err.Error())
		fmt.Fprintf(stderr, "alchat serve: %s: %v\n", msg, err)
		return 1
	}

	// Optional M2 listeners (FR-23, FR-24, FR-32). Addresses were already
	// validated fail-closed by config.LoadServeConfig before any bind; the
	// Listen* helpers re-validate defensively before calling net.Listen.
	if cfg.HTTPSocket != "" {
		httpUnixLn, err := httpcompat.ListenUnix(uds.ListenOptions{
			SocketPath:  cfg.HTTPSocket,
			SharedGroup: cfg.SharedGroup,
			SocketMode:  cfg.SocketMode,
		})
		if err != nil {
			return failStartup("bind http socket failed", err)
		}
		ts.httpUnix = httpUnixLn
	}
	if cfg.GRPCListen != "" {
		grpcTCPLn, err := grpcserver.ListenLoopbackTCP(cfg.GRPCListen)
		if err != nil {
			return failStartup("bind loopback grpc listener failed", err)
		}
		ts.grpcTCP = grpcTCPLn
	}
	if cfg.HTTPListen != "" {
		httpTCPLn, err := httpcompat.ListenLoopbackTCP(cfg.HTTPListen)
		if err != nil {
			return failStartup("bind loopback http listener failed", err)
		}
		ts.httpTCP = httpTCPLn
	}
	if cfg.NDXIngressSocket != "" {
		ndxIngressLn, err := uds.Listen(uds.ListenOptions{
			SocketPath:  cfg.NDXIngressSocket,
			SharedGroup: cfg.SharedGroup,
			SocketMode:  cfg.SocketMode,
		})
		if err != nil {
			return failStartup("bind ndx-ingress socket failed", err)
		}
		ts.ndxIngress = ndxIngressLn
	}

	endpoints := ts.endpoints()
	peerPolicy := uds.PeerPolicy{
		AllowedUIDs: cfg.AllowUIDs,
		AllowedGIDs: cfg.AllowGIDs,
	}

	// One shared Hub + one shared Verifier + one metrics Registry across every
	// active transport (OPS-03). Hub shutdown is coordinated once by runServe.
	reg, err := metrics.New(metrics.Config{Hub: h, Verifier: verifier})
	if err != nil {
		return failStartup("metrics init failed", err)
	}

	var brokerProxyCfg *grpcserver.BrokerProxyConfig
	var brokerClient *brokerclient.Client
	if cfg.NDXBrokerSocket != "" {
		brokerClient, err = brokerclient.New(cfg.NDXBrokerSocket)
		if err != nil {
			return failStartup("broker client init failed", err)
		}
		defer brokerClient.Close()
		brokerProxyCfg = &grpcserver.BrokerProxyConfig{
			Client:       brokerClient,
			ReadService:  cfg.NDXReadService,
			WriteService: cfg.NDXWriteService,
			Peers:        cfg.Peers,
			Metrics:      reg,
		}
	}

	newGRPC := func(mode grpcserver.TransportMode) (*grpcserver.Server, error) {
		return grpcserver.New(grpcserver.Config{
			Hub:             h,
			Verifier:        verifier,
			InsecureNoAuth:  cfg.InsecureNoAuth,
			Transport:       mode,
			PeerPolicy:      peerPolicy,
			MaxConnections:  cfg.MaxConnections,
			SkipHubShutdown: true,
			Version:         Version,
			Endpoints:       endpoints,
			Logger:          logger,
			BrokerProxy:     brokerProxyCfg,
		})
	}
	newHTTP := func() (*httpcompat.Server, error) {
		return httpcompat.New(httpcompat.Config{
			Hub:            h,
			Verifier:       verifier,
			InsecureNoAuth: cfg.InsecureNoAuth,
			PeerPolicy:     peerPolicy,
			MetricsHandler: reg.Handler(),
			MaxConnections: cfg.MaxConnections,
			MaxNoteBytes:   cfg.Hub.MaxNoteBytes,
			Version:        Version,
			Logger:         logger,
		})
	}

	var servers []runningServer
	udsSrv, err := newGRPC(grpcserver.TransportUnix)
	if err != nil {
		return failStartup("server init failed", err)
	}
	servers = append(servers, runningServer{name: metrics.TransportUDSGRPC, srv: udsSrv, ln: ts.primary})
	if ts.grpcTCP != nil {
		s, err := newGRPC(grpcserver.TransportLoopbackTCP)
		if err != nil {
			return failStartup("loopback grpc server init failed", err)
		}
		servers = append(servers, runningServer{name: metrics.TransportLoopbackGRPC, srv: s, ln: ts.grpcTCP})
	}
	if ts.httpTCP != nil {
		s, err := newHTTP()
		if err != nil {
			return failStartup("http server init failed", err)
		}
		servers = append(servers, runningServer{name: metrics.TransportHTTPTCP, srv: s, ln: ts.httpTCP})
	}
	if ts.httpUnix != nil {
		s, err := newHTTP()
		if err != nil {
			return failStartup("http socket server init failed", err)
		}
		servers = append(servers, runningServer{name: metrics.TransportHTTPUnix, srv: s, ln: ts.httpUnix})
	}
	if ts.ndxIngress != nil {
		s, err := pnx1.NewServer(pnx1.ServerConfig{
			Hub: h,
			PeerPolicy: uds.PeerPolicy{
				AllowedUIDs: cfg.NDXIngressUIDs,
				AllowedGIDs: cfg.NDXIngressGIDs,
			},
			AllowPeers:     cfg.AllowPeers,
			MaxConnections: cfg.MaxConnections,
			Logger:         logger,
		})
		if err != nil {
			return failStartup("pnx1 ingress server init failed", err)
		}
		servers = append(servers, runningServer{name: metrics.TransportPNX1, srv: s, ln: ts.ndxIngress})
	}
	for _, rs := range servers {
		if err := reg.RegisterTransport(rs.name, rs.srv); err != nil {
			return failStartup("metrics transport registration failed", err)
		}
	}

	// OpenBSD post-bind sandboxing (unveil + UnveilBlock + pledge). No-op on
	// non-OpenBSD hosts; fails closed if sandboxing fails on OpenBSD.
	sandboxRes, err := platform.ApplyPostBindSandbox(buildSandboxConfig(cfg, ts))
	if err != nil {
		return failStartup("post-bind sandbox failed", err)
	}
	if sandboxRes.Applied {
		logger.Info("applied OpenBSD post-bind sandbox",
			"promises", sandboxRes.Plan.Promises,
			"unveil_rules", len(sandboxRes.Plan.Unveils),
		)
	}

	activeKeys := 0
	if verifier != nil {
		activeKeys = verifier.ActiveKeyCount()
	}
	logger.Info("alchat daemon started",
		"version", Version,
		"epoch_id", h.EpochID(),
		"socket", ln.Path(),
		"socket_mode", fmt.Sprintf("%04o", cfg.SocketMode),
		"activation", activationSource,
		"activation_name", activationName,
		"externally_managed", ln.ExternallyManaged(),
		"endpoints", endpoints,
		"auth_mode", cfg.AuthMode,
		"active_keys", activeKeys,
		"max_connections", cfg.MaxConnections,
		"max_total_bytes", cfg.Hub.MaxTotalBytes,
		"memory_limit_bytes", effectiveMemLimit,
	)

	type serveResult struct {
		name string
		err  error
	}
	serveErrCh := make(chan serveResult, len(servers))
	for _, rs := range servers {
		rs := rs
		go func() {
			serveErrCh <- serveResult{name: rs.name, err: rs.srv.Serve(rs.ln)}
		}()
	}

	// OPS-01: Notify systemd (READY=1) once bound/activated and accepting.
	// Notification errors log a warning without aborting daemon operation.
	if sent, notifyErr := platform.SendReady(); notifyErr != nil {
		logger.Warn("sd_notify READY=1 failed", "error", notifyErr.Error())
	} else if sent {
		logger.Debug("sent sd_notify READY=1")
	}

	sighupCh := make(chan os.Signal, 4)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)

	termCh := make(chan os.Signal, 2)
	signal.Notify(termCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(termCh)

	// drainAll wakes every blocked Wait/Watch/HTTP wait/SSE stream with
	// shutting_down via a single Hub.Shutdown, drains every server in parallel
	// within DrainTimeout, collects every Serve result, and finally closes
	// every listener (inode-verified unlink of daemon-owned UDS paths).
	drainAll := func(pending int) []serveResult {
		if brokerClient != nil {
			_ = brokerClient.Close()
		}
		h.Shutdown()
		drainCtx, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
		var wg sync.WaitGroup
		for _, rs := range servers {
			rs := rs
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = rs.srv.Shutdown(drainCtx)
			}()
		}
		wg.Wait()
		cancel()
		results := make([]serveResult, 0, pending)
		for i := 0; i < pending; i++ {
			results = append(results, <-serveErrCh)
		}
		ts.closeAll()
		return results
	}

	for {
		select {
		case <-sighupCh:
			if verifier == nil {
				logger.Info("received SIGHUP; reload skipped under --insecure-no-auth")
				continue
			}
			// The single shared Verifier is consulted by every transport, so one
			// atomic reload applies to UDS gRPC, loopback gRPC, HTTP TCP and
			// HTTP UDS simultaneously.
			if err := verifier.Reload(); err != nil {
				logger.Error("failed to reload authorized_keys.json; retaining previous key table",
					"config_dir", cfg.ConfigDir,
					"error", err.Error(),
				)
				continue
			}
			st := verifier.RegistryState()
			logger.Info("reloaded authorized_keys.json",
				"config_dir", cfg.ConfigDir,
				"active_keys", verifier.ActiveKeyCount(),
				"registry_generation", st.Generation,
				"registry_hash", st.Hash,
				"transports", len(servers),
			)

		case sig := <-termCh:
			logger.Info("shutdown signal received",
				"signal", sig.String(),
				"drain_timeout_ms", cfg.DrainTimeout.Milliseconds(),
				"transports", len(servers),
			)
			// OPS-01: Notify systemd (STOPPING=1) before draining active waiters.
			if sent, notifyErr := platform.SendStopping(); notifyErr != nil {
				logger.Warn("sd_notify STOPPING=1 failed", "error", notifyErr.Error())
			} else if sent {
				logger.Debug("sent sd_notify STOPPING=1")
			}

			code := 0
			for _, res := range drainAll(len(servers)) {
				if res.err != nil {
					logger.Error("server exited with error during shutdown",
						"transport", res.name,
						"error", res.err.Error(),
					)
					code = 1
				}
			}
			if code == 0 {
				logger.Info("alchat daemon stopped", "transports", len(servers))
			}
			return code

		case res := <-serveErrCh:
			// One transport stopped on its own: tear down every transport so the
			// daemon never keeps running in a partially-served state.
			code := 0
			if res.err != nil {
				logger.Error("server exited unexpectedly",
					"transport", res.name,
					"error", res.err.Error(),
				)
				code = 1
			}
			for _, other := range drainAll(len(servers) - 1) {
				if other.err != nil {
					logger.Error("server exited with error during shutdown",
						"transport", other.name,
						"error", other.err.Error(),
					)
					code = 1
				}
			}
			return code
		}
	}
}

// servable is the common surface of grpcserver.Server and httpcompat.Server.
type servable interface {
	Serve(net.Listener) error
	Shutdown(context.Context) error
	ActiveConnections() int
	RejectedConnections() uint64
}

type runningServer struct {
	name string
	srv  servable
	ln   net.Listener
}

// transportSet owns every bound listener for one alchat serve process.
type transportSet struct {
	primary    *uds.Listener
	httpUnix   *uds.Listener
	ndxIngress *uds.Listener
	grpcTCP    net.Listener
	httpTCP    net.Listener
}

// endpoints returns the client-facing endpoint URIs of every active listener
// (surfaced in StatusResponse.endpoints and startup logs).
func (t *transportSet) endpoints() []string {
	var out []string
	if t.primary != nil {
		out = append(out, "unix://"+t.primary.Path())
	}
	if t.grpcTCP != nil {
		out = append(out, "grpc://"+t.grpcTCP.Addr().String())
	}
	if t.httpTCP != nil {
		out = append(out, "http://"+t.httpTCP.Addr().String())
	}
	if t.httpUnix != nil {
		out = append(out, "http+unix://"+t.httpUnix.Path())
	}
	if t.ndxIngress != nil {
		out = append(out, "pnx1://"+t.ndxIngress.Path())
	}
	return out
}

// closeAll closes every bound listener. uds.Listener.Close is idempotent and
// unlinks only daemon-owned socket inodes; TCP double-close errors are ignored.
func (t *transportSet) closeAll() {
	if t.httpTCP != nil {
		_ = t.httpTCP.Close()
	}
	if t.grpcTCP != nil {
		_ = t.grpcTCP.Close()
	}
	if t.ndxIngress != nil {
		_ = t.ndxIngress.Close()
	}
	if t.httpUnix != nil {
		_ = t.httpUnix.Close()
	}
	if t.primary != nil {
		_ = t.primary.Close()
	}
}

// buildSandboxConfig derives the OpenBSD post-bind sandbox inputs from the
// active transport set: "inet" is pledged only when a loopback TCP listener is
// bound, and every daemon-owned socket directory is unveiled for shutdown
// lstat/unlink.
func buildSandboxConfig(cfg *config.ServeConfig, t *transportSet) platform.SandboxConfig {
	sc := platform.SandboxConfig{
		AuthReloadEnabled:        !cfg.InsecureNoAuth,
		ConfigDir:                cfg.ConfigDir,
		AuthorizedKeysPath:       auth.RegistryPath(cfg.ConfigDir),
		DenyKeysDir:              filepath.Join(cfg.ConfigDir, auth.KeysSubdir),
		AllowInet:                t.grpcTCP != nil || t.httpTCP != nil,
		NotifySocket:             strings.TrimSpace(os.Getenv("NOTIFY_SOCKET")),
		BrokerSocket:             strings.TrimSpace(cfg.NDXBrokerSocket),
		SupplementaryGroupLookup: len(cfg.AllowGIDs) > 0 || len(cfg.NDXIngressGIDs) > 0,
	}
	var ownedDirs []string
	if t.primary != nil && !t.primary.ExternallyManaged() {
		ownedDirs = append(ownedDirs, filepath.Dir(t.primary.Path()))
	}
	if t.httpUnix != nil && !t.httpUnix.ExternallyManaged() {
		ownedDirs = append(ownedDirs, filepath.Dir(t.httpUnix.Path()))
	}
	if t.ndxIngress != nil && !t.ndxIngress.ExternallyManaged() {
		ownedDirs = append(ownedDirs, filepath.Dir(t.ndxIngress.Path()))
	}
	if len(ownedDirs) > 0 {
		sc.DaemonManagedSocket = true
		sc.SocketDir = ownedDirs[0]
		sc.AdditionalSocketDirs = ownedDirs[1:]
	}
	return sc
}

func newServeLogger(w io.Writer, format, levelStr string) *slog.Logger {
	level := slog.LevelInfo
	switch levelStr {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
