package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/platform"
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
		fmt.Fprintf(stderr, "alchat serve: invalid configuration: %v\n", err)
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

	srv, err := grpcserver.New(grpcserver.Config{
		Hub:            h,
		Verifier:       verifier,
		InsecureNoAuth: cfg.InsecureNoAuth,
		PeerPolicy: uds.PeerPolicy{
			AllowedUIDs: cfg.AllowUIDs,
			AllowedGIDs: cfg.AllowGIDs,
		},
		MaxConnections: cfg.MaxConnections,
		Version:        Version,
		Endpoints:      []string{"unix://" + ln.Path()},
		Logger:         logger,
	})
	if err != nil {
		_ = ln.Close()
		h.Shutdown()
		logger.Error("failed to initialize grpc server", "error", err.Error())
		fmt.Fprintf(stderr, "alchat serve: server init failed: %v\n", err)
		return 1
	}

	// OpenBSD post-bind sandboxing (unveil + UnveilBlock + pledge). No-op on
	// non-OpenBSD hosts; fails closed if sandboxing fails on OpenBSD.
	sandboxRes, err := platform.ApplyPostBindSandbox(platform.SandboxConfig{
		AuthReloadEnabled:   !cfg.InsecureNoAuth,
		ConfigDir:           cfg.ConfigDir,
		AuthorizedKeysPath:  auth.RegistryPath(cfg.ConfigDir),
		DenyKeysDir:         filepath.Join(cfg.ConfigDir, auth.KeysSubdir),
		DaemonManagedSocket: !ln.ExternallyManaged(),
		SocketDir:           filepath.Dir(ln.Path()),
	})
	if err != nil {
		_ = ln.Close()
		h.Shutdown()
		logger.Error("post-bind sandbox failed", "error", err.Error())
		fmt.Fprintf(stderr, "alchat serve: post-bind sandbox failed: %v\n", err)
		return 1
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
		"auth_mode", cfg.AuthMode,
		"active_keys", activeKeys,
		"max_connections", cfg.MaxConnections,
		"max_total_bytes", cfg.Hub.MaxTotalBytes,
		"memory_limit_bytes", effectiveMemLimit,
	)

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(ln)
	}()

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

	for {
		select {
		case <-sighupCh:
			if verifier == nil {
				logger.Info("received SIGHUP; reload skipped under --insecure-no-auth")
				continue
			}
			if err := verifier.Reload(); err != nil {
				logger.Error("failed to reload authorized_keys.json; retaining previous key table",
					"config_dir", cfg.ConfigDir,
					"error", err.Error(),
				)
				continue
			}
			logger.Info("reloaded authorized_keys.json",
				"config_dir", cfg.ConfigDir,
				"active_keys", verifier.ActiveKeyCount(),
			)

		case sig := <-termCh:
			logger.Info("shutdown signal received",
				"signal", sig.String(),
				"drain_timeout_ms", cfg.DrainTimeout.Milliseconds(),
			)
			// OPS-01: Notify systemd (STOPPING=1) before draining active waiters.
			if sent, notifyErr := platform.SendStopping(); notifyErr != nil {
				logger.Warn("sd_notify STOPPING=1 failed", "error", notifyErr.Error())
			} else if sent {
				logger.Debug("sent sd_notify STOPPING=1")
			}

			drainCtx, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
			_ = srv.Shutdown(drainCtx)
			cancel()

			serveErr := <-serveErrCh
			_ = ln.Close()
			if serveErr != nil {
				logger.Error("server exited with error during shutdown", "error", serveErr.Error())
				return 1
			}
			return 0

		case serveErr := <-serveErrCh:
			_ = ln.Close()
			h.Shutdown()
			if serveErr != nil {
				logger.Error("server exited unexpectedly", "error", serveErr.Error())
				return 1
			}
			return 0
		}
	}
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
