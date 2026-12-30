package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/uds"
)

// ValidateLoopbackAddr validates that addr is a strictly loopback TCP host:port
// (127.0.0.0/8, [::1], or localhost resolving exclusively to loopback IPs) and
// returns the canonical IP:port string (SEC-01).
func ValidateLoopbackAddr(addr string) (string, error) {
	return grpcserver.ValidateLoopbackAddr(addr)
}

func applyM2JSONConfig(cfg *ServeConfig, jc *jsonServeConfig) {
	if jc.GRPCListen != nil {
		cfg.GRPCListen = strings.TrimSpace(*jc.GRPCListen)
	}
	if jc.HTTPListen != nil {
		cfg.HTTPListen = strings.TrimSpace(*jc.HTTPListen)
	}
	if jc.HTTPSocket != nil {
		cfg.HTTPSocket = strings.TrimSpace(*jc.HTTPSocket)
	}
}

func applyM2EnvConfig(cfg *ServeConfig, lookupEnv func(string) (string, bool)) {
	get := func(key string) (string, bool) {
		v, ok := lookupEnv(key)
		if !ok {
			return "", false
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return "", false
		}
		return v, true
	}
	if v, ok := get("ALCHAT_GRPC_LISTEN"); ok {
		cfg.GRPCListen = v
	}
	if v, ok := get("ALCHAT_HTTP_LISTEN"); ok {
		cfg.HTTPListen = v
	}
	if v, ok := get("ALCHAT_HTTP_SOCKET"); ok {
		cfg.HTTPSocket = v
	}
}

func applyM2CLIConfig(cfg *ServeConfig, set map[string]bool, v cliValues) {
	if set["grpc-listen"] {
		cfg.GRPCListen = strings.TrimSpace(v.grpcListen)
	}
	if set["http-listen"] {
		cfg.HTTPListen = strings.TrimSpace(v.httpListen)
	}
	if set["http-socket"] {
		cfg.HTTPSocket = strings.TrimSpace(v.httpSocket)
	}
}

func (c *ServeConfig) validateM2Transports(isWSL2 func() bool) error {
	if c.GRPCListen != "" {
		resolved, err := ValidateLoopbackAddr(c.GRPCListen)
		if err != nil {
			return fmt.Errorf("invalid grpc_listen %q: %w", c.GRPCListen, err)
		}
		c.GRPCListen = resolved
	}
	if c.HTTPListen != "" {
		resolved, err := ValidateLoopbackAddr(c.HTTPListen)
		if err != nil {
			return fmt.Errorf("invalid http_listen %q: %w", c.HTTPListen, err)
		}
		c.HTTPListen = resolved
	}
	if c.GRPCListen != "" && c.HTTPListen != "" && c.GRPCListen == c.HTTPListen {
		ap, err := netip.ParseAddrPort(c.GRPCListen)
		if err == nil && ap.Port() != 0 {
			return fmt.Errorf("grpc_listen and http_listen must not bind the same port %q", c.GRPCListen)
		}
	}
	if c.HTTPSocket != "" {
		cleanHTTP, err := uds.ValidateSocketPath(c.HTTPSocket, isWSL2)
		if err != nil {
			return fmt.Errorf("invalid http_socket %q: %w", c.HTTPSocket, err)
		}
		c.HTTPSocket = cleanHTTP
		if sameSocketPath(c.SocketPath, c.HTTPSocket) {
			return errors.New("http_socket must not equal primary socket path")
		}
	}
	return nil
}

func sameSocketPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	absA, errA := filepath.Abs(ca)
	absB, errB := filepath.Abs(cb)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	return false
}
