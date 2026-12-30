package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServeConfigFourTierPrecedence(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	jsonPath := filepath.Join(cfgDir, "config.json")
	jsonBody := `{
  "socket": "/tmp/alchat-json/live.sock",
  "socket_mode": "0660",
  "allow_uids": [1001, 1002],
  "allow_gids": [2001],
  "log_format": "json",
  "log_level": "debug",
  "max_connections": 64,
  "drain_timeout": "4s",
  "memory_limit": "200MiB",
  "max_rooms": 100,
  "max_msg_bytes": 8192,
  "working_lease": "90s"
}`
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	env := map[string]string{
		"ALCHAT_CONFIG_DIR":      cfgDir,
		"ALCHAT_SOCKET":          "/tmp/alchat-env/live.sock",
		"ALCHAT_LOG_LEVEL":       "warn",
		"ALCHAT_MAX_CONNECTIONS": "128",
		"ALCHAT_MAX_ROOMS":       "150",
	}
	opts := LoadOptions{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		HomeDir:   func() (string, error) { return tmp, nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	}

	// 1. JSON + Env (Env beats JSON; JSON beats defaults).
	cfg, err := LoadServeConfig(nil, opts)
	if err != nil {
		t.Fatalf("LoadServeConfig (env+json): %v", err)
	}
	if cfg.SocketPath != "/tmp/alchat-env/live.sock" {
		t.Fatalf("env should override json socket: got %q", cfg.SocketPath)
	}
	if cfg.SocketMode != 0o660 || !cfg.SharedGroup {
		t.Fatalf("json socket_mode should beat default: got %04o shared=%v", cfg.SocketMode, cfg.SharedGroup)
	}
	if cfg.LogFormat != "json" {
		t.Fatalf("json log_format should beat default: got %q", cfg.LogFormat)
	}
	if cfg.LogLevel != "warn" {
		t.Fatalf("env log_level should beat json: got %q", cfg.LogLevel)
	}
	if cfg.MaxConnections != 128 || cfg.Hub.MaxRooms != 150 {
		t.Fatalf("env overrides failed: max_connections=%d max_rooms=%d", cfg.MaxConnections, cfg.Hub.MaxRooms)
	}
	if cfg.DrainTimeout != 4*time.Second || cfg.MemoryLimitBytes != 200*1024*1024 || cfg.Hub.MaxMsgBytes != 8192 || cfg.Hub.WorkingLease != 90*time.Second {
		t.Fatalf("json values not preserved: drain=%s mem=%d msg=%d lease=%s", cfg.DrainTimeout, cfg.MemoryLimitBytes, cfg.Hub.MaxMsgBytes, cfg.Hub.WorkingLease)
	}
	if cfg.InsecureNoAuth || cfg.AuthMode != DefaultAuthModeRequired {
		t.Fatalf("default auth must stay required: insecure=%v mode=%q", cfg.InsecureNoAuth, cfg.AuthMode)
	}

	// 2. CLI flags beat Env and JSON.
	cfgCLI, err := LoadServeConfig([]string{
		"--socket", "/tmp/alchat-cli/live.sock",
		"--socket-mode", "0600",
		"--log-level", "error",
		"--max-connections", "32",
		"--allow-uid", "1000,1005",
		"--drain-timeout", "5s",
	}, opts)
	if err != nil {
		t.Fatalf("LoadServeConfig (cli): %v", err)
	}
	if cfgCLI.SocketPath != "/tmp/alchat-cli/live.sock" {
		t.Fatalf("cli socket override failed: got %q", cfgCLI.SocketPath)
	}
	if cfgCLI.SocketMode != 0o600 || cfgCLI.SharedGroup {
		t.Fatalf("cli socket_mode override failed: %04o shared=%v", cfgCLI.SocketMode, cfgCLI.SharedGroup)
	}
	if cfgCLI.LogLevel != "error" || cfgCLI.MaxConnections != 32 || cfgCLI.DrainTimeout != 5*time.Second {
		t.Fatalf("cli overrides failed: level=%q max_conn=%d drain=%s", cfgCLI.LogLevel, cfgCLI.MaxConnections, cfgCLI.DrainTimeout)
	}
	if len(cfgCLI.AllowUIDs) != 2 || cfgCLI.AllowUIDs[0] != 1000 || cfgCLI.AllowUIDs[1] != 1005 {
		t.Fatalf("cli allow-uid failed: %v", cfgCLI.AllowUIDs)
	}
	// Non-overridden JSON field still applies.
	if cfgCLI.LogFormat != "json" {
		t.Fatalf("unset CLI flag should not clobber JSON log_format: got %q", cfgCLI.LogFormat)
	}
}

func TestServeConfigFailClosedKnownBadControls(t *testing.T) {
	tmp := t.TempDir()
	baseOpts := LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return tmp, nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	}

	t.Run("unknown JSON field rejected", func(t *testing.T) {
		p := filepath.Join(tmp, "bad-unknown.json")
		if err := os.WriteFile(p, []byte(`{"socket": "/tmp/a.sock", "unexpected_field": 123}`), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := LoadServeConfig([]string{"--config", p}, baseOpts); err == nil {
			t.Fatal("expected unknown JSON field to fail closed")
		}
	})

	t.Run("trailing JSON garbage rejected", func(t *testing.T) {
		p := filepath.Join(tmp, "bad-trailing.json")
		if err := os.WriteFile(p, []byte(`{"max_rooms": 10} {"extra": true}`), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := LoadServeConfig([]string{"--config", p}, baseOpts); err == nil {
			t.Fatal("expected trailing JSON content to fail closed")
		}
	})

	t.Run("missing explicit --config fails closed", func(t *testing.T) {
		if _, err := LoadServeConfig([]string{"--config", filepath.Join(tmp, "does-not-exist.json")}, baseOpts); err == nil {
			t.Fatal("expected missing explicit --config file to fail closed")
		}
	})

	t.Run("invalid socket mode 0777 or 0644 fails closed", func(t *testing.T) {
		for _, mode := range []string{"0777", "0644", "0666", "notoctal"} {
			if _, err := LoadServeConfig([]string{"--socket-mode", mode}, baseOpts); err == nil {
				t.Fatalf("expected --socket-mode %q to fail closed", mode)
			}
		}
	})

	t.Run("out-of-bounds hub limits fail closed", func(t *testing.T) {
		badCases := [][]string{
			{"--max-msg-bytes", "32769"},
			{"--max-msg-bytes", "0"},
			{"--working-lease", "301s"},
			{"--max-connections", "0"},
			{"--drain-timeout", "0s"},
			{"--log-format", "yaml"},
			{"--log-level", "verbose"},
			{"--auth", "none"},
			{"--auth", "required", "--insecure-no-auth"},
			{"--auth=REQUIRED", "--insecure-no-auth"},
			{"--auth", "Required", "--insecure-no-auth"},
			{"--config-dir", ""},
			{"--config-dir", "   "},
			{"--socket", ""},
			{"--socket", "   "},
			{"--socket", "/" + strings.Repeat("a", 104)},
			{"--memory-limit", "-1MiB"},
			{"unexpected-positional"},
		}
		for _, args := range badCases {
			if _, err := LoadServeConfig(args, baseOpts); err == nil {
				t.Fatalf("expected args %v to fail closed", args)
			}
		}
	})

	t.Run("empty config_dir and socket fail closed in CLI and JSON without coercing to dot", func(t *testing.T) {
		// Even if a default config.json exists under ~/.config/alchat, explicit
		// --config-dir "" must fail closed BEFORE reading it or calling filepath.Clean("").
		defaultDir := filepath.Join(tmp, ".config", "alchat")
		if err := os.MkdirAll(defaultDir, 0o700); err != nil {
			t.Fatalf("mkdir default config dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(defaultDir, "config.json"), []byte(`{"max_rooms": 42}`), 0o600); err != nil {
			t.Fatalf("write default config.json: %v", err)
		}
		for _, args := range [][]string{
			{"--config-dir", ""},
			{"--config-dir", "   "},
			{"--socket", ""},
			{"--socket", "   "},
		} {
			if cfg, err := LoadServeConfig(args, baseOpts); err == nil {
				t.Fatalf("expected args %v to fail closed, got ConfigDir=%q SocketPath=%q", args, cfg.ConfigDir, cfg.SocketPath)
			}
		}

		jsonCases := []struct {
			name string
			body string
			args []string
		}{
			{name: "empty_config_dir", body: `{"config_dir": ""}`},
			{name: "whitespace_config_dir", body: `{"config_dir": "   "}`},
			{name: "empty_socket", body: `{"socket": ""}`},
			{name: "whitespace_socket", body: `{"socket": "   "}`},
			{name: "empty_config_dir_with_cli_override", body: `{"config_dir": ""}`, args: []string{"--config-dir", defaultDir}},
			{name: "empty_socket_with_cli_override", body: `{"socket": ""}`, args: []string{"--socket", "/tmp/alchat-test/live.sock"}},
		}
		for _, tc := range jsonCases {
			t.Run(tc.name, func(t *testing.T) {
				p := filepath.Join(tmp, "empty-"+tc.name+".json")
				if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
					t.Fatalf("write %s: %v", p, err)
				}
				args := append([]string{"--config", p}, tc.args...)
				if cfg, err := LoadServeConfig(args, baseOpts); err == nil {
					t.Fatalf("expected JSON %s to fail closed, got ConfigDir=%q SocketPath=%q", tc.body, cfg.ConfigDir, cfg.SocketPath)
				}
			})
		}
	})

	t.Run("WSL2 /mnt/* socket fails closed and default avoids /mnt/* and overlong XDG_RUNTIME_DIR", func(t *testing.T) {
		wslOpts := baseOpts
		wslOpts.IsWSL2 = func() bool { return true }
		if _, err := LoadServeConfig([]string{"--socket", "/mnt/c/temp/live.sock"}, wslOpts); err == nil {
			t.Fatal("expected WSL2 CLI --socket /mnt/* to fail closed")
		}

		// ALCHAT_SOCKET=/mnt/* also fails closed under WSL2.
		wslEnvBad := wslOpts
		wslEnvBad.LookupEnv = func(k string) (string, bool) {
			if k == "ALCHAT_SOCKET" {
				return "/mnt/c/temp/live.sock", true
			}
			return "", false
		}
		if _, err := LoadServeConfig(nil, wslEnvBad); err == nil {
			t.Fatal("expected WSL2 ALCHAT_SOCKET=/mnt/* to fail closed")
		}

		// XDG_RUNTIME_DIR under /mnt/* or >= 104 bytes falls back cleanly to /tmp/alchat-1000/live.sock.
		for _, runtimeDir := range []string{"/mnt/c/runtime", "/" + strings.Repeat("r", 96)} {
			wslFallback := wslOpts
			wslFallback.LookupEnv = func(k string) (string, bool) {
				if k == "XDG_RUNTIME_DIR" {
					return runtimeDir, true
				}
				return "", false
			}
			cfg, err := LoadServeConfig(nil, wslFallback)
			if err != nil {
				t.Fatalf("LoadServeConfig WSL2 fallback (XDG_RUNTIME_DIR=%q): %v", runtimeDir, err)
			}
			if cfg.SocketPath != "/tmp/alchat-1000/live.sock" {
				t.Fatalf("WSL2 fallback socket = %q, want /tmp/alchat-1000/live.sock", cfg.SocketPath)
			}
		}
	})

	t.Run("conflicting auth=required and insecure_no_auth=true fail closed in JSON and env", func(t *testing.T) {
		p := filepath.Join(tmp, "conflict-auth.json")
		if err := os.WriteFile(p, []byte(`{"auth": "required", "insecure_no_auth": true}`), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := LoadServeConfig([]string{"--config", p}, baseOpts); err == nil {
			t.Fatal("expected conflicting JSON auth settings to fail closed")
		}

		conflictEnvOpts := baseOpts
		conflictEnvOpts.LookupEnv = func(k string) (string, bool) {
			switch k {
			case "ALCHAT_AUTH":
				return "required", true
			case "ALCHAT_INSECURE_NO_AUTH":
				return "true", true
			default:
				return "", false
			}
		}
		if _, err := LoadServeConfig(nil, conflictEnvOpts); err == nil {
			t.Fatal("expected conflicting env auth settings to fail closed")
		}
	})
}

func TestEffectiveMemoryLimitAndRespectsGOMEMLIMIT(t *testing.T) {
	cfg, err := DefaultServeConfig(LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return t.TempDir(), nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("DefaultServeConfig: %v", err)
	}

	// Neither memory_limit nor GOMEMLIMIT set -> auto-apply safe default (>= 128 MiB).
	lim, apply := EffectiveMemoryLimit(cfg, func(string) (string, bool) { return "", false })
	if !apply || lim != 128*1024*1024 {
		t.Fatalf("default auto memory limit = (%d, %v), want (134217728, true)", lim, apply)
	}

	// Explicit GOMEMLIMIT env present -> do NOT clobber.
	lim, apply = EffectiveMemoryLimit(cfg, func(k string) (string, bool) {
		if k == "GOMEMLIMIT" {
			return "256MiB", true
		}
		return "", false
	})
	if apply || lim != 0 {
		t.Fatalf("expected GOMEMLIMIT env not to be clobbered, got (%d, %v)", lim, apply)
	}

	// Explicit --memory-limit overrides GOMEMLIMIT.
	cfg.MemoryLimitBytes = 96 * 1024 * 1024
	lim, apply = EffectiveMemoryLimit(cfg, func(k string) (string, bool) {
		if k == "GOMEMLIMIT" {
			return "256MiB", true
		}
		return "", false
	})
	if !apply || lim != 96*1024*1024 {
		t.Fatalf("explicit memory_limit = (%d, %v), want (%d, true)", lim, apply, 96*1024*1024)
	}
}
