package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM2TransportConfigDefaultsAndFourTierPrecedence(t *testing.T) {
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	baseOpts := LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return tmp, nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	}

	// 1. Safe defaults: all M2 optional transports disabled by default.
	defCfg, err := LoadServeConfig(nil, baseOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig defaults: %v", err)
	}
	if defCfg.GRPCListen != "" || defCfg.HTTPListen != "" || defCfg.HTTPSocket != "" {
		t.Fatalf("M2 transports must be disabled by default: grpc=%q http=%q http_sock=%q",
			defCfg.GRPCListen, defCfg.HTTPListen, defCfg.HTTPSocket)
	}

	// 2. JSON layer beats defaults.
	jsonPath := filepath.Join(cfgDir, "config.json")
	jsonBody := `{
  "socket": "/tmp/alchat-m2/live.sock",
  "grpc_listen": "127.0.0.1:18788",
  "http_listen": "[::1]:18789",
  "http_socket": "/tmp/alchat-m2/http.sock"
}`
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	jsonOpts := baseOpts
	jsonOpts.LookupEnv = func(k string) (string, bool) {
		if k == "ALCHAT_CONFIG_DIR" {
			return cfgDir, true
		}
		return "", false
	}
	cfgJSON, err := LoadServeConfig(nil, jsonOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig JSON: %v", err)
	}
	if cfgJSON.GRPCListen != "127.0.0.1:18788" || cfgJSON.HTTPListen != "[::1]:18789" || cfgJSON.HTTPSocket != "/tmp/alchat-m2/http.sock" {
		t.Fatalf("JSON M2 config not applied: grpc=%q http=%q http_sock=%q",
			cfgJSON.GRPCListen, cfgJSON.HTTPListen, cfgJSON.HTTPSocket)
	}

	// 3. ALCHAT_* env beats JSON.
	env := map[string]string{
		"ALCHAT_CONFIG_DIR":  cfgDir,
		"ALCHAT_GRPC_LISTEN": "[::1]:19788",
		"ALCHAT_HTTP_LISTEN": "127.0.0.1:19789",
		"ALCHAT_HTTP_SOCKET": "/tmp/alchat-m2/http-env.sock",
	}
	envOpts := baseOpts
	envOpts.LookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	cfgEnv, err := LoadServeConfig(nil, envOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig env: %v", err)
	}
	if cfgEnv.GRPCListen != "[::1]:19788" || cfgEnv.HTTPListen != "127.0.0.1:19789" || cfgEnv.HTTPSocket != "/tmp/alchat-m2/http-env.sock" {
		t.Fatalf("env M2 overrides failed: grpc=%q http=%q http_sock=%q",
			cfgEnv.GRPCListen, cfgEnv.HTTPListen, cfgEnv.HTTPSocket)
	}

	// 4. CLI flags beat env and JSON, and explicit empty CLI flag disables.
	cfgCLI, err := LoadServeConfig([]string{
		"--grpc-listen", "127.0.0.1:0",
		"--http-listen", "127.0.0.1:0",
		"--http-socket", "",
	}, envOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig CLI: %v", err)
	}
	if cfgCLI.GRPCListen != "127.0.0.1:0" || cfgCLI.HTTPListen != "127.0.0.1:0" || cfgCLI.HTTPSocket != "" {
		t.Fatalf("CLI M2 overrides failed: grpc=%q http=%q http_sock=%q",
			cfgCLI.GRPCListen, cfgCLI.HTTPListen, cfgCLI.HTTPSocket)
	}
}

func TestM2TransportConfigFailClosedKnownBadControls(t *testing.T) {
	tmp := t.TempDir()
	baseOpts := LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return tmp, nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	}

	// Known-bad control: non-loopback addresses MUST fail closed across CLI, env, and JSON.
	nonLoopbackAddrs := []string{
		"0.0.0.0:18788",
		"[::]:18788",
		":18788",
		"192.0.2.1:18788",
		"10.0.0.1:18789",
		"[2001:db8::1]:18789",
		"[::ffff:127.0.0.1]:18788",
		"example.com:18788",
		"127.0.0.1:99999",
		"127.0.0.1:notaport",
	}
	for _, bad := range nonLoopbackAddrs {
		// CLI --grpc-listen & --http-listen
		if _, err := LoadServeConfig([]string{"--grpc-listen", bad}, baseOpts); err == nil {
			t.Fatalf("--grpc-listen %q unexpectedly succeeded", bad)
		}
		if _, err := LoadServeConfig([]string{"--http-listen", bad}, baseOpts); err == nil {
			t.Fatalf("--http-listen %q unexpectedly succeeded", bad)
		}
		// Env ALCHAT_GRPC_LISTEN & ALCHAT_HTTP_LISTEN
		envGRPC := baseOpts
		envGRPC.LookupEnv = func(k string) (string, bool) {
			if k == "ALCHAT_GRPC_LISTEN" {
				return bad, true
			}
			return "", false
		}
		if _, err := LoadServeConfig(nil, envGRPC); err == nil {
			t.Fatalf("ALCHAT_GRPC_LISTEN=%q unexpectedly succeeded", bad)
		}
		envHTTP := baseOpts
		envHTTP.LookupEnv = func(k string) (string, bool) {
			if k == "ALCHAT_HTTP_LISTEN" {
				return bad, true
			}
			return "", false
		}
		if _, err := LoadServeConfig(nil, envHTTP); err == nil {
			t.Fatalf("ALCHAT_HTTP_LISTEN=%q unexpectedly succeeded", bad)
		}
	}

	// JSON non-loopback rejection.
	badJSON := filepath.Join(tmp, "bad-loopback.json")
	if err := os.WriteFile(badJSON, []byte(`{"grpc_listen": "0.0.0.0:18788"}`), 0o600); err != nil {
		t.Fatalf("write bad JSON: %v", err)
	}
	if _, err := LoadServeConfig([]string{"--config", badJSON}, baseOpts); err == nil {
		t.Fatal("expected JSON grpc_listen=0.0.0.0:18788 to fail closed")
	}

	// TCP port collision between --grpc-listen and --http-listen fails closed.
	if _, err := LoadServeConfig([]string{
		"--grpc-listen", "127.0.0.1:18788",
		"--http-listen", "127.0.0.1:18788",
	}, baseOpts); err == nil {
		t.Fatal("expected identical non-zero grpc-listen and http-listen port to fail closed")
	}

	// Known-bad control: --http-socket equal to --socket fails closed.
	if _, err := LoadServeConfig([]string{
		"--socket", "/tmp/alchat-col/live.sock",
		"--http-socket", "/tmp/alchat-col/live.sock",
	}, baseOpts); err == nil {
		t.Fatal("expected --http-socket == --socket to fail closed")
	}
	if _, err := LoadServeConfig([]string{
		"--socket", "/tmp/alchat-col/live.sock",
		"--http-socket", "/tmp/alchat-col/../alchat-col/live.sock",
	}, baseOpts); err == nil {
		t.Fatal("expected cleaned-equivalent --http-socket == --socket to fail closed")
	}

	// Overlong --http-socket (>= 104 bytes) fails closed.
	if _, err := LoadServeConfig([]string{
		"--http-socket", "/" + strings.Repeat("h", 104),
	}, baseOpts); err == nil {
		t.Fatal("expected overlong --http-socket to fail closed")
	}

	// Direct ValidateLoopbackAddr wrapper sanity check.
	if got, err := ValidateLoopbackAddr("127.0.0.1:18788"); err != nil || got != "127.0.0.1:18788" {
		t.Fatalf("ValidateLoopbackAddr(127.0.0.1:18788) = (%q, %v)", got, err)
	}
	if _, err := ValidateLoopbackAddr("0.0.0.0:18788"); err == nil {
		t.Fatal("ValidateLoopbackAddr(0.0.0.0:18788) expected failure")
	}

	// WSL2 /mnt/* --http-socket fails closed.
	wslOpts := baseOpts
	wslOpts.IsWSL2 = func() bool { return true }
	if _, err := LoadServeConfig([]string{
		"--http-socket", "/mnt/c/temp/http.sock",
	}, wslOpts); err == nil {
		t.Fatal("expected WSL2 /mnt/* --http-socket to fail closed")
	}
}
