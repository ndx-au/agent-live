package config

import (
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestPeer(seed byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	if raw[0] == 0 {
		raw[0] = 1
	}
	return "ndi:" + strings.ToLower(enc.EncodeToString(raw[:]))
}

var (
	testPeerA = makeTestPeer(0x11)
	testPeerB = makeTestPeer(0x22)
)

func TestM3IngressConfigDefaultsAndFourTierPrecedence(t *testing.T) {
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

	// 1. Safe defaults: M3 ingress disabled by default.
	defCfg, err := LoadServeConfig(nil, baseOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig defaults: %v", err)
	}
	if defCfg.NDXIngressSocket != "" || len(defCfg.NDXIngressUIDs) != 0 || len(defCfg.NDXIngressGIDs) != 0 || len(defCfg.AllowPeers) != 0 {
		t.Fatalf("M3 ingress must be disabled by default: sock=%q uids=%v gids=%v peers=%v",
			defCfg.NDXIngressSocket, defCfg.NDXIngressUIDs, defCfg.NDXIngressGIDs, defCfg.AllowPeers)
	}

	// 2. JSON layer beats defaults (supports single integer ndx_ingress_uid/gid as well as arrays).
	jsonPath := filepath.Join(cfgDir, "config.json")
	jsonBody := `{
  "socket": "/tmp/alchat-m3/live.sock",
  "ndx_ingress_socket": "/tmp/alchat-m3/ingress.sock",
  "ndx_ingress_uid": 1001,
  "ndx_ingress_gid": [2001, 2002],
  "allow_peer": ["` + testPeerA + `"]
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
	if cfgJSON.NDXIngressSocket != "/tmp/alchat-m3/ingress.sock" ||
		len(cfgJSON.NDXIngressUIDs) != 1 || cfgJSON.NDXIngressUIDs[0] != 1001 ||
		len(cfgJSON.NDXIngressGIDs) != 2 || cfgJSON.NDXIngressGIDs[0] != 2001 || cfgJSON.NDXIngressGIDs[1] != 2002 ||
		len(cfgJSON.AllowPeers) != 1 || cfgJSON.AllowPeers[0] != testPeerA {
		t.Fatalf("JSON M3 config mismatch: %+v", cfgJSON)
	}

	// 3. ALCHAT_* env beats JSON.
	env := map[string]string{
		"ALCHAT_CONFIG_DIR":         cfgDir,
		"ALCHAT_NDX_INGRESS_SOCKET": "/tmp/alchat-m3/ingress-env.sock",
		"ALCHAT_NDX_INGRESS_UID":    "1002,1003",
		"ALCHAT_NDX_INGRESS_GID":    "2003",
		"ALCHAT_ALLOW_PEER":         testPeerB,
	}
	envOpts := baseOpts
	envOpts.LookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	cfgEnv, err := LoadServeConfig(nil, envOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig env: %v", err)
	}
	if cfgEnv.NDXIngressSocket != "/tmp/alchat-m3/ingress-env.sock" ||
		len(cfgEnv.NDXIngressUIDs) != 2 || cfgEnv.NDXIngressUIDs[0] != 1002 || cfgEnv.NDXIngressUIDs[1] != 1003 ||
		len(cfgEnv.NDXIngressGIDs) != 1 || cfgEnv.NDXIngressGIDs[0] != 2003 ||
		len(cfgEnv.AllowPeers) != 1 || cfgEnv.AllowPeers[0] != testPeerB {
		t.Fatalf("env M3 overrides failed: %+v", cfgEnv)
	}

	// 4. CLI flags beat env and JSON, and explicit empty --ndx-ingress-socket disables ingress.
	cfgCLI, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", "/tmp/alchat-m3/ingress-cli.sock",
		"--ndx-ingress-uid", "1004",
		"--ndx-ingress-gid", "2004",
		"--allow-peer", testPeerA,
		"--allow-peer", testPeerB,
	}, envOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig CLI: %v", err)
	}
	if cfgCLI.NDXIngressSocket != "/tmp/alchat-m3/ingress-cli.sock" ||
		len(cfgCLI.NDXIngressUIDs) != 1 || cfgCLI.NDXIngressUIDs[0] != 1004 ||
		len(cfgCLI.NDXIngressGIDs) != 1 || cfgCLI.NDXIngressGIDs[0] != 2004 ||
		len(cfgCLI.AllowPeers) != 2 {
		t.Fatalf("CLI M3 overrides failed: %+v", cfgCLI)
	}

	cfgDisabled, err := LoadServeConfig([]string{"--ndx-ingress-socket", ""}, envOpts)
	if err != nil {
		t.Fatalf("LoadServeConfig CLI disable: %v", err)
	}
	if cfgDisabled.NDXIngressSocket != "" {
		t.Fatalf("expected empty CLI --ndx-ingress-socket to disable ingress, got %q", cfgDisabled.NDXIngressSocket)
	}
}

func TestM3IngressConfigFailClosedKnownBadControls(t *testing.T) {
	tmp := t.TempDir()
	baseOpts := LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return tmp, nil },
		Geteuid:   func() int { return 1000 },
		IsWSL2:    func() bool { return false },
	}

	// 1. Collision with --socket (even with uncleaned path) or --http-socket fails closed.
	if _, err := LoadServeConfig([]string{
		"--socket", "/tmp/alchat-m3/live.sock",
		"--ndx-ingress-socket", "/tmp/alchat-m3/../alchat-m3/live.sock",
		"--ndx-ingress-uid", "1001",
	}, baseOpts); err == nil {
		t.Fatal("expected collision with --socket to fail closed")
	}
	if _, err := LoadServeConfig([]string{
		"--socket", "/tmp/alchat-m3/live.sock",
		"--http-socket", "/tmp/alchat-m3/http.sock",
		"--ndx-ingress-socket", "/tmp/alchat-m3/../alchat-m3/http.sock",
		"--ndx-ingress-uid", "1001",
	}, baseOpts); err == nil {
		t.Fatal("expected collision with --http-socket to fail closed")
	}

	// 2. --ndx-ingress-socket without --ndx-ingress-uid or --ndx-ingress-gid fails closed.
	if _, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", "/tmp/alchat-m3/in.sock",
	}, baseOpts); err == nil {
		t.Fatal("expected --ndx-ingress-socket without uid/gid to fail closed")
	}

	// 3. Negative UID/GID fails closed across CLI, env, and JSON.
	if _, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", "/tmp/alchat-m3/in.sock",
		"--ndx-ingress-uid", "-1",
	}, baseOpts); err == nil {
		t.Fatal("expected negative --ndx-ingress-uid to fail closed")
	}
	if _, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", "/tmp/alchat-m3/in.sock",
		"--ndx-ingress-gid", "-5",
	}, baseOpts); err == nil {
		t.Fatal("expected negative --ndx-ingress-gid to fail closed")
	}

	// 4. Invalid --allow-peer fails pnx1.ParseDeviceID.
	badPeers := []string{
		"",
		"not-an-ndi",
		strings.ToUpper(testPeerA),
		"ndi:0000000000000000000000000000000000000000000000000000",
		"ndi:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
	}
	for _, bad := range badPeers {
		if _, err := LoadServeConfig([]string{"--allow-peer", bad}, baseOpts); err == nil {
			t.Fatalf("--allow-peer %q unexpectedly succeeded", bad)
		}
	}

	// 5. Socket path >= 104 bytes or WSL2 /mnt/* fails uds.ValidateSocketPath.
	longSock := "/tmp/" + strings.Repeat("a", 100) + ".sock"
	if _, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", longSock,
		"--ndx-ingress-uid", "1001",
	}, baseOpts); err == nil {
		t.Fatal("expected >= 104 byte --ndx-ingress-socket to fail closed")
	}

	wslOpts := baseOpts
	wslOpts.IsWSL2 = func() bool { return true }
	if _, err := LoadServeConfig([]string{
		"--ndx-ingress-socket", "/mnt/c/temp/in.sock",
		"--ndx-ingress-uid", "1001",
	}, wslOpts); err == nil {
		t.Fatal("expected WSL2 /mnt/* --ndx-ingress-socket to fail closed")
	}
}
