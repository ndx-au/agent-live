package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ndx-au/agent-live/internal/brokerclient"
)

var testValidNDI = brokerclient.FormatDeviceID(brokerclient.ID{0x11, 0x22, 0x33})

func TestM3BrokerConfigPrecedenceAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "live.sock")
	brokerJSON := filepath.Join(dir, "broker-json.sock")
	brokerEnv := filepath.Join(dir, "broker-env.sock")
	brokerCLI := filepath.Join(dir, "broker-cli.sock")

	// Default: broker disabled, default service names.
	defCfg, err := LoadServeConfig([]string{"--config-dir", cfgDir, "--socket", sock}, LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return dir, nil },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("default load failed: %v", err)
	}
	if defCfg.NDXBrokerSocket != "" {
		t.Fatalf("expected empty default broker socket, got %q", defCfg.NDXBrokerSocket)
	}
	if defCfg.NDXReadService != DefaultNDXReadService || defCfg.NDXWriteService != DefaultNDXWriteService {
		t.Fatalf("unexpected default services: read=%q write=%q", defCfg.NDXReadService, defCfg.NDXWriteService)
	}

	// Layer 1: JSON config.
	cfgPath := filepath.Join(cfgDir, "config.json")
	jsonBody := `{
  "ndx_broker_socket": "` + brokerJSON + `",
  "ndx_read_service": "custom-read-json",
  "ndx_write_service": "custom-write-json",
  "peers": {
    "peer-b": "` + testValidNDI + `",
    "peer-fqdn": "node-b.mesh.example"
  }
}`
	if err := os.WriteFile(cfgPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonCfg, err := LoadServeConfig([]string{"--config-dir", cfgDir, "--socket", sock}, LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return dir, nil },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("json load failed: %v", err)
	}
	if jsonCfg.NDXBrokerSocket != brokerJSON || jsonCfg.NDXReadService != "custom-read-json" || jsonCfg.NDXWriteService != "custom-write-json" {
		t.Fatalf("unexpected json config: %+v", jsonCfg)
	}
	if jsonCfg.Peers["peer-b"] != testValidNDI || jsonCfg.Peers["peer-fqdn"] != "node-b.mesh.example" {
		t.Fatalf("unexpected json peers: %+v", jsonCfg.Peers)
	}

	// Layer 2: Env overrides JSON.
	envMap := map[string]string{
		"ALCHAT_NDX_BROKER_SOCKET": brokerEnv,
		"ALCHAT_NDX_READ_SERVICE":  "custom-read-env",
		"ALCHAT_NDX_WRITE_SERVICE": "custom-write-env",
		"ALCHAT_PEERS":             "peer-b=node-b-override.mesh.example,peer-c=" + testValidNDI,
	}
	envCfg, err := LoadServeConfig([]string{"--config-dir", cfgDir, "--socket", sock}, LoadOptions{
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		HomeDir:   func() (string, error) { return dir, nil },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("env load failed: %v", err)
	}
	if envCfg.NDXBrokerSocket != brokerEnv || envCfg.NDXReadService != "custom-read-env" || envCfg.NDXWriteService != "custom-write-env" {
		t.Fatalf("unexpected env config: %+v", envCfg)
	}
	if envCfg.Peers["peer-b"] != "node-b-override.mesh.example" || envCfg.Peers["peer-c"] != testValidNDI || envCfg.Peers["peer-fqdn"] != "node-b.mesh.example" {
		t.Fatalf("unexpected env peers: %+v", envCfg.Peers)
	}

	// Layer 3: CLI flags override Env & JSON.
	cliCfg, err := LoadServeConfig([]string{
		"--config-dir", cfgDir,
		"--socket", sock,
		"--ndx-broker-socket", brokerCLI,
		"--ndx-read-service", "custom-read-cli",
		"--ndx-write-service", "custom-write-cli",
		"--peer-alias", "peer-b=cli.mesh.example",
	}, LoadOptions{
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		HomeDir:   func() (string, error) { return dir, nil },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("cli load failed: %v", err)
	}
	if cliCfg.NDXBrokerSocket != brokerCLI || cliCfg.NDXReadService != "custom-read-cli" || cliCfg.NDXWriteService != "custom-write-cli" {
		t.Fatalf("unexpected cli config: %+v", cliCfg)
	}
	if cliCfg.Peers["peer-b"] != "cli.mesh.example" {
		t.Fatalf("expected cli peer-b override, got %+v", cliCfg.Peers)
	}
}

func TestM3BrokerConfigFailClosedValidation(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "live.sock")

	cases := []struct {
		name string
		args []string
		json string
	}{
		{
			name: "oversized_broker_socket",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--ndx-broker-socket", "/" + strings.Repeat("a", 110) + ".sock"},
		},
		{
			name: "broker_socket_equals_primary",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--ndx-broker-socket", sock},
		},
		{
			name: "invalid_read_service",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--ndx-read-service", "bad/service"},
		},
		{
			name: "invalid_write_service",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--ndx-write-service", "bad service"},
		},
		{
			name: "invalid_peer_alias_slug",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--peer-alias", "BadAlias=node-b.mesh"},
		},
		{
			name: "invalid_ndi_target",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--peer-alias", "peer-b=ndi:invalid"},
		},
		{
			name: "invalid_fqdn_with_slash",
			args: []string{"--config-dir", cfgDir, "--socket", sock, "--peer-alias", "peer-b=node-b/path"},
		},
		{
			name: "conflicting_c1_and_read_service_json",
			args: []string{"--config-dir", cfgDir, "--socket", sock},
			json: `{"ndx_read_service":"svc-a","ndx_c1_service":"svc-b"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string(nil), tc.args...)
			if tc.json != "" {
				cfgPath := filepath.Join(dir, tc.name+".json")
				if err := os.WriteFile(cfgPath, []byte(tc.json), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--config", cfgPath)
			}
			_, err := LoadServeConfig(args, LoadOptions{
				LookupEnv: func(string) (string, bool) { return "", false },
				HomeDir:   func() (string, error) { return dir, nil },
				IsWSL2:    func() bool { return false },
			})
			if err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
