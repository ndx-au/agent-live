//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/installer"
)

func p10DeviceID(seed byte) string {
	var id brokerclient.ID
	for i := range id {
		id[i] = seed + byte(i+3)
	}
	return brokerclient.FormatDeviceID(id)
}

func startP10MockBroker(t *testing.T, handler http.HandlerFunc) (string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "p10e*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod broker dir: %v", err)
	}
	sockPath := filepath.Join(dir, "b.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod socket: %v", err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	stop := func() {
		_ = srv.Close()
		_ = ln.Close()
		<-done
	}
	t.Cleanup(func() {
		stop()
		_ = os.RemoveAll(dir)
	})
	return sockPath, stop
}

func startP10HealthyBroker(t *testing.T, seed byte, gen uint64, peers int) (string, string, func()) {
	t.Helper()
	devID := p10DeviceID(seed)
	var inc, spki brokerclient.ID
	inc[0] = seed
	spki[0] = seed ^ 0x55
	summary := brokerclient.Summary{
		DeviceID:    devID,
		Incarnation: inc,
		SPKI:        spki,
		Address:     netip.MustParseAddr("fd00:5678::1"),
		Generation:  gen,
		Peers:       peers,
	}
	sock, stop := startP10MockBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/broker/v1/identity" {
			http.Error(w, "DENIED\n", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(brokerclient.NonceHeader, "p10-nonce-0001")
		_ = json.NewEncoder(w).Encode(summary)
	})
	return sock, devID, stop
}

func TestP10S01RealBinaryNdxBrokerInitDryRunKeepExistingAndServe(t *testing.T) {
	bin := buildAlchatBinary(t)
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSyntheticExec(t, fakeBin, "claude")

	// 1. Help text advertises --ndx-broker-socket on both init and install.
	for _, sub := range []string{"init", "install"} {
		code, out, errOut := runAlchatCmd(t, bin, makeIsolatedEnv(fakeHome, fakeBin), "", sub, "--help")
		if code != 0 {
			t.Fatalf("alchat %s --help failed: code=%d out=%s err=%s", sub, code, out, errOut)
		}
		if !strings.Contains(out+errOut, "--ndx-broker-socket") {
			t.Fatalf("alchat %s --help missing --ndx-broker-socket:\n%s%s", sub, out, errOut)
		}
	}

	sock1, devID1, stop1 := startP10HealthyBroker(t, 0x10, 4, 2)
	sock2, devID2, stop2 := startP10HealthyBroker(t, 0x20, 6, 3)
	defer stop1()

	cfgDir := filepath.Join(root, "cfg")
	pass := "SYNTH_P10_E2E_PASS_1234"
	passFile := writePassFile(t, root, "e2e.pass", pass, 0o600)
	env := makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)

	// 2. --dry-run validates & probes broker with ZERO filesystem writes.
	code, out, errOut := runAlchatCmd(t, bin, env, "",
		"init", "--non-interactive", "--config-dir", cfgDir, "--ndx-broker-socket", sock1, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("init --dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var dryRes installer.InstallResult
	if err := json.Unmarshal([]byte(out), &dryRes); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\nout=%s", err, out)
	}
	if dryRes.Status != "planned" || !dryRes.DryRun || dryRes.Plan == nil || dryRes.Plan.NdxBroker == nil {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.Plan.NdxBroker.Action != installer.NdxBrokerActionConfigure || dryRes.Plan.NdxBroker.DeviceID != devID1 {
		t.Fatalf("unexpected dry-run NdxBroker: %+v", dryRes.Plan.NdxBroker)
	}
	if _, statErr := os.Lstat(cfgDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run must not create configDir %s", cfgDir)
	}

	// 3. Apply fresh init with harness + --ndx-broker-socket.
	code, out, errOut = runAlchatCmd(t, bin, env, "",
		"init", "--non-interactive", "--config-dir", cfgDir, "--harnesses", "claude-code", "--no-skills", "--ndx-broker-socket", sock1, "--json")
	if code != 0 {
		t.Fatalf("init apply failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var applyRes installer.InstallResult
	if err := json.Unmarshal([]byte(out), &applyRes); err != nil {
		t.Fatalf("unmarshal apply JSON: %v\nout=%s", err, out)
	}
	if applyRes.NdxBroker == nil || !applyRes.NdxBroker.Written || applyRes.NdxBroker.DeviceID != devID1 || applyRes.NdxBroker.SocketPath != sock1 {
		t.Fatalf("unexpected apply NdxBroker: %+v", applyRes.NdxBroker)
	}
	clientPath := auth.ClientConfigPath(cfgDir)
	if _, statErr := os.Lstat(clientPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("client.json must not exist after --ndx-broker-socket init")
	}

	// 4. Boot real `alchat serve` directly against the installer-written config.json!
	serveSockDir, err := os.MkdirTemp("", "p10s*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(serveSockDir)
	_ = os.Chmod(serveSockDir, 0o700)
	liveSock := filepath.Join(serveSockDir, "live.sock")
	daemonCmd, daemonLogs, daemonDone := startDaemon(t, bin, cfgDir, liveSock)
	defer func() {
		_ = daemonCmd.Process.Signal(os.Interrupt)
		select {
		case <-daemonDone:
		case <-time.After(5 * time.Second):
			_ = daemonCmd.Process.Kill()
		}
	}()
	// Wait for authenticated `alchat status` to confirm daemon loaded config.json cleanly.
	var statusOK bool
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		sc, _, _ := runAlchatCmd(t, bin, env, "", "status", "--config-dir", cfgDir, "--socket", liveSock, "--key", "claude-code", "--json")
		if sc == 0 {
			statusOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !statusOK {
		t.Fatalf("alchat serve failed to start cleanly with installer-written config.json; logs:\n%s", daemonLogs.String())
	}

	// 5. Add peers + log_level to config.json, enroll client.json, then update
	// --ndx-broker-socket to sock2 in --human mode and confirm preservation!
	cfgPath := filepath.Join(cfgDir, config.DefaultConfigFileName)
	rawCfg, err := json.MarshalIndent(map[string]any{
		"log_level":         "info",
		"ndx_broker_socket": sock1,
		"peers":             map[string]string{"peer-b": devID2},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(rawCfg, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: passFile}); err != nil {
		t.Fatal(err)
	}
	beforeClient, _ := os.ReadFile(clientPath)
	beforeAuthKeys, _ := os.ReadFile(auth.RegistryPath(cfgDir))

	code, out, errOut = runAlchatCmd(t, bin, makeIsolatedEnv(fakeHome, fakeBin), "",
		"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", sock2, "--human")
	if code != 0 {
		t.Fatalf("init update --human failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, devID2) || !strings.Contains(out, sock2) {
		t.Fatalf("human output missing updated broker summary:\n%s", out)
	}
	afterClient, _ := os.ReadFile(clientPath)
	afterAuthKeys, _ := os.ReadFile(auth.RegistryPath(cfgDir))
	if !bytes.Equal(beforeClient, afterClient) {
		t.Fatalf("client.json mutated during --ndx-broker-socket update")
	}
	if !bytes.Equal(beforeAuthKeys, afterAuthKeys) {
		t.Fatalf("authorized_keys.json mutated during --ndx-broker-socket update")
	}

	var parsedCfg map[string]any
	cfgData, _ := os.ReadFile(cfgPath)
	if err := json.Unmarshal(cfgData, &parsedCfg); err != nil {
		t.Fatalf("unmarshal updated config.json: %v", err)
	}
	if parsedCfg["ndx_broker_socket"] != sock2 || parsedCfg["log_level"] != "info" {
		t.Fatalf("unexpected updated config.json: %+v", parsedCfg)
	}
	peers, _ := parsedCfg["peers"].(map[string]any)
	if peers["peer-b"] != devID2 {
		t.Fatalf("peers mapping not preserved: %+v", parsedCfg["peers"])
	}

	// 6. Stop sock2, then run --keep-existing WITHOUT --ndx-broker-socket:
	// preserves existing ndx_broker_socket without probing or downgrading!
	stop2()
	code, out, errOut = runAlchatCmd(t, bin, makeIsolatedEnv(fakeHome, fakeBin), "",
		"init", "--non-interactive", "--config-dir", cfgDir, "--harnesses", "claude-code", "--keep-existing", "--no-skills", "--json")
	if code != 0 {
		t.Fatalf("keep-existing without broker flag failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var presRes installer.InstallResult
	if err := json.Unmarshal([]byte(out), &presRes); err != nil {
		t.Fatalf("unmarshal preserve JSON: %v", err)
	}
	if presRes.NdxBroker == nil || presRes.NdxBroker.Action != installer.NdxBrokerActionPreserve || presRes.NdxBroker.SocketPath != sock2 || presRes.NdxBroker.Written {
		t.Fatalf("expected preserved ndx_broker_socket %q, got %+v", sock2, presRes.NdxBroker)
	}
}

func TestP10S01KnownBadControl5bRealBinaryFailClosed(t *testing.T) {
	bin := buildAlchatBinary(t)
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	_ = os.MkdirAll(fakeHome, 0o700)
	_ = os.MkdirAll(fakeBin, 0o755)
	writeSyntheticExec(t, fakeBin, "claude")

	goodSock, _, stopGood := startP10HealthyBroker(t, 0x33, 2, 1)
	defer stopGood()

	cfgDir := filepath.Join(root, "cfg")
	pass := "SYNTH_P10_5B_PASS_5678"
	passFile := writePassFile(t, root, "kbc.pass", pass, 0o600)
	env := makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)

	// Seed valid baseline with config.json + client.json + claude-code key.
	code, out, errOut := runAlchatCmd(t, bin, env, "",
		"init", "--non-interactive", "--config-dir", cfgDir, "--harnesses", "claude-code",
		"--workstation-unlock-file", passFile, "--ndx-broker-socket", goodSock, "--no-skills", "--json")
	if code != 0 {
		t.Fatalf("seed baseline failed: code=%d out=%s err=%s", code, out, errOut)
	}
	beforeTree := hashDirTree(t, cfgDir)

	shortDir, err := os.MkdirTemp("", "p10k*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	_ = os.Chmod(shortDir, 0o700)

	regFile := filepath.Join(shortDir, "reg.sock")
	_ = os.WriteFile(regFile, []byte("plain-file"), 0o600)

	dirSock := filepath.Join(shortDir, "dir.sock")
	_ = os.Mkdir(dirSock, 0o700)

	http500Sock, stop500 := startP10MockBroker(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	defer stop500()

	// Unresponsive hanging socket to verify default 3s bounded timeout in real binary.
	hangSock := filepath.Join(shortDir, "hang.sock")
	hangLn, err := net.Listen("unix", hangSock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(hangSock, 0o600)
	hangDone := make(chan struct{})
	go func() {
		for {
			c, aErr := hangLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-hangDone
			}(c)
		}
	}()
	defer func() {
		close(hangDone)
		_ = hangLn.Close()
	}()

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "missing_socket",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", filepath.Join(shortDir, "missing.sock"), "--json"},
		},
		{
			name: "regular_file_instead_of_socket",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", regFile, "--json"},
		},
		{
			name: "directory_instead_of_socket",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", dirSock, "--json"},
		},
		{
			name: "relative_path",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", "rel/broker.sock", "--json"},
		},
		{
			name: "empty_path",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", "", "--json"},
		},
		{
			name: "skills_only_conflict",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--skills-only", "--ndx-broker-socket", goodSock, "--json"},
		},
		{
			name: "http_500_broker",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", http500Sock, "--json"},
		},
		{
			name: "unresponsive_broker_bounded_3s_timeout",
			args: []string{"init", "--non-interactive", "--config-dir", cfgDir, "--keep-existing", "--ndx-broker-socket", hangSock, "--json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			code, out, errOut := runAlchatCmd(t, bin, makeIsolatedEnv(fakeHome, fakeBin), "", tc.args...)
			if code == 0 {
				t.Fatalf("%s: expected non-zero exit, got 0 (out=%s err=%s)", tc.name, out, errOut)
			}
			if strings.TrimSpace(errOut) == "" {
				t.Fatalf("%s: expected actionable error diagnostic on stderr", tc.name)
			}
			if tc.name == "unresponsive_broker_bounded_3s_timeout" && time.Since(start) > 8*time.Second {
				t.Fatalf("unresponsive broker did not time out within bounded window: %v", time.Since(start))
			}
			if !reflect.DeepEqual(beforeTree, hashDirTree(t, cfgDir)) {
				t.Fatalf("%s: Control 5b violation — config.json/client.json/keystore mutated on failure", tc.name)
			}
		})
	}
}
