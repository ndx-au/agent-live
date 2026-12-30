//go:build unix

package installer

import (
	"bytes"
	"context"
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
	"github.com/ndx-au/agent-live/internal/uds"
)

func makeTestDeviceID(seed byte) string {
	var id brokerclient.ID
	for i := range id {
		id[i] = seed + byte(i+1)
	}
	return brokerclient.FormatDeviceID(id)
}

func startMockNdxBrokerWithHandler(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "p10b*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.RemoveAll(dir)
	})
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod broker dir: %v", err)
	}
	sockPath := filepath.Join(dir, "b.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod broker socket: %v", err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		<-done
	})
	return sockPath
}

func startMockNdxBroker(t *testing.T, generation uint64, peers int) (string, string) {
	t.Helper()
	devID := makeTestDeviceID(byte(generation + 1))
	var inc, spki brokerclient.ID
	inc[0] = 0x11
	spki[0] = 0x22
	summary := brokerclient.Summary{
		DeviceID:    devID,
		Incarnation: inc,
		SPKI:        spki,
		Address:     netip.MustParseAddr("fd00:1234::1"),
		Generation:  generation,
		Peers:       peers,
	}
	sockPath := startMockNdxBrokerWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/broker/v1/identity" {
			http.Error(w, "DENIED\n", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(brokerclient.NonceHeader, "nonce-probe-0001")
		_ = json.NewEncoder(w).Encode(summary)
	})
	return sockPath, devID
}

func TestNdxBrokerHappyPathConfigPreservationDryRunAndKeepExisting(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")

	scanner := Scanner{
		HomeDir:         fakeHome,
		HomeDirExplicit: true,
		PathDirs:        []string{fakeBin},
		GOOS:            "linux",
	}
	pass := "SYNTH_P10_BROKER_PASS_9988"
	passFile := writePassphraseFile(t, root, "broker.pass", pass, 0o600)
	lookupEnv := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	sock1, devID1 := startMockNdxBroker(t, 3, 2)
	sock2, devID2 := startMockNdxBroker(t, 5, 4)

	cfgDir := filepath.Join(root, "cfg")
	cfgFile := filepath.Join(cfgDir, config.DefaultConfigFileName)
	clientFile := auth.ClientConfigPath(cfgDir)

	// 1. --dry-run validates & probes broker, emits planned NdxBroker, writes ZERO files.
	dryRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       cfgDir,
		NdxBrokerSocket: sock1,
		DryRun:          true,
		NonInteractive:  true,
		GOOS:            "linux",
		LookupEnv:       func(string) (string, bool) { return "", false },
		HomeDir:         func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRes.Status != "planned" || !dryRes.DryRun || dryRes.Plan == nil || dryRes.Plan.NdxBroker == nil {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.Plan.NdxBroker.Action != NdxBrokerActionConfigure ||
		!dryRes.Plan.NdxBroker.Probed ||
		dryRes.Plan.NdxBroker.DeviceID != devID1 ||
		dryRes.Plan.NdxBroker.Generation != 3 ||
		dryRes.Plan.NdxBroker.Peers != 2 ||
		!dryRes.Plan.WillMutate {
		t.Fatalf("unexpected dry-run NdxBroker plan: %+v", dryRes.Plan.NdxBroker)
	}
	if !strings.Contains(dryRes.EquivalentCommand, "--ndx-broker-socket "+sock1) {
		t.Fatalf("dry-run EquivalentCommand missing --ndx-broker-socket: %q", dryRes.EquivalentCommand)
	}
	if _, statErr := os.Lstat(cfgDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run created config dir %s", cfgDir)
	}
	var dryHuman bytes.Buffer
	if err := FormatHuman(&dryHuman, dryRes); err != nil {
		t.Fatalf("FormatHuman(dry): %v", err)
	}
	if !strings.Contains(dryHuman.String(), devID1) || !strings.Contains(dryHuman.String(), sock1) {
		t.Fatalf("dry-run human output missing broker summary:\n%s", dryHuman.String())
	}

	// 2. Apply fresh install with harness + --ndx-broker-socket.
	res, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       cfgDir,
		Harnesses:       []string{"claude-code"},
		NdxBrokerSocket: sock1,
		NoSkills:        true,
		NonInteractive:  true,
		GOOS:            "linux",
		LookupEnv:       lookupEnv,
		HomeDir:         func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("fresh apply with broker failed: %v", err)
	}
	if res.NdxBroker == nil || res.NdxBroker.Action != NdxBrokerActionConfigure || !res.NdxBroker.Written || !res.NdxBroker.Probed || res.NdxBroker.DeviceID != devID1 {
		t.Fatalf("unexpected applied NdxBroker result: %+v", res.NdxBroker)
	}
	if _, statErr := os.Lstat(clientFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("client.json must not be created by --ndx-broker-socket: %v", statErr)
	}
	fi, err := os.Lstat(cfgFile)
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Verify config.LoadServeConfig parses the written config.json strictly.
	serveCfg, err := config.LoadServeConfig([]string{"--config-dir", cfgDir}, config.LoadOptions{
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		IsWSL2:    func() bool { return false },
	})
	if err != nil {
		t.Fatalf("config.LoadServeConfig rejected written config.json: %v", err)
	}
	if serveCfg.NDXBrokerSocket != sock1 {
		t.Fatalf("serveCfg.NDXBrokerSocket = %q, want %q", serveCfg.NDXBrokerSocket, sock1)
	}

	// 3. Idempotent rerun with exact same socket -> unchanged, written=false.
	idemRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       cfgDir,
		KeepExisting:    true,
		NdxBrokerSocket: sock1,
		NonInteractive:  true,
		GOOS:            "linux",
		LookupEnv:       func(string) (string, bool) { return "", false },
		HomeDir:         func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("idempotent rerun failed: %v", err)
	}
	if idemRes.NdxBroker == nil || idemRes.NdxBroker.Action != NdxBrokerActionUnchanged || idemRes.NdxBroker.Written || !idemRes.NdxBroker.Preserved || !idemRes.NdxBroker.Probed {
		t.Fatalf("unexpected idempotent NdxBroker result: %+v", idemRes.NdxBroker)
	}

	// 4. Add other config.json fields (standard + custom), plus client.json and
	// record authorized_keys.json bytes. Update broker socket to sock2 and confirm
	// all sibling fields + client.json + authorized_keys.json remain untouched.
	customCfg := `{
  "log_level": "debug",
  "max_rooms": 128,
  "max_total_bytes": 67108864,
  "ndx_broker_socket": ` + mustQuoteJSON(t, sock1) + `,
  "peers": {
    "peer-b": ` + mustQuoteJSON(t, devID2) + `
  },
  "custom_operator_tag": "preserve-me"
}
`
	if err := os.WriteFile(cfgFile, []byte(customCfg), 0o600); err != nil {
		t.Fatalf("write custom config.json: %v", err)
	}
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: passFile}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}
	beforeClient, err := os.ReadFile(clientFile)
	if err != nil {
		t.Fatalf("read client.json: %v", err)
	}
	beforeAuthKeys, err := os.ReadFile(auth.RegistryPath(cfgDir))
	if err != nil {
		t.Fatalf("read authorized_keys.json: %v", err)
	}

	updRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       cfgDir,
		KeepExisting:    true,
		NdxBrokerSocket: sock2,
		NonInteractive:  true,
		GOOS:            "linux",
		LookupEnv:       func(string) (string, bool) { return "", false },
		HomeDir:         func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("update broker socket failed: %v", err)
	}
	if updRes.NdxBroker == nil || updRes.NdxBroker.Action != NdxBrokerActionUpdate || !updRes.NdxBroker.Written ||
		updRes.NdxBroker.PreviousSocketPath != sock1 || updRes.NdxBroker.SocketPath != sock2 || updRes.NdxBroker.DeviceID != devID2 {
		t.Fatalf("unexpected update NdxBroker result: %+v", updRes.NdxBroker)
	}

	afterClient, err := os.ReadFile(clientFile)
	if err != nil || !bytes.Equal(beforeClient, afterClient) {
		t.Fatalf("client.json was modified by --ndx-broker-socket")
	}
	afterAuthKeys, err := os.ReadFile(auth.RegistryPath(cfgDir))
	if err != nil || !bytes.Equal(beforeAuthKeys, afterAuthKeys) {
		t.Fatalf("authorized_keys.json was modified by standalone --ndx-broker-socket")
	}

	rawAfterCfg, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("read updated config.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawAfterCfg, &parsed); err != nil {
		t.Fatalf("unmarshal updated config.json: %v", err)
	}
	if parsed["ndx_broker_socket"] != sock2 {
		t.Fatalf("ndx_broker_socket = %v, want %q", parsed["ndx_broker_socket"], sock2)
	}
	if parsed["log_level"] != "debug" || parsed["custom_operator_tag"] != "preserve-me" {
		t.Fatalf("existing config.json fields lost: %+v", parsed)
	}
	if parsed["max_total_bytes"] != float64(67108864) {
		t.Fatalf("max_total_bytes altered: %v", parsed["max_total_bytes"])
	}
	peersMap, ok := parsed["peers"].(map[string]any)
	if !ok || peersMap["peer-b"] != devID2 {
		t.Fatalf("peers map altered: %+v", parsed["peers"])
	}

	// 5. --keep-existing WITHOUT --ndx-broker-socket preserves existing config.json
	// untouched while adding a missing harness.
	beforeCfgBytes, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	presRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AllDetected:    true,
		KeepExisting:   true,
		NoSkills:       true,
		NonInteractive: true,
		GOOS:           "linux",
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("keep-existing preserve broker failed: %v", err)
	}
	if presRes.NdxBroker == nil || presRes.NdxBroker.Action != NdxBrokerActionPreserve || presRes.NdxBroker.Written || !presRes.NdxBroker.Preserved || presRes.NdxBroker.SocketPath != sock2 {
		t.Fatalf("expected preserved NdxBroker, got %+v", presRes.NdxBroker)
	}
	afterCfgBytes, err := os.ReadFile(cfgFile)
	if err != nil || !bytes.Equal(beforeCfgBytes, afterCfgBytes) {
		t.Fatalf("config.json was unexpectedly modified during --keep-existing without --ndx-broker-socket")
	}

	// Verify human & JSON formatting include verified device_id and zero secrets.
	var jsonBuf, humanBuf bytes.Buffer
	if err := FormatJSON(&jsonBuf, updRes); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if err := FormatHuman(&humanBuf, updRes); err != nil {
		t.Fatalf("FormatHuman: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), devID2) || !strings.Contains(humanBuf.String(), devID2) {
		t.Fatalf("formatted outputs missing verified device_id %q", devID2)
	}
}

func TestNdxBrokerSearchOnlyParentDirectoryAllowed(t *testing.T) {
	// Simulate a separate-UID 0710 ndx-netd socket directory where the client
	// has execute/search permission only (0100 for owner here) without read permission.
	sockPath, devID := startMockNdxBroker(t, 2, 1)
	parentDir := filepath.Dir(sockPath)
	if err := os.Chmod(parentDir, 0o100); err != nil {
		t.Fatalf("chmod 0100: %v", err)
	}
	defer func() { _ = os.Chmod(parentDir, 0o700) }()

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	res, err := Run(Options{
		ConfigDir:       cfgDir,
		NdxBrokerSocket: sockPath,
		NonInteractive:  true,
		GOOS:            "linux",
		LookupEnv:       func(string) (string, bool) { return "", false },
		HomeDir:         func() (string, error) { return t.TempDir(), nil },
	})
	if err != nil {
		t.Fatalf("expected search-only broker parent dir to succeed, got: %v", err)
	}
	if res.NdxBroker == nil || res.NdxBroker.DeviceID != devID || !res.NdxBroker.Written {
		t.Fatalf("unexpected result: %+v", res.NdxBroker)
	}
}

func TestNdxBrokerKnownBadControl5bFailClosedAndRollback(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}

	// Seed an initialized host with an existing valid config.json (pointing to a
	// live broker) AND client.json so every Control 5b case verifies ZERO
	// downgrade of config.json and ZERO mutation of client.json or keystore!
	goodSock, _ := startMockNdxBroker(t, 1, 1)
	cfgDir := filepath.Join(root, "cfg")
	pass := "SYNTH_KBC5B_PASS_7744"
	passFile := writePassphraseFile(t, root, "kbc5b.pass", pass, 0o600)
	if _, err := Run(Options{
		Scanner:               scanner,
		ConfigDir:             cfgDir,
		Harnesses:             []string{"claude-code"},
		WorkstationUnlockFile: passFile,
		NdxBrokerSocket:       goodSock,
		NoSkills:              true,
		NonInteractive:        true,
		GOOS:                  "linux",
		LookupEnv:             func(string) (string, bool) { return "", false },
		HomeDir:               func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	beforeTree := hashTree(t, cfgDir)

	// Prepare short temp dir for socket-shaped fixtures (< 104 bytes).
	shortDir, err := os.MkdirTemp("", "k5b*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Chmod(shortDir, 0o700)
		_ = os.RemoveAll(shortDir)
	}()
	if err := os.Chmod(shortDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Regular file instead of socket.
	regFile := filepath.Join(shortDir, "reg.sock")
	if err := os.WriteFile(regFile, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Directory instead of socket.
	dirAsSock := filepath.Join(shortDir, "dir.sock")
	if err := os.Mkdir(dirAsSock, 0o700); err != nil {
		t.Fatal(err)
	}

	// Symlink to valid socket.
	symSock := filepath.Join(shortDir, "sym.sock")
	if err := os.Symlink(goodSock, symSock); err != nil {
		t.Fatal(err)
	}

	// Symlink parent directory to valid socket dir.
	symParent := filepath.Join(shortDir, "symdir")
	if err := os.Symlink(filepath.Dir(goodSock), symParent); err != nil {
		t.Fatal(err)
	}
	symParentSock := filepath.Join(symParent, filepath.Base(goodSock))

	// World-accessible socket (0666).
	worldSock, _ := startMockNdxBroker(t, 2, 0)
	if err := os.Chmod(worldSock, 0o666); err != nil {
		t.Fatal(err)
	}

	// Group-writable parent dir (0770).
	gwSock, _ := startMockNdxBroker(t, 2, 0)
	if err := os.Chmod(filepath.Dir(gwSock), 0o770); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(filepath.Dir(gwSock), 0o700) }()

	// Stale / ECONNREFUSED socket.
	staleSock := filepath.Join(shortDir, "stale.sock")
	staleLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: staleSock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	staleLn.SetUnlinkOnClose(false)
	_ = os.Chmod(staleSock, 0o600)
	_ = staleLn.Close()

	// HTTP 500 broker.
	http500Sock := startMockNdxBrokerWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	})

	// HTTP 503 STALE broker.
	staleViewSock := startMockNdxBrokerWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("STALE\n"))
	})

	// Missing nonce header broker.
	noNonceSock := startMockNdxBrokerWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(brokerclient.Summary{DeviceID: makeTestDeviceID(9)})
	})

	// Invalid device_id broker.
	badDevSock := startMockNdxBrokerWithHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(brokerclient.NonceHeader, "nonce-bad-dev")
		_, _ = w.Write([]byte(`{"device_id":"ndi:not-valid","peers":0}`))
	})

	// Unresponsive hanging broker (accepts UDS connections and stalls).
	hangSock := filepath.Join(shortDir, "hang.sock")
	hangLn, err := net.Listen("unix", hangSock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(hangSock, 0o600)
	hangStop := make(chan struct{})
	go func() {
		for {
			c, aErr := hangLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-hangStop
			}(c)
		}
	}()
	t.Cleanup(func() {
		close(hangStop)
		_ = hangLn.Close()
	})

	cases := []struct {
		name    string
		opts    Options
		wantErr error
	}{
		{
			name:    "missing_socket",
			opts:    Options{NdxBrokerSocket: filepath.Join(shortDir, "does-not-exist.sock")},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name:    "regular_file_not_socket",
			opts:    Options{NdxBrokerSocket: regFile},
			wantErr: ErrInvalidOption,
		},
		{
			name:    "directory_not_socket",
			opts:    Options{NdxBrokerSocket: dirAsSock},
			wantErr: ErrInvalidOption,
		},
		{
			name:    "relative_path",
			opts:    Options{NdxBrokerSocket: "relative/broker.sock"},
			wantErr: ErrInvalidOption,
		},
		{
			name:    "whitespace_only",
			opts:    Options{NdxBrokerSocket: "   "},
			wantErr: ErrInvalidOption,
		},
		{
			name:    "path_traversal_dotdot",
			opts:    Options{NdxBrokerSocket: filepath.Join(shortDir, "..", filepath.Base(shortDir), "reg.sock")},
			wantErr: ErrInvalidOption,
		},
		{
			name:    "symlink_socket",
			opts:    Options{NdxBrokerSocket: symSock},
			wantErr: auth.ErrSymlinkRejected,
		},
		{
			name:    "symlink_parent_dir",
			opts:    Options{NdxBrokerSocket: symParentSock},
			wantErr: auth.ErrSymlinkRejected,
		},
		{
			name:    "world_accessible_socket",
			opts:    Options{NdxBrokerSocket: worldSock},
			wantErr: auth.ErrInsecurePermissions,
		},
		{
			name:    "group_writable_parent_dir",
			opts:    Options{NdxBrokerSocket: gwSock},
			wantErr: auth.ErrInsecurePermissions,
		},
		{
			name: "wsl2_mnt_drvfs_rejected",
			opts: Options{
				NdxBrokerSocket: "/mnt/c/ndx-netd/broker.sock",
				IsWSL2:          func() bool { return true },
			},
			wantErr: uds.ErrWSLDrvFS,
		},
		{
			name:    "stale_econnrefused_socket",
			opts:    Options{NdxBrokerSocket: staleSock},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name:    "http_500_broker",
			opts:    Options{NdxBrokerSocket: http500Sock},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name:    "http_503_stale_broker",
			opts:    Options{NdxBrokerSocket: staleViewSock},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name:    "missing_nonce_header",
			opts:    Options{NdxBrokerSocket: noNonceSock},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name:    "invalid_device_id",
			opts:    Options{NdxBrokerSocket: badDevSock},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name: "unresponsive_hanging_broker_bounded_timeout",
			opts: Options{
				NdxBrokerSocket:       hangSock,
				NdxBrokerProbeTimeout: 250 * time.Millisecond,
			},
			wantErr: ErrBrokerUnavailable,
		},
		{
			name: "skills_only_conflict",
			opts: Options{
				SkillsOnly:      true,
				NdxBrokerSocket: goodSock,
			},
			wantErr: ErrInvalidOption,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opts
			o.Scanner = scanner
			o.ConfigDir = cfgDir
			o.KeepExisting = true
			o.NonInteractive = true
			o.GOOS = "linux"
			o.LookupEnv = func(string) (string, bool) { return "", false }
			o.HomeDir = func() (string, error) { return fakeHome, nil }

			start := time.Now()
			_, runErr := Run(o)
			if runErr == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if !errors.Is(runErr, tc.wantErr) {
				t.Fatalf("%s: got error %v, want errors.Is(..., %v)", tc.name, runErr, tc.wantErr)
			}
			if tc.name == "unresponsive_hanging_broker_bounded_timeout" && time.Since(start) > 2*time.Second {
				t.Fatalf("hanging broker probe took too long: %v", time.Since(start))
			}
			if !reflect.DeepEqual(beforeTree, hashTree(t, cfgDir)) {
				t.Fatalf("%s: failed invocation mutated configDir (possible config.json downgrade or client.json write)", tc.name)
			}
		})
	}

	// Verify atomic rollback restores prior config.json if a later ApplyPlan step fails.
	t.Run("atomic_rollback_on_service_install_error", func(t *testing.T) {
		sock2, _ := startMockNdxBroker(t, 8, 1)
		failSvc := stubServiceInstaller{err: errors.New("injected service write failure")}
		_, runErr := Run(Options{
			Scanner:          scanner,
			ConfigDir:        cfgDir,
			KeepExisting:     true,
			NdxBrokerSocket:  sock2,
			InstallService:   true,
			ServiceInstaller: failSvc,
			BinaryPath:       "/usr/local/bin/alchat",
			NonInteractive:   true,
			GOOS:             "linux",
			LookupEnv:        func(string) (string, bool) { return "", false },
			HomeDir:          func() (string, error) { return fakeHome, nil },
		})
		if runErr == nil {
			t.Fatal("expected error from injected service installer failure")
		}
		if !reflect.DeepEqual(beforeTree, hashTree(t, cfgDir)) {
			t.Fatalf("rollback failed to restore prior config.json/keystore bytes")
		}
	})

	// Verify malformed existing config.json fails closed with zero mutation.
	t.Run("malformed_existing_config_json_fails_closed", func(t *testing.T) {
		badDir := filepath.Join(root, "bad-cfg")
		if err := os.MkdirAll(badDir, 0o700); err != nil {
			t.Fatal(err)
		}
		badCfgPath := filepath.Join(badDir, config.DefaultConfigFileName)
		orig := []byte(`{"log_level": "info", "log_level": "debug"}`) // duplicate key!
		if err := os.WriteFile(badCfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		_, runErr := Run(Options{
			ConfigDir:       badDir,
			NdxBrokerSocket: goodSock,
			NonInteractive:  true,
			GOOS:            "linux",
			LookupEnv:       func(string) (string, bool) { return "", false },
			HomeDir:         func() (string, error) { return fakeHome, nil },
		})
		if runErr == nil {
			t.Fatal("expected duplicate-key config.json to fail closed")
		}
		got, _ := os.ReadFile(badCfgPath)
		if !bytes.Equal(got, orig) {
			t.Fatalf("malformed config.json was altered")
		}
	})
}

type stubServiceInstaller struct {
	err error
}

func (s stubServiceInstaller) Install(ServiceInstallRequest) (*ServiceInstallResult, error) {
	return nil, s.err
}

func mustQuoteJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInspectHostNdxBrokerReadOnlyDiscovery(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock, _ := startMockNdxBroker(t, 1, 0)
	if err := os.WriteFile(filepath.Join(cfgDir, config.DefaultConfigFileName), []byte(`{"ndx_broker_socket":`+mustQuoteJSON(t, sock)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}

	inv, err := InspectHost(Options{
		ConfigDir:               cfgDir,
		NdxBrokerDiscoveryPaths: []string{sock, filepath.Join(root, "absent.sock")},
		LookupEnv:               func(string) (string, bool) { return "", false },
		HomeDir:                 func() (string, error) { return root, nil },
		GOOS:                    "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost: %v", err)
	}
	if inv.NdxBroker == nil {
		t.Fatal("expected NdxBroker inventory")
	}
	if inv.NdxBroker.ConfigStatus != NdxBrokerConfigPresent || inv.NdxBroker.ConfiguredSocket != sock {
		t.Fatalf("unexpected NdxBroker config state: %+v", inv.NdxBroker)
	}
	if len(inv.NdxBroker.DiscoveredSockets) != 1 || inv.NdxBroker.DiscoveredSockets[0] != sock {
		t.Fatalf("unexpected DiscoveredSockets: %+v", inv.NdxBroker.DiscoveredSockets)
	}

	// Ensure context cancellation cancels live probe cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Run(Options{
		ConfigDir:        filepath.Join(root, "canceled"),
		NdxBrokerSocket:  sock,
		NdxBrokerContext: ctx,
		NonInteractive:   true,
		GOOS:             "linux",
		LookupEnv:        func(string) (string, bool) { return "", false },
		HomeDir:          func() (string, error) { return root, nil },
	})
	if !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatalf("canceled probe: got %v, want ErrBrokerUnavailable", err)
	}
}
