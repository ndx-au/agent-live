//go:build unix

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/skills"
)

type fsSnapshotEntry struct {
	Mode   fs.FileMode
	Size   int64
	Mtime  int64
	SHA256 string
}

func snapshotDirTree(t *testing.T, root string) map[string]fsSnapshotEntry {
	t.Helper()
	snap := make(map[string]fsSnapshotEntry)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		entry := fsSnapshotEntry{
			Mode:  info.Mode(),
			Size:  info.Size(),
			Mtime: info.ModTime().UnixNano(),
		}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			entry.SHA256 = hex.EncodeToString(sum[:])
		}
		snap[rel] = entry
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotDirTree(%s): %v", root, err)
	}
	return snap
}

func findDoctorCheck(t *testing.T, out DoctorOutput, id string) DoctorCheck {
	t.Helper()
	for _, c := range out.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("missing doctor check %q in %+v", id, out.Checks)
	return DoctorCheck{}
}

func startFakeBrokerServer(t *testing.T, sockPath, deviceID string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen broker %s: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("chmod broker %s: %v", sockPath, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/broker/v1/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Ndx-Request-Id", "nonce-doctor-test-0001")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_id":  deviceID,
			"generation": 1,
			"peers":      2,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
}

func TestDoctorHealthyEnvironmentReadOnlyZeroMutations(t *testing.T) {
	pass := "healthy-doctor-passphrase-99"
	cfgDir, sockPath, h := setupP09AuthServer(t, map[string]string{"codex": pass})

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	realBin := filepath.Join(binDir, "alchat")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write bin: %v", err)
	}

	// Provision up-to-date skills in ~/.agents/skills so parity check passes.
	bundle, err := skills.EmbeddedBundle()
	if err != nil {
		t.Fatalf("EmbeddedBundle: %v", err)
	}
	res, err := skills.ResolveTargets([]string{"codex"}, skills.TargetOptions{HomeDir: homeDir})
	if err != nil {
		t.Fatalf("ResolveTargets: %v", err)
	}
	if _, err := skills.ApplyTargets(bundle, res); err != nil {
		t.Fatalf("ApplyTargets: %v", err)
	}

	brokerSock := filepath.Join(root, "broker.sock")
	startFakeBrokerServer(t, brokerSock, brokerclient.FormatDeviceID(brokerclient.ID{0xab, 0xcd, 0x01}))

	preHome := snapshotDirTree(t, homeDir)
	preCfg := snapshotDirTree(t, cfgDir)

	var outBuf, errBuf bytes.Buffer
	nonTTY := false
	deps := defaultDoctorDeps()
	deps.executableFn = func() (string, error) { return realBin, nil }

	code := runDoctorWithDeps(
		[]string{"--json", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--ndx-broker-socket", brokerSock, "--timeout", "1s"},
		"0.1.0-beta.1",
		IO{
			Stdin:      strings.NewReader(""),
			Stdout:     &outBuf,
			Stderr:     &errBuf,
			HomeDir:    func() (string, error) { return homeDir, nil },
			LookupEnv:  envLookup(map[string]string{"PATH": binDir, auth.EnvPassphrase: pass}),
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		},
		deps,
	)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d\nstdout:\n%s\nstderr:\n%s", code, outBuf.String(), errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr, got:\n%s", errBuf.String())
	}

	var doc DoctorOutput
	if err := json.Unmarshal(outBuf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\nraw:\n%s", err, outBuf.String())
	}
	if doc.Status != "ok" {
		t.Fatalf("Status = %q, want ok\nout=%+v", doc.Status, doc)
	}
	for _, id := range []string{"binary_path_shadowing", "runtime_identity_unlock", "daemon_socket_auth", "cli_daemon_version_drift", "skills_safety_and_parity", "ndx_broker_socket"} {
		c := findDoctorCheck(t, doc, id)
		if c.Status != DoctorPass {
			t.Fatalf("check %s = %s (%s / %s), want pass", id, c.Status, c.Summary, c.Detail)
		}
	}
	if c := findDoctorCheck(t, doc, "os_service_state"); c.Status != DoctorSkipped {
		t.Fatalf("os_service_state = %s, want skipped", c.Status)
	}

	// Zero Hub rooms created and zero filesystem mutations.
	rooms := h.ListRooms().Rooms
	if len(rooms) != 0 {
		t.Fatalf("doctor mutated Hub rooms: got %d rooms", len(rooms))
	}
	if postHome := snapshotDirTree(t, homeDir); !reflect.DeepEqual(preHome, postHome) {
		t.Fatalf("doctor mutated homeDir!\npre=%+v\npost=%+v", preHome, postHome)
	}
	if postCfg := snapshotDirTree(t, cfgDir); !reflect.DeepEqual(preCfg, postCfg) {
		t.Fatalf("doctor mutated cfgDir!\npre=%+v\npost=%+v", preCfg, postCfg)
	}
	if strings.Contains(outBuf.String(), pass) {
		t.Fatalf("doctor leaked passphrase in stdout")
	}
}

func TestDoctorKnownBadControl6dBrokenEnvAndZeroCredentialLeak(t *testing.T) {
	pass := "secret-passphrase-control-6d-alpha"
	cfgDir, sockPath, h := setupP09AuthServer(t, map[string]string{"claude-code": pass})

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	shadowDir := filepath.Join(root, "shadow-bin")
	realDir := filepath.Join(root, "real-bin")
	for _, d := range []string{homeDir, shadowDir, realDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	shadowBin := filepath.Join(shadowDir, "alchat")
	realBin := filepath.Join(realDir, "alchat")
	if err := os.WriteFile(shadowBin, []byte("#!/bin/sh\necho shadow\n"), 0o755); err != nil {
		t.Fatalf("write shadowBin: %v", err)
	}
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\necho real\n"), 0o755); err != nil {
		t.Fatalf("write realBin: %v", err)
	}

	// 0775 skill directory.
	skillDest := filepath.Join(homeDir, ".claude", "skills")
	if err := os.MkdirAll(skillDest, 0o755); err != nil {
		t.Fatalf("mkdir skillDest: %v", err)
	}
	if err := os.Chmod(skillDest, 0o775); err != nil {
		t.Fatalf("chmod 0775 skillDest: %v", err)
	}

	// Active ALCHAT_PASSPHRASE_FILE + client.json workstation_unlock_file + ALCHAT_PASSPHRASE.
	passFileSecret := filepath.Join(root, "super-secret-passphrase-file-path.txt")
	if err := os.WriteFile(passFileSecret, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatalf("write passFileSecret: %v", err)
	}
	wsUnlockFileSecret := filepath.Join(root, "super-secret-ws-unlock-path.key")
	if err := os.WriteFile(wsUnlockFileSecret, []byte("ws-unlock-secret-material\n"), 0o600); err != nil {
		t.Fatalf("write wsUnlockFileSecret: %v", err)
	}
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: wsUnlockFileSecret}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	preHome := snapshotDirTree(t, homeDir)
	preCfg := snapshotDirTree(t, cfgDir)

	var outBuf, errBuf bytes.Buffer
	nonTTY := false
	deps := defaultDoctorDeps()
	deps.executableFn = func() (string, error) { return realBin, nil }

	// CLI version "v9.9.9-cli" mismatches daemon "0.1.0-beta.1".
	code := runDoctorWithDeps(
		[]string{"--json", "--config-dir", cfgDir, "--socket", sockPath, "--key", "claude-code", "--timeout", "1s"},
		"v9.9.9-cli",
		IO{
			Stdin:   strings.NewReader(""),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			HomeDir: func() (string, error) { return homeDir, nil },
			LookupEnv: envLookup(map[string]string{
				"PATH":                 shadowDir + ":" + realDir,
				auth.EnvPassphraseFile: passFileSecret,
				auth.EnvPassphrase:     pass,
			}),
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		},
		deps,
	)
	if code != 1 {
		t.Fatalf("expected exit 1 for Control 6d, got %d\nstdout:\n%s\nstderr:\n%s", code, outBuf.String(), errBuf.String())
	}

	var doc DoctorOutput
	if err := json.Unmarshal(outBuf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal Control 6d JSON: %v\nraw:\n%s", err, outBuf.String())
	}
	if doc.Status != "fail" {
		t.Fatalf("Status = %q, want fail", doc.Status)
	}
	if c := findDoctorCheck(t, doc, "binary_path_shadowing"); c.Status != DoctorFail {
		t.Fatalf("binary_path_shadowing = %s, want fail", c.Status)
	}
	if c := findDoctorCheck(t, doc, "cli_daemon_version_drift"); c.Status != DoctorFail {
		t.Fatalf("cli_daemon_version_drift = %s, want fail", c.Status)
	}
	sk := findDoctorCheck(t, doc, "skills_safety_and_parity")
	if sk.Status != DoctorFail {
		t.Fatalf("skills_safety_and_parity = %s, want fail", sk.Status)
	}
	wantRem := "chmod g-w " + skills.ShellQuote(skillDest)
	if !strings.Contains(strings.Join(sk.Remediation, "\n"), wantRem) {
		t.Fatalf("expected safely quoted %q in remediation, got %v", wantRem, sk.Remediation)
	}

	combined := outBuf.String() + "\n" + errBuf.String()
	for _, secret := range []string{pass, passFileSecret, wsUnlockFileSecret, "ws-unlock-secret-material"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("Control 6d security failure: leaked sensitive string %q in output:\n%s", secret, combined)
		}
	}

	rooms := h.ListRooms().Rooms
	if len(rooms) != 0 {
		t.Fatalf("Control 6d mutated Hub rooms: %d", len(rooms))
	}
	if postHome := snapshotDirTree(t, homeDir); !reflect.DeepEqual(preHome, postHome) {
		t.Fatalf("Control 6d mutated homeDir")
	}
	if postCfg := snapshotDirTree(t, cfgDir); !reflect.DeepEqual(preCfg, postCfg) {
		t.Fatalf("Control 6d mutated cfgDir")
	}
}

func TestDoctorUnreachableSocketsBoundedAndServiceStates(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	sysdUser := filepath.Join(homeDir, ".config", "systemd", "user")
	if err := os.MkdirAll(sysdUser, 0o755); err != nil {
		t.Fatalf("mkdir sysdUser: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sysdUser, "alchat.service"), []byte("[Unit]\nDescription=alchat\n"), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}

	deps := defaultDoctorDeps()
	deps.goos = "linux"
	deps.serviceSystemdUserDir = sysdUser
	deps.serviceSystemdSystemDir = filepath.Join(root, "no-sys")
	deps.lookPathFn = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	deps.runCmdFn = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		return []byte("inactive\n"), nil, errors.New("exit 3")
	}
	deps.executableFn = func() (string, error) { return filepath.Join(root, "alchat"), nil }

	missingSock := filepath.Join(root, "missing.sock")
	missingBroker := filepath.Join(root, "missing-broker.sock")
	start := time.Now()
	var outBuf, errBuf bytes.Buffer
	nonTTY := false
	code := runDoctorWithDeps(
		[]string{"--json", "--config-dir", filepath.Join(root, "missing-cfg"), "--socket", missingSock, "--ndx-broker-socket", missingBroker, "--timeout", "250ms"},
		"dev",
		IO{
			Stdin:      strings.NewReader(""),
			Stdout:     &outBuf,
			Stderr:     &errBuf,
			HomeDir:    func() (string, error) { return homeDir, nil },
			LookupEnv:  envLookup(map[string]string{"PATH": root}),
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		},
		deps,
	)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("doctor exceeded bounded timeout: took %s", elapsed)
	}
	if code != 1 {
		t.Fatalf("expected exit 1 on missing daemon/broker sockets, got %d", code)
	}
	var doc DoctorOutput
	if err := json.Unmarshal(outBuf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if c := findDoctorCheck(t, doc, "daemon_socket_auth"); c.Status != DoctorFail {
		t.Fatalf("daemon_socket_auth = %s, want fail", c.Status)
	}
	if c := findDoctorCheck(t, doc, "cli_daemon_version_drift"); c.Status != DoctorUnknown {
		t.Fatalf("cli_daemon_version_drift = %s, want unknown", c.Status)
	}
	if c := findDoctorCheck(t, doc, "ndx_broker_socket"); c.Status != DoctorFail {
		t.Fatalf("ndx_broker_socket = %s, want fail", c.Status)
	}
	if c := findDoctorCheck(t, doc, "os_service_state"); c.Status != DoctorWarn {
		t.Fatalf("os_service_state = %s, want warn", c.Status)
	}
}
