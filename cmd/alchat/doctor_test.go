package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/cli"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/skills"
	"github.com/ndx-au/agent-live/internal/uds"
)

func TestE2EAlchatDoctorKnownBadControl6d(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("chmod root: %v", err)
	}
	homeDir := filepath.Join(root, "home")
	cfgDir := filepath.Join(root, "cfg")
	shadowDir := filepath.Join(root, "shadow")
	realDir := filepath.Join(root, "real")
	skillDir := filepath.Join(homeDir, ".claude", "skills")
	for _, d := range []string{homeDir, cfgDir, shadowDir, realDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir skillDir: %v", err)
	}
	if err := os.Chmod(skillDir, 0o775); err != nil {
		t.Fatalf("chmod 0775 skillDir: %v", err)
	}

	// Ensure doctor never sources ~/.profile or ~/.bashrc.
	markerFile := filepath.Join(root, "shell-startup-ran")
	for _, rc := range []string{".profile", ".bashrc"} {
		body := fmt.Sprintf("touch %s\n", skills.ShellQuote(markerFile))
		if err := os.WriteFile(filepath.Join(homeDir, rc), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rc, err)
		}
	}

	// Build real alchat binary and place an earlier dummy alchat on PATH.
	realBin := filepath.Join(realDir, "alchat")
	buildCmd := exec.Command("go", "build", "-ldflags", "-X main.Version=v0.1.0-e2e-cli", "-o", realBin, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOMAXPROCS=2")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build alchat: %v\n%s", err, out)
	}
	shadowBin := filepath.Join(shadowDir, "alchat")
	if err := os.WriteFile(shadowBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write shadowBin: %v", err)
	}

	// Provision claude-code key + daemon with intentionally different version.
	pass := "control-6d-e2e-passphrase-value"
	now := time.Now().UTC()
	reg := auth.NewRegistry()
	kp, err := auth.GenerateKeyPair("claude-code", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if _, err := auth.SaveEncryptedKey(cfgDir, kp, []byte(pass)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}
	if _, err := reg.Add("claude-code", "claude-code", kp.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("reg.Add: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	passFile := filepath.Join(root, "secret-passphrase-file-e2e")
	if err := os.WriteFile(passFile, []byte("wrong-passphrase-or-secret-file\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	wsFile := filepath.Join(root, "secret-ws-unlock-file-e2e")
	if err := os.WriteFile(wsFile, []byte("ws-secret-e2e\n"), 0o600); err != nil {
		t.Fatalf("write wsFile: %v", err)
	}
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: wsFile}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	h, err := hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	sockPath := filepath.Join(root, "live.sock")
	ln, err := uds.Listen(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv, err := grpcserver.New(grpcserver.Config{
		Hub:       h,
		Verifier:  verifier,
		Version:   "v9.9.9-mismatched-daemon",
		Endpoints: []string{"unix://" + sockPath},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("grpcserver.New: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})

	cmd := exec.Command(realBin, "doctor", "--json", "--config-dir", cfgDir, "--socket", sockPath, "--key", "claude-code", "--timeout", "1s")
	cmd.Env = makeIsolatedEnv(homeDir, shadowDir+":"+realDir,
		auth.EnvPassphraseFile+"="+passFile,
		auth.EnvPassphrase+"="+pass,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected non-zero exit for Control 6d\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}

	var doc cli.DoctorOutput
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal E2E doctor JSON: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if doc.Status != "fail" {
		t.Fatalf("doc.Status = %q, want fail", doc.Status)
	}

	byID := map[string]cli.DoctorCheck{}
	for _, c := range doc.Checks {
		byID[c.ID] = c
	}
	if byID["binary_path_shadowing"].Status != cli.DoctorFail {
		t.Fatalf("binary_path_shadowing = %+v, want fail", byID["binary_path_shadowing"])
	}
	if byID["skills_safety_and_parity"].Status != cli.DoctorFail {
		t.Fatalf("skills_safety_and_parity = %+v, want fail", byID["skills_safety_and_parity"])
	}
	if byID["daemon_socket_auth"].Status != cli.DoctorFail {
		t.Fatalf("daemon_socket_auth = %+v, want fail (wrong passphrase file precedence)", byID["daemon_socket_auth"])
	}

	// Verify startup scripts were NOT executed and zero Hub rooms were created.
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatalf("doctor executed user shell startup file (%s exists!)", markerFile)
	}
	rooms := h.ListRooms().Rooms
	if len(rooms) != 0 {
		t.Fatalf("E2E doctor created Hub rooms: %d", len(rooms))
	}

	combined := stdout.String() + "\n" + stderr.String()
	for _, leak := range []string{pass, passFile, wsFile, "wrong-passphrase-or-secret-file", "ws-secret-e2e"} {
		if strings.Contains(combined, leak) {
			t.Fatalf("E2E Control 6d leaked sensitive string %q in output:\n%s", leak, combined)
		}
	}
}
