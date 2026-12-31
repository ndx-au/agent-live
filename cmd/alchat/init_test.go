package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/cli"
	"github.com/ndx-au/agent-live/internal/installer"
)

func makeIsolatedEnv(homeDir, pathDir string, extra ...string) []string {
	env := []string{
		"HOME=" + homeDir,
		"PATH=" + pathDir,
	}
	// Preserve TMPDIR/GOCACHE if present; intentionally exclude host XDG_CONFIG_HOME
	// and host ALCHAT_* so synthetic fixtures remain 100% isolated.
	for _, k := range []string{"TMPDIR", "TMP", "TEMP", "USER", "LANG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, extra...)
	return env
}

func writeSyntheticExec(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake exec %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatalf("chmod 0755 %s: %v", p, err)
	}
}

func assertNoSecretLeakInBytes(t *testing.T, label string, data []byte, pass string, seed []byte) {
	t.Helper()
	s := string(data)
	if pass != "" && strings.Contains(s, pass) {
		t.Fatalf("SEC-05 VIOLATION: sentinel passphrase found in %s", label)
	}
	if len(seed) > 0 {
		for encName, needle := range map[string]string{
			"raw":     string(seed),
			"b64":     base64.StdEncoding.EncodeToString(seed),
			"raw-b64": base64.RawStdEncoding.EncodeToString(seed),
			"hex":     hex.EncodeToString(seed),
		} {
			if strings.Contains(s, needle) {
				t.Fatalf("SEC-05 VIOLATION: %s private key seed found in %s", encName, label)
			}
		}
	}
}

func TestInitAndInstallRealBinaryEndToEndWithServe(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "i.sock")

	// Seed 5 detected harnesses across synthetic $PATH and $HOME:
	// claude-code (binary+config), codex (binary), antigravity (binary), pi (~/.agents), opencode (~/.config/opencode).
	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")
	writeSyntheticExec(t, fakeBin, "agy")
	for _, rel := range []string{".claude", ".agents", filepath.Join(".config", "opencode")} {
		if err := os.MkdirAll(filepath.Join(fakeHome, rel), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}

	sentinelPass := "SYNTH_E2E_INIT_PASS_77665544"
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte(sentinelPass+"\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	_ = os.Chmod(passFile, 0o600)

	// 1. Real-binary scripted `alchat init`: authorize ONLY claude-code, pi, and
	// custom "custom-liaison". Unselected detected harnesses (codex, antigravity,
	// opencode) MUST NOT be authorized! (Interactive mock-TTY subset selection is
	// verified separately in TestInitMockTTYInteractiveSelection.)
	cmd := exec.Command(bin, "init",
		"--non-interactive",
		"--harnesses", "claude-code,pi,custom-liaison",
		"--config-dir", cfgDir,
	)
	cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("alchat init scripted subset failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	// Non-TTY stdout must be pure valid JSON (interactive prompts routed to stderr).
	var res installer.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("alchat init stdout not valid JSON: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if res.Status != "ok" {
		t.Fatalf("status = %q, want ok", res.Status)
	}
	if len(res.DetectedHarnesses) != 5 {
		t.Fatalf("expected 5 detected harnesses, got %d (%+v)", len(res.DetectedHarnesses), res.DetectedHarnesses)
	}
	if len(res.Provisioned) != 3 {
		t.Fatalf("expected 3 provisioned keys, got %d (%+v)", len(res.Provisioned), res.Provisioned)
	}

	// Check 0700 / 0600 permissions.
	if fi, err := os.Stat(cfgDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("configDir mode = %v (err=%v), want 0700", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(cfgDir, "keys")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("keys dir mode = %v (err=%v), want 0700", fi, err)
	}
	regPath := auth.RegistryPath(cfgDir)
	if fi, err := os.Stat(regPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys.json mode = %v (err=%v), want 0600", fi, err)
	}

	// Verify ONLY selected harnesses exist in authorized_keys.json and keys/.
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if len(reg.List()) != 3 {
		t.Fatalf("authorized_keys.json has %d keys, want 3: %+v", len(reg.List()), reg.List())
	}
	for _, wantID := range []string{"claude-code", "pi", "custom-liaison"} {
		if _, ok := reg.Get(wantID); !ok {
			t.Fatalf("missing expected key %q in authorized_keys.json", wantID)
		}
		kpPath, _ := auth.KeyFilePath(cfgDir, wantID)
		if fi, err := os.Stat(kpPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file %s mode = %v (err=%v), want 0600", kpPath, fi, err)
		}
	}
	for _, excluded := range []string{"codex", "antigravity", "opencode", "hermes", "cursor"} {
		if _, ok := reg.Get(excluded); ok {
			t.Fatalf("unselected harness %q MUST NOT appear in authorized_keys.json", excluded)
		}
		kpPath, _ := auth.KeyFilePath(cfgDir, excluded)
		if _, statErr := os.Lstat(kpPath); !os.IsNotExist(statErr) {
			t.Fatalf("unselected harness %q MUST NOT have keyfile %s", excluded, kpPath)
		}
	}

	// Verify ZERO passphrase or private key seed leakage anywhere.
	regRaw, _ := os.ReadFile(regPath)
	for _, wantID := range []string{"claude-code", "pi", "custom-liaison"} {
		kp, err := auth.LoadEncryptedKey(cfgDir, wantID, []byte(sentinelPass))
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s): %v", wantID, err)
		}
		seed := kp.PrivateKey.Seed()
		assertNoSecretLeakInBytes(t, "stdout", stdout.Bytes(), sentinelPass, seed)
		assertNoSecretLeakInBytes(t, "stderr", stderr.Bytes(), sentinelPass, seed)
		assertNoSecretLeakInBytes(t, "authorized_keys.json", regRaw, sentinelPass, seed)
	}

	// 2. Start real `alchat serve` with the initialized keystore and verify newly generated
	// keys immediately authenticate via `alchat status` and `alchat say`!
	serveCmd := exec.Command(bin, "serve", "--config-dir", cfgDir, "--socket", sock, "--log-format", "json")
	serveStderr := &lockedBuffer{}
	serveCmd.Stderr = serveStderr
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start alchat serve: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			_ = serveCmd.Wait()
		}
	})
	waitForServing(t, sock, 5*time.Second)

	statusCmd := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "claude-code")
	statusCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	statusOut, err := statusCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat status with init-generated claude-code key failed: %v\n%s", err, string(statusOut))
	}
	if !strings.Contains(string(statusOut), `"auth_required":true`) {
		t.Fatalf("expected auth_required:true in status output:\n%s", string(statusOut))
	}

	sayCmd := exec.Command(bin, "say", "--config-dir", cfgDir, "--socket", sock, "--key", "custom-liaison", "--room", "dev", "--from", "custom-liaison", "hello from alchat init")
	sayCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	sayOut, err := sayCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat say with init-generated custom-liaison key failed: %v\n%s", err, string(sayOut))
	}
	if !strings.Contains(string(sayOut), `"key_id":"custom-liaison"`) {
		t.Fatalf("expected origin.key_id custom-liaison in say output:\n%s", string(sayOut))
	}

	// Unselected harness (`codex`) cannot authenticate.
	unauthCmd := exec.Command(bin, "status", "--config-dir", cfgDir, "--socket", sock, "--key", "codex")
	unauthCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	if out, err := unauthCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected unselected harness codex to fail auth; got success:\n%s", string(out))
	}

	// 3. Test `alchat install` alias with --non-interactive --all-detected --install-service --service-dir --human
	// using ALCHAT_PASSPHRASE_FD=3 (real inherited pipe FD!).
	cfgDir2 := filepath.Join(dir, "cfg2")
	svcDir := filepath.Join(dir, "svc")
	fdPass := "SYNTH_FD_INSTALL_PASS_332211"

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if _, err := wPipe.WriteString(fdPass + "\n"); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	_ = wPipe.Close()

	instCmd := exec.Command(bin, "install",
		"--non-interactive",
		"--all-detected",
		"--config-dir", cfgDir2,
		"--install-service",
		"--service-scope", "user",
		"--service-dir", svcDir,
		"--human",
	)
	instCmd.ExtraFiles = []*os.File{rPipe}
	instCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FD=3")
	var instOut, instErr bytes.Buffer
	instCmd.Stdout = &instOut
	instCmd.Stderr = &instErr
	err = instCmd.Run()
	_ = rPipe.Close()
	if err != nil {
		t.Fatalf("alchat install --all-detected --install-service failed: %v\nstdout:\n%s\nstderr:\n%s", err, instOut.String(), instErr.String())
	}

	if !strings.Contains(instOut.String(), "Provisioned 5 harness keypair(s):") || !strings.Contains(instOut.String(), "ALCHAT_KEY=claude-code") {
		t.Fatalf("unexpected --human output:\n%s", instOut.String())
	}

	// Verify rendered service unit exists and contains zero passphrase or private key bytes.
	entries, err := os.ReadDir(svcDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 rendered service unit in %s, got %v (err=%v)", svcDir, entries, err)
	}
	unitBytes, err := os.ReadFile(filepath.Join(svcDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("read service unit: %v", err)
	}
	if !strings.Contains(string(unitBytes), "serve") || !strings.Contains(string(unitBytes), cfgDir2) {
		t.Fatalf("unexpected service unit content:\n%s", string(unitBytes))
	}

	for _, id := range []string{"claude-code", "codex", "antigravity", "pi", "opencode"} {
		kp, err := auth.LoadEncryptedKey(cfgDir2, id, []byte(fdPass))
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s) in cfgDir2: %v", id, err)
		}
		seed := kp.PrivateKey.Seed()
		assertNoSecretLeakInBytes(t, "install stdout", instOut.Bytes(), fdPass, seed)
		assertNoSecretLeakInBytes(t, "install stderr", instErr.Bytes(), fdPass, seed)
		assertNoSecretLeakInBytes(t, "rendered service unit", unitBytes, fdPass, seed)
	}
}

func TestInitRealBinaryKnownBadControls(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")
	writeSyntheticExec(t, fakeBin, "agy")
	writeSyntheticExec(t, fakeBin, "pi")
	writeSyntheticExec(t, fakeBin, "cursor")

	goodPass := "SYNTH_KBC_GOOD_PASS_11223344"
	goodPassFile := filepath.Join(dir, "good.pass")
	if err := os.WriteFile(goodPassFile, []byte(goodPass+"\n"), 0o600); err != nil {
		t.Fatalf("write goodPassFile: %v", err)
	}
	_ = os.Chmod(goodPassFile, 0o600)

	badPass := "SYNTH_KBC_0644_SECRET_990011"
	bad0644File := filepath.Join(dir, "bad0644.pass")
	if err := os.WriteFile(bad0644File, []byte(badPass+"\n"), 0o644); err != nil {
		t.Fatalf("write bad0644File: %v", err)
	}
	_ = os.Chmod(bad0644File, 0o644)

	symPassFile := filepath.Join(dir, "sym.pass")
	if err := os.Symlink(goodPassFile, symPassFile); err != nil {
		t.Fatalf("symlink pass file: %v", err)
	}

	// KBC 1: Unselected harness exclusion via --harnesses.
	t.Run("unselected_harness_exclusion_scripted", func(t *testing.T) {
		cfgDir := filepath.Join(dir, "kbc-subset")
		cmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "codex,cursor", "--config-dir", cfgDir)
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("scripted subset failed: %v\n%s", err, string(out))
		}
		reg, err := auth.LoadRegistry(cfgDir)
		if err != nil {
			t.Fatalf("LoadRegistry: %v", err)
		}
		if len(reg.List()) != 2 {
			t.Fatalf("expected exactly 2 keys, got %+v", reg.List())
		}
		for _, excluded := range []string{"claude-code", "antigravity", "pi"} {
			if _, ok := reg.Get(excluded); ok {
				t.Fatalf("unselected harness %q authorized in scripted mode", excluded)
			}
			kpPath, _ := auth.KeyFilePath(cfgDir, excluded)
			if _, err := os.Lstat(kpPath); !os.IsNotExist(err) {
				t.Fatalf("unselected harness %q has keyfile %s", excluded, kpPath)
			}
		}
	})

	// KBC 2: Insecure 0644 and symlink ALCHAT_PASSPHRASE_FILE fail closed with zero partial keys & zero echo.
	t.Run("insecure_passphrase_file_0644_and_symlink", func(t *testing.T) {
		for name, pf := range map[string]string{"0644": bad0644File, "symlink": symPassFile} {
			cfgDir := filepath.Join(dir, "kbc-pass-"+name)
			cmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", cfgDir)
			cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+pf)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("%s passphrase file expected exit 1, got success:\n%s", name, string(out))
			}
			assertNoSecretLeakInBytes(t, "kbc-"+name, out, badPass, nil)
			assertNoSecretLeakInBytes(t, "kbc-"+name, out, goodPass, nil)
			if _, statErr := os.Lstat(cfgDir); !os.IsNotExist(statErr) {
				t.Fatalf("%s passphrase failure must not create %s", name, cfgDir)
			}
		}
	})

	// KBC 3: Passphrase flag on CLI argv is rejected fail-closed.
	t.Run("reject_passphrase_cli_argv", func(t *testing.T) {
		cfgDir := filepath.Join(dir, "kbc-argv")
		cmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", cfgDir, "--passphrase", "never-allowed")
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("--passphrase CLI flag must fail closed; got success:\n%s", string(out))
		}
	})

	// KBC 4: Non-interactive missing selection and invalid custom ID fail closed.
	t.Run("non_interactive_missing_selection_and_invalid_id", func(t *testing.T) {
		cfgMissing := filepath.Join(dir, "kbc-missing")
		cmd := exec.Command(bin, "init", "--non-interactive", "--config-dir", cfgMissing)
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("missing selection expected exit 1, got:\n%s", string(out))
		}

		cfgBadID := filepath.Join(dir, "kbc-bad-id")
		cmd2 := exec.Command(bin, "init", "--non-interactive", "--harnesses", "../evil", "--config-dir", cfgBadID)
		cmd2.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		if out, err := cmd2.CombinedOutput(); err == nil {
			t.Fatalf("invalid custom ID ../evil expected exit 1, got:\n%s", string(out))
		}
		if _, statErr := os.Lstat(cfgBadID); !os.IsNotExist(statErr) {
			t.Fatalf("invalid custom ID must not create %s", cfgBadID)
		}
	})

	// KBC 5: Existing-key clobber protection without --force; clean overwrite with --force.
	t.Run("existing_key_clobber_protection", func(t *testing.T) {
		cfgDir := filepath.Join(dir, "kbc-clobber")
		initCmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", cfgDir)
		initCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("initial init failed: %v\n%s", err, string(out))
		}

		keyPath := filepath.Join(cfgDir, "keys", "claude-code.key.enc")
		regPath := auth.RegistryPath(cfgDir)
		origKey, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("read orig key: %v", err)
		}
		origReg, err := os.ReadFile(regPath)
		if err != nil {
			t.Fatalf("read orig reg: %v", err)
		}

		// Re-run without --force -> MUST fail closed and keep files byte-identical.
		rerun := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", cfgDir)
		rerun.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		if out, err := rerun.CombinedOutput(); err == nil {
			t.Fatalf("clobber without --force expected exit 1, got:\n%s", string(out))
		}
		afterKey, _ := os.ReadFile(keyPath)
		afterReg, _ := os.ReadFile(regPath)
		if !bytes.Equal(origKey, afterKey) || !bytes.Equal(origReg, afterReg) {
			t.Fatalf("clobber without --force modified existing key or authorized_keys.json")
		}

		// Re-run with --force -> succeeds and rotates keypair.
		forceCmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", cfgDir, "--force")
		forceCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+goodPassFile)
		if out, err := forceCmd.CombinedOutput(); err != nil {
			t.Fatalf("rerun with --force failed: %v\n%s", err, string(out))
		}
		rotatedKey, _ := os.ReadFile(keyPath)
		if bytes.Equal(origKey, rotatedKey) {
			t.Fatalf("expected --force to generate a fresh encrypted keyfile")
		}
	})

	// KBC 6: Interactive mock TTY zero-passphrase echo through runInit + cli.IO.
	t.Run("interactive_mock_tty_zero_secret_echo", func(t *testing.T) {
		cfgDir := filepath.Join(dir, "kbc-tty")
		svcDir := filepath.Join(dir, "kbc-tty-svc")
		ttySentinel := "SYNTH_MOCK_TTY_SENTINEL_445566"
		var stdout, stderr bytes.Buffer
		stdoutIsTTY := true

		// Step 1: pure interactive mock TTY wizard selection + no-echo TTY passphrase.
		code := runInit("init", []string{
			"--config-dir", cfgDir,
		}, cli.IO{
			Stdin:  strings.NewReader("1\n2,4\n1\n3\ny\n"),
			Stdout: &stdout,
			Stderr: &stderr,
			LookupEnv: func(k string) (string, bool) {
				if k == "PATH" {
					return fakeBin, true
				}
				return "", false
			},
			HomeDir:    func() (string, error) { return fakeHome, nil },
			IsStdinTTY: func() bool { return true },
			StdoutTTY:  &stdoutIsTTY,
			PromptTTY: func(prompt string) ([]byte, error) {
				return []byte(ttySentinel), nil
			},
		})
		if code != 0 {
			t.Fatalf("interactive mock TTY runInit exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}

		// Step 2: explicit zero-harness --install-service maintenance requires ZERO prompts or passphrases.
		var svcStdout, svcStderr bytes.Buffer
		svcCode := runInit("init", []string{
			"--config-dir", cfgDir,
			"--install-service",
			"--service-dir", svcDir,
		}, cli.IO{
			Stdin:  failOnRead{t: t},
			Stdout: &svcStdout,
			Stderr: &svcStderr,
			LookupEnv: func(k string) (string, bool) {
				if k == "PATH" {
					return fakeBin, true
				}
				return "", false
			},
			HomeDir:    func() (string, error) { return fakeHome, nil },
			IsStdinTTY: func() bool { return true },
			StdoutTTY:  &stdoutIsTTY,
			PromptTTY: func(string) ([]byte, error) {
				t.Fatalf("zero-harness --install-service must not invoke PromptTTY")
				return nil, nil
			},
		})
		if svcCode != 0 {
			t.Fatalf("zero-harness --install-service exited %d\nstdout:\n%s\nstderr:\n%s", svcCode, svcStdout.String(), svcStderr.String())
		}

		regRaw, _ := os.ReadFile(auth.RegistryPath(cfgDir))
		svcEntries, _ := os.ReadDir(svcDir)
		var unitRaw []byte
		if len(svcEntries) == 1 {
			unitRaw, _ = os.ReadFile(filepath.Join(svcDir, svcEntries[0].Name()))
		}

		for _, id := range []string{"codex", "pi"} {
			kp, err := auth.LoadEncryptedKey(cfgDir, id, []byte(ttySentinel))
			if err != nil {
				t.Fatalf("LoadEncryptedKey(%s): %v", id, err)
			}
			seed := kp.PrivateKey.Seed()
			assertNoSecretLeakInBytes(t, "tty stdout", stdout.Bytes(), ttySentinel, seed)
			assertNoSecretLeakInBytes(t, "tty stderr", stderr.Bytes(), ttySentinel, seed)
			assertNoSecretLeakInBytes(t, "tty authorized_keys.json", regRaw, ttySentinel, seed)
			assertNoSecretLeakInBytes(t, "tty service unit", unitRaw, ttySentinel, seed)
		}
	})

	// Help output check for both `alchat init --help` and `alchat install --help`.
	t.Run("help_flags_init_and_install", func(t *testing.T) {
		for _, sub := range []string{"init", "install"} {
			cmd := exec.Command(bin, sub, "--help")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("alchat %s --help failed: %v\n%s", sub, err, string(out))
			}
			s := string(out)
			for _, flagName := range []string{
				"--harnesses",
				"--all-detected",
				"--non-interactive",
				"--keep-existing",
				"--dry-run",
				"--no-skills",
				"--skills-only",
				"--config-dir",
				"--rooms",
				"--force",
				"--install-service",
				"--activate-service",
				"--service-scope",
				"--service-dir",
				"--workstation-unlock-file",
				"--disable-workstation-unlock",
				"--json",
				"--human",
			} {
				if !strings.Contains(s, flagName) {
					t.Fatalf("alchat %s --help missing %s:\n%s", sub, flagName, s)
				}
			}
		}
	})
}

func TestInitRelativeConfigDirResolvedAbsoluteRealBinary(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	workDir := filepath.Join(dir, "work")
	otherDir := filepath.Join(dir, "other")
	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	for _, d := range []string{workDir, otherDir, fakeHome, fakeBin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	// The child process resolves its CWD via os.Getwd(), which returns the
	// symlink-free path (for example /private/var/... on darwin where /var is
	// a symlink). Canonicalize workDir so expectations match on every OS.
	canonWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(%s): %v", workDir, err)
	}

	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("SYNTH_REL_E2E_PASS_5566\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	_ = os.Chmod(passFile, 0o600)

	// 1. Relative --config-dir ./relcfg with --install-service from workDir.
	svcDir := filepath.Join(dir, "svc-flag")
	cmd := exec.Command(bin, "init",
		"--non-interactive",
		"--harnesses", "claude-code",
		"--config-dir", "./relcfg",
		"--install-service",
		"--service-scope", "user",
		"--service-dir", svcDir,
	)
	cmd.Dir = workDir
	cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("alchat init --config-dir ./relcfg failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	var res installer.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("parse JSON stdout: %v\n%s", err, stdout.String())
	}

	wantCfg := filepath.Join(canonWorkDir, "relcfg")
	if !filepath.IsAbs(res.ConfigDir) || res.ConfigDir != wantCfg {
		t.Fatalf("res.ConfigDir = %q, want absolute %q", res.ConfigDir, wantCfg)
	}
	if res.AuthorizedKeysFile != filepath.Join(wantCfg, "authorized_keys.json") {
		t.Fatalf("res.AuthorizedKeysFile = %q, want %q", res.AuthorizedKeysFile, filepath.Join(wantCfg, "authorized_keys.json"))
	}
	if len(res.Provisioned) != 1 {
		t.Fatalf("expected 1 provisioned key, got %d", len(res.Provisioned))
	}
	usage := res.Provisioned[0].Usage
	if usage.ConfigDir != wantCfg {
		t.Fatalf("usage.ConfigDir = %q, want %q", usage.ConfigDir, wantCfg)
	}
	for label, s := range map[string]string{
		"env_example":    usage.EnvExample,
		"status_command": usage.StatusCommand,
		"say_command":    usage.SayCommand,
	} {
		if !strings.Contains(s, "ALCHAT_CONFIG_DIR="+wantCfg) {
			t.Fatalf("%s = %q, want absolute ALCHAT_CONFIG_DIR=%s", label, s, wantCfg)
		}
		if strings.Contains(s, "ALCHAT_CONFIG_DIR=relcfg") || strings.Contains(s, "./relcfg") {
			t.Fatalf("%s leaked relative path: %q", label, s)
		}
	}

	if res.Service == nil || !res.Service.Written {
		t.Fatalf("expected written service result, got %+v", res.Service)
	}
	unitRaw, err := os.ReadFile(res.Service.UnitPath)
	if err != nil {
		t.Fatalf("read unit %s: %v", res.Service.UnitPath, err)
	}
	unit := string(unitRaw)
	if !strings.Contains(unit, wantCfg) {
		t.Fatalf("rendered unit missing absolute config_dir %q:\n%s", wantCfg, unit)
	}
	for _, forbidden := range []string{"--config-dir relcfg", "--config-dir ./relcfg", "<string>relcfg</string>", "<string>./relcfg</string>"} {
		if strings.Contains(unit, forbidden) {
			t.Fatalf("rendered unit contains relative path %q:\n%s", forbidden, unit)
		}
	}

	// On Linux, verify the generated systemd user unit passes systemd-analyze verify --man=no when available.
	if runtime.GOOS == "linux" {
		if sa, lookErr := exec.LookPath("systemd-analyze"); lookErr == nil {
			saCmd := exec.Command(sa, "--user", "verify", "--man=no", res.Service.UnitPath)
			if saOut, saErr := saCmd.CombinedOutput(); saErr != nil {
				t.Fatalf("systemd-analyze --user verify --man=no failed: %v\n%s\nunit:\n%s", saErr, string(saOut), unit)
			}
		}
	}

	// Verify alchat serve boots cleanly from a DIFFERENT CWD using the resolved absolute config_dir.
	sock := filepath.Join(dir, "rel.sock")
	serveCmd := exec.Command(bin, "serve", "--config-dir", res.ConfigDir, "--socket", sock, "--log-format", "json")
	serveCmd.Dir = otherDir
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start alchat serve from otherDir: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			_ = serveCmd.Wait()
		}
	})
	waitForServing(t, sock, 5*time.Second)

	statusCmd := exec.Command(bin, "status", "--config-dir", res.ConfigDir, "--socket", sock, "--key", "claude-code")
	statusCmd.Dir = otherDir
	statusCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	if out, err := statusCmd.CombinedOutput(); err != nil {
		t.Fatalf("alchat status from otherDir failed: %v\n%s", err, string(out))
	}

	// 2. Relative ALCHAT_CONFIG_DIR env var with --install-service also resolves to absolute path.
	svcDirEnv := filepath.Join(dir, "svc-env")
	envCmd := exec.Command(bin, "install",
		"--non-interactive",
		"--harnesses", "codex",
		"--install-service",
		"--service-scope", "user",
		"--service-dir", svcDirEnv,
	)
	envCmd.Dir = workDir
	envCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_CONFIG_DIR=./envrelcfg", "ALCHAT_PASSPHRASE_FILE="+passFile)
	var envOut, envErr bytes.Buffer
	envCmd.Stdout = &envOut
	envCmd.Stderr = &envErr
	if err := envCmd.Run(); err != nil {
		t.Fatalf("alchat install with relative ALCHAT_CONFIG_DIR failed: %v\nstdout:\n%s\nstderr:\n%s", err, envOut.String(), envErr.String())
	}
	var envRes installer.Result
	if err := json.Unmarshal(envOut.Bytes(), &envRes); err != nil {
		t.Fatalf("parse env JSON stdout: %v\n%s", err, envOut.String())
	}
	wantEnvCfg := filepath.Join(canonWorkDir, "envrelcfg")
	if envRes.ConfigDir != wantEnvCfg {
		t.Fatalf("envRes.ConfigDir = %q, want %q", envRes.ConfigDir, wantEnvCfg)
	}
	envUnitRaw, err := os.ReadFile(envRes.Service.UnitPath)
	if err != nil {
		t.Fatalf("read env unit: %v", err)
	}
	if !strings.Contains(string(envUnitRaw), wantEnvCfg) || strings.Contains(string(envUnitRaw), "--config-dir envrelcfg") {
		t.Fatalf("env rendered unit did not resolve relative ALCHAT_CONFIG_DIR:\n%s", string(envUnitRaw))
	}
}

func TestInitAllDetectedZeroHarnessesFailClosedRealBinary(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	emptyHome := filepath.Join(dir, "empty-home")
	emptyBin := filepath.Join(dir, "empty-bin")
	if err := os.MkdirAll(emptyHome, 0o700); err != nil {
		t.Fatalf("mkdir emptyHome: %v", err)
	}
	if err := os.MkdirAll(emptyBin, 0o755); err != nil {
		t.Fatalf("mkdir emptyBin: %v", err)
	}

	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("SYNTH_ZERO_DETECT_PASS_9911\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	_ = os.Chmod(passFile, 0o600)

	cases := []struct {
		name string
		args []string
		cfg  string
		svc  string
	}{
		{
			name: "init_all_detected_without_non_interactive",
			args: []string{"init", "--all-detected", "--config-dir", filepath.Join(dir, "zero-cfg-1")},
			cfg:  filepath.Join(dir, "zero-cfg-1"),
		},
		{
			name: "init_all_detected_install_service_without_non_interactive",
			args: []string{
				"init", "--all-detected",
				"--config-dir", filepath.Join(dir, "zero-cfg-2"),
				"--install-service", "--service-scope", "user", "--service-dir", filepath.Join(dir, "zero-svc-2"),
			},
			cfg: filepath.Join(dir, "zero-cfg-2"),
			svc: filepath.Join(dir, "zero-svc-2"),
		},
		{
			name: "install_alias_all_detected_install_service",
			args: []string{
				"install", "--all-detected",
				"--config-dir", filepath.Join(dir, "zero-cfg-3"),
				"--install-service", "--service-scope", "user", "--service-dir", filepath.Join(dir, "zero-svc-3"),
			},
			cfg: filepath.Join(dir, "zero-cfg-3"),
			svc: filepath.Join(dir, "zero-svc-3"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bin, tc.args...)
			cmd.Env = makeIsolatedEnv(emptyHome, emptyBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("%s: expected fail-closed non-zero exit on 0-harness host, got exit 0:\n%s", tc.name, string(out))
			}
			if !strings.Contains(string(out), "no harnesses selected") {
				t.Fatalf("%s: expected actionable ErrNoHarnessesSelected message, got:\n%s", tc.name, string(out))
			}
			if _, statErr := os.Lstat(tc.cfg); !os.IsNotExist(statErr) {
				t.Fatalf("%s: must not create config dir %s (err=%v)", tc.name, tc.cfg, statErr)
			}
			if _, statErr := os.Lstat(auth.RegistryPath(tc.cfg)); !os.IsNotExist(statErr) {
				t.Fatalf("%s: must not create authorized_keys.json in %s", tc.name, tc.cfg)
			}
			if tc.svc != "" {
				if entries, readErr := os.ReadDir(tc.svc); readErr == nil && len(entries) > 0 {
					t.Fatalf("%s: must not write service unit files in %s, found %v", tc.name, tc.svc, entries)
				}
			}
		})
	}
}

type failOnRead struct {
	t *testing.T
}

func (r failOnRead) Read([]byte) (int, error) {
	r.t.Helper()
	r.t.Fatalf("Control 6e violation: Stdin.Read() was invoked when interactive prompting is disallowed")
	return 0, errors.New("unexpected stdin read")
}

func hashDirTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return relErr
		}
		lfi, lstatErr := os.Lstat(p)
		if lstatErr != nil {
			return lstatErr
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(p)
			out[rel] = "symlink:" + target
			return nil
		}
		if lfi.IsDir() {
			out[rel] = "dir:" + lfi.Mode().Perm().String()
			return nil
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		sum := sha256.Sum256(raw)
		out[rel] = lfi.Mode().Perm().String() + ":" + hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("hashDirTree(%s): %v", root, err)
	}
	return out
}

func TestInitMockTTYInteractiveSelection(t *testing.T) {
	dir := shortTestDir(t)
	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	cfgDir := filepath.Join(dir, "cfg")

	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")
	writeSyntheticExec(t, fakeBin, "agy")
	for _, rel := range []string{".claude", ".agents", filepath.Join(".config", "opencode")} {
		if err := os.MkdirAll(filepath.Join(fakeHome, rel), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}

	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("SYNTH_MOCK_TTY_SELECT_PASS_1122\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	_ = os.Chmod(passFile, 0o600)

	stdoutIsTTY := true
	var stdout, stderr bytes.Buffer
	code := runInit("init", []string{"--config-dir", cfgDir}, cli.IO{
		Stdin:  strings.NewReader("1\n1,4,custom:custom-liaison\n1\n3\ny\n"),
		Stdout: &stdout,
		Stderr: &stderr,
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "PATH":
				return fakeBin, true
			case auth.EnvPassphraseFile:
				return passFile, true
			default:
				return "", false
			}
		},
		HomeDir:    func() (string, error) { return fakeHome, nil },
		IsStdinTTY: func() bool { return true },
		StdoutTTY:  &stdoutIsTTY,
	})
	if code != 0 {
		t.Fatalf("mock TTY runInit exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if len(reg.List()) != 3 {
		t.Fatalf("expected 3 keys, got %+v", reg.List())
	}
	for _, want := range []string{"claude-code", "pi", "custom-liaison"} {
		if _, ok := reg.Get(want); !ok {
			t.Fatalf("missing selected key %q", want)
		}
	}
	for _, excluded := range []string{"codex", "antigravity", "opencode"} {
		if _, ok := reg.Get(excluded); ok {
			t.Fatalf("unselected harness %q must not be authorized", excluded)
		}
	}
}

func TestInitRealBinaryDryRunKeepExistingAndMaintenance(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	cfgDir := filepath.Join(dir, "cfg")
	svcDir := filepath.Join(dir, "svc")
	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")
	writeSyntheticExec(t, fakeBin, "pi")

	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("SYNTH_P09_E2E_PASS_554433\n"), 0o600); err != nil {
		t.Fatalf("write passFile: %v", err)
	}
	_ = os.Chmod(passFile, 0o600)

	// 1. --dry-run (JSON and --human) on an absent directory with NO passphrase env
	// succeeds, reports a validated plan, and creates ZERO files or directories.
	for _, sub := range []string{"init", "install"} {
		cmd := exec.Command(bin, sub,
			"--dry-run",
			"--all-detected",
			"--config-dir", cfgDir,
			"--install-service",
			"--service-scope", "user",
			"--service-dir", svcDir,
			"--json",
		)
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			t.Fatalf("alchat %s --dry-run --json failed: %v\nstdout:\n%s\nstderr:\n%s", sub, err, outBuf.String(), errBuf.String())
		}
		var dryRes installer.InstallResult
		if err := json.Unmarshal(outBuf.Bytes(), &dryRes); err != nil {
			t.Fatalf("alchat %s --dry-run JSON invalid: %v\n%s", sub, err, outBuf.String())
		}
		if dryRes.Status != "planned" || !dryRes.DryRun || dryRes.Plan == nil {
			t.Fatalf("alchat %s --dry-run unexpected result: %+v", sub, dryRes)
		}
		if len(dryRes.Plan.Keys) != 3 || !dryRes.Plan.NeedsPassphrase || !dryRes.Plan.WillMutate {
			t.Fatalf("alchat %s --dry-run unexpected plan: %+v", sub, dryRes.Plan)
		}
		if dryRes.Plan.Service == nil || dryRes.Plan.Service.Action != installer.ServiceActionWrite {
			t.Fatalf("alchat %s --dry-run missing service plan: %+v", sub, dryRes.Plan.Service)
		}
		if _, statErr := os.Lstat(cfgDir); !os.IsNotExist(statErr) {
			t.Fatalf("alchat %s --dry-run created configDir %s", sub, cfgDir)
		}
		if _, statErr := os.Lstat(svcDir); !os.IsNotExist(statErr) {
			t.Fatalf("alchat %s --dry-run created svcDir %s", sub, svcDir)
		}
	}

	humanDry := exec.Command(bin, "init", "--dry-run", "--harnesses", "claude-code", "--config-dir", cfgDir, "--human")
	humanDry.Env = makeIsolatedEnv(fakeHome, fakeBin)
	humanOut, err := humanDry.CombinedOutput()
	if err != nil {
		t.Fatalf("alchat init --dry-run --human failed: %v\n%s", err, string(humanOut))
	}
	if !strings.Contains(string(humanOut), "Dry-run plan") || !strings.Contains(string(humanOut), "claude-code: create") {
		t.Fatalf("unexpected --dry-run --human output:\n%s", string(humanOut))
	}
	if _, statErr := os.Lstat(cfgDir); !os.IsNotExist(statErr) {
		t.Fatalf("--dry-run --human created configDir %s", cfgDir)
	}

	// 2. Reject --keep-existing combined with --force fail-closed.
	conflictCmd := exec.Command(bin, "init", "--non-interactive", "--keep-existing", "--force", "--harnesses", "claude-code", "--config-dir", cfgDir)
	conflictCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	if out, err := conflictCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected --keep-existing --force to fail closed, got success:\n%s", string(out))
	}

	// 3. Provision claude-code (with custom ACL) and codex, then revoke codex.
	seed1 := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--rooms", "proj-*,team-a", "--config-dir", cfgDir)
	seed1.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	if out, err := seed1.CombinedOutput(); err != nil {
		t.Fatalf("seed claude-code: %v\n%s", err, string(out))
	}
	seed2 := exec.Command(bin, "init", "--non-interactive", "--harnesses", "codex", "--rooms", "sec-*", "--config-dir", cfgDir)
	seed2.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	if out, err := seed2.CombinedOutput(); err != nil {
		t.Fatalf("seed codex: %v\n%s", err, string(out))
	}
	revokeCmd := exec.Command(bin, "key", "revoke", "--name", "codex", "--config-dir", cfgDir)
	revokeCmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
	if out, err := revokeCmd.CombinedOutput(); err != nil {
		t.Fatalf("alchat key revoke codex: %v\n%s", err, string(out))
	}

	origClaudeKey, _ := os.ReadFile(filepath.Join(cfgDir, "keys", "claude-code.key.enc"))
	origCodexKey, _ := os.ReadFile(filepath.Join(cfgDir, "keys", "codex.key.enc"))
	origReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	origClaudeEntry, _ := origReg.Get("claude-code")
	origCodexEntry, _ := origReg.Get("codex")
	beforeHash := hashDirTree(t, cfgDir)

	// 4. --dry-run on existing keystore leaves every file hash byte-identical.
	dryExisting := exec.Command(bin, "init", "--dry-run", "--keep-existing", "--all-detected", "--config-dir", cfgDir, "--json")
	dryExisting.Env = makeIsolatedEnv(fakeHome, fakeBin)
	if out, err := dryExisting.CombinedOutput(); err != nil {
		t.Fatalf("--dry-run --keep-existing on existing store failed: %v\n%s", err, string(out))
	}
	if !reflect.DeepEqual(beforeHash, hashDirTree(t, cfgDir)) {
		t.Fatalf("--dry-run mutated existing keystore")
	}

	// 5. All-healthy --keep-existing no-op succeeds with ZERO passphrase env & ZERO mutations.
	noopCmd := exec.Command(bin, "init", "--non-interactive", "--keep-existing", "--harnesses", "claude-code", "--config-dir", cfgDir)
	noopCmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
	var noopOut, noopErr bytes.Buffer
	noopCmd.Stdout = &noopOut
	noopCmd.Stderr = &noopErr
	if err := noopCmd.Run(); err != nil {
		t.Fatalf("all-healthy --keep-existing no-op failed: %v\nstdout:\n%s\nstderr:\n%s", err, noopOut.String(), noopErr.String())
	}
	if !reflect.DeepEqual(beforeHash, hashDirTree(t, cfgDir)) {
		t.Fatalf("all-healthy --keep-existing no-op mutated keystore")
	}

	// 6. Zero-harness --non-interactive --install-service maintenance succeeds with
	// ZERO passphrase env and leaves keystore byte-identical while writing unit.
	maintCmd := exec.Command(bin, "init", "--non-interactive", "--install-service", "--service-scope", "user", "--service-dir", svcDir, "--config-dir", cfgDir)
	maintCmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
	if out, err := maintCmd.CombinedOutput(); err != nil {
		t.Fatalf("zero-harness --install-service failed: %v\n%s", err, string(out))
	}
	if !reflect.DeepEqual(beforeHash, hashDirTree(t, cfgDir)) {
		t.Fatalf("zero-harness --install-service mutated keystore")
	}
	if entries, err := os.ReadDir(svcDir); err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 service unit in %s, got %v (err=%v)", svcDir, entries, err)
	}

	// 7. Additive --keep-existing --all-detected creates ONLY pi while preserving
	// claude-code (keyfile + custom ACL) and codex (revoked: true + keyfile) intact.
	addCmd := exec.Command(bin, "init", "--non-interactive", "--keep-existing", "--all-detected", "--rooms", "ops-*", "--config-dir", cfgDir)
	addCmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	var addOut, addErr bytes.Buffer
	addCmd.Stdout = &addOut
	addCmd.Stderr = &addErr
	if err := addCmd.Run(); err != nil {
		t.Fatalf("additive --keep-existing --all-detected failed: %v\nstdout:\n%s\nstderr:\n%s", err, addOut.String(), addErr.String())
	}
	var addRes installer.InstallResult
	if err := json.Unmarshal(addOut.Bytes(), &addRes); err != nil {
		t.Fatalf("unmarshal additive JSON: %v\n%s", err, addOut.String())
	}
	if len(addRes.Provisioned) != 1 || addRes.Provisioned[0].KeyID != "pi" {
		t.Fatalf("expected only pi provisioned, got %+v", addRes.Provisioned)
	}
	if len(addRes.Preserved) != 2 || len(addRes.Warnings) == 0 {
		t.Fatalf("expected 2 preserved + revocation warning, got preserved=%+v warnings=%v", addRes.Preserved, addRes.Warnings)
	}

	afterClaudeKey, _ := os.ReadFile(filepath.Join(cfgDir, "keys", "claude-code.key.enc"))
	afterCodexKey, _ := os.ReadFile(filepath.Join(cfgDir, "keys", "codex.key.enc"))
	if !bytes.Equal(origClaudeKey, afterClaudeKey) || !bytes.Equal(origCodexKey, afterCodexKey) {
		t.Fatalf("--keep-existing modified existing encrypted keyfiles")
	}
	afterReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry after additive: %v", err)
	}
	afterClaude, _ := afterReg.Get("claude-code")
	afterCodex, _ := afterReg.Get("codex")
	if !reflect.DeepEqual(afterClaude, origClaudeEntry) {
		t.Fatalf("claude-code entry changed:\nbefore=%+v\nafter=%+v", origClaudeEntry, afterClaude)
	}
	if !afterCodex.Revoked || !reflect.DeepEqual(afterCodex, origCodexEntry) {
		t.Fatalf("codex revoked entry changed:\nbefore=%+v\nafter=%+v", origCodexEntry, afterCodex)
	}
	afterPi, ok := afterReg.Get("pi")
	if !ok || !reflect.DeepEqual(afterPi.AllowedRooms, []string{"ops-*"}) {
		t.Fatalf("expected pi with [ops-*], got ok=%v entry=%+v", ok, afterPi)
	}
}

func TestInitControl6eOpenPipeFailingReaderAndFDZero(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	writeSyntheticExec(t, fakeBin, "claude")

	// Part A: In-process runInit with failing io.Reader + failing PromptTTY across
	// --json, --non-interactive, --dry-run, redirected stdin, redirected stdout,
	// and ALCHAT_PASSPHRASE_FD=0.
	trueVal := true
	falseVal := false
	inProcCases := []struct {
		name      string
		args      []string
		stdinTTY  bool
		stdoutTTY bool
		extraEnv  map[string]string
		wantCode  int
	}{
		{"json_on_tty_missing_selection", []string{"--json", "--config-dir", filepath.Join(dir, "p-json")}, true, true, nil, 1},
		{"non_interactive_on_tty_missing_selection", []string{"--non-interactive", "--config-dir", filepath.Join(dir, "p-ni")}, true, true, nil, 1},
		{"dry_run_on_tty_missing_selection", []string{"--dry-run", "--config-dir", filepath.Join(dir, "p-dry-miss")}, true, true, nil, 1},
		{"dry_run_on_tty_with_harness", []string{"--dry-run", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-dry-ok")}, true, true, nil, 0},
		{"redirected_stdin_tty_stdout", []string{"--config-dir", filepath.Join(dir, "p-redir-in")}, false, true, nil, 1},
		{"tty_stdin_redirected_stdout", []string{"--config-dir", filepath.Join(dir, "p-redir-out")}, true, false, nil, 1},
		{"json_on_tty_missing_passphrase", []string{"--json", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-json-pass")}, true, true, nil, 1},
		{"redirected_stdout_missing_passphrase", []string{"--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-out-pass")}, true, false, nil, 1},
		{"fd0_rejected_non_interactive", []string{"--non-interactive", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-fd0-ni")}, true, true, map[string]string{auth.EnvPassphraseFD: "0"}, 1},
		{"fd0_rejected_json_even_on_tty", []string{"--json", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-fd0-json")}, true, true, map[string]string{auth.EnvPassphraseFD: "0"}, 1},
		{"fd0_rejected_redirected_stdin", []string{"--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p-fd0-in")}, false, true, map[string]string{auth.EnvPassphraseFD: "0"}, 1},
	}

	for _, tc := range inProcCases {
		t.Run("inproc/"+tc.name, func(t *testing.T) {
			stdoutTTY := &falseVal
			if tc.stdoutTTY {
				stdoutTTY = &trueVal
			}
			var stdout, stderr bytes.Buffer
			code := runInit("init", tc.args, cli.IO{
				Stdin:  failOnRead{t: t},
				Stdout: &stdout,
				Stderr: &stderr,
				LookupEnv: func(k string) (string, bool) {
					if k == "PATH" {
						return fakeBin, true
					}
					if tc.extraEnv != nil {
						v, ok := tc.extraEnv[k]
						return v, ok
					}
					return "", false
				},
				HomeDir:    func() (string, error) { return fakeHome, nil },
				IsStdinTTY: func() bool { return tc.stdinTTY },
				StdoutTTY:  stdoutTTY,
				PromptTTY: func(string) ([]byte, error) {
					t.Fatalf("Control 6e violation (%s): PromptTTY called", tc.name)
					return nil, nil
				},
			})
			if code != tc.wantCode {
				t.Fatalf("%s: exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", tc.name, code, tc.wantCode, stdout.String(), stderr.String())
			}
		})
	}

	// Part B: Real compiled subprocess with a live OS pipe whose write end stays
	// OPEN (sends neither data nor EOF!) bounded by a strict 3s deadline. If the
	// binary attempts any read on stdin or FD 0, the subprocess blocks until the
	// context deadline expires and fails the test immediately.
	openPipeCases := []struct {
		name     string
		args     []string
		extraEnv []string
		wantOK   bool
		wantErr  string
	}{
		{
			name:    "bare_init_open_pipe",
			args:    []string{"init", "--config-dir", filepath.Join(dir, "op-bare")},
			wantOK:  false,
			wantErr: "no harnesses selected",
		},
		{
			name:    "non_interactive_open_pipe",
			args:    []string{"init", "--non-interactive", "--config-dir", filepath.Join(dir, "op-ni")},
			wantOK:  false,
			wantErr: "no harnesses selected",
		},
		{
			name:    "json_open_pipe",
			args:    []string{"init", "--json", "--config-dir", filepath.Join(dir, "op-json")},
			wantOK:  false,
			wantErr: "no harnesses selected",
		},
		{
			name:   "dry_run_open_pipe_succeeds",
			args:   []string{"init", "--dry-run", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "op-dry")},
			wantOK: true,
		},
		{
			name:    "explicit_harness_missing_passphrase_open_pipe",
			args:    []string{"init", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "op-nopass")},
			wantOK:  false,
			wantErr: "passphrase required",
		},
		{
			name:     "fd0_rejected_non_interactive_open_pipe",
			args:     []string{"init", "--non-interactive", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "op-fd0-ni")},
			extraEnv: []string{"ALCHAT_PASSPHRASE_FD=0"},
			wantOK:   false,
			wantErr:  "ALCHAT_PASSPHRASE_FD=0 is rejected",
		},
		{
			name:     "fd0_rejected_install_alias_open_pipe",
			args:     []string{"install", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "op-fd0-install")},
			extraEnv: []string{"ALCHAT_PASSPHRASE_FD=0"},
			wantOK:   false,
			wantErr:  "ALCHAT_PASSPHRASE_FD=0 is rejected",
		},
	}

	for _, tc := range openPipeCases {
		t.Run("open_pipe/"+tc.name, func(t *testing.T) {
			rPipe, wPipe, err := os.Pipe()
			if err != nil {
				t.Fatalf("os.Pipe: %v", err)
			}
			defer rPipe.Close()
			defer wPipe.Close() // Deliberately held open until AFTER cmd exits!

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, bin, tc.args...)
			cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, tc.extraEnv...)
			cmd.Stdin = rPipe
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			runErr := cmd.Run()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("Control 6e violation (%s): subprocess blocked on open stdin pipe past deadline!\nstdout:\n%s\nstderr:\n%s", tc.name, stdout.String(), stderr.String())
			}
			if tc.wantOK {
				if runErr != nil {
					t.Fatalf("%s: expected exit 0, got %v\nstdout:\n%s\nstderr:\n%s", tc.name, runErr, stdout.String(), stderr.String())
				}
			} else {
				if runErr == nil {
					t.Fatalf("%s: expected non-zero fail-closed exit, got exit 0\nstdout:\n%s\nstderr:\n%s", tc.name, stdout.String(), stderr.String())
				}
				if tc.wantErr != "" && !strings.Contains(stderr.String(), tc.wantErr) {
					t.Fatalf("%s: stderr %q missing expected substring %q", tc.name, stderr.String(), tc.wantErr)
				}
			}
		})
	}
}

func TestKnownBadControl6a_UPG0775PreMutationAndRemediation(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home's")
	fakeBin := filepath.Join(dir, "bin")
	cfgDir := filepath.Join(dir, "cfg")
	unlockFile := filepath.Join(dir, "workstation.pass")
	svcDir := filepath.Join(dir, "svc")
	skillsDir := filepath.Join(fakeHome, ".agents", "skills")

	writeSyntheticExec(t, fakeBin, "codex")
	if err := os.MkdirAll(fakeHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fakeHome, 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate Debian/Ubuntu umask 0002 User Private Group default creating 0775
	// parent (.agents) and/or skills directory in a child shell without changing
	// the test process's global umask.
	mkCmd := exec.Command("/bin/sh", "-c", `umask 0002 && mkdir -p "$1"`, "_", skillsDir)
	if out, err := mkCmd.CombinedOutput(); err != nil {
		t.Fatalf("umask 0002 mkdir failed: %v\n%s", err, out)
	}
	if err := os.Chmod(filepath.Join(fakeHome, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(skillsDir); err != nil || fi.Mode().Perm() != 0o775 {
		t.Fatalf("expected 0775 skillsDir from umask 0002, got %v (err=%v)", fi, err)
	}

	// Known-Bad Control 6a: fresh alchat init fails closed in BuildPlan with
	// safely quoted chmod g-w '<dir>' remediation and leaves ZERO mutations.
	failCmd := exec.Command(bin, "init",
		"--non-interactive",
		"--harnesses", "codex",
		"--config-dir", cfgDir,
		"--workstation-unlock-file", unlockFile,
		"--install-service",
		"--service-dir", svcDir,
	)
	failCmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
	var failOut, failErr bytes.Buffer
	failCmd.Stdout = &failOut
	failCmd.Stderr = &failErr
	if err := failCmd.Run(); err == nil {
		t.Fatalf("Control 6a: expected non-zero exit on 0775 skills dir, got exit 0\nstdout:\n%s\nstderr:\n%s", failOut.String(), failErr.String())
	}

	wantQuotedCmd := "chmod g-w '" + strings.ReplaceAll(skillsDir, "'", "'\\''") + "'"
	if !strings.Contains(failErr.String(), wantQuotedCmd) || !strings.Contains(failErr.String(), "umask 0002") {
		t.Fatalf("Control 6a: stderr missing safely quoted %q or umask 0002 guidance:\n%s", wantQuotedCmd, failErr.String())
	}
	for _, absent := range []string{cfgDir, unlockFile, svcDir} {
		if _, statErr := os.Lstat(absent); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("Control 6a violation: partial artifact %q created despite 0775 preflight failure (err=%v)", absent, statErr)
		}
	}

	// Remediation control: applying the exact emitted chmod g-w command unblocks
	// alchat init cleanly.
	fixCmd := exec.Command("/bin/sh", "-c", wantQuotedCmd)
	if out, err := fixCmd.CombinedOutput(); err != nil {
		t.Fatalf("remediation command %q failed: %v\n%s", wantQuotedCmd, err, out)
	}
	okCmd := exec.Command(bin, "init",
		"--non-interactive",
		"--harnesses", "codex",
		"--config-dir", cfgDir,
		"--workstation-unlock-file", unlockFile,
		"--install-service",
		"--service-dir", svcDir,
	)
	okCmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
	var okOut, okErr bytes.Buffer
	okCmd.Stdout = &okOut
	okCmd.Stderr = &okErr
	if err := okCmd.Run(); err != nil {
		t.Fatalf("alchat init after chmod g-w failed: %v\nstdout:\n%s\nstderr:\n%s", err, okOut.String(), okErr.String())
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "client.json")); err != nil {
		t.Fatalf("expected client.json after remediation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(skillsDir, "al-chat-orchestrator", "SKILL.md")); err != nil {
		t.Fatalf("expected installed skills after remediation: %v", err)
	}
}
