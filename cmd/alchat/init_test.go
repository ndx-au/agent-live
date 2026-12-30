package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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

	// 1. Real-binary interactive `alchat init`: select ONLY [1] claude-code and [4] pi + custom "custom-liaison".
	// Unselected detected harnesses (codex, antigravity, opencode) MUST NOT be authorized!
	cmd := exec.Command(bin, "init", "--config-dir", cfgDir)
	cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
	cmd.Stdin = strings.NewReader("1,4\ncustom-liaison\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("alchat init interactive failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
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

		code := runInit("init", []string{
			"--config-dir", cfgDir,
			"--install-service",
			"--service-dir", svcDir,
		}, cli.IO{
			Stdin:  strings.NewReader("2,4\n\n"),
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
				"--config-dir",
				"--rooms",
				"--force",
				"--install-service",
				"--service-scope",
				"--service-dir",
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
