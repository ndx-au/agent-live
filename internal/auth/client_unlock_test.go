//go:build unix

package auth

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func makeIsolatedSecureDir(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod 0700 %s: %v", dir, err)
	}
	return dir
}

func writeModeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %04o %s: %v", mode, path, err)
	}
}

func TestValidateWorkstationUnlockPathAndClientConfigRoundTrip(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"relative/path.pass",
		"./workstation.pass",
		"/tmp/dir/../escape.pass",
		"/",
		" /abs/leading-space.pass",
		"/abs/trailing-space.pass ",
		"/abs/newline\n.pass",
		"/abs/nul\x00.pass",
	} {
		if _, err := ValidateWorkstationUnlockPath(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("ValidateWorkstationUnlockPath(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}

	cfgDir := makeIsolatedSecureDir(t, "cfg")
	credPath := filepath.Join(cfgDir, "workstation.pass")
	writeModeFile(t, credPath, "SYNTH_ROUNDTRIP_PASS_112233\n", 0o600)

	// Absent client.json returns os.ErrNotExist.
	if _, err := LoadClientConfig(cfgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadClientConfig(absent) = %v, want os.ErrNotExist", err)
	}

	savedPath, err := SaveClientConfig(cfgDir, &ClientConfig{WorkstationUnlockFile: credPath})
	if err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}
	if savedPath != ClientConfigPath(cfgDir) {
		t.Fatalf("savedPath = %q, want %q", savedPath, ClientConfigPath(cfgDir))
	}
	fi, err := os.Stat(savedPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("client.json mode = %v (err=%v), want 0600", fi, err)
	}

	loaded, err := LoadClientConfig(cfgDir)
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	if loaded.WorkstationUnlockFile != credPath {
		t.Fatalf("loaded.WorkstationUnlockFile = %q, want %q", loaded.WorkstationUnlockFile, credPath)
	}

	pass, err := ReadWorkstationUnlockFile(loaded.WorkstationUnlockFile)
	if err != nil {
		t.Fatalf("ReadWorkstationUnlockFile: %v", err)
	}
	if string(pass) != "SYNTH_ROUNDTRIP_PASS_112233" {
		t.Fatalf("unexpected passphrase read from credential file")
	}
	zeroBytes(pass)
}

func TestClientConfigAndCredentialFileFailClosedSecurityControls(t *testing.T) {
	cfgDir := makeIsolatedSecureDir(t, "cfg")
	credDir := makeIsolatedSecureDir(t, "creds")
	goodCred := filepath.Join(credDir, "sentinel-secret-cred-7788.pass")
	goodSecret := "SYNTH_CLIENT_UNLOCK_SECRET_889900"
	writeModeFile(t, goodCred, goodSecret+"\n", 0o600)

	// 1. Strict JSON schema violations in client.json.
	jsonCases := []struct {
		name string
		raw  string
	}{
		{"unknown_field", `{"workstation_unlock_file":"` + goodCred + `","extra":"nope"}`},
		{"trailing_data", `{"workstation_unlock_file":"` + goodCred + `"} {"second":true}`},
		{"malformed_json", `{"workstation_unlock_file":`},
		{"empty_object", `{}`},
		{"empty_path", `{"workstation_unlock_file":"   "}`},
		{"relative_path", `{"workstation_unlock_file":"relative/workstation.pass"}`},
		{"dotdot_traversal", `{"workstation_unlock_file":"/tmp/a/../b/workstation.pass"}`},
	}
	for _, tc := range jsonCases {
		t.Run("client_json/"+tc.name, func(t *testing.T) {
			writeModeFile(t, ClientConfigPath(cfgDir), tc.raw, 0o600)
			if _, err := LoadClientConfig(cfgDir); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("%s: got %v, want ErrInvalidArgument", tc.name, err)
			}
		})
	}

	// Write valid client.json for permission/symlink/ownership tests.
	if _, err := SaveClientConfig(cfgDir, &ClientConfig{WorkstationUnlockFile: goodCred}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	// 2. 0644 client.json fails closed.
	if err := os.Chmod(ClientConfigPath(cfgDir), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(cfgDir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("0644 client.json got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(ClientConfigPath(cfgDir), 0o600)

	// 3. 0755 configDir fails closed.
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(cfgDir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("0755 configDir got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(cfgDir, 0o700)

	// 4. Symlink client.json fails closed on Load, Save, and Disable.
	symCfgDir := makeIsolatedSecureDir(t, "symcfg")
	if err := os.Symlink(ClientConfigPath(cfgDir), ClientConfigPath(symCfgDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(symCfgDir); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("symlink client.json LoadClientConfig got %v, want ErrSymlinkRejected", err)
	}
	if _, err := SaveClientConfig(symCfgDir, &ClientConfig{WorkstationUnlockFile: goodCred}); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("symlink client.json SaveClientConfig got %v, want ErrSymlinkRejected", err)
	}
	if _, err := DisableWorkstationUnlock(symCfgDir); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("symlink client.json DisableWorkstationUnlock got %v, want ErrSymlinkRejected", err)
	}

	// 5. FIFO (non-regular) client.json fails closed immediately without blocking!
	fifoCfgDir := makeIsolatedSecureDir(t, "fifocfg")
	fifoClient := ClientConfigPath(fifoCfgDir)
	if err := unix.Mkfifo(fifoClient, 0o600); err != nil {
		t.Fatalf("mkfifo client.json: %v", err)
	}
	if _, err := LoadClientConfig(fifoCfgDir); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("FIFO client.json got %v, want ErrInsecurePermissions", err)
	}

	// 6. Credential file security controls (0644, symlink, symlink parent,
	// symlink intermediate ancestor, world-writable parent, FIFO, empty,
	// whitespace-only, oversized) — with ZERO path or secret leakage in errors!
	t.Run("cred_0644", func(t *testing.T) {
		p := filepath.Join(credDir, "bad0644-sentinel-path.pass")
		writeModeFile(t, p, goodSecret+"\n", 0o644)
		_, err := ReadWorkstationUnlockFile(p)
		if !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("0644 cred got %v, want ErrInsecurePermissions", err)
		}
		if strings.Contains(err.Error(), p) || strings.Contains(err.Error(), "bad0644-sentinel-path") || strings.Contains(err.Error(), goodSecret) {
			t.Fatalf("SEC-07 violation: error leaked credential path or secret: %v", err)
		}
	})

	t.Run("cred_symlink", func(t *testing.T) {
		sym := filepath.Join(credDir, "sym-cred-sentinel.pass")
		if err := os.Symlink(goodCred, sym); err != nil {
			t.Fatal(err)
		}
		_, err := ReadWorkstationUnlockFile(sym)
		if !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("symlink cred got %v, want ErrSymlinkRejected", err)
		}
		if strings.Contains(err.Error(), sym) || strings.Contains(err.Error(), goodCred) {
			t.Fatalf("SEC-07 violation: error leaked symlink path: %v", err)
		}
	})

	t.Run("cred_symlink_immediate_parent", func(t *testing.T) {
		base := makeIsolatedSecureDir(t, "symp")
		symParent := filepath.Join(base, "linkdir")
		if err := os.Symlink(credDir, symParent); err != nil {
			t.Fatal(err)
		}
		_, err := ReadWorkstationUnlockFile(filepath.Join(symParent, filepath.Base(goodCred)))
		if !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("symlink parent dir got %v, want ErrSymlinkRejected", err)
		}
	})

	t.Run("cred_symlink_intermediate_ancestor", func(t *testing.T) {
		base := makeIsolatedSecureDir(t, "symanc")
		realRoot := filepath.Join(base, "real")
		nested := filepath.Join(realRoot, "nested")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		nestedCred := filepath.Join(nested, "cred.pass")
		writeModeFile(t, nestedCred, goodSecret+"\n", 0o600)
		symAnc := filepath.Join(base, "escape")
		if err := os.Symlink(realRoot, symAnc); err != nil {
			t.Fatal(err)
		}
		_, err := ReadWorkstationUnlockFile(filepath.Join(symAnc, "nested", "cred.pass"))
		if !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("symlink intermediate ancestor got %v, want ErrSymlinkRejected", err)
		}
	})

	t.Run("cred_world_writable_parent", func(t *testing.T) {
		wwDir := filepath.Join(t.TempDir(), "ww")
		if err := os.Mkdir(wwDir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(wwDir, 0o777)
		p := filepath.Join(wwDir, "cred.pass")
		writeModeFile(t, p, goodSecret+"\n", 0o600)
		if _, err := ReadWorkstationUnlockFile(p); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("0777 parent dir got %v, want ErrInsecurePermissions", err)
		}
	})

	t.Run("cred_fifo_nonblocking", func(t *testing.T) {
		fifoCred := filepath.Join(credDir, "cred.fifo")
		if err := unix.Mkfifo(fifoCred, 0o600); err != nil {
			t.Fatalf("mkfifo cred: %v", err)
		}
		if _, err := ReadWorkstationUnlockFile(fifoCred); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("FIFO cred got %v, want ErrInsecurePermissions", err)
		}
	})

	t.Run("cred_empty_whitespace_and_oversized", func(t *testing.T) {
		emptyP := filepath.Join(credDir, "empty.pass")
		writeModeFile(t, emptyP, "\n", 0o600)
		if _, err := ReadWorkstationUnlockFile(emptyP); !errors.Is(err, ErrPassphraseRequired) {
			t.Fatalf("empty cred got %v, want ErrPassphraseRequired", err)
		}

		wsP := filepath.Join(credDir, "ws.pass")
		writeModeFile(t, wsP, "   \t  \n", 0o600)
		if _, err := ReadWorkstationUnlockFile(wsP); !errors.Is(err, ErrPassphraseRequired) {
			t.Fatalf("whitespace cred got %v, want ErrPassphraseRequired", err)
		}

		bigP := filepath.Join(credDir, "big.pass")
		writeModeFile(t, bigP, strings.Repeat("x", maxPassphraseBytes+10), 0o600)
		if _, err := ReadWorkstationUnlockFile(bigP); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("oversized cred got %v, want ErrInvalidArgument", err)
		}
	})

	// 7. Wrong eUID ownership checks (via currentEUID test hook, rootless).
	t.Run("wrong_euid_fails_closed", func(t *testing.T) {
		origEUID := currentEUID
		t.Cleanup(func() { currentEUID = origEUID })
		currentEUID = func() int { return os.Geteuid() + 12345 }

		if _, err := LoadClientConfig(cfgDir); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("wrong eUID LoadClientConfig got %v, want ErrInsecurePermissions", err)
		}
		if _, err := ReadWorkstationUnlockFile(goodCred); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("wrong eUID ReadWorkstationUnlockFile got %v, want ErrInsecurePermissions", err)
		}
		if _, err := DisableWorkstationUnlock(cfgDir); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("wrong eUID DisableWorkstationUnlock got %v, want ErrInsecurePermissions", err)
		}
	})
}

func TestCreateWorkstationUnlockFileExclusiveAndDisable(t *testing.T) {
	base := makeIsolatedSecureDir(t, "create")
	cred1 := filepath.Join(base, "sub", "nested", "workstation.pass")

	pass1, err := CreateWorkstationUnlockFile(cred1)
	if err != nil {
		t.Fatalf("CreateWorkstationUnlockFile: %v", err)
	}
	defer zeroBytes(pass1)
	if len(pass1) != workstationCredentialBytes*2 {
		t.Fatalf("created credential length = %d, want %d hex chars", len(pass1), workstationCredentialBytes*2)
	}

	fi, err := os.Stat(cred1)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("created cred mode = %v (err=%v), want 0600", fi, err)
	}
	pfi, err := os.Stat(filepath.Dir(cred1))
	if err != nil || pfi.Mode().Perm() != 0o700 {
		t.Fatalf("created parent dir mode = %v (err=%v), want 0700", pfi, err)
	}

	// Reading it back yields the exact generated passphrase.
	readBack, err := ReadWorkstationUnlockFile(cred1)
	if err != nil {
		t.Fatalf("ReadWorkstationUnlockFile: %v", err)
	}
	defer zeroBytes(readBack)
	if !bytes.Equal(pass1, readBack) {
		t.Fatalf("readback passphrase mismatch")
	}

	// Second creation at the SAME path MUST fail closed with os.ErrExist without overwriting!
	if _, err := CreateWorkstationUnlockFile(cred1); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing cred CreateWorkstationUnlockFile got %v, want os.ErrExist", err)
	}
	stillThere, err := ReadWorkstationUnlockFile(cred1)
	if err != nil || !bytes.Equal(stillThere, pass1) {
		t.Fatalf("failed exclusive create altered existing credential file")
	}
	zeroBytes(stillThere)

	// Fresh second file generates distinct high-entropy secret.
	cred2 := filepath.Join(base, "sub", "nested", "workstation2.pass")
	pass2, err := CreateWorkstationUnlockFile(cred2)
	if err != nil {
		t.Fatalf("CreateWorkstationUnlockFile(cred2): %v", err)
	}
	defer zeroBytes(pass2)
	if bytes.Equal(pass1, pass2) {
		t.Fatalf("two generated credentials must not collide")
	}

	// Existing 0755 parent directory fails closed for creation.
	badParent := filepath.Join(t.TempDir(), "bad755")
	if err := os.Mkdir(badParent, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badParent, 0o755)
	if _, err := CreateWorkstationUnlockFile(filepath.Join(badParent, "new.pass")); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("0755 parent CreateWorkstationUnlockFile got %v, want ErrInsecurePermissions", err)
	}

	// Symlink parent directory fails closed for creation.
	symParent := filepath.Join(base, "symdir")
	if err := os.Symlink(filepath.Dir(cred1), symParent); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateWorkstationUnlockFile(filepath.Join(symParent, "new.pass")); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("symlink parent CreateWorkstationUnlockFile got %v, want ErrSymlinkRejected", err)
	}

	// DisableWorkstationUnlock removes ONLY client.json and preserves keys, registry, and credential file.
	cfgDir := makeIsolatedSecureDir(t, "disable-cfg")
	now := time.Now().UTC()
	kp, err := GenerateKeyPair("codex", now)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, err := SaveEncryptedKey(cfgDir, kp, pass1)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	if _, err := reg.Add("codex", "codex", kp.PublicKey, []string{"*"}, now); err != nil {
		t.Fatal(err)
	}
	regPath, err := SaveRegistry(cfgDir, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveClientConfig(cfgDir, &ClientConfig{WorkstationUnlockFile: cred1}); err != nil {
		t.Fatal(err)
	}

	origKey, _ := os.ReadFile(keyPath)
	origReg, _ := os.ReadFile(regPath)
	origCred, _ := os.ReadFile(cred1)

	removed, err := DisableWorkstationUnlock(cfgDir)
	if err != nil || !removed {
		t.Fatalf("DisableWorkstationUnlock = (%v, %v), want (true, nil)", removed, err)
	}
	if _, statErr := os.Lstat(ClientConfigPath(cfgDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("client.json still exists after DisableWorkstationUnlock: %v", statErr)
	}
	// Second call is idempotent.
	removed2, err := DisableWorkstationUnlock(cfgDir)
	if err != nil || removed2 {
		t.Fatalf("second DisableWorkstationUnlock = (%v, %v), want (false, nil)", removed2, err)
	}
	afterKey, _ := os.ReadFile(keyPath)
	afterReg, _ := os.ReadFile(regPath)
	afterCred, _ := os.ReadFile(cred1)
	if !bytes.Equal(origKey, afterKey) || !bytes.Equal(origReg, afterReg) || !bytes.Equal(origCred, afterCred) {
		t.Fatalf("DisableWorkstationUnlock altered keyfile, authorized_keys.json, or credential file on disk")
	}
}

func TestVerifyPassphraseForKeysAndFR33FiveStepPrecedence(t *testing.T) {
	cfgDir := makeIsolatedSecureDir(t, "prec-cfg")
	credDir := makeIsolatedSecureDir(t, "prec-cred")
	now := time.Now().UTC()

	passMain := []byte("SYNTH_FR33_MAIN_PASS_12345")
	passOther := []byte("SYNTH_FR33_OTHER_PASS_67890")
	credFile := filepath.Join(credDir, "workstation.pass")
	writeModeFile(t, credFile, string(passMain)+"\n", 0o600)

	kpA, _ := GenerateKeyPair("claude-code", now)
	kpB, _ := GenerateKeyPair("codex", now)
	if _, err := SaveEncryptedKey(cfgDir, kpA, passMain); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveEncryptedKey(cfgDir, kpB, passOther); err != nil {
		t.Fatal(err)
	}

	// VerifyPassphraseForKeys passes for matching key, fails closed when any key mismatches.
	if err := VerifyWorkstationUnlockCompatibility(cfgDir, credFile, []string{"claude-code"}); err != nil {
		t.Fatalf("VerifyWorkstationUnlockCompatibility(claude-code): %v", err)
	}
	if err := VerifyWorkstationUnlockCompatibility(cfgDir, credFile, []string{"claude-code", "codex"}); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for incompatible codex key, got %v", err)
	}

	// Enroll client.json pointing to credFile.
	if _, err := SaveClientConfig(cfgDir, &ClientConfig{WorkstationUnlockFile: credFile}); err != nil {
		t.Fatal(err)
	}

	envPassFile := filepath.Join(credDir, "envfile.pass")
	writeModeFile(t, envPassFile, "from-passphrase-file\n", 0o600)

	// Step 1: FD beats FILE, ENV, client.json, TTY.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wPipe.WriteString("from-fd\n")
	_ = wPipe.Close()
	envMap := map[string]string{
		EnvPassphraseFD:   strconv.Itoa(int(rPipe.Fd())),
		EnvPassphraseFile: envPassFile,
		EnvPassphrase:     "from-env",
	}
	opts := PassphraseOptions{
		Getenv:                 func(k string) string { return envMap[k] },
		IsTTY:                  func() bool { return true },
		PromptTTY:              func(string) ([]byte, error) { return []byte("from-tty"), nil },
		ConfigDir:              cfgDir,
		AllowWorkstationUnlock: true,
	}
	if src := ClassifyPassphraseSource(opts); src != PassphraseSourceFD {
		t.Fatalf("Classify(step 1) = %q, want fd", src)
	}
	got, src, err := ResolvePassphraseWithSource(opts)
	if err != nil || src != PassphraseSourceFD || string(got) != "from-fd" {
		t.Fatalf("step 1 got (%q, %q, %v)", string(got), src, err)
	}

	// Step 2: FILE beats ENV, client.json, TTY.
	delete(envMap, EnvPassphraseFD)
	if src := ClassifyPassphraseSource(opts); src != PassphraseSourceFile {
		t.Fatalf("Classify(step 2) = %q, want file", src)
	}
	got, src, err = ResolvePassphraseWithSource(opts)
	if err != nil || src != PassphraseSourceFile || string(got) != "from-passphrase-file" {
		t.Fatalf("step 2 got (%q, %q, %v)", string(got), src, err)
	}

	// Step 3: ENV beats client.json, TTY.
	delete(envMap, EnvPassphraseFile)
	if src := ClassifyPassphraseSource(opts); src != PassphraseSourceEnv {
		t.Fatalf("Classify(step 3) = %q, want env", src)
	}
	got, src, err = ResolvePassphraseWithSource(opts)
	if err != nil || src != PassphraseSourceEnv || string(got) != "from-env" {
		t.Fatalf("step 3 got (%q, %q, %v)", string(got), src, err)
	}

	// Step 4: Enrolled client.json beats TTY.
	delete(envMap, EnvPassphrase)
	if src := ClassifyPassphraseSource(opts); src != PassphraseSourceWorkstationUnlockFile {
		t.Fatalf("Classify(step 4) = %q, want workstation_unlock_file", src)
	}
	ttyCalled := false
	opts.PromptTTY = func(string) ([]byte, error) {
		ttyCalled = true
		return []byte("from-tty"), nil
	}
	got, src, err = ResolvePassphraseWithSource(opts)
	if err != nil || src != PassphraseSourceWorkstationUnlockFile || !bytes.Equal(got, passMain) || ttyCalled {
		t.Fatalf("step 4 got (%q, %q, %v, ttyCalled=%v)", string(got), src, err, ttyCalled)
	}

	// AllowWorkstationUnlock=false strictly ignores client.json and falls to TTY (or ErrPassphraseRequired).
	strictOpts := opts
	strictOpts.AllowWorkstationUnlock = false
	strictOpts.IsTTY = func() bool { return false }
	if src := ClassifyPassphraseSource(strictOpts); src != PassphraseSourceNone {
		t.Fatalf("strict Classify = %q, want none", src)
	}
	if _, _, err := ResolvePassphraseWithSource(strictOpts); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("strict ResolvePassphraseWithSource got %v, want ErrPassphraseRequired", err)
	}

	// Invalid higher-priority ALCHAT_PASSPHRASE_FILE MUST fail closed without falling back to valid client.json or TTY!
	envMap[EnvPassphraseFile] = filepath.Join(credDir, "nonexistent.pass")
	if _, src, err := ResolvePassphraseWithSource(opts); err == nil || src != PassphraseSourceFile || ttyCalled {
		t.Fatalf("invalid ALCHAT_PASSPHRASE_FILE must fail closed without fallback: src=%q err=%v tty=%v", src, err, ttyCalled)
	}
	envMap[EnvPassphraseFD] = "not-a-number"
	delete(envMap, EnvPassphraseFile)
	if _, src, err := ResolvePassphraseWithSource(opts); !errors.Is(err, ErrInvalidArgument) || src != PassphraseSourceFD || ttyCalled {
		t.Fatalf("invalid ALCHAT_PASSPHRASE_FD must fail closed without fallback: src=%q err=%v tty=%v", src, err, ttyCalled)
	}
	delete(envMap, EnvPassphraseFD)

	// Invalid client.json (0644) MUST fail closed without falling through to TTY!
	_ = os.Chmod(ClientConfigPath(cfgDir), 0o644)
	if src := ClassifyPassphraseSource(opts); src == PassphraseSourceWorkstationUnlockFile {
		t.Fatalf("Classify must not report workstation_unlock_file for 0644 client.json")
	}
	if _, src, err := ResolvePassphraseWithSource(opts); !errors.Is(err, ErrInsecurePermissions) || src != PassphraseSourceWorkstationUnlockFile || ttyCalled {
		t.Fatalf("0644 client.json must fail closed without TTY fallback: src=%q err=%v tty=%v", src, err, ttyCalled)
	}
	_ = os.Chmod(ClientConfigPath(cfgDir), 0o600)

	// Step 5: After disabling client.json, TTY prompt is used on TTY, and non-TTY fails closed.
	if _, err := DisableWorkstationUnlock(cfgDir); err != nil {
		t.Fatal(err)
	}
	if src := ClassifyPassphraseSource(opts); src != PassphraseSourceTTY {
		t.Fatalf("Classify(step 5 tty) = %q, want tty", src)
	}
	got, src, err = ResolvePassphraseWithSource(opts)
	if err != nil || src != PassphraseSourceTTY || string(got) != "from-tty" || !ttyCalled {
		t.Fatalf("step 5 tty got (%q, %q, %v, ttyCalled=%v)", string(got), src, err, ttyCalled)
	}
	opts.IsTTY = func() bool { return false }
	if _, src, err := ResolvePassphraseWithSource(opts); !errors.Is(err, ErrPassphraseRequired) || src != PassphraseSourceNone {
		t.Fatalf("step 5 non-tty got (%q, %v), want (none, ErrPassphraseRequired)", src, err)
	}
}

func TestPassphraseAndWorkstationUnlockErrorsNeverDiscloseCredentialPaths(t *testing.T) {
	credDir := makeIsolatedSecureDir(t, "sec07-cred-dir")
	secretVal := "SYNTH_SEC07_NOPATH_PASS_445566"

	goodCred := filepath.Join(credDir, "sentinel-valid-cred.pass")
	writeModeFile(t, goodCred, secretVal+"\n", 0o600)

	bad0644 := filepath.Join(credDir, "sentinel-0644-cred.pass")
	writeModeFile(t, bad0644, secretVal+"\n", 0o644)

	symCred := filepath.Join(credDir, "sentinel-symlink-cred.pass")
	if err := os.Symlink(goodCred, symCred); err != nil {
		t.Fatal(err)
	}

	fifoCred := filepath.Join(credDir, "sentinel-fifo-cred.pass")
	if err := unix.Mkfifo(fifoCred, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	emptyCred := filepath.Join(credDir, "sentinel-empty-cred.pass")
	writeModeFile(t, emptyCred, "\n", 0o600)

	oversizedCred := filepath.Join(credDir, "sentinel-oversized-cred.pass")
	writeModeFile(t, oversizedCred, strings.Repeat("z", maxPassphraseBytes+5), 0o600)

	missingInExisting := filepath.Join(credDir, "sentinel-missing-leaf.pass")
	missingWithParent := "/sentinel-missing-parent-dir/secret-cred-path.pass"

	unreadableCred := filepath.Join(credDir, "sentinel-mode0000-cred.pass")
	writeModeFile(t, unreadableCred, secretVal+"\n", 0o600)
	if err := os.Chmod(unreadableCred, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableCred, 0o600) })

	unreadableDir := makeIsolatedSecureDir(t, "sec07-noaccess-dir")
	inUnreadableDir := filepath.Join(unreadableDir, "sentinel-inside-0000.pass")
	writeModeFile(t, inUnreadableDir, secretVal+"\n", 0o600)
	if err := os.Chmod(unreadableDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0o700)
		_ = os.Chmod(inUnreadableDir, 0o600)
	})

	assertNoPathLeak := func(t *testing.T, channel, credPath string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s (%s): expected error, got nil", channel, credPath)
		}
		msg := err.Error()
		if !strings.Contains(msg, channel) {
			t.Fatalf("%s error missing channel label %q: %q", channel, channel, msg)
		}
		for _, forbidden := range []string{credPath, filepath.Base(credPath), filepath.Base(filepath.Dir(credPath)), secretVal} {
			if forbidden == "" || forbidden == "." || forbidden == "/" {
				continue
			}
			if strings.Contains(msg, forbidden) {
				t.Fatalf("FR-42/SEC-07 VIOLATION (%s): error leaked %q: %q", channel, forbidden, msg)
			}
		}
	}

	type testCase struct {
		name         string
		path         string
		wantSentinel error
		skipRoot     bool
	}
	cases := []testCase{
		{"missing_leaf", missingInExisting, os.ErrNotExist, false},
		{"missing_parent", missingWithParent, os.ErrNotExist, false},
		{"mode_0644", bad0644, ErrInsecurePermissions, false},
		{"symlink", symCred, ErrSymlinkRejected, false},
		{"fifo_nonblocking", fifoCred, ErrInsecurePermissions, false},
		{"empty", emptyCred, ErrPassphraseRequired, false},
		{"oversized", oversizedCred, ErrInvalidArgument, false},
		{"mode_0000_unreadable", unreadableCred, os.ErrPermission, true},
		{"parent_0000_unreadable", inUnreadableDir, os.ErrPermission, true},
	}

	for _, tc := range cases {
		t.Run("ALCHAT_PASSPHRASE_FILE/"+tc.name, func(t *testing.T) {
			if tc.skipRoot && os.Geteuid() == 0 {
				t.Skip("permission denial checks require non-root eUID")
			}
			_, src, err := ResolvePassphraseWithSource(PassphraseOptions{
				Getenv: func(k string) string {
					if k == EnvPassphraseFile {
						return tc.path
					}
					return ""
				},
				IsTTY: func() bool { return false },
			})
			if src != PassphraseSourceFile {
				t.Fatalf("src = %q, want %q", src, PassphraseSourceFile)
			}
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("got err %v, want errors.Is(_, %v)", err, tc.wantSentinel)
			}
			assertNoPathLeak(t, EnvPassphraseFile, tc.path, err)
		})

		t.Run("workstation_unlock_file/"+tc.name, func(t *testing.T) {
			if tc.skipRoot && os.Geteuid() == 0 {
				t.Skip("permission denial checks require non-root eUID")
			}
			_, err := ReadWorkstationUnlockFile(tc.path)
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("got err %v, want errors.Is(_, %v)", err, tc.wantSentinel)
			}
			assertNoPathLeak(t, "workstation_unlock_file", tc.path, err)
		})
	}

	// Wrong eUID on ALCHAT_PASSPHRASE_FILE fails closed with zero path disclosure.
	t.Run("ALCHAT_PASSPHRASE_FILE/wrong_euid", func(t *testing.T) {
		origEUID := currentEUID
		t.Cleanup(func() { currentEUID = origEUID })
		currentEUID = func() int { return os.Geteuid() + 9999 }
		_, src, err := ResolvePassphraseWithSource(PassphraseOptions{
			Getenv: func(k string) string {
				if k == EnvPassphraseFile {
					return goodCred
				}
				return ""
			},
			IsTTY: func() bool { return false },
		})
		if src != PassphraseSourceFile || !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("wrong eUID got (src=%q, err=%v), want (file, ErrInsecurePermissions)", src, err)
		}
		assertNoPathLeak(t, EnvPassphraseFile, goodCred, err)
	})
}
