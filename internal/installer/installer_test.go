package installer

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

func createFakeExecutable(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake executable %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatalf("chmod 0755 %s: %v", p, err)
	}
	return p
}

func writePassphraseFile(t *testing.T, dir, name, pass string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(pass+"\n"), mode); err != nil {
		t.Fatalf("write passphrase file %s: %v", p, err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod %04o %s: %v", mode, p, err)
	}
	return p
}

func assertNoSecretLeak(t *testing.T, label, content, passphrase string, privSeed []byte) {
	t.Helper()
	if passphrase != "" && strings.Contains(content, passphrase) {
		t.Fatalf("SEC-05 VIOLATION in %s: passphrase sentinel leaked", label)
	}
	if len(privSeed) > 0 {
		if strings.Contains(content, string(privSeed)) {
			t.Fatalf("SEC-05 VIOLATION in %s: raw private seed leaked", label)
		}
		if strings.Contains(content, base64.StdEncoding.EncodeToString(privSeed)) {
			t.Fatalf("SEC-05 VIOLATION in %s: base64 private seed leaked", label)
		}
		if strings.Contains(content, base64.RawStdEncoding.EncodeToString(privSeed)) {
			t.Fatalf("SEC-05 VIOLATION in %s: raw-base64 private seed leaked", label)
		}
		if strings.Contains(content, hex.EncodeToString(privSeed)) {
			t.Fatalf("SEC-05 VIOLATION in %s: hex private seed leaked", label)
		}
	}
}

func TestScannerDetectsAllSevenPublicHarnesses(t *testing.T) {
	root := t.TempDir()
	emptyHome := filepath.Join(root, "empty-home")
	emptyBin := filepath.Join(root, "empty-bin")
	if err := os.MkdirAll(emptyHome, 0o700); err != nil {
		t.Fatalf("mkdir emptyHome: %v", err)
	}
	if err := os.MkdirAll(emptyBin, 0o755); err != nil {
		t.Fatalf("mkdir emptyBin: %v", err)
	}

	// Empty synthetic host detects 0 harnesses.
	emptyScanner := Scanner{
		HomeDir:         emptyHome,
		HomeDirExplicit: true,
		PathDirs:        []string{emptyBin},
		GOOS:            "linux",
	}
	if got := emptyScanner.Scan(); len(got) != 0 {
		t.Fatalf("empty host: expected 0 detected harnesses, got %+v", got)
	}
	allEmpty := emptyScanner.ScanAll()
	if len(allEmpty) != 7 {
		t.Fatalf("expected 7 standard probes, got %d", len(allEmpty))
	}

	// Non-executable file and directory in PATH must NOT be detected as binaries.
	nonExecBin := filepath.Join(root, "nonexec-bin")
	if err := os.MkdirAll(filepath.Join(nonExecBin, "codex"), 0o755); err != nil {
		t.Fatalf("mkdir fake dir codex: %v", err)
	}
	nonExecClaude := filepath.Join(nonExecBin, "claude")
	if err := os.WriteFile(nonExecClaude, []byte("not executable"), 0o644); err != nil {
		t.Fatalf("write non-exec claude: %v", err)
	}
	_ = os.Chmod(nonExecClaude, 0o644)

	nonExecScanner := Scanner{
		HomeDir:         emptyHome,
		HomeDirExplicit: true,
		PathDirs:        []string{nonExecBin},
	}
	if got := nonExecScanner.Scan(); len(got) != 0 {
		t.Fatalf("non-executable/dir PATH entries must not detect harnesses; got %+v", got)
	}

	// Config-dir-only detection for all 7 standard public harnesses.
	cfgHome := filepath.Join(root, "cfg-home")
	configDirs := []string{
		".claude",
		".codex",
		filepath.Join(".gemini", "antigravity-cli"),
		".pi",
		".agents",
		".hermes",
		filepath.Join(".config", "opencode"),
		".cursor",
	}
	for _, rel := range configDirs {
		if err := os.MkdirAll(filepath.Join(cfgHome, rel), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}
	cfgOnly := Scanner{
		HomeDir:         cfgHome,
		HomeDirExplicit: true,
		PathDirs:        []string{},
	}.Scan()
	wantIDs := []string{"claude-code", "codex", "antigravity", "pi", "hermes", "opencode", "cursor"}
	if len(cfgOnly) != len(wantIDs) {
		t.Fatalf("config-dir scan: got %d harnesses (%+v), want %d", len(cfgOnly), cfgOnly, len(wantIDs))
	}
	for i, want := range wantIDs {
		if cfgOnly[i].KeyID != want {
			t.Fatalf("config-dir scan[%d] = %q, want %q", i, cfgOnly[i].KeyID, want)
		}
		if cfgOnly[i].BinaryPath != "" || cfgOnly[i].ConfigDir == "" {
			t.Fatalf("config-dir scan[%s] unexpected signals: %+v", want, cfgOnly[i])
		}
	}
	// Pi should record both ~/.pi and ~/.agents when both exist.
	if len(cfgOnly[3].ConfigDirs) != 2 {
		t.Fatalf("pi config dirs = %v, want both ~/.pi and ~/.agents", cfgOnly[3].ConfigDirs)
	}

	// Pi should also detect via ~/.agents alone.
	agentsOnlyHome := filepath.Join(root, "agents-only-home")
	if err := os.MkdirAll(filepath.Join(agentsOnlyHome, ".agents"), 0o700); err != nil {
		t.Fatalf("mkdir .agents: %v", err)
	}
	agentsScan := Scanner{HomeDir: agentsOnlyHome, HomeDirExplicit: true, PathDirs: []string{}}.Scan()
	if len(agentsScan) != 1 || agentsScan[0].KeyID != "pi" {
		t.Fatalf("~/.agents-only scan expected [pi], got %+v", agentsScan)
	}

	// Binary-only detection for all 7 harnesses.
	binDir := filepath.Join(root, "all-bin")
	for _, bin := range []string{"claude", "codex", "agy", "pi", "hermes", "opencode", "cursor"} {
		createFakeExecutable(t, binDir, bin)
	}
	binOnly := Scanner{
		HomeDir:         emptyHome,
		HomeDirExplicit: true,
		PathDirs:        []string{binDir},
	}.Scan()
	if len(binOnly) != len(wantIDs) {
		t.Fatalf("binary scan: got %d harnesses, want %d", len(binOnly), len(wantIDs))
	}
	for i, want := range wantIDs {
		if binOnly[i].KeyID != want || binOnly[i].BinaryPath == "" || binOnly[i].ConfigDir != "" {
			t.Fatalf("binary scan[%d] unexpected: %+v", i, binOnly[i])
		}
	}

	// Combined binary + config-dir scan + injectable LookPath.
	combined := Scanner{
		HomeDir:         cfgHome,
		HomeDirExplicit: true,
		LookPath: func(file string) (string, error) {
			if file == "agy" {
				return "/synthetic/bin/agy", nil
			}
			return "", os.ErrNotExist
		},
	}.Scan()
	if combined[2].KeyID != "antigravity" || combined[2].BinaryPath != "/synthetic/bin/agy" || combined[2].ConfigDir == "" {
		t.Fatalf("antigravity combined probe mismatch: %+v", combined[2])
	}
	if len(combined[2].Signals) != 2 || combined[2].Signals[0] != "binary" || combined[2].Signals[1] != "config_dir" {
		t.Fatalf("antigravity signals = %v, want [binary config_dir]", combined[2].Signals)
	}

	// Custom harness validation.
	for _, valid := range []string{"custom-bot", "a", "worker_01.prod", "ci-agent-9"} {
		if err := ValidateCustomHarnessID(valid); err != nil {
			t.Fatalf("expected valid custom ID %q, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "../evil", "UPPER", "a/b", "bad..id", "-dash", "has space", strings.Repeat("a", 65)} {
		if err := ValidateCustomHarnessID(invalid); !errors.Is(err, auth.ErrInvalidKeyID) {
			t.Fatalf("expected ErrInvalidKeyID for %q, got %v", invalid, err)
		}
	}
}

func TestPromptSelectionInteractiveAndCustomNames(t *testing.T) {
	detected := []DetectedHarness{
		{KeyID: "claude-code", Name: "Claude Code", Detected: true, BinaryPath: "/bin/claude"},
		{KeyID: "codex", Name: "Codex", Detected: true, BinaryPath: "/bin/codex"},
		{KeyID: "antigravity", Name: "Antigravity", Detected: true, BinaryPath: "/bin/agy"},
		{KeyID: "pi", Name: "Pi", Detected: true, ConfigDir: "/synthetic/home/.pi"},
	}

	// Subset by index + custom ID.
	var out bytes.Buffer
	got, err := PromptSelection(strings.NewReader("1,3\nmy-worker,ci-bot\n"), &out, detected, false)
	if err != nil {
		t.Fatalf("PromptSelection subset+custom failed: %v", err)
	}
	want := []SelectionTarget{
		{KeyID: "claude-code", Harness: "claude-code"},
		{KeyID: "antigravity", Harness: "antigravity"},
		{KeyID: "my-worker", Harness: "custom"},
		{KeyID: "ci-bot", Harness: "custom"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("selection[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Single-line piped selection using canonical name + binary alias + dedup.
	out.Reset()
	got, err = PromptSelection(strings.NewReader("codex, agy, 2, antigravity\n"), &out, detected, false)
	if err != nil {
		t.Fatalf("PromptSelection alias+dedup failed: %v", err)
	}
	if len(got) != 2 || got[0].KeyID != "codex" || got[1].KeyID != "antigravity" {
		t.Fatalf("alias+dedup = %+v, want [codex, antigravity]", got)
	}

	// "all" selection.
	got, err = PromptSelection(strings.NewReader("all\n\n"), &out, detected, false)
	if err != nil || len(got) != 4 {
		t.Fatalf("all selection: got=%+v err=%v", got, err)
	}

	// "none" + custom-only selection.
	got, err = PromptSelection(strings.NewReader("none\nonly-custom\n"), &out, detected, false)
	if err != nil || len(got) != 1 || got[0].KeyID != "only-custom" || got[0].Harness != "custom" {
		t.Fatalf("none+custom = %+v, err=%v", got, err)
	}

	// "none" + blank custom => 0 selected cleanly.
	got, err = PromptSelection(strings.NewReader("none\n\n"), &out, detected, false)
	if err != nil || len(got) != 0 {
		t.Fatalf("none+blank = %+v, err=%v", got, err)
	}

	// Zero detected harnesses prompts directly for custom IDs.
	got, err = PromptSelection(strings.NewReader("custom-a,custom-b\n"), &out, nil, false)
	if err != nil || len(got) != 2 || got[0].KeyID != "custom-a" || got[1].KeyID != "custom-b" {
		t.Fatalf("zero-detected custom = %+v, err=%v", got, err)
	}

	// TTY retry recovers after invalid attempt.
	out.Reset()
	got, err = PromptSelection(strings.NewReader("99\n2,4\n\n"), &out, detected, true)
	if err != nil || len(got) != 2 || got[0].KeyID != "codex" || got[1].KeyID != "pi" {
		t.Fatalf("TTY retry expected [codex, pi], got=%+v err=%v", got, err)
	}
	if !strings.Contains(out.String(), "Invalid selection:") {
		t.Fatalf("expected retry diagnostic in prompt output, got:\n%s", out.String())
	}

	// Known-bad non-TTY prompt cases fail closed immediately.
	badInputs := []struct {
		name  string
		input string
		want  error
	}{
		{"eof", "", ErrSelectionCancelled},
		{"index_zero", "0\n", ErrInvalidOption},
		{"index_oob", "5\n", ErrInvalidOption},
		{"mix_all_none", "all,none\n", ErrInvalidOption},
		{"mix_index_none", "1,none\n", ErrInvalidOption},
		{"trailing_comma", "1,\n", ErrInvalidOption},
		{"unknown_detected_name", "unknown-tool\n", ErrInvalidOption},
		{"invalid_custom_traversal", "1\n../evil\n", auth.ErrInvalidKeyID},
		{"invalid_custom_upper", "1\nBadCase\n", auth.ErrInvalidKeyID},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PromptSelection(strings.NewReader(tc.input), io.Discard, detected, false); !errors.Is(err, tc.want) {
				t.Fatalf("input %q: got err=%v, want %v", tc.input, err, tc.want)
			}
		})
	}
}

func TestInstallerInteractiveSubsetExclusionPermissionsAndZeroSecretEcho(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "alchat-cfg")

	// Seed 4 detected harnesses: claude-code, codex, antigravity, pi.
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "agy")
	if err := os.MkdirAll(filepath.Join(fakeHome, ".pi"), 0o700); err != nil {
		t.Fatalf("mkdir .pi: %v", err)
	}

	sentinelPass := "SYNTH_INSTALLER_TTY_PASS_99887766"
	var promptOut bytes.Buffer
	ttyCalls := 0

	res, err := Run(Options{
		Scanner: Scanner{
			HomeDir:         fakeHome,
			HomeDirExplicit: true,
			PathDirs:        []string{fakeBin},
			GOOS:            "linux",
		},
		ConfigDir: cfgDir,
		Stdin:     strings.NewReader("1\n1,4\n1\n3\ny\n"), // local, claude-code & pi, strict, skip service, confirm
		PromptOut: &promptOut,
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		IsStdinTTY: func() bool {
			return true
		},
		IsStdoutTTY: func() bool {
			return true
		},
		PromptTTY: func(prompt string) ([]byte, error) {
			ttyCalls++
			return []byte(sentinelPass), nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("interactive Run failed: %v", err)
	}
	if ttyCalls != 2 {
		t.Fatalf("expected 2 TTY calls (enter + confirm), got %d", ttyCalls)
	}
	if len(res.DetectedHarnesses) != 4 {
		t.Fatalf("expected 4 detected harnesses, got %d", len(res.DetectedHarnesses))
	}
	if len(res.Provisioned) != 2 {
		t.Fatalf("expected 2 provisioned keys, got %d", len(res.Provisioned))
	}

	// Verify 0700 dirs and 0600 files.
	if fi, err := os.Stat(cfgDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("configDir mode = %v (err=%v), want 0700", fi, err)
	}
	keysDir := filepath.Join(cfgDir, auth.KeysSubdir)
	if fi, err := os.Stat(keysDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("keysDir mode = %v (err=%v), want 0700", fi, err)
	}
	regPath := auth.RegistryPath(cfgDir)
	if fi, err := os.Stat(regPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys.json mode = %v (err=%v), want 0600", fi, err)
	}

	// Verify ONLY claude-code and pi exist in authorized_keys.json and keys/.
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	keys := reg.List()
	if len(keys) != 2 || keys[0].KeyID != "claude-code" || keys[1].KeyID != "pi" {
		t.Fatalf("authorized_keys.json must contain ONLY [claude-code, pi], got %+v", keys)
	}
	for _, excluded := range []string{"codex", "antigravity", "hermes", "opencode", "cursor"} {
		if _, ok := reg.Get(excluded); ok {
			t.Fatalf("UNSELECTED HARNESS %q MUST NOT be in authorized_keys.json", excluded)
		}
		p, _ := auth.KeyFilePath(cfgDir, excluded)
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("UNSELECTED HARNESS %q MUST NOT have key file %s (err=%v)", excluded, p, err)
		}
	}

	// Verify encrypted keyfiles are 0600, decryptable with sentinelPass, and ZERO secret leak.
	regBytes, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatalf("read authorized_keys.json: %v", err)
	}
	var jsonOut, humanOut bytes.Buffer
	if err := FormatJSON(&jsonOut, res); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if err := FormatHuman(&humanOut, res); err != nil {
		t.Fatalf("FormatHuman: %v", err)
	}

	for _, id := range []string{"claude-code", "pi"} {
		keyPath, _ := auth.KeyFilePath(cfgDir, id)
		if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("keyfile %s mode = %v (err=%v), want 0600", keyPath, fi, err)
		}
		kp, err := auth.LoadEncryptedKey(cfgDir, id, []byte(sentinelPass))
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s): %v", id, err)
		}
		seed := append([]byte(nil), kp.PrivateKey.Seed()...)
		assertNoSecretLeak(t, "promptOut", promptOut.String(), sentinelPass, seed)
		assertNoSecretLeak(t, "jsonOut", jsonOut.String(), sentinelPass, seed)
		assertNoSecretLeak(t, "humanOut", humanOut.String(), sentinelPass, seed)
		assertNoSecretLeak(t, "authorized_keys.json", string(regBytes), sentinelPass, seed)
	}

	// Verify TTY passphrase mismatch fails closed with zero filesystem writes.
	mismatchDir := filepath.Join(root, "mismatch-cfg")
	calls := 0
	_, err = Run(Options{
		Scanner:     Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:   mismatchDir,
		Harnesses:   []string{"claude-code"},
		LookupEnv:   func(string) (string, bool) { return "", false },
		HomeDir:     func() (string, error) { return fakeHome, nil },
		IsStdinTTY:  func() bool { return true },
		IsStdoutTTY: func() bool { return true },
		PromptTTY: func(prompt string) ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("first-pass"), nil
			}
			return []byte("different-pass"), nil
		},
	})
	if !errors.Is(err, auth.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on mismatched TTY passphrase, got %v", err)
	}
	if _, statErr := os.Lstat(mismatchDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("mismatch failure must not create configDir %s (err=%v)", mismatchDir, statErr)
	}
}

func TestInstallerScriptedModesClobberProtectionAndForce(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	pass := "SYNTH_SCRIPTED_PASS_554433"
	passFile := writePassphraseFile(t, root, "pass.txt", pass, 0o600)

	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "hermes")

	envMap := map[string]string{
		auth.EnvPassphraseFile: passFile,
	}
	lookupEnv := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}

	// 1. Scripted --harnesses with custom ID and scoped --rooms.
	res, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code", "my-custom"},
		NonInteractive: true,
		AllowedRooms:   []string{"proj-*", "general"},
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("scripted Run failed: %v", err)
	}
	if len(res.Provisioned) != 2 {
		t.Fatalf("expected 2 provisioned keys, got %d", len(res.Provisioned))
	}
	if res.Provisioned[0].Harness != "claude-code" || res.Provisioned[1].Harness != "custom" {
		t.Fatalf("unexpected harness labels: %+v", res.Provisioned)
	}

	origKeyBytes, err := os.ReadFile(filepath.Join(cfgDir, "keys", "claude-code.key.enc"))
	if err != nil {
		t.Fatalf("read orig keyfile: %v", err)
	}
	origRegBytes, err := os.ReadFile(auth.RegistryPath(cfgDir))
	if err != nil {
		t.Fatalf("read orig registry: %v", err)
	}
	origFP := res.Provisioned[0].Fingerprint

	// 2. Known-bad: existing-key clobber protection without --force (including batch conflict).
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex", "claude-code"}, // codex is new, claude-code exists
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("expected ErrKeyAlreadyExists on clobber attempt, got %v", err)
	}
	// Verify zero partial writes (codex must NOT exist) and claude-code untouched.
	if _, statErr := os.Lstat(filepath.Join(cfgDir, "keys", "codex.key.enc")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("clobber failure must not partially create codex.key.enc (err=%v)", statErr)
	}
	afterKeyBytes, _ := os.ReadFile(filepath.Join(cfgDir, "keys", "claude-code.key.enc"))
	afterRegBytes, _ := os.ReadFile(auth.RegistryPath(cfgDir))
	if !bytes.Equal(origKeyBytes, afterKeyBytes) || !bytes.Equal(origRegBytes, afterRegBytes) {
		t.Fatalf("clobber failure mutated existing keyfile or authorized_keys.json")
	}

	// 3. Additive run adds codex while preserving claude-code and my-custom.
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex"},
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("additive Run failed: %v", err)
	}
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry after add: %v", err)
	}
	if len(reg.List()) != 3 {
		t.Fatalf("expected 3 keys after additive run, got %d", len(reg.List()))
	}

	// 4. --force rotates claude-code cleanly while preserving codex and my-custom.
	rotRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		Force:          true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("--force rotation failed: %v", err)
	}
	if rotRes.Provisioned[0].Fingerprint == origFP {
		t.Fatalf("expected new fingerprint after --force rotation")
	}
	regAfterRot, err := auth.LoadRegistry(cfgDir)
	if err != nil || len(regAfterRot.List()) != 3 {
		t.Fatalf("expected 3 keys preserved after --force rotation, err=%v keys=%d", err, len(regAfterRot.List()))
	}

	// 5. --all-detected in a fresh configDir provisions all 3 detected harnesses.
	cfgDirAll := filepath.Join(root, "cfg-all")
	allRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDirAll,
		AllDetected:    true,
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("--all-detected Run failed: %v", err)
	}
	if len(allRes.Provisioned) != 3 {
		t.Fatalf("expected 3 provisioned keys from --all-detected, got %d", len(allRes.Provisioned))
	}
}

func TestInstallerKnownBadControlsFailClosed(t *testing.T) {
	root := t.TempDir()
	emptyHome := filepath.Join(root, "empty-home")
	_ = os.MkdirAll(emptyHome, 0o700)

	pass := "SYNTH_KNOWN_BAD_PASS_12345"
	bad0644 := writePassphraseFile(t, root, "bad0644.txt", pass, 0o644)
	good0600 := writePassphraseFile(t, root, "good0600.txt", pass, 0o600)
	symPass := filepath.Join(root, "sympass.txt")
	if err := os.Symlink(good0600, symPass); err != nil {
		t.Fatalf("symlink passphrase file: %v", err)
	}

	// 1. 0644 ALCHAT_PASSPHRASE_FILE fails closed with zero partial writes & zero echo.
	cfg0644 := filepath.Join(root, "cfg-0644")
	_, err := Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      cfg0644,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return bad0644, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0644 passphrase file: got err=%v, want ErrInsecurePermissions", err)
	}
	assertNoSecretLeak(t, "0644 err", err.Error(), pass, nil)
	if _, statErr := os.Lstat(cfg0644); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("0644 failure must not create configDir %s", cfg0644)
	}

	// 2. Symlink ALCHAT_PASSPHRASE_FILE fails closed with zero partial writes.
	cfgSym := filepath.Join(root, "cfg-sym")
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      cfgSym,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return symPass, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("symlink passphrase file: got err=%v, want ErrSymlinkRejected", err)
	}
	if _, statErr := os.Lstat(cfgSym); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("symlink passphrase failure must not create configDir %s", cfgSym)
	}

	// 3. --non-interactive without --harnesses or --all-detected fails closed.
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-empty"),
		NonInteractive: true,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("missing selection: got err=%v, want ErrNoHarnessesSelected", err)
	}

	// 4. --non-interactive --all-detected when 0 harnesses detected fails closed.
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-zero"),
		AllDetected:    true,
		NonInteractive: true,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("0 detected --all-detected: got err=%v, want ErrNoHarnessesSelected", err)
	}

	// 5. Invalid custom ID fails closed.
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-bad-id"),
		Harnesses:      []string{"../evil"},
		NonInteractive: true,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, auth.ErrInvalidKeyID) {
		t.Fatalf("invalid key_id: got err=%v, want ErrInvalidKeyID", err)
	}

	// 6. Invalid --rooms glob fails closed before prompting.
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-bad-room"),
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"bad/room"},
		NonInteractive: true,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, auth.ErrInvalidArgument) {
		t.Fatalf("invalid room glob: got err=%v, want ErrInvalidArgument", err)
	}

	// 7. --service-dir / --service-scope without --install-service fail closed.
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-svc-dir"),
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		ServiceDir:     filepath.Join(root, "svc"),
	})
	if !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("--service-dir without --install-service: got %v, want ErrInvalidOption", err)
	}
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      filepath.Join(root, "cfg-svc-scope"),
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		ServiceScope:   ServiceScopeUser,
	})
	if !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("--service-scope without --install-service: got %v, want ErrInvalidOption", err)
	}

	// 8. Insecure existing configDir (0755) fails closed.
	insecureCfg := filepath.Join(root, "cfg-0755")
	if err := os.MkdirAll(insecureCfg, 0o755); err != nil {
		t.Fatalf("mkdir insecureCfg: %v", err)
	}
	_ = os.Chmod(insecureCfg, 0o755)
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      insecureCfg,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return good0600, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0755 configDir: got err=%v, want ErrInsecurePermissions", err)
	}
}

func TestServiceInstallerCrossPlatformAndCustomHook(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	binPath := "/usr/local/bin/alchat"

	// Linux systemd (user & system).
	for _, scope := range []ServiceScope{ServiceScopeUser, ServiceScopeSystem} {
		svcDir := filepath.Join(root, "systemd-"+string(scope))
		res, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
			GOOS:       "linux",
			Scope:      scope,
			ServiceDir: svcDir,
			ConfigDir:  cfgDir,
			BinaryPath: binPath,
		})
		if err != nil {
			t.Fatalf("linux/%s install failed: %v", scope, err)
		}
		if res.Manager != "systemd" || !res.Written || res.UnitName != "alchat.service" {
			t.Fatalf("unexpected linux result: %+v", res)
		}
		raw, err := os.ReadFile(res.UnitPath)
		if err != nil {
			t.Fatalf("read systemd unit: %v", err)
		}
		unit := string(raw)
		for _, directive := range []string{
			"Type=notify",
			"RuntimeDirectory=alchat",
			"RuntimeDirectoryMode=0700",
			"UMask=0077",
			"TimeoutStopSec=10s",
			"--log-format json",
			"NoNewPrivileges=yes",
			"ProtectSystem=strict",
			"PrivateTmp=yes",
			"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
			"CapabilityBoundingSet=",
			"AmbientCapabilities=",
			"ExecReload=/bin/kill -HUP $MAINPID",
		} {
			if !strings.Contains(unit, directive) {
				t.Fatalf("systemd unit missing required directive %q:\n%s", directive, unit)
			}
		}
		if scope == ServiceScopeUser && !strings.Contains(unit, "--socket %t/alchat/live.sock") {
			t.Fatalf("systemd user unit missing %%t/alchat/live.sock:\n%s", unit)
		}
		if scope == ServiceScopeSystem && !strings.Contains(unit, "--socket /run/alchat/live.sock") {
			t.Fatalf("systemd system unit missing /run/alchat/live.sock:\n%s", unit)
		}
	}

	// macOS launchd plist (including '&' XML-escape test).
	darwinDir := filepath.Join(root, "launchd")
	xmlCfgDir := filepath.Join(root, "cfg&test")
	res, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
		GOOS:       "darwin",
		Scope:      ServiceScopeUser,
		ServiceDir: darwinDir,
		ConfigDir:  xmlCfgDir,
		BinaryPath: binPath,
	})
	if err != nil {
		t.Fatalf("darwin install failed: %v", err)
	}
	if res.Manager != "launchd" || res.UnitName != "io.ndx.alchat.plist" {
		t.Fatalf("unexpected darwin result: %+v", res)
	}
	plistBytes, err := os.ReadFile(res.UnitPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	var doc any
	if err := xml.Unmarshal(plistBytes, &doc); err != nil {
		t.Fatalf("rendered plist is not valid XML: %v\n%s", err, string(plistBytes))
	}
	for _, wantToken := range []string{
		"io.ndx.alchat",
		"cfg&amp;test",
		"<string>--log-format</string>",
		"<key>ProcessType</key>",
		"<string>Background</string>",
		"<key>ThrottleInterval</key>",
	} {
		if !strings.Contains(string(plistBytes), wantToken) {
			t.Fatalf("rendered plist missing %q:\n%s", wantToken, string(plistBytes))
		}
	}

	// OpenBSD rc.d script.
	openbsdDir := filepath.Join(root, "rcd")
	res, err = (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
		GOOS:       "openbsd",
		ServiceDir: openbsdDir,
		ConfigDir:  cfgDir,
		BinaryPath: binPath,
	})
	if err != nil {
		t.Fatalf("openbsd install failed: %v", err)
	}
	if res.Manager != "rc.d" || res.Scope != ServiceScopeSystem || res.UnitName != "alchat" {
		t.Fatalf("unexpected openbsd result: %+v", res)
	}
	fi, err := os.Stat(res.UnitPath)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("openbsd rc.d mode = %v (err=%v), want 0755", fi, err)
	}
	rcBytes, _ := os.ReadFile(res.UnitPath)
	for _, token := range []string{
		"#!/bin/ksh",
		". /etc/rc.d/rc.subr",
		"rc_bg=YES",
		"rc_reload=YES",
		"/var/run/alchat/live.sock",
		"--log-format json",
		"rc_pre()",
		"rc_cmd $1",
	} {
		if !strings.Contains(string(rcBytes), token) {
			t.Fatalf("openbsd rc.d missing %q:\n%s", token, string(rcBytes))
		}
	}

	// Unsupported platform & control character injection & symlink destination fail closed.
	if _, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
		GOOS: "windows", ServiceDir: root, ConfigDir: cfgDir, BinaryPath: binPath,
	}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("windows expected ErrUnsupportedPlatform, got %v", err)
	}
	if _, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
		GOOS: "linux", ServiceDir: root, ConfigDir: "/tmp/bad\ninject", BinaryPath: binPath,
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("newline injection expected ErrInvalidOption, got %v", err)
	}
	symUnitDir := filepath.Join(root, "sym-unit-dir")
	_ = os.MkdirAll(symUnitDir, 0o755)
	_ = os.Symlink(filepath.Join(root, "target"), filepath.Join(symUnitDir, "alchat.service"))
	if _, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
		GOOS: "linux", ServiceDir: symUnitDir, ConfigDir: cfgDir, BinaryPath: binPath,
	}); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("symlink unit dest expected ErrSymlinkRejected, got %v", err)
	}

	// Custom ServiceInstallerFunc hook (clean P03-S02 extension point).
	passFile := writePassphraseFile(t, root, "hook-pass.txt", "SYNTH_HOOK_PASS", 0o600)
	hookCalled := false
	hookCfg := filepath.Join(root, "hook-cfg")
	hookRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: root, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      hookCfg,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     filepath.Join(root, "custom-svc"),
		GOOS:           "linux",
		ServiceInstaller: ServiceInstallerFunc(func(req ServiceInstallRequest) (*ServiceInstallResult, error) {
			hookCalled = true
			return &ServiceInstallResult{
				Platform: req.GOOS,
				Manager:  "custom-hook",
				Scope:    req.Scope,
				UnitName: "custom.service",
				UnitPath: filepath.Join(req.ServiceDir, "custom.service"),
				Written:  true,
			}, nil
		}),
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return passFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return root, nil },
	})
	if err != nil {
		t.Fatalf("custom ServiceInstaller hook Run failed: %v", err)
	}
	if !hookCalled || hookRes.Service == nil || hookRes.Service.Manager != "custom-hook" {
		t.Fatalf("expected custom ServiceInstaller hook result, got %+v", hookRes.Service)
	}

	// Confirm Result marshals cleanly as valid JSON with non-nil slices.
	var jbuf bytes.Buffer
	if err := FormatJSON(&jbuf, hookRes); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jbuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jbuf.String())
	}
}

func TestInstallerRelativePathsResolvedToAbsoluteAcrossAllPlatforms(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}
	fakeHome := filepath.Join(root, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatalf("mkdir fakeHome: %v", err)
	}
	passFile := writePassphraseFile(t, root, "rel-pass.txt", "SYNTH_REL_PATH_PASS_8877", 0o600)

	t.Chdir(workDir)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}

	cases := []struct {
		name           string
		goos           string
		scope          ServiceScope
		relCfg         string
		relBin         string
		sockInput      string
		wantSockSubstr string
		relSvcDir      string
	}{
		{
			name:           "linux_user_rel_sock",
			goos:           "linux",
			scope:          ServiceScopeUser,
			relCfg:         "./relcfg-linux-user",
			relBin:         "./bin/alchat",
			sockInput:      "./run/live.sock",
			wantSockSubstr: filepath.Join(cwd, "run", "live.sock"),
			relSvcDir:      "./svc-linux-user",
		},
		{
			name:           "linux_user_specifier_sock",
			goos:           "linux",
			scope:          ServiceScopeUser,
			relCfg:         "relcfg-linux-spec",
			relBin:         "./bin/alchat",
			sockInput:      "%t/custom-alchat/live.sock",
			wantSockSubstr: "--socket %t/custom-alchat/live.sock",
			relSvcDir:      "./svc-linux-spec",
		},
		{
			name:           "linux_system",
			goos:           "linux",
			scope:          ServiceScopeSystem,
			relCfg:         "./relcfg-linux-sys",
			relBin:         "./bin/alchat",
			sockInput:      "",
			wantSockSubstr: "--socket /run/alchat/live.sock",
			relSvcDir:      "./svc-linux-sys",
		},
		{
			name:           "darwin_user",
			goos:           "darwin",
			scope:          ServiceScopeUser,
			relCfg:         "./relcfg-darwin",
			relBin:         "./bin/alchat",
			sockInput:      "./run/mac.sock",
			wantSockSubstr: filepath.Join(cwd, "run", "mac.sock"),
			relSvcDir:      "./svc-darwin",
		},
		{
			name:           "openbsd_system",
			goos:           "openbsd",
			scope:          ServiceScopeSystem,
			relCfg:         "./relcfg-openbsd",
			relBin:         "./bin/alchat",
			sockInput:      "./run/obsd.sock",
			wantSockSubstr: filepath.Join(cwd, "run", "obsd.sock"),
			relSvcDir:      "./svc-openbsd",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Run(Options{
				Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: tc.goos},
				ConfigDir:      tc.relCfg,
				Harnesses:      []string{"claude-code"},
				NonInteractive: true,
				InstallService: true,
				ServiceScope:   tc.scope,
				ServiceDir:     tc.relSvcDir,
				BinaryPath:     tc.relBin,
				SocketPath:     tc.sockInput,
				GOOS:           tc.goos,
				LookupEnv: func(k string) (string, bool) {
					if k == auth.EnvPassphraseFile {
						return passFile, true
					}
					return "", false
				},
				HomeDir: func() (string, error) { return fakeHome, nil },
			})
			if err != nil {
				t.Fatalf("Run(%s) failed: %v", tc.name, err)
			}

			wantCfg := filepath.Join(cwd, filepath.Clean(tc.relCfg))
			wantBin := filepath.Join(cwd, filepath.Clean(tc.relBin))
			wantSvcDir := filepath.Join(cwd, filepath.Clean(tc.relSvcDir))
			relBase := filepath.Clean(tc.relCfg)

			if !filepath.IsAbs(res.ConfigDir) || res.ConfigDir != wantCfg {
				t.Fatalf("res.ConfigDir = %q, want absolute %q", res.ConfigDir, wantCfg)
			}
			if res.AuthorizedKeysFile != filepath.Join(wantCfg, "authorized_keys.json") {
				t.Fatalf("res.AuthorizedKeysFile = %q, want %q", res.AuthorizedKeysFile, filepath.Join(wantCfg, "authorized_keys.json"))
			}
			if len(res.Provisioned) != 1 {
				t.Fatalf("expected 1 provisioned key, got %d", len(res.Provisioned))
			}
			p := res.Provisioned[0]
			if p.KeyFile != filepath.Join(wantCfg, "keys", "claude-code.key.enc") {
				t.Fatalf("KeyFile = %q, want %q", p.KeyFile, filepath.Join(wantCfg, "keys", "claude-code.key.enc"))
			}
			if p.Usage.ConfigDir != wantCfg {
				t.Fatalf("Usage.ConfigDir = %q, want %q", p.Usage.ConfigDir, wantCfg)
			}
			for label, cmdStr := range map[string]string{
				"EnvExample":    p.Usage.EnvExample,
				"StatusCommand": p.Usage.StatusCommand,
				"SayCommand":    p.Usage.SayCommand,
			} {
				if !strings.Contains(cmdStr, "ALCHAT_CONFIG_DIR="+wantCfg) {
					t.Fatalf("%s = %q, want absolute ALCHAT_CONFIG_DIR=%s", label, cmdStr, wantCfg)
				}
				if strings.Contains(cmdStr, "ALCHAT_CONFIG_DIR="+relBase+" ") || strings.Contains(cmdStr, "./"+relBase) {
					t.Fatalf("%s leaked unresolved relative config dir: %q", label, cmdStr)
				}
			}

			if res.Service == nil || !filepath.IsAbs(res.Service.UnitPath) || filepath.Dir(res.Service.UnitPath) != wantSvcDir {
				t.Fatalf("unexpected res.Service: %+v (want dir %q)", res.Service, wantSvcDir)
			}
			unitRaw, err := os.ReadFile(res.Service.UnitPath)
			if err != nil {
				t.Fatalf("read unit %s: %v", res.Service.UnitPath, err)
			}
			unit := string(unitRaw)
			if !strings.Contains(unit, wantCfg) {
				t.Fatalf("%s unit missing resolved absolute config_dir %q:\n%s", tc.name, wantCfg, unit)
			}
			if !strings.Contains(unit, wantBin) {
				t.Fatalf("%s unit missing resolved absolute binary_path %q:\n%s", tc.name, wantBin, unit)
			}
			if !strings.Contains(unit, tc.wantSockSubstr) {
				t.Fatalf("%s unit missing expected socket %q:\n%s", tc.name, tc.wantSockSubstr, unit)
			}
			for _, forbidden := range []string{
				"--config-dir " + relBase,
				"--config-dir ./" + relBase,
				"<string>" + relBase + "</string>",
				"<string>./" + relBase + "</string>",
				"./bin/alchat",
				"./run/",
				"%%t/",
			} {
				if strings.Contains(unit, forbidden) {
					t.Fatalf("%s unit contains forbidden relative/escaped token %q:\n%s", tc.name, forbidden, unit)
				}
			}
			if tc.goos == "darwin" {
				var doc any
				if err := xml.Unmarshal(unitRaw, &doc); err != nil {
					t.Fatalf("darwin plist XML invalid: %v\n%s", err, unit)
				}
				if len(res.Service.NextSteps) == 0 || !strings.Contains(res.Service.NextSteps[0], res.Service.UnitPath) {
					t.Fatalf("darwin next_steps expected absolute unit path %q, got %v", res.Service.UnitPath, res.Service.NextSteps)
				}
			}
		})
	}

	// Relative ALCHAT_CONFIG_DIR env var also resolves to absolute path.
	envRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		Harnesses:      []string{"codex"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case auth.EnvConfigDir:
				return "./env-relcfg", true
			case auth.EnvPassphraseFile:
				return passFile, true
			default:
				return "", false
			}
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("ALCHAT_CONFIG_DIR relative Run failed: %v", err)
	}
	wantEnvCfg := filepath.Join(cwd, "env-relcfg")
	if envRes.ConfigDir != wantEnvCfg {
		t.Fatalf("envRes.ConfigDir = %q, want %q", envRes.ConfigDir, wantEnvCfg)
	}

	// Systemd socket specifier on non-Linux fails closed before writing keys.
	badSpecCfg := filepath.Join(cwd, "bad-spec-cfg")
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "darwin"},
		ConfigDir:      badSpecCfg,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		InstallService: true,
		ServiceDir:     filepath.Join(cwd, "bad-spec-svc"),
		SocketPath:     "%t/alchat/live.sock",
		GOOS:           "darwin",
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return passFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("darwin systemd specifier expected ErrInvalidOption, got %v", err)
	}
	if _, statErr := os.Lstat(badSpecCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rejected darwin specifier must not create %s (err=%v)", badSpecCfg, statErr)
	}
}

func TestDefaultServiceInstallerRejectsRelativePaths(t *testing.T) {
	root := t.TempDir()
	absCfg := filepath.Join(root, "cfg")
	absBin := "/usr/local/bin/alchat"

	badCases := []struct {
		name string
		req  ServiceInstallRequest
	}{
		{
			name: "linux_relative_config_dir",
			req:  ServiceInstallRequest{GOOS: "linux", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s1"), ConfigDir: "relcfg", BinaryPath: absBin},
		},
		{
			name: "darwin_relative_config_dir",
			req:  ServiceInstallRequest{GOOS: "darwin", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s2"), ConfigDir: "./relcfg", BinaryPath: absBin},
		},
		{
			name: "openbsd_relative_config_dir",
			req:  ServiceInstallRequest{GOOS: "openbsd", Scope: ServiceScopeSystem, ServiceDir: filepath.Join(root, "s3"), ConfigDir: "../relcfg", BinaryPath: absBin},
		},
		{
			name: "linux_relative_binary_path",
			req:  ServiceInstallRequest{GOOS: "linux", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s4"), ConfigDir: absCfg, BinaryPath: "./bin/alchat"},
		},
		{
			name: "darwin_relative_binary_path",
			req:  ServiceInstallRequest{GOOS: "darwin", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s5"), ConfigDir: absCfg, BinaryPath: "alchat"},
		},
		{
			name: "openbsd_relative_binary_path",
			req:  ServiceInstallRequest{GOOS: "openbsd", Scope: ServiceScopeSystem, ServiceDir: filepath.Join(root, "s6"), ConfigDir: absCfg, BinaryPath: "./alchat"},
		},
		{
			name: "linux_relative_socket_path",
			req:  ServiceInstallRequest{GOOS: "linux", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s7"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "./live.sock"},
		},
		{
			name: "darwin_relative_socket_path",
			req:  ServiceInstallRequest{GOOS: "darwin", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s8"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "run/live.sock"},
		},
		{
			name: "openbsd_relative_socket_path",
			req:  ServiceInstallRequest{GOOS: "openbsd", Scope: ServiceScopeSystem, ServiceDir: filepath.Join(root, "s9"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "live.sock"},
		},
		{
			name: "darwin_systemd_specifier_socket_rejected",
			req:  ServiceInstallRequest{GOOS: "darwin", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s10"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "%t/alchat/live.sock"},
		},
		{
			name: "openbsd_systemd_specifier_socket_rejected",
			req:  ServiceInstallRequest{GOOS: "openbsd", Scope: ServiceScopeSystem, ServiceDir: filepath.Join(root, "s11"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "%t/alchat/live.sock"},
		},
		{
			name: "linux_systemd_specifier_traversal_rejected",
			req:  ServiceInstallRequest{GOOS: "linux", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s12"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "%t/../escape.sock"},
		},
		{
			name: "linux_double_percent_socket_rejected",
			req:  ServiceInstallRequest{GOOS: "linux", Scope: ServiceScopeUser, ServiceDir: filepath.Join(root, "s13"), ConfigDir: absCfg, BinaryPath: absBin, SocketPath: "%%t/alchat/live.sock"},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := (DefaultServiceInstaller{}).Install(tc.req); !errors.Is(err, ErrInvalidOption) {
				t.Fatalf("%s: got err=%v, want ErrInvalidOption", tc.name, err)
			}
			if entries, err := os.ReadDir(tc.req.ServiceDir); err == nil && len(entries) > 0 {
				t.Fatalf("%s: rejected Install must not write service units, found %v", tc.name, entries)
			}
		})
	}

	// Explicit Linux systemd specifiers (%t/... and %h/...) are accepted and preserved unescaped.
	for _, spec := range []string{"%t/alchat/live.sock", "%h/.local/share/alchat/live.sock"} {
		svcDir := filepath.Join(root, "spec-"+strings.ReplaceAll(spec[:2], "%", ""))
		res, err := (DefaultServiceInstaller{}).Install(ServiceInstallRequest{
			GOOS:       "linux",
			Scope:      ServiceScopeUser,
			ServiceDir: svcDir,
			ConfigDir:  absCfg,
			BinaryPath: absBin,
			SocketPath: spec,
		})
		if err != nil {
			t.Fatalf("linux specifier %q unexpectedly failed: %v", spec, err)
		}
		raw, err := os.ReadFile(res.UnitPath)
		if err != nil {
			t.Fatalf("read unit: %v", err)
		}
		if !strings.Contains(string(raw), "--socket "+spec+" ") {
			t.Fatalf("linux unit did not preserve specifier %q:\n%s", spec, string(raw))
		}
	}
}

func TestInstallerAllDetectedZeroHarnessesFailClosed(t *testing.T) {
	root := t.TempDir()
	emptyHome := filepath.Join(root, "empty-home")
	if err := os.MkdirAll(emptyHome, 0o700); err != nil {
		t.Fatalf("mkdir emptyHome: %v", err)
	}
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_F02_PASS_1122", 0o600)
	lookupEnv := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// 1. --all-detected (WITHOUT --non-interactive) on a 0-harness host fails closed.
	cfgNoSvc := filepath.Join(root, "empty-cfg-nosvc")
	_, err := Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}},
		ConfigDir:      cfgNoSvc,
		AllDetected:    true,
		NonInteractive: false,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("--all-detected (interactive default) on 0-harness host: got err=%v, want ErrNoHarnessesSelected", err)
	}
	if _, statErr := os.Lstat(cfgNoSvc); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("0-harness --all-detected must not create configDir %s (err=%v)", cfgNoSvc, statErr)
	}

	// 2. --all-detected --install-service (WITHOUT --non-interactive) on a 0-harness host
	// fails closed BEFORE creating keystore or writing any service unit.
	cfgWithSvc := filepath.Join(root, "empty-cfg-svc")
	svcDir := filepath.Join(root, "empty-svc")
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		ConfigDir:      cfgWithSvc,
		AllDetected:    true,
		NonInteractive: false,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcDir,
		GOOS:           "linux",
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return emptyHome, nil },
	})
	if !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("--all-detected --install-service on 0-harness host: got err=%v, want ErrNoHarnessesSelected", err)
	}
	if _, statErr := os.Lstat(cfgWithSvc); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("0-harness --all-detected --install-service must not create %s (err=%v)", cfgWithSvc, statErr)
	}
	if entries, readErr := os.ReadDir(svcDir); readErr == nil && len(entries) > 0 {
		t.Fatalf("0-harness --all-detected --install-service must not write unit files, found %v", entries)
	}

	// 3. Explicit zero-harness --non-interactive --install-service against an
	// uninitialized configDir fails closed without reading stdin or writing units.
	cfgZeroMaint := filepath.Join(root, "zero-maint-cfg")
	svcZeroMaint := filepath.Join(root, "zero-maint-svc")
	_, err = Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		ConfigDir:      cfgZeroMaint,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcZeroMaint,
		GOOS:           "linux",
		Stdin:          errReader{t: t},
		PromptOut:      io.Discard,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("PromptTTY must not be called for zero-harness --install-service")
			return nil, nil
		},
	})
	if !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("zero-harness --install-service on uninitialized configDir: got err=%v, want ErrNoHarnessesSelected", err)
	}
	if entries, readErr := os.ReadDir(svcZeroMaint); readErr == nil && len(entries) > 0 {
		t.Fatalf("zero-harness --install-service on uninitialized configDir must not write unit files, found %v", entries)
	}

	// 4. Explicit zero-harness --non-interactive --install-service against an
	// ALREADY-initialized configDir succeeds without stdin reads or passphrases.
	cfgPreInit := filepath.Join(root, "preinit-cfg")
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		ConfigDir:      cfgPreInit,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return emptyHome, nil },
	}); err != nil {
		t.Fatalf("pre-init Run failed: %v", err)
	}
	svcPreInit := filepath.Join(root, "preinit-svc")
	preRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		ConfigDir:      cfgPreInit,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcPreInit,
		GOOS:           "linux",
		Stdin:          errReader{t: t},
		PromptOut:      io.Discard,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return emptyHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("PromptTTY must not be called for zero-harness --install-service")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("zero-harness --install-service on pre-initialized configDir failed: %v", err)
	}
	if preRes.Service == nil || !preRes.Service.Written {
		t.Fatalf("expected service unit written for pre-initialized configDir, got %+v", preRes.Service)
	}

	// 5. Interactive mock-TTY "none" with no explicit flags succeeds cleanly as a 0-key run.
	cfgInteractiveNone := filepath.Join(root, "interactive-none-cfg")
	noneRes, err := Run(Options{
		Scanner:     Scanner{HomeDir: emptyHome, HomeDirExplicit: true, PathDirs: []string{}, GOOS: "linux"},
		ConfigDir:   cfgInteractiveNone,
		Stdin:       strings.NewReader("1\nnone\n1\n3\ny\n"),
		PromptOut:   io.Discard,
		LookupEnv:   func(string) (string, bool) { return "", false },
		HomeDir:     func() (string, error) { return emptyHome, nil },
		IsStdinTTY:  func() bool { return true },
		IsStdoutTTY: func() bool { return true },
	})
	if err != nil {
		t.Fatalf("interactive mock-TTY none failed: %v", err)
	}
	if len(noneRes.Provisioned) != 0 {
		t.Fatalf("expected 0 provisioned keys on interactive none, got %d", len(noneRes.Provisioned))
	}
}
