package installer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

// errReader fails the test immediately if Read() is ever invoked (Control 6e).
type errReader struct {
	t *testing.T
}

func (r errReader) Read([]byte) (int, error) {
	r.t.Helper()
	r.t.Fatalf("Control 6e violation: Stdin.Read() was invoked when interactive prompting is disallowed")
	return 0, errors.New("unexpected stdin read")
}

func hashTree(t *testing.T, root string) map[string]string {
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
		t.Fatalf("hashTree(%s): %v", root, err)
	}
	return out
}

func TestInspectHostClassifiesAllSixIdentityStatesReadOnly(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatalf("mkdir fakeHome: %v", err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	// 1. Absent configDir -> read-only discovery creates zero directories/files.
	absentCfg := filepath.Join(root, "absent-cfg")
	absentInv, err := InspectHost(Options{
		Scanner:   Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
		ConfigDir: absentCfg,
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		GOOS:      "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost(absent): %v", err)
	}
	if absentInv.ConfigDirStatus != ConfigDirAbsent || absentInv.RegistryExists || absentInv.KeysDirExists {
		t.Fatalf("unexpected absent inventory: %+v", absentInv)
	}
	if len(absentInv.DetectedHarnesses) != 3 {
		t.Fatalf("expected 3 detected harnesses, got %d", len(absentInv.DetectedHarnesses))
	}
	if rec := absentInv.Classify("claude-code"); rec.Status != IdentityStatusNew {
		t.Fatalf("Classify(claude-code) on absent dir = %q, want %q", rec.Status, IdentityStatusNew)
	}
	if _, statErr := os.Lstat(absentCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("InspectHost must never create absent configDir %s (err=%v)", absentCfg, statErr)
	}

	// 2. Seed all 6 identity classifications in one keystore.
	cfgDir := filepath.Join(root, "populated-cfg")
	pass := []byte("SYNTH_INSPECT_PASS_445566")
	passFile := writePassphraseFile(t, root, "pass.txt", string(pass), 0o600)
	lookupEnv := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// Seed claude-code (healthy, custom ACL), codex (will be revoked), ghost-bot
	// (will have keyfile removed), corrupt-bot (corrupted JSON), mismatch-bot
	// (envelope pubkey mismatch), perm-bot (0644 keyfile).
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"proj-*", "team-a"},
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed claude-code: %v", err)
	}
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex", "ghost-bot", "corrupt-bot", "mismatch-bot", "perm-bot"},
		NonInteractive: true,
		LookupEnv:      lookupEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed remaining keys: %v", err)
	}

	// Revoke codex in authorized_keys.json.
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if err := reg.Revoke("codex"); err != nil {
		t.Fatalf("Revoke(codex): %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	keysDir := filepath.Join(cfgDir, auth.KeysSubdir)
	// MissingKeyFile: delete ghost-bot.key.enc
	if err := os.Remove(filepath.Join(keysDir, "ghost-bot.key.enc")); err != nil {
		t.Fatalf("remove ghost-bot keyfile: %v", err)
	}
	// OrphanKeyFile: write orphan-bot.key.enc (0600, not in authorized_keys.json)
	orphanPath := filepath.Join(keysDir, "orphan-bot.key.enc")
	if err := os.WriteFile(orphanPath, []byte("{\"orphan\":true}\n"), 0o600); err != nil {
		t.Fatalf("write orphan keyfile: %v", err)
	}
	_ = os.Chmod(orphanPath, 0o600)
	// UnsafeTarget (symlink): sym-bot.key.enc -> orphan-bot.key.enc
	if err := os.Symlink(orphanPath, filepath.Join(keysDir, "sym-bot.key.enc")); err != nil {
		t.Fatalf("symlink sym-bot: %v", err)
	}
	// UnsafeTarget (0644): chmod perm-bot.key.enc 0644
	if err := os.Chmod(filepath.Join(keysDir, "perm-bot.key.enc"), 0o644); err != nil {
		t.Fatalf("chmod perm-bot 0644: %v", err)
	}
	// UnsafeTarget (corrupt JSON): overwrite corrupt-bot.key.enc
	if err := os.WriteFile(filepath.Join(keysDir, "corrupt-bot.key.enc"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("corrupt corrupt-bot: %v", err)
	}
	_ = os.Chmod(filepath.Join(keysDir, "corrupt-bot.key.enc"), 0o600)
	// UnsafeTarget (mismatched envelope public key): replace mismatch-bot.key.enc with fresh keypair for mismatch-bot
	otherKP, err := auth.GenerateKeyPair("mismatch-bot", time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if _, err := auth.SaveEncryptedKey(cfgDir, otherKP, pass); err != nil {
		t.Fatalf("SaveEncryptedKey mismatch: %v", err)
	}
	// Unmanaged files that MUST be ignored cleanly and never deleted.
	if err := os.WriteFile(filepath.Join(cfgDir, "notes.txt"), []byte("keep-me\n"), 0o600); err != nil {
		t.Fatalf("write unmanaged notes.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keysDir, "readme.txt"), []byte("keep-keys-readme\n"), 0o600); err != nil {
		t.Fatalf("write unmanaged keys/readme.txt: %v", err)
	}

	beforeHash := hashTree(t, cfgDir)

	// InspectHost MUST succeed with ZERO passphrase env / callback!
	inv, err := InspectHost(Options{
		Scanner:   Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
		ConfigDir: cfgDir,
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		Stdin:     errReader{t: t},
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("InspectHost must never invoke PromptTTY")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost(populated): %v", err)
	}

	wantStatuses := map[string]IdentityStatus{
		"pi":           IdentityStatusNew,
		"claude-code":  IdentityStatusHealthyExisting,
		"codex":        IdentityStatusRevoked,
		"orphan-bot":   IdentityStatusOrphanKeyFile,
		"ghost-bot":    IdentityStatusMissingKeyFile,
		"sym-bot":      IdentityStatusUnsafeTarget,
		"perm-bot":     IdentityStatusUnsafeTarget,
		"corrupt-bot":  IdentityStatusUnsafeTarget,
		"mismatch-bot": IdentityStatusUnsafeTarget,
	}
	for id, want := range wantStatuses {
		got := inv.Classify(id)
		if got.Status != want {
			t.Fatalf("Classify(%q) = %q (diag=%q), want %q", id, got.Status, got.Diagnostic, want)
		}
	}
	claudeRec := inv.Classify("claude-code")
	if !reflect.DeepEqual(claudeRec.AllowedRooms, []string{"proj-*", "team-a"}) {
		t.Fatalf("claude-code AllowedRooms = %v, want [proj-* team-a]", claudeRec.AllowedRooms)
	}
	if !inv.Classify("codex").Revoked {
		t.Fatalf("expected codex Revoked=true")
	}
	if inv.ActiveKeyCount != 5 || inv.RevokedKeyCount != 1 {
		t.Fatalf("counts: active=%d revoked=%d, want active=5 revoked=1", inv.ActiveKeyCount, inv.RevokedKeyCount)
	}

	// Verify read-only discovery caused ZERO mutations.
	afterHash := hashTree(t, cfgDir)
	if !reflect.DeepEqual(beforeHash, afterHash) {
		t.Fatalf("InspectHost mutated filesystem:\nbefore=%v\nafter=%v", beforeHash, afterHash)
	}
}

type recordingExtension struct {
	planCalls  int
	applyCalls int
}

func (e *recordingExtension) Name() string { return "test_ext" }

func (e *recordingExtension) Plan(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) error {
	e.planCalls++
	if plan.Extensions == nil {
		plan.Extensions = map[string]any{}
	}
	plan.Extensions[e.Name()] = map[string]any{"planned": true, "keys": len(plan.Keys)}
	return nil
}

func (e *recordingExtension) Apply(plan *InstallPlan, res *InstallResult, opts Options) error {
	e.applyCalls++
	if res.Extensions == nil {
		res.Extensions = map[string]any{}
	}
	res.Extensions[e.Name()] = map[string]any{"applied": true}
	return nil
}

func TestSharedPlannerEquivalenceAndExtensionHooks(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	inv, err := InspectHost(Options{
		Scanner:   scanner,
		ConfigDir: cfgDir,
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		GOOS:      "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost: %v", err)
	}

	// Normalized InstallPlan equality across --all-detected, explicit --harnesses,
	// and an injected IntentCollector (wizard extension hook for P09-S05).
	intentAll, err := ResolveIntent(inv, Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AllDetected:    true,
		NonInteractive: true,
		DryRun:         true,
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("ResolveIntent(--all-detected): %v", err)
	}
	intentExplicit, err := ResolveIntent(inv, Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code", "codex"},
		NonInteractive: true,
		DryRun:         true,
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("ResolveIntent(--harnesses): %v", err)
	}
	intentWizard, err := ResolveIntent(inv, Options{
		Scanner:     scanner,
		ConfigDir:   cfgDir,
		IsStdinTTY:  func() bool { return true },
		IsStdoutTTY: func() bool { return true },
		GOOS:        "linux",
		IntentCollector: IntentCollectorFunc(func(i *HostInventory, o Options) (*InstallIntent, error) {
			return &InstallIntent{
				ConfigDir:      i.ConfigDir,
				Topology:       TopologyLocalOnly,
				Targets:        []SelectionTarget{{KeyID: "claude-code", Harness: "claude-code"}, {KeyID: "codex", Harness: "codex"}},
				AllowedRooms:   []string{"*"},
				ConflictPolicy: ConflictFailClosed,
				DryRun:         true,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("ResolveIntent(IntentCollector): %v", err)
	}

	planAll, err := BuildPlan(inv, intentAll)
	if err != nil {
		t.Fatalf("BuildPlan(all): %v", err)
	}
	planExplicit, err := BuildPlan(inv, intentExplicit)
	if err != nil {
		t.Fatalf("BuildPlan(explicit): %v", err)
	}
	planWizard, err := BuildPlan(inv, intentWizard)
	if err != nil {
		t.Fatalf("BuildPlan(wizard): %v", err)
	}

	jsonAll, _ := json.Marshal(planAll)
	jsonExplicit, _ := json.Marshal(planExplicit)
	jsonWizard, _ := json.Marshal(planWizard)
	if !bytes.Equal(jsonAll, jsonExplicit) || !bytes.Equal(jsonAll, jsonWizard) {
		t.Fatalf("normalized plans diverged:\nall=%s\nexplicit=%s\nwizard=%s", jsonAll, jsonExplicit, jsonWizard)
	}

	// Extension hook: Plan runs on --dry-run, Apply does NOT; both run on apply.
	ext := &recordingExtension{}
	dryRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		DryRun:         true,
		Extensions:     []PlanExtension{ext},
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("Run(--dry-run with extension): %v", err)
	}
	if ext.planCalls != 1 || ext.applyCalls != 0 {
		t.Fatalf("dry-run extension counts: plan=%d apply=%d, want plan=1 apply=0", ext.planCalls, ext.applyCalls)
	}
	if dryRes.Status != "planned" || dryRes.Plan == nil || dryRes.Plan.Extensions["test_ext"] == nil {
		t.Fatalf("expected extension data in dry-run plan, got %+v", dryRes)
	}

	passFile := writePassphraseFile(t, root, "ext.pass", "SYNTH_EXT_PASS_1122", 0o600)
	applyRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		Extensions:     []PlanExtension{ext},
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return passFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
		GOOS:    "linux",
	})
	if err != nil {
		t.Fatalf("Run(apply with extension): %v", err)
	}
	if ext.planCalls != 2 || ext.applyCalls != 1 {
		t.Fatalf("apply extension counts: plan=%d apply=%d, want plan=2 apply=1", ext.planCalls, ext.applyCalls)
	}
	if applyRes.Extensions["test_ext"] == nil {
		t.Fatalf("expected extension apply result, got %+v", applyRes)
	}
}

func TestDryRunValidatedZeroMutationsAndZeroPassphrasePrompts(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")

	// 1. Fresh absent configDir + --install-service + NO passphrase env -> zero files created.
	freshCfg := filepath.Join(root, "dry-fresh-cfg")
	freshSvc := filepath.Join(root, "dry-fresh-svc")
	svcCalled := false
	res, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
		ConfigDir:      freshCfg,
		Harnesses:      []string{"claude-code", "custom-bot"},
		AllowedRooms:   []string{"proj-*"},
		DryRun:         true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     freshSvc,
		GOOS:           "linux",
		Stdin:          errReader{t: t},
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
		IsStdinTTY:     func() bool { return true },
		IsStdoutTTY:    func() bool { return true },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("--dry-run must NEVER call PromptTTY")
			return nil, nil
		},
		ServiceInstaller: ServiceInstallerFunc(func(ServiceInstallRequest) (*ServiceInstallResult, error) {
			svcCalled = true
			return nil, errors.New("must not run during --dry-run")
		}),
	})
	if err != nil {
		t.Fatalf("fresh --dry-run failed: %v", err)
	}
	if svcCalled {
		t.Fatalf("--dry-run must NEVER invoke ServiceInstaller.Install")
	}
	if res.Status != "planned" || !res.DryRun || res.Plan == nil {
		t.Fatalf("expected planned dry-run result, got %+v", res)
	}
	if !res.Plan.NeedsPassphrase || !res.Plan.WillMutate || len(res.Plan.Keys) != 2 {
		t.Fatalf("unexpected dry-run plan: %+v", res.Plan)
	}
	if res.Plan.Service == nil || res.Plan.Service.Action != ServiceActionWrite || res.Plan.Service.Manager != "systemd" {
		t.Fatalf("unexpected dry-run service plan: %+v", res.Plan.Service)
	}
	if _, statErr := os.Lstat(freshCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run must not create configDir %s (err=%v)", freshCfg, statErr)
	}
	if _, statErr := os.Lstat(freshSvc); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run must not create serviceDir %s (err=%v)", freshSvc, statErr)
	}

	var humanBuf, jsonBuf bytes.Buffer
	if err := FormatHuman(&humanBuf, res); err != nil {
		t.Fatalf("FormatHuman(dry-run): %v", err)
	}
	if !strings.Contains(humanBuf.String(), "Dry-run plan") || !strings.Contains(humanBuf.String(), "claude-code: create") {
		t.Fatalf("unexpected dry-run human output:\n%s", humanBuf.String())
	}
	if err := FormatJSON(&jsonBuf, res); err != nil {
		t.Fatalf("FormatJSON(dry-run): %v", err)
	}
	var decoded InstallResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, jsonBuf.String())
	}
	if decoded.Status != "planned" || !decoded.DryRun || decoded.Plan == nil {
		t.Fatalf("decoded dry-run JSON mismatch: %+v", decoded)
	}

	// 2. --dry-run still validates errors fail-closed (conflicts, unsupported OS,
	// symlink service dest, --install-service on 0-key dir).
	if _, err := Run(Options{
		Scanner:      Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
		ConfigDir:    freshCfg,
		Harnesses:    []string{"claude-code"},
		KeepExisting: true,
		Force:        true,
		DryRun:       true,
		HomeDir:      func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("--dry-run --keep-existing --force: got %v, want ErrInvalidOption", err)
	}
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
		ConfigDir:      freshCfg,
		DryRun:         true,
		InstallService: true,
		ServiceDir:     freshSvc,
		GOOS:           "linux",
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("--dry-run --install-service on absent keystore: got %v, want ErrNoHarnessesSelected", err)
	}
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "windows"},
		ConfigDir:      freshCfg,
		Harnesses:      []string{"claude-code"},
		DryRun:         true,
		InstallService: true,
		ServiceDir:     freshSvc,
		GOOS:           "windows",
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("--dry-run on windows with --install-service: got %v, want ErrUnsupportedPlatform", err)
	}
}

func TestKeepExistingReconciliationRevocationOrphanAndMissingKeyFileControls(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	pass := "SYNTH_KEEP_EXISTING_PASS_7788"
	passFile := writePassphraseFile(t, root, "pass.txt", pass, 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}
	emptyEnv := func(string) (string, bool) { return "", false }

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}

	// Seed claude-code (custom ACL) and codex (will be revoked) and ghost-bot (keyfile deleted).
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"proj-*", "alpha"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed claude-code: %v", err)
	}
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex", "ghost-bot"},
		AllowedRooms:   []string{"sec-*"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed codex & ghost-bot: %v", err)
	}

	// Revoke codex.
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if err := reg.Revoke("codex"); err != nil {
		t.Fatalf("Revoke(codex): %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	// Delete ghost-bot keyfile -> MissingKeyFile.
	keysDir := filepath.Join(cfgDir, auth.KeysSubdir)
	if err := os.Remove(filepath.Join(keysDir, "ghost-bot.key.enc")); err != nil {
		t.Fatalf("remove ghost-bot.key.enc: %v", err)
	}
	// Create orphan-bot.key.enc -> OrphanKeyFile.
	orphanPath := filepath.Join(keysDir, "orphan-bot.key.enc")
	orphanOrig := []byte("{\"orphan\":\"preserve-me\"}\n")
	if err := os.WriteFile(orphanPath, orphanOrig, 0o600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}
	_ = os.Chmod(orphanPath, 0o600)
	// Create sym-bot.key.enc symlink -> UnsafeTarget.
	if err := os.Symlink(orphanPath, filepath.Join(keysDir, "sym-bot.key.enc")); err != nil {
		t.Fatalf("symlink sym-bot: %v", err)
	}
	// Create unmanaged file in configDir.
	unmanagedPath := filepath.Join(cfgDir, "unmanaged.txt")
	unmanagedOrig := []byte("operator-note\n")
	if err := os.WriteFile(unmanagedPath, unmanagedOrig, 0o600); err != nil {
		t.Fatalf("write unmanaged: %v", err)
	}

	origClaudeKey, err := os.ReadFile(filepath.Join(keysDir, "claude-code.key.enc"))
	if err != nil {
		t.Fatalf("read orig claude key: %v", err)
	}
	origCodexKey, err := os.ReadFile(filepath.Join(keysDir, "codex.key.enc"))
	if err != nil {
		t.Fatalf("read orig codex key: %v", err)
	}
	origReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("load orig reg: %v", err)
	}
	origClaudeEntry, _ := origReg.Get("claude-code")
	origCodexEntry, _ := origReg.Get("codex")

	// 1. Conflicting --keep-existing + --force fails closed.
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		KeepExisting:   true,
		Force:          true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("--keep-existing --force: got %v, want ErrInvalidOption", err)
	}

	// 2. All-healthy no-op under --keep-existing succeeds with ZERO passphrase
	// prompts and ZERO filesystem mutations!
	beforeNoop := hashTree(t, cfgDir)
	noopRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"should-not-overwrite-acl"},
		NonInteractive: true,
		KeepExisting:   true,
		Stdin:          errReader{t: t},
		LookupEnv:      emptyEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("all-healthy --keep-existing no-op must NEVER prompt for passphrase")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("all-healthy --keep-existing no-op failed: %v", err)
	}
	if len(noopRes.Provisioned) != 0 || len(noopRes.Preserved) != 1 || noopRes.Preserved[0].KeyID != "claude-code" {
		t.Fatalf("unexpected no-op result: %+v", noopRes)
	}
	if !reflect.DeepEqual(beforeNoop, hashTree(t, cfgDir)) {
		t.Fatalf("all-healthy --keep-existing no-op mutated keystore")
	}

	// 3. Dry-run --keep-existing --all-detected leaves keystore hash untouched.
	dryRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AllDetected:    true,
		AllowedRooms:   []string{"new-only-*"},
		NonInteractive: true,
		KeepExisting:   true,
		DryRun:         true,
		Stdin:          errReader{t: t},
		LookupEnv:      emptyEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("dry-run --keep-existing --all-detected failed: %v", err)
	}
	if dryRes.Status != "planned" || len(dryRes.Plan.Keys) != 3 {
		t.Fatalf("unexpected dry-run plan: %+v", dryRes)
	}
	if dryRes.Plan.Keys[0].Action != KeyActionPreserve ||
		dryRes.Plan.Keys[1].Action != KeyActionPreserveRevoked ||
		dryRes.Plan.Keys[2].Action != KeyActionCreate {
		t.Fatalf("unexpected planned key actions: %+v", dryRes.Plan.Keys)
	}
	if !reflect.DeepEqual(beforeNoop, hashTree(t, cfgDir)) {
		t.Fatalf("--dry-run --keep-existing mutated keystore")
	}

	// 4. Known-bad: --keep-existing MUST refuse OrphanKeyFile and MissingKeyFile
	// without overwriting either!
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"orphan-bot"},
		NonInteractive: true,
		KeepExisting:   true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("--keep-existing on OrphanKeyFile: got %v, want ErrKeyAlreadyExists", err)
	}
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"ghost-bot"},
		NonInteractive: true,
		KeepExisting:   true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("--keep-existing on MissingKeyFile: got %v, want ErrKeyAlreadyExists", err)
	}
	// Known-bad: UnsafeTarget (symlink) fails closed under default, --keep-existing, AND --force!
	for _, tc := range []struct {
		name string
		keep bool
		frc  bool
	}{
		{"default", false, false},
		{"keep_existing", true, false},
		{"force", false, true},
	} {
		if _, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			Harnesses:      []string{"sym-bot"},
			NonInteractive: true,
			KeepExisting:   tc.keep,
			Force:          tc.frc,
			LookupEnv:      lookupWithPass,
			HomeDir:        func() (string, error) { return fakeHome, nil },
		}); !errors.Is(err, auth.ErrSymlinkRejected) {
			t.Fatalf("UnsafeTarget symlink (%s): got %v, want ErrSymlinkRejected", tc.name, err)
		}
	}
	if !reflect.DeepEqual(beforeNoop, hashTree(t, cfgDir)) {
		t.Fatalf("failed orphan/missing/unsafe runs mutated keystore")
	}

	// 5. Real additive --keep-existing --all-detected (claude-code healthy, codex
	// revoked, pi new): creates ONLY pi, preserves claude-code & codex verbatim!
	addRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AllDetected:    true,
		AllowedRooms:   []string{"ops-*"},
		NonInteractive: true,
		KeepExisting:   true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("additive --keep-existing --all-detected failed: %v", err)
	}
	if len(addRes.Provisioned) != 1 || addRes.Provisioned[0].KeyID != "pi" {
		t.Fatalf("expected only pi provisioned, got %+v", addRes.Provisioned)
	}
	if !reflect.DeepEqual(addRes.Provisioned[0].AllowedRooms, []string{"ops-*"}) {
		t.Fatalf("pi AllowedRooms = %v, want [ops-*]", addRes.Provisioned[0].AllowedRooms)
	}
	if len(addRes.Preserved) != 2 || len(addRes.Warnings) == 0 {
		t.Fatalf("expected 2 preserved entries + revocation warning, got preserved=%+v warnings=%v", addRes.Preserved, addRes.Warnings)
	}

	// Verify byte-for-byte keyfile preservation, ACL preservation, revocation preservation,
	// and unmanaged/orphan preservation!
	afterClaudeKey, _ := os.ReadFile(filepath.Join(keysDir, "claude-code.key.enc"))
	afterCodexKey, _ := os.ReadFile(filepath.Join(keysDir, "codex.key.enc"))
	afterOrphan, _ := os.ReadFile(orphanPath)
	afterUnmanaged, _ := os.ReadFile(unmanagedPath)
	if !bytes.Equal(origClaudeKey, afterClaudeKey) {
		t.Fatalf("claude-code.key.enc was modified under --keep-existing")
	}
	if !bytes.Equal(origCodexKey, afterCodexKey) {
		t.Fatalf("codex.key.enc was modified under --keep-existing")
	}
	if !bytes.Equal(orphanOrig, afterOrphan) {
		t.Fatalf("orphan-bot.key.enc was modified under --keep-existing")
	}
	if !bytes.Equal(unmanagedOrig, afterUnmanaged) {
		t.Fatalf("unmanaged.txt was modified under --keep-existing")
	}

	afterReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry after additive run: %v", err)
	}
	afterClaude, ok := afterReg.Get("claude-code")
	if !ok || !reflect.DeepEqual(afterClaude, origClaudeEntry) {
		t.Fatalf("claude-code registry entry mutated:\nbefore=%+v\nafter=%+v", origClaudeEntry, afterClaude)
	}
	afterCodex, ok := afterReg.Get("codex")
	if !ok || !afterCodex.Revoked || !reflect.DeepEqual(afterCodex, origCodexEntry) {
		t.Fatalf("codex revoked entry mutated or un-revoked:\nbefore=%+v\nafter=%+v", origCodexEntry, afterCodex)
	}
	if _, ok := afterReg.Get("pi"); !ok {
		t.Fatalf("expected pi added to authorized_keys.json")
	}
	if _, ok := afterReg.Get("ghost-bot"); !ok {
		t.Fatalf("unselected ghost-bot entry unexpectedly removed from authorized_keys.json")
	}

	// Verify human formatter renders preserved + provisioned + warnings cleanly.
	var hbuf bytes.Buffer
	if err := FormatHuman(&hbuf, addRes); err != nil {
		t.Fatalf("FormatHuman(addRes): %v", err)
	}
	if !strings.Contains(hbuf.String(), "Preserved 2 existing harness") || !strings.Contains(hbuf.String(), "Warnings:") {
		t.Fatalf("unexpected FormatHuman output:\n%s", hbuf.String())
	}

	// 6. Revoked-only keystore MUST fail closed on zero-harness --install-service
	// (0 active keys), while active+revoked keystore succeeds with 0 passphrase prompts.
	revOnlyCfg := filepath.Join(root, "rev-only-cfg")
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      revOnlyCfg,
		Harnesses:      []string{"codex"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed rev-only-cfg: %v", err)
	}
	revReg, err := auth.LoadRegistry(revOnlyCfg)
	if err != nil {
		t.Fatalf("load rev-only reg: %v", err)
	}
	if err := revReg.Revoke("codex"); err != nil {
		t.Fatalf("revoke codex in rev-only: %v", err)
	}
	if _, err := auth.SaveRegistry(revOnlyCfg, revReg); err != nil {
		t.Fatalf("save rev-only reg: %v", err)
	}
	revSvcDir := filepath.Join(root, "rev-only-svc")
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      revOnlyCfg,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     revSvcDir,
		GOOS:           "linux",
		Stdin:          errReader{t: t},
		LookupEnv:      emptyEnv,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("revoked-only zero-harness --install-service: got %v, want ErrNoHarnessesSelected", err)
	}
}

func TestControl6eZeroStdinPromptAndFDZeroRejection(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	createFakeExecutable(t, fakeBin, "claude")
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_6E_PASS_9988", 0o600)

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	failPrompt := func(string) ([]byte, error) {
		t.Fatalf("Control 6e violation: PromptTTY was invoked when prompting is disallowed")
		return nil, nil
	}
	failOpenFD0 := func(fd int) (io.ReadCloser, error) {
		if fd == 0 {
			t.Fatalf("Control 6e violation: OpenFD(0) was called in unattended init/install")
		}
		return io.NopCloser(strings.NewReader("SYNTH_FD3_PASS_1122\n")), nil
	}

	// 1. Bare invocation (missing selection) MUST fail closed with ZERO stdin reads
	// under --non-interactive, --json, --dry-run, non-TTY stdin, and non-TTY stdout.
	missingSelectionCases := []struct {
		name           string
		nonInteractive bool
		jsonOut        bool
		dryRun         bool
		stdinTTY       bool
		stdoutTTY      bool
	}{
		{"non_interactive_even_on_tty", true, false, false, true, true},
		{"json_even_on_tty", false, true, false, true, true},
		{"dry_run_even_on_tty", false, false, true, true, true},
		{"redirected_stdin_tty_stdout", false, false, false, false, true},
		{"tty_stdin_redirected_stdout", false, false, false, true, false},
		{"both_non_tty", false, false, false, false, false},
	}
	for _, tc := range missingSelectionCases {
		t.Run("missing_selection/"+tc.name, func(t *testing.T) {
			_, err := Run(Options{
				Scanner:        scanner,
				ConfigDir:      filepath.Join(root, "6e-miss-"+tc.name),
				NonInteractive: tc.nonInteractive,
				JSONOutput:     tc.jsonOut,
				DryRun:         tc.dryRun,
				Stdin:          errReader{t: t},
				PromptOut:      io.Discard,
				LookupEnv:      func(string) (string, bool) { return "", false },
				HomeDir:        func() (string, error) { return fakeHome, nil },
				IsStdinTTY:     func() bool { return tc.stdinTTY },
				IsStdoutTTY:    func() bool { return tc.stdoutTTY },
				PromptTTY:      failPrompt,
			})
			if !errors.Is(err, ErrNoHarnessesSelected) {
				t.Fatalf("%s: got err=%v, want ErrNoHarnessesSelected", tc.name, err)
			}
		})
	}

	// 2. Explicit selection with missing passphrase MUST fail closed without calling
	// PromptTTY or Stdin.Read when prompting is disallowed.
	missingPassCases := []struct {
		name           string
		nonInteractive bool
		jsonOut        bool
		stdinTTY       bool
		stdoutTTY      bool
	}{
		{"non_interactive_tty", true, false, true, true},
		{"json_tty", false, true, true, true},
		{"redirected_stdin", false, false, false, true},
		{"redirected_stdout", false, false, true, false},
	}
	for _, tc := range missingPassCases {
		t.Run("missing_passphrase/"+tc.name, func(t *testing.T) {
			cfg := filepath.Join(root, "6e-nopass-"+tc.name)
			_, err := Run(Options{
				Scanner:        scanner,
				ConfigDir:      cfg,
				Harnesses:      []string{"claude-code"},
				NonInteractive: tc.nonInteractive,
				JSONOutput:     tc.jsonOut,
				Stdin:          errReader{t: t},
				PromptOut:      io.Discard,
				LookupEnv:      func(string) (string, bool) { return "", false },
				HomeDir:        func() (string, error) { return fakeHome, nil },
				IsStdinTTY:     func() bool { return tc.stdinTTY },
				IsStdoutTTY:    func() bool { return tc.stdoutTTY },
				PromptTTY:      failPrompt,
			})
			if !errors.Is(err, auth.ErrPassphraseRequired) {
				t.Fatalf("%s: got err=%v, want ErrPassphraseRequired", tc.name, err)
			}
			if _, statErr := os.Lstat(cfg); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s must not create configDir %s", tc.name, cfg)
			}
		})
	}

	// 3. ALCHAT_PASSPHRASE_FD=0 (including whitespace/zero variants) MUST fail
	// closed in unattended init/install without opening FD 0 and without falling
	// through to ALCHAT_PASSPHRASE_FILE; FD=3 continues to succeed cleanly.
	for _, fdVal := range []string{"0", " 0 ", "00"} {
		t.Run("reject_fd0/"+strings.TrimSpace(fdVal)+"_"+fdVal, func(t *testing.T) {
			cfg := filepath.Join(root, "6e-fd0-"+strings.ReplaceAll(fdVal, " ", "_"))
			_, err := Run(Options{
				Scanner:        scanner,
				ConfigDir:      cfg,
				Harnesses:      []string{"claude-code"},
				NonInteractive: true,
				Stdin:          errReader{t: t},
				PromptOut:      io.Discard,
				OpenFD:         failOpenFD0,
				LookupEnv: func(k string) (string, bool) {
					switch k {
					case auth.EnvPassphraseFD:
						return fdVal, true
					case auth.EnvPassphraseFile:
						// Higher-priority invalid FD=0 must NOT fall through!
						return passFile, true
					default:
						return "", false
					}
				},
				HomeDir:   func() (string, error) { return fakeHome, nil },
				PromptTTY: failPrompt,
			})
			if !errors.Is(err, auth.ErrInvalidArgument) {
				t.Fatalf("ALCHAT_PASSPHRASE_FD=%q: got err=%v, want ErrInvalidArgument", fdVal, err)
			}
			if _, statErr := os.Lstat(cfg); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("ALCHAT_PASSPHRASE_FD=%q must not create configDir %s", fdVal, cfg)
			}
		})
	}

	// FD=3 works cleanly in unattended mode while Stdin remains untouched.
	cfgFD3 := filepath.Join(root, "6e-fd3-ok")
	fd3Res, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgFD3,
		Harnesses:      []string{"claude-code"},
		NonInteractive: true,
		Stdin:          errReader{t: t},
		PromptOut:      io.Discard,
		OpenFD:         failOpenFD0,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFD {
				return "3", true
			}
			return "", false
		},
		HomeDir:   func() (string, error) { return fakeHome, nil },
		PromptTTY: failPrompt,
	})
	if err != nil {
		t.Fatalf("ALCHAT_PASSPHRASE_FD=3 unexpectedly failed: %v", err)
	}
	if len(fd3Res.Provisioned) != 1 || fd3Res.Provisioned[0].KeyID != "claude-code" {
		t.Fatalf("unexpected FD=3 result: %+v", fd3Res)
	}
}

func TestInvalidServiceTargetDryRunAndApplyRollback(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_SVC_ROLLBACK_PASS_1122", 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// 1. Service unit destination is an existing DIRECTORY -> --dry-run AND real
	// apply must BOTH fail closed with ZERO keys or registry written!
	dirAtUnitSvcDir := filepath.Join(root, "svc-dir-at-unit")
	if err := os.MkdirAll(filepath.Join(dirAtUnitSvcDir, "alchat.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dryRun := range []bool{true, false} {
		cfgDir := filepath.Join(root, "cfg-dir-at-unit")
		if dryRun {
			cfgDir += "-dry"
		}
		_, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			Harnesses:      []string{"claude-code"},
			NoSkills:       true,
			NonInteractive: true,
			DryRun:         dryRun,
			InstallService: true,
			ServiceScope:   ServiceScopeUser,
			ServiceDir:     dirAtUnitSvcDir,
			LookupEnv:      lookupWithPass,
			HomeDir:        func() (string, error) { return fakeHome, nil },
			GOOS:           "linux",
		})
		if !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("dir at unit target (dryRun=%v): got err=%v, want ErrInvalidOption", dryRun, err)
		}
		if _, statErr := os.Lstat(cfgDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("dir at unit target (dryRun=%v) left behind %s", dryRun, cfgDir)
		}
	}

	// 2. Service directory parent is an existing REGULAR FILE -> --dry-run AND
	// real apply must BOTH fail closed with ZERO keys or registry written!
	blockingFile := filepath.Join(root, "not-a-dir-file")
	if err := os.WriteFile(blockingFile, []byte("regular file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockedSvcDir := filepath.Join(blockingFile, "nested", "systemd")
	for _, dryRun := range []bool{true, false} {
		cfgDir := filepath.Join(root, "cfg-file-parent")
		if dryRun {
			cfgDir += "-dry"
		}
		_, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			Harnesses:      []string{"claude-code"},
			NoSkills:       true,
			NonInteractive: true,
			DryRun:         dryRun,
			InstallService: true,
			ServiceScope:   ServiceScopeUser,
			ServiceDir:     blockedSvcDir,
			LookupEnv:      lookupWithPass,
			HomeDir:        func() (string, error) { return fakeHome, nil },
			GOOS:           "linux",
		})
		if !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("regular file parent (dryRun=%v): got err=%v, want ErrInvalidOption", dryRun, err)
		}
		if _, statErr := os.Lstat(cfgDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("regular file parent (dryRun=%v) left behind %s", dryRun, cfgDir)
		}
	}

	// 3. ApplyPlan rolls back newly written keys, authorized_keys.json, client.json,
	// and generated workstation credential file if InstallService fails mid-apply!
	t.Run("fresh_apply_rollback_on_service_install_failure", func(t *testing.T) {
		rbCfg := filepath.Join(root, "cfg-rollback-fresh")
		rbCred := filepath.Join(rbCfg, "workstation.pass")
		_, err := Run(Options{
			Scanner:               scanner,
			ConfigDir:             rbCfg,
			Harnesses:             []string{"claude-code"},
			NoSkills:              true,
			NonInteractive:        true,
			WorkstationUnlockFile: rbCred,
			InstallService:        true,
			ServiceScope:          ServiceScopeUser,
			ServiceInstaller: ServiceInstallerFunc(func(ServiceInstallRequest) (*ServiceInstallResult, error) {
				return nil, errors.New("injected disk-full service write failure")
			}),
			LookupEnv: func(string) (string, bool) { return "", false },
			HomeDir:   func() (string, error) { return fakeHome, nil },
			GOOS:      "linux",
		})
		if err == nil || !strings.Contains(err.Error(), "injected disk-full") {
			t.Fatalf("expected injected service failure, got %v", err)
		}
		for _, path := range []string{
			rbCred,
			auth.ClientConfigPath(rbCfg),
			auth.RegistryPath(rbCfg),
			filepath.Join(rbCfg, auth.KeysSubdir, "claude-code.key.enc"),
			rbCfg,
		} {
			if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("rollback failed to remove %s (err=%v)", path, statErr)
			}
		}
	})

	// 4. Additive apply on an existing keystore rolls back ONLY the newly added
	// key and restores prior authorized_keys.json if InstallService fails!
	t.Run("additive_apply_rollback_restores_prior_registry", func(t *testing.T) {
		existCfg := filepath.Join(root, "cfg-rollback-existing")
		if _, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      existCfg,
			Harnesses:      []string{"claude-code"},
			NoSkills:       true,
			NonInteractive: true,
			LookupEnv:      lookupWithPass,
			HomeDir:        func() (string, error) { return fakeHome, nil },
			GOOS:           "linux",
		}); err != nil {
			t.Fatalf("seed existCfg: %v", err)
		}
		beforeHash := hashTree(t, existCfg)

		_, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      existCfg,
			Harnesses:      []string{"claude-code", "codex"},
			KeepExisting:   true,
			NoSkills:       true,
			NonInteractive: true,
			InstallService: true,
			ServiceScope:   ServiceScopeUser,
			ServiceInstaller: ServiceInstallerFunc(func(ServiceInstallRequest) (*ServiceInstallResult, error) {
				return nil, errors.New("injected additive service failure")
			}),
			LookupEnv: lookupWithPass,
			HomeDir:   func() (string, error) { return fakeHome, nil },
			GOOS:      "linux",
		})
		if err == nil || !strings.Contains(err.Error(), "injected additive service failure") {
			t.Fatalf("expected injected service failure, got %v", err)
		}
		afterHash := hashTree(t, existCfg)
		if !reflect.DeepEqual(beforeHash, afterHash) {
			t.Fatalf("additive rollback did not restore exact prior keystore:\nbefore=%v\nafter=%v", beforeHash, afterHash)
		}
	})
}

func TestKeepExistingPreservesCustomServiceUnit(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	svcDir := filepath.Join(root, "svc")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_KEEP_SVC_PASS_3344", 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// Seed keystore with claude-code.
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		NoSkills:       true,
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	}); err != nil {
		t.Fatalf("seed keystore: %v", err)
	}

	// Write a custom operator-edited systemd unit file.
	customUnitPath := filepath.Join(svcDir, "alchat.service")
	customUnitBytes := []byte("[Unit]\nDescription=custom operator alchat unit\n[Service]\nExecStart=/opt/custom/alchat serve --max-rooms 99\n")
	if err := os.WriteFile(customUnitPath, customUnitBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. --dry-run --keep-existing --install-service plans ServiceActionPreserve.
	dryRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		KeepExisting:   true,
		NoSkills:       true,
		DryRun:         true,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcDir,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("dry-run --keep-existing --install-service failed: %v", err)
	}
	if dryRes.Plan == nil || dryRes.Plan.Service == nil ||
		dryRes.Plan.Service.Action != ServiceActionPreserve || !dryRes.Plan.Service.Preserved {
		t.Fatalf("expected ServiceActionPreserve in dry-run plan, got %+v", dryRes.Plan)
	}
	if dryRes.Plan.WillMutate {
		t.Fatalf("expected WillMutate=false when both key and service unit are preserved")
	}

	// 2. Real apply with --keep-existing --install-service MUST preserve the
	// custom unit file byte-for-byte!
	keepRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		KeepExisting:   true,
		NoSkills:       true,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcDir,
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("apply --keep-existing --install-service failed: %v", err)
	}
	if keepRes.Service == nil || keepRes.Service.Written || !keepRes.Service.Preserved {
		t.Fatalf("expected preserved service result (Written=false, Preserved=true), got %+v", keepRes.Service)
	}
	afterKeepBytes, err := os.ReadFile(customUnitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterKeepBytes, customUnitBytes) {
		t.Fatalf("--keep-existing overwrote custom service unit!\ngot:\n%s", string(afterKeepBytes))
	}
	var humanBuf bytes.Buffer
	if err := FormatHuman(&humanBuf, keepRes); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(humanBuf.String(), "Preserved existing systemd service unit") {
		t.Fatalf("human output missing preserved service unit notice:\n%s", humanBuf.String())
	}

	// 3. Explicit --force --install-service overwrites the unit file cleanly.
	forceRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		Force:          true,
		NoSkills:       true,
		NonInteractive: true,
		InstallService: true,
		ServiceScope:   ServiceScopeUser,
		ServiceDir:     svcDir,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("apply --force --install-service failed: %v", err)
	}
	if forceRes.Service == nil || !forceRes.Service.Written || forceRes.Service.Preserved {
		t.Fatalf("expected Written=true Preserved=false under --force, got %+v", forceRes.Service)
	}
	afterForceBytes, err := os.ReadFile(customUnitPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(afterForceBytes, customUnitBytes) {
		t.Fatalf("expected --force to overwrite custom unit file")
	}
}

func TestExplicitHarnessesFlagNeverRePromptsOnInteractiveTTY(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_EXPLICIT_TTY_PASS_5566", 0o600)

	// 1. Interactive TTY + explicit --harnesses pi + ALCHAT_PASSPHRASE_FILE:
	// MUST NOT launch wizard, MUST NOT read Stdin, MUST NOT call PromptTTY, and
	// MUST provision ONLY pi.
	cfg1 := filepath.Join(root, "cfg-tty-passfile")
	res1, err := Run(Options{
		Scanner:     scanner,
		ConfigDir:   cfg1,
		Harnesses:   []string{"pi"},
		NoSkills:    true,
		Stdin:       errReader{t: t},
		PromptOut:   io.Discard,
		IsStdinTTY:  func() bool { return true },
		IsStdoutTTY: func() bool { return true },
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return passFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("PromptTTY must not be called when ALCHAT_PASSPHRASE_FILE is supplied")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("explicit --harnesses pi on TTY (with passfile) failed: %v", err)
	}
	if len(res1.Provisioned) != 1 || res1.Provisioned[0].KeyID != "pi" {
		t.Fatalf("expected only pi provisioned, got %+v", res1.Provisioned)
	}

	// 2. Interactive TTY + explicit --harnesses pi + NO passphrase env:
	// MUST NOT read Stdin for harness selection or launch wizard; ONLY prompts
	// for the passphrase via PromptTTY (enter + confirm) and provisions ONLY pi.
	cfg2 := filepath.Join(root, "cfg-tty-promptpass")
	ttyCalls := 0
	res2, err := Run(Options{
		Scanner:     scanner,
		ConfigDir:   cfg2,
		Harnesses:   []string{"pi"},
		NoSkills:    true,
		Stdin:       errReader{t: t},
		PromptOut:   io.Discard,
		IsStdinTTY:  func() bool { return true },
		IsStdoutTTY: func() bool { return true },
		LookupEnv:   func(string) (string, bool) { return "", false },
		HomeDir:     func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			ttyCalls++
			return []byte("SYNTH_TTY_ONLY_PASS_9988"), nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("explicit --harnesses pi on TTY (passphrase prompt only) failed: %v", err)
	}
	if ttyCalls != 2 {
		t.Fatalf("expected exactly 2 passphrase PromptTTY calls (enter+confirm), got %d", ttyCalls)
	}
	if len(res2.Provisioned) != 1 || res2.Provisioned[0].KeyID != "pi" {
		t.Fatalf("expected only pi provisioned, got %+v", res2.Provisioned)
	}
}
