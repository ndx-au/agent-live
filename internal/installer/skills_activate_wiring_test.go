package installer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/skills"
)

func TestInstallerEmbeddedSkillsDefaultNoSkillsAndSkillsOnly(t *testing.T) {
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
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_SKILLS_WIRE_PASS_1122", 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// 1. Default run installs all 5 embedded skills for selected harnesses,
	// deduplicating shared ~/.agents/skills (codex + pi) and reporting custom
	// harnesses in Unsupported without failing healthy targets.
	cfgDefault := filepath.Join(root, "cfg-default")
	res, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDefault,
		Harnesses:      []string{"codex", "pi", "custom-worker"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("default Run with embedded skills failed: %v", err)
	}
	if res.Skills == nil || !res.Skills.Changed || len(res.Skills.Destinations) != 1 || len(res.Skills.Unsupported) != 1 {
		t.Fatalf("unexpected res.Skills: %+v", res.Skills)
	}
	if !reflect.DeepEqual(res.Skills.Destinations[0].Harnesses, []string{"codex", "pi"}) {
		t.Fatalf("expected shared codex+pi destination, got %+v", res.Skills.Destinations[0].Harnesses)
	}
	if res.Skills.Unsupported[0].Harness != "custom-worker" {
		t.Fatalf("expected custom-worker unsupported, got %+v", res.Skills.Unsupported)
	}
	sharedSkillsDir := filepath.Join(fakeHome, ".agents", "skills")
	manifestPath := filepath.Join(sharedSkillsDir, skills.ManifestFilename)
	if fi, err := os.Stat(manifestPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("skills manifest mode = %v (err=%v), want 0600", fi, err)
	}
	for _, skillName := range skills.CanonicalNames() {
		if _, err := os.Stat(filepath.Join(sharedSkillsDir, skillName, "SKILL.md")); err != nil {
			t.Fatalf("missing installed skill %s: %v", skillName, err)
		}
	}
	// Unselected claude-code skills MUST NOT be installed.
	if _, statErr := os.Lstat(filepath.Join(fakeHome, ".claude", "skills")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unselected claude-code must not receive skills: %v", statErr)
	}

	// 2. --no-skills skips skill installation cleanly.
	cfgNoSkills := filepath.Join(root, "cfg-noskills")
	noRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgNoSkills,
		Harnesses:      []string{"claude-code"},
		NoSkills:       true,
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	})
	if err != nil {
		t.Fatalf("--no-skills Run failed: %v", err)
	}
	if noRes.Skills == nil || !noRes.Skills.Skipped {
		t.Fatalf("expected Skills.Skipped=true, got %+v", noRes.Skills)
	}
	if _, statErr := os.Lstat(filepath.Join(fakeHome, ".claude", "skills")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--no-skills must not create ~/.claude/skills: %v", statErr)
	}

	// 3. --skills-only --dry-run creates ZERO files and needs ZERO passphrase.
	skillsOnlyCfg := filepath.Join(root, "cfg-skillsonly-absent")
	drySkillsRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      skillsOnlyCfg,
		Harnesses:      []string{"claude-code"},
		SkillsOnly:     true,
		DryRun:         true,
		NonInteractive: true,
		Stdin:          errReader{t: t},
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("--skills-only --dry-run must never prompt for passphrase")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("--skills-only --dry-run failed: %v", err)
	}
	if drySkillsRes.Status != "planned" || drySkillsRes.Plan == nil || drySkillsRes.Plan.Skills == nil || !drySkillsRes.Plan.Skills.SkillsOnly || !drySkillsRes.Plan.Skills.Changed {
		t.Fatalf("unexpected --skills-only --dry-run result: %+v", drySkillsRes)
	}
	if drySkillsRes.Plan.NeedsPassphrase || len(drySkillsRes.Plan.Keys) != 0 {
		t.Fatalf("--skills-only plan must not touch keys or passphrase: %+v", drySkillsRes.Plan)
	}
	if _, statErr := os.Lstat(filepath.Join(fakeHome, ".claude", "skills")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--skills-only --dry-run mutated ~/.claude/skills")
	}

	// 4. --skills-only apply reconciles skills with ZERO passphrase/keys/registry/service mutations.
	soRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      skillsOnlyCfg,
		Harnesses:      []string{"claude-code"},
		SkillsOnly:     true,
		NonInteractive: true,
		Stdin:          errReader{t: t},
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatalf("--skills-only must never prompt for passphrase")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("--skills-only apply failed: %v", err)
	}
	if soRes.Skills == nil || !soRes.Skills.SkillsOnly || !soRes.Skills.Changed || len(soRes.Provisioned) != 0 {
		t.Fatalf("unexpected --skills-only result: %+v", soRes)
	}
	if _, statErr := os.Lstat(skillsOnlyCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--skills-only must not create configDir %s", skillsOnlyCfg)
	}
	if _, err := os.Stat(filepath.Join(fakeHome, ".claude", "skills", "al-chat-orchestrator", "SKILL.md")); err != nil {
		t.Fatalf("--skills-only failed to install claude-code skills: %v", err)
	}

	// 5. Conflicting flag combinations with --skills-only fail closed.
	conflicts := []struct {
		name string
		opts Options
	}{
		{"skills_only_and_no_skills", Options{SkillsOnly: true, NoSkills: true}},
		{"skills_only_and_install_service", Options{SkillsOnly: true, InstallService: true}},
		{"skills_only_and_activate_service", Options{SkillsOnly: true, InstallService: true, ActivateService: true}},
		{"skills_only_and_workstation_unlock", Options{SkillsOnly: true, WorkstationUnlockFile: filepath.Join(root, "w.pass")}},
		{"skills_only_and_disable_unlock", Options{SkillsOnly: true, DisableWorkstationUnlock: true}},
		{"skills_only_and_force", Options{SkillsOnly: true, Force: true, Harnesses: []string{"codex"}}},
	}
	for _, tc := range conflicts {
		t.Run("conflict/"+tc.name, func(t *testing.T) {
			o := tc.opts
			o.Scanner = scanner
			o.ConfigDir = filepath.Join(root, "conflict-"+tc.name)
			o.NonInteractive = true
			o.HomeDir = func() (string, error) { return fakeHome, nil }
			o.GOOS = "linux"
			if _, err := Run(o); !errors.Is(err, ErrInvalidOption) {
				t.Fatalf("%s: got err=%v, want ErrInvalidOption", tc.name, err)
			}
		})
	}
}

func TestInstallerActivateServiceWiringControls(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	passFile := writePassphraseFile(t, root, "pass.txt", "SYNTH_ACTIVATE_WIRE_PASS_3344", 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// 1. --activate-service without --install-service fails closed.
	if _, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       filepath.Join(root, "cfg-no-install"),
		Harnesses:       []string{"claude-code"},
		ActivateService: true,
		NonInteractive:  true,
		LookupEnv:       lookupWithPass,
		HomeDir:         func() (string, error) { return fakeHome, nil },
		GOOS:            "linux",
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("--activate-service without --install-service: got %v, want ErrInvalidOption", err)
	}

	// 2. --dry-run --install-service --activate-service (user scope) runs ZERO commands & writes ZERO files.
	drySvcDir := filepath.Join(root, "dry-svc")
	dryRunner := &mockServiceRunner{
		runFunc: func(context.Context, string, ...string) (string, string, error) {
			t.Fatalf("--dry-run must never execute service manager commands")
			return "", "", nil
		},
	}
	nonRoot := 1000
	dryRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       filepath.Join(root, "cfg-dry"),
		Harnesses:       []string{"claude-code"},
		InstallService:  true,
		ActivateService: true,
		ServiceScope:    ServiceScopeUser,
		ServiceDir:      drySvcDir,
		ServiceRunner:   dryRunner,
		ServiceEUID:     &nonRoot,
		DryRun:          true,
		NonInteractive:  true,
		HomeDir:         func() (string, error) { return fakeHome, nil },
		GOOS:            "linux",
	})
	if err != nil {
		t.Fatalf("dry-run activate failed: %v", err)
	}
	if dryRes.ServiceActivation == nil || dryRes.ServiceActivation.Action != ServiceActivationDryRun || dryRes.ServiceActivation.Attempted {
		t.Fatalf("unexpected dry-run activation: %+v", dryRes.ServiceActivation)
	}
	if _, statErr := os.Lstat(drySvcDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run created %s", drySvcDir)
	}

	// 3. Already-running daemon is NEVER blindly restarted.
	alreadyCfg := filepath.Join(root, "cfg-already")
	alreadySvcDir := filepath.Join(root, "svc-already")
	alreadyRunner := &mockServiceRunner{
		runFunc: func(_ context.Context, name string, args ...string) (string, string, error) {
			return "", "", nil
		},
	}
	alreadyRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       alreadyCfg,
		Harnesses:       []string{"claude-code"},
		NoSkills:        true,
		InstallService:  true,
		ActivateService: true,
		ServiceScope:    ServiceScopeUser,
		ServiceDir:      alreadySvcDir,
		ServiceRunner:   alreadyRunner,
		ServiceEUID:     &nonRoot,
		NonInteractive:  true,
		LookupEnv:       lookupWithPass,
		HomeDir:         func() (string, error) { return fakeHome, nil },
		GOOS:            "linux",
	})
	if err != nil {
		t.Fatalf("already-running activate failed: %v", err)
	}
	if alreadyRes.Status != "ok" || alreadyRes.ServiceActivation == nil ||
		alreadyRes.ServiceActivation.Action != ServiceActivationAlreadyActive ||
		!alreadyRes.ServiceActivation.AlreadyRunning ||
		alreadyRes.ServiceActivation.Restarted {
		t.Fatalf("unexpected already-running result: %+v", alreadyRes.ServiceActivation)
	}
	assertNoForbiddenCommands(t, alreadyRunner.recordedCalls(), "restart", "stop", "sudo", "doas")

	// 4. Non-root system scope refuses without sudo and preserves written unit on disk!
	refusedCfg := filepath.Join(root, "cfg-refused")
	refusedSvcDir := filepath.Join(root, "svc-refused")
	refusedRunner := &mockServiceRunner{
		runFunc: func(context.Context, string, ...string) (string, string, error) {
			t.Fatalf("non-root system activation must execute ZERO commands")
			return "", "", nil
		},
	}
	refusedRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       refusedCfg,
		Harnesses:       []string{"claude-code"},
		NoSkills:        true,
		InstallService:  true,
		ActivateService: true,
		ServiceScope:    ServiceScopeSystem,
		ServiceDir:      refusedSvcDir,
		ServiceRunner:   refusedRunner,
		ServiceEUID:     &nonRoot,
		NonInteractive:  true,
		LookupEnv:       lookupWithPass,
		HomeDir:         func() (string, error) { return fakeHome, nil },
		GOOS:            "linux",
	})
	if !errors.Is(err, ErrServiceActivationFailed) {
		t.Fatalf("non-root system activate: got err=%v, want ErrServiceActivationFailed", err)
	}
	if refusedRes == nil || refusedRes.Status != "partial_failure" ||
		refusedRes.Service == nil || !refusedRes.Service.Written ||
		refusedRes.ServiceActivation == nil || refusedRes.ServiceActivation.Action != ServiceActivationRefusedPrivilege {
		t.Fatalf("unexpected refused partial result: %+v", refusedRes)
	}
	if _, statErr := os.Stat(refusedRes.Service.UnitPath); statErr != nil {
		t.Fatalf("written unit file was not preserved on privilege refusal: %v", statErr)
	}
	if len(refusedRunner.recordedCalls()) != 0 {
		t.Fatalf("expected 0 runner calls on non-root refusal, got %v", refusedRunner.recordedCalls())
	}

	// 5. Partial activation failure (e.g. daemon-reload fails) preserves written unit
	// and reports error honestly in human & JSON outputs.
	failCfg := filepath.Join(root, "cfg-fail-act")
	failSvcDir := filepath.Join(root, "svc-fail-act")
	failRunner := &mockServiceRunner{
		runFunc: func(_ context.Context, name string, args ...string) (string, string, error) {
			return "", "Failed to connect to bus: No medium found", errors.New("exit status 1")
		},
	}
	failRes, err := Run(Options{
		Scanner:         scanner,
		ConfigDir:       failCfg,
		Harnesses:       []string{"claude-code"},
		NoSkills:        true,
		InstallService:  true,
		ActivateService: true,
		ServiceScope:    ServiceScopeUser,
		ServiceDir:      failSvcDir,
		ServiceRunner:   failRunner,
		ServiceEUID:     &nonRoot,
		NonInteractive:  true,
		LookupEnv:       lookupWithPass,
		HomeDir:         func() (string, error) { return fakeHome, nil },
		GOOS:            "linux",
	})
	if !errors.Is(err, ErrServiceActivationFailed) {
		t.Fatalf("partial activation failure: got err=%v, want ErrServiceActivationFailed", err)
	}
	if failRes == nil || failRes.Status != "partial_failure" ||
		failRes.Service == nil || !failRes.Service.Written ||
		failRes.ServiceActivation == nil || failRes.ServiceActivation.Action != ServiceActivationPartialFailure {
		t.Fatalf("unexpected partial failure result: %+v", failRes)
	}
	if _, statErr := os.Stat(failRes.Service.UnitPath); statErr != nil {
		t.Fatalf("written unit file was not preserved on partial activation failure: %v", statErr)
	}
	var humanBuf bytes.Buffer
	if err := FormatHuman(&humanBuf, failRes); err != nil {
		t.Fatalf("FormatHuman(partial failure): %v", err)
	}
	if !strings.Contains(humanBuf.String(), "Service activation (partial_failure):") ||
		!strings.Contains(humanBuf.String(), "Failed to connect to bus") {
		t.Fatalf("human output missing partial activation diagnostics:\n%s", humanBuf.String())
	}

	// Ensure unused import check stays satisfied when io is used.
	_ = io.Discard
}

func TestCodexSkillsInstallDoesNotFalselyDetectPi(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "codex")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}

	// Install embedded skills for codex only (creates ~/.agents/skills + manifest).
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      filepath.Join(root, "cfg"),
		Harnesses:      []string{"codex"},
		SkillsOnly:     true,
		NonInteractive: true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	}); err != nil {
		t.Fatalf("--skills-only codex failed: %v", err)
	}

	// Subsequent scan must STILL detect ONLY codex, never phantom pi!
	detected := scanner.Scan()
	if len(detected) != 1 || detected[0].KeyID != "codex" {
		t.Fatalf("after codex skills install, Scan() = %+v, want only [codex]", detected)
	}
}

func TestP12S01_BuildPlan0775FailsPreMutationWithZeroSideEffects(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	skillsDir := filepath.Join(fakeHome, ".agents", "skills")
	if err := os.MkdirAll(skillsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fakeHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(fakeHome, ".agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(skillsDir, 0o775); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "codex")

	secDir := filepath.Join(root, "secrets")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(root, "cfg-should-not-exist")
	unlockFile := filepath.Join(secDir, "workstation.pass")
	svcDir := filepath.Join(root, "svc-should-not-exist")
	passFile := writePassphraseFile(t, secDir, "pass.txt", "SYNTH_P12_S01_PASS_9988", 0o600)
	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}

	for _, tc := range []struct {
		name         string
		keepExisting bool
		dryRun       bool
	}{
		{name: "fresh_install"},
		{name: "dry_run", dryRun: true},
		{name: "keep_existing", keepExisting: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(Options{
				Scanner:               scanner,
				ConfigDir:             cfgDir,
				Harnesses:             []string{"codex"},
				KeepExisting:          tc.keepExisting,
				DryRun:                tc.dryRun,
				NonInteractive:        true,
				InstallService:        true,
				ServiceScope:          ServiceScopeUser,
				ServiceDir:            svcDir,
				WorkstationUnlockFile: unlockFile,
				LookupEnv: func(k string) (string, bool) {
					if k == auth.EnvPassphraseFile {
						return passFile, true
					}
					return "", false
				},
				HomeDir: func() (string, error) { return fakeHome, nil },
				PromptTTY: func(string) ([]byte, error) {
					t.Fatal("PromptTTY must not be called when BuildPlan fails on 0775")
					return nil, nil
				},
				GOOS: "linux",
			})
			if !errors.Is(err, skills.ErrInsecurePermissions) {
				t.Fatalf("expected ErrInsecurePermissions, got %v", err)
			}
			gotDir, gotCmd, ok := skills.ExtractGroupWritableRemediation(err)
			if !ok || gotDir != skillsDir || gotCmd != "chmod g-w "+skills.ShellQuote(skillsDir) {
				t.Fatalf("unexpected remediation: ok=%v dir=%q cmd=%q err=%v", ok, gotDir, gotCmd, err)
			}
			for _, absent := range []string{cfgDir, unlockFile, svcDir} {
				if _, statErr := os.Lstat(absent); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("pre-mutation BuildPlan failure must leave %q absent, statErr=%v", absent, statErr)
				}
			}
		})
	}
}
