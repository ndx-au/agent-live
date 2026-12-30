package installer

import (
	"bytes"
	"context"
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

func assertNormalizedPlansEqual(t *testing.T, label string, wizardPlan, flagPlan *InstallPlan) {
	t.Helper()
	wJSON, err := json.MarshalIndent(wizardPlan, "", "  ")
	if err != nil {
		t.Fatalf("%s: marshal wizardPlan: %v", label, err)
	}
	fJSON, err := json.MarshalIndent(flagPlan, "", "  ")
	if err != nil {
		t.Fatalf("%s: marshal flagPlan: %v", label, err)
	}
	if !bytes.Equal(wJSON, fJSON) {
		t.Fatalf("%s: wizard InstallPlan diverged from scripted flag InstallPlan!\n--- WIZARD ---\n%s\n--- SCRIPTED FLAGS ---\n%s", label, wJSON, fJSON)
	}
	var wNorm, fNorm InstallPlan
	if err := json.Unmarshal(wJSON, &wNorm); err != nil {
		t.Fatalf("%s: unmarshal wizardPlan: %v", label, err)
	}
	if err := json.Unmarshal(fJSON, &fNorm); err != nil {
		t.Fatalf("%s: unmarshal flagPlan: %v", label, err)
	}
	if !reflect.DeepEqual(wNorm, fNorm) {
		t.Fatalf("%s: DeepEqual mismatch between normalized plans:\nwizard=%+v\nflag=%+v", label, wNorm, fNorm)
	}
}

func TestWizardVsFlagInstallPlanParityFreshAndEditFlows(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	scanner := Scanner{
		HomeDir:         fakeHome,
		HomeDirExplicit: true,
		PathDirs:        []string{fakeBin},
		GOOS:            "linux",
	}
	euid := 1000
	baseInv, err := InspectHost(Options{
		Scanner:   scanner,
		ConfigDir: cfgDir,
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		GOOS:      "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost: %v", err)
	}

	// Case 1: Fresh happy path (5 responses):
	// Step 1: 1 (local-only)
	// Step 2: 1,2 (claude-code, codex)
	// Step 3: 1 (strict unlock)
	// Step 4: 1 (install service unit only)
	// Step 5: y (confirm)
	t.Run("fresh_happy_path_5_responses", func(t *testing.T) {
		var promptOut bytes.Buffer
		wizIntent, err := ResolveIntent(baseInv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			BinaryPath:  "/usr/local/bin/alchat",
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("1\n1,2\n1\n1\ny\n"),
			PromptOut:   &promptOut,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(wizard): %v\nout:\n%s", err, promptOut.String())
		}

		flagIntent, err := ResolveIntent(baseInv, Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			Harnesses:      []string{"claude-code", "codex"},
			InstallService: true,
			BinaryPath:     "/usr/local/bin/alchat",
			ServiceEUID:    &euid,
			NonInteractive: true,
			GOOS:           "linux",
			LookupEnv:      func(string) (string, bool) { return "", false },
			HomeDir:        func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}

		wizPlan, err := BuildPlan(baseInv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(baseInv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "fresh_happy_path", wizPlan, flagPlan)
		if wizPlan.Skills == nil || len(wizPlan.Skills.Destinations) != 2 {
			t.Fatalf("expected 2 skill destinations (claude-code + codex), got %+v", wizPlan.Skills)
		}
	})

	// Case 2: Fresh happy path with default Enter (all detected) + workstation
	// convenience unlock + install & activate service (5 responses: "\n\n2\n2\ny\n").
	t.Run("fresh_workstation_unlock_and_activate_5_responses", func(t *testing.T) {
		var promptOut bytes.Buffer
		wizIntent, err := ResolveIntent(baseInv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			BinaryPath:  "/usr/local/bin/alchat",
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("\n\n2\n2\ny\n"),
			PromptOut:   &promptOut,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(wizard): %v\nout:\n%s", err, promptOut.String())
		}
		if !strings.Contains(promptOut.String(), "SEC-07 notice") {
			t.Fatalf("wizard unlock prompt missing honest SEC-07 custody notice:\n%s", promptOut.String())
		}

		flagIntent, err := ResolveIntent(baseInv, Options{
			Scanner:               scanner,
			ConfigDir:             cfgDir,
			AllDetected:           true,
			WorkstationUnlockFile: filepath.Join(cfgDir, defaultWorkstationUnlockFilename),
			InstallService:        true,
			ActivateService:       true,
			BinaryPath:            "/usr/local/bin/alchat",
			ServiceEUID:           &euid,
			NonInteractive:        true,
			GOOS:                  "linux",
			LookupEnv:             func(string) (string, bool) { return "", false },
			HomeDir:               func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}

		wizPlan, err := BuildPlan(baseInv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(baseInv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "fresh_unlock_activate", wizPlan, flagPlan)
		if wizPlan.WorkstationUnlock == nil || wizPlan.WorkstationUnlock.Action != WorkstationUnlockActionCreateAndEnroll {
			t.Fatalf("expected create_and_enroll unlock plan, got %+v", wizPlan.WorkstationUnlock)
		}
		if wizPlan.Service == nil || !wizPlan.Service.Activate || wizPlan.Service.Activation == nil {
			t.Fatalf("expected planned service activation, got %+v", wizPlan.Service)
		}
	})

	// Case 3: Edit-loop path — chooses cross-host topology (verify honest
	// federation guide without claiming federation is configured), custom harness,
	// then edits rooms, disables skills (--no-skills), and sets a custom
	// workstation credential path before confirming.
	t.Run("fresh_edit_loop_cross_host_rooms_no_skills_custom_unlock", func(t *testing.T) {
		customSecDir := filepath.Join(root, "sec-custom")
		if err := os.MkdirAll(customSecDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(customSecDir, 0o700); err != nil {
			t.Fatal(err)
		}
		customUnlockPath := filepath.Join(customSecDir, "custom-workstation.pass")
		transcript := strings.Join([]string{
			"2",                // Step 1: cross-host topology
			"",                 // Step 1b: skip outbound broker socket (not yet provisioned)
			"1,custom:ops-bot", // Step 2: claude-code + custom:ops-bot
			"1",                // Step 3: strict initially
			"3",                // Step 4: skip service
			"edit",             // Step 5: enter edit
			"3",                // Edit rooms
			"proj-*,team-a",    // New room globs
			"edit",             // Edit again
			"4",                // Edit skills
			"n",                // Disable embedded skills (--no-skills)
			"edit",             // Edit again
			"5",                // Edit unlock posture & path
			"2",                // Opt in to workstation unlock
			customUnlockPath,   // Custom credential path
			"y",                // Confirm & apply
		}, "\n") + "\n"

		var promptOut bytes.Buffer
		wizIntent, err := ResolveIntent(baseInv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader(transcript),
			PromptOut:   &promptOut,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(wizard edit): %v\nout:\n%s", err, promptOut.String())
		}

		outStr := promptOut.String()
		if !strings.Contains(outStr, "docs/install.md Section 10") || !strings.Contains(outStr, "does NOT configure ndx-ip") {
			t.Fatalf("cross-host guidance missing honest non-configuration note or docs pointer:\n%s", outStr)
		}

		flagIntent, err := ResolveIntent(baseInv, Options{
			Scanner:               scanner,
			ConfigDir:             cfgDir,
			Topology:              TopologyCrossHost,
			Harnesses:             []string{"claude-code", "ops-bot"},
			AllowedRooms:          []string{"proj-*", "team-a"},
			NoSkills:              true,
			WorkstationUnlockFile: customUnlockPath,
			ServiceEUID:           &euid,
			NonInteractive:        true,
			GOOS:                  "linux",
			LookupEnv:             func(string) (string, bool) { return "", false },
			HomeDir:               func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}

		wizPlan, err := BuildPlan(baseInv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(baseInv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "fresh_edit_loop", wizPlan, flagPlan)
	})

	// Case 4: Fresh cross-host branch with discovered outbound ndx-netd broker
	// socket (Enter accepts discovered path) -> identical InstallPlan to scripted
	// `--ndx-broker-socket <sock>`.
	t.Run("fresh_cross_host_discovered_broker_parity", func(t *testing.T) {
		brokerSock, expectedDevID := startMockNdxBroker(t, 7, 3)
		discInv, err := InspectHost(Options{
			Scanner:                 scanner,
			ConfigDir:               cfgDir,
			NdxBrokerDiscoveryPaths: []string{brokerSock},
			LookupEnv:               func(string) (string, bool) { return "", false },
			HomeDir:                 func() (string, error) { return fakeHome, nil },
			GOOS:                    "linux",
		})
		if err != nil {
			t.Fatalf("InspectHost(discovered broker): %v", err)
		}
		if discInv.NdxBroker == nil || len(discInv.NdxBroker.DiscoveredSockets) != 1 || discInv.NdxBroker.DiscoveredSockets[0] != brokerSock {
			t.Fatalf("expected discovered broker socket %q, got %+v", brokerSock, discInv.NdxBroker)
		}

		// Step 1: 2 (cross-host), Enter (accept discovered broker socket)
		// Step 2: 1 (claude-code)
		// Step 3: 1 (strict)
		// Step 4: 3 (skip service)
		// Step 5: y (confirm)
		var promptOut bytes.Buffer
		wizIntent, err := ResolveIntent(discInv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("2\n\n1\n1\n3\ny\n"),
			PromptOut:   &promptOut,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(wizard cross-host discovered): %v\nout:\n%s", err, promptOut.String())
		}
		if !strings.Contains(promptOut.String(), brokerSock) {
			t.Fatalf("expected wizard prompt to offer discovered socket %q:\n%s", brokerSock, promptOut.String())
		}

		flagIntent, err := ResolveIntent(discInv, Options{
			Scanner:         scanner,
			ConfigDir:       cfgDir,
			Harnesses:       []string{"claude-code"},
			NdxBrokerSocket: brokerSock,
			ServiceEUID:     &euid,
			NonInteractive:  true,
			GOOS:            "linux",
			LookupEnv:       func(string) (string, bool) { return "", false },
			HomeDir:         func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags cross-host): %v", err)
		}

		wizPlan, err := BuildPlan(discInv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(discInv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "fresh_cross_host_discovered_broker", wizPlan, flagPlan)
		if wizPlan.NdxBroker == nil || !wizPlan.NdxBroker.Probed || wizPlan.NdxBroker.DeviceID != expectedDevID {
			t.Fatalf("expected probed NdxBroker plan with device_id %q, got %+v", expectedDevID, wizPlan.NdxBroker)
		}
	})

	// Case 5: Fresh cross-host branch with manually entered outbound broker
	// socket (no discovered paths) -> identical InstallPlan to scripted flags.
	t.Run("fresh_cross_host_manual_broker_parity", func(t *testing.T) {
		brokerSock, expectedDevID := startMockNdxBroker(t, 4, 2)
		noDiscInv, err := InspectHost(Options{
			Scanner:                 scanner,
			ConfigDir:               cfgDir,
			NdxBrokerDiscoveryPaths: []string{},
			LookupEnv:               func(string) (string, bool) { return "", false },
			HomeDir:                 func() (string, error) { return fakeHome, nil },
			GOOS:                    "linux",
		})
		if err != nil {
			t.Fatalf("InspectHost: %v", err)
		}

		var promptOut bytes.Buffer
		wizIntent, err := ResolveIntent(noDiscInv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("2\n" + brokerSock + "\n1,2\n1\n3\ny\n"),
			PromptOut:   &promptOut,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(wizard cross-host manual): %v\nout:\n%s", err, promptOut.String())
		}

		flagIntent, err := ResolveIntent(noDiscInv, Options{
			Scanner:         scanner,
			ConfigDir:       cfgDir,
			Harnesses:       []string{"claude-code", "codex"},
			NdxBrokerSocket: brokerSock,
			ServiceEUID:     &euid,
			NonInteractive:  true,
			GOOS:            "linux",
			LookupEnv:       func(string) (string, bool) { return "", false },
			HomeDir:         func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags cross-host manual): %v", err)
		}

		wizPlan, err := BuildPlan(noDiscInv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(noDiscInv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "fresh_cross_host_manual_broker", wizPlan, flagPlan)
		if wizPlan.NdxBroker == nil || wizPlan.NdxBroker.DeviceID != expectedDevID {
			t.Fatalf("unexpected NdxBroker plan: %+v", wizPlan.NdxBroker)
		}
	})
}

func TestWizardVsFlagInstallPlanParityExistingHostDeltaMenu(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	scanner := Scanner{
		HomeDir:         fakeHome,
		HomeDirExplicit: true,
		PathDirs:        []string{fakeBin},
		GOOS:            "linux",
	}
	pass := "SYNTH_WIZ_EXISTING_PASS_4455"
	passFile := writePassphraseFile(t, root, "existing.pass", pass, 0o600)
	lookupWithPass := func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return passFile, true
		}
		return "", false
	}

	// Seed existing initialized host: claude-code (active, custom ACL) + codex (revoked); pi missing.
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"proj-*"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	}); err != nil {
		t.Fatalf("seed claude-code: %v", err)
	}
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex"},
		NonInteractive: true,
		LookupEnv:      lookupWithPass,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		GOOS:           "linux",
	}); err != nil {
		t.Fatalf("seed codex: %v", err)
	}
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if err := reg.Revoke("codex"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	euid := 1000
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
	beforeHash := hashTree(t, cfgDir)

	// Delta Action 1 (2 responses): add missing harnesses & refresh skills == --all-detected --keep-existing.
	t.Run("delta_1_keep_existing_add_missing", func(t *testing.T) {
		wizIntent, err := ResolveIntent(inv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("1\n\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta 1): %v", err)
		}
		flagIntent, err := ResolveIntent(inv, Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			AllDetected:    true,
			KeepExisting:   true,
			ServiceEUID:    &euid,
			NonInteractive: true,
			GOOS:           "linux",
			LookupEnv:      func(string) (string, bool) { return "", false },
			HomeDir:        func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}
		wizPlan, err := BuildPlan(inv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(inv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_1_keep_existing", wizPlan, flagPlan)
	})

	// Delta Action 2 (2 responses): --skills-only == scripted --skills-only.
	t.Run("delta_2_skills_only", func(t *testing.T) {
		wizIntent, err := ResolveIntent(inv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("2\n\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta 2): %v", err)
		}
		flagIntent, err := ResolveIntent(inv, Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			SkillsOnly:     true,
			ServiceEUID:    &euid,
			NonInteractive: true,
			GOOS:           "linux",
			LookupEnv:      func(string) (string, bool) { return "", false },
			HomeDir:        func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}
		wizPlan, err := BuildPlan(inv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(inv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_2_skills_only", wizPlan, flagPlan)
	})

	// Delta Action 3 (2 responses): enroll existing workstation unlock file == --workstation-unlock-file <path>.
	t.Run("delta_3_enroll_workstation_unlock", func(t *testing.T) {
		wizIntent, err := ResolveIntent(inv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("3\n" + passFile + "\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta 3): %v", err)
		}
		flagIntent, err := ResolveIntent(inv, Options{
			Scanner:               scanner,
			ConfigDir:             cfgDir,
			WorkstationUnlockFile: passFile,
			ServiceEUID:           &euid,
			NonInteractive:        true,
			GOOS:                  "linux",
			LookupEnv:             func(string) (string, bool) { return "", false },
			HomeDir:               func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}
		wizPlan, err := BuildPlan(inv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(inv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_3_enroll", wizPlan, flagPlan)
	})

	// Delta Action 4 (2 responses): install + activate service == --install-service --activate-service.
	t.Run("delta_4_install_and_activate_service", func(t *testing.T) {
		wizIntent, err := ResolveIntent(inv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			BinaryPath:  "/usr/local/bin/alchat",
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("4\n2\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta 4): %v", err)
		}
		flagIntent, err := ResolveIntent(inv, Options{
			Scanner:         scanner,
			ConfigDir:       cfgDir,
			InstallService:  true,
			ActivateService: true,
			BinaryPath:      "/usr/local/bin/alchat",
			ServiceEUID:     &euid,
			NonInteractive:  true,
			GOOS:            "linux",
			LookupEnv:       func(string) (string, bool) { return "", false },
			HomeDir:         func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags): %v", err)
		}
		wizPlan, err := BuildPlan(inv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(inv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_4_service_activate", wizPlan, flagPlan)
	})

	// Delta Action 5 (1 response): exit without changes -> ErrSelectionCancelled + zero mutations.
	t.Run("delta_5_exit_zero_mutations", func(t *testing.T) {
		_, err := Run(Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			GOOS:        "linux",
			Stdin:       strings.NewReader("5\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if !errors.Is(err, ErrSelectionCancelled) {
			t.Fatalf("delta 5: got err=%v, want ErrSelectionCancelled", err)
		}
		if !reflect.DeepEqual(beforeHash, hashTree(t, cfgDir)) {
			t.Fatalf("delta 5 mutated keystore")
		}
	})

	// Enroll workstation unlock, then verify Delta Action 3 offers disable == --disable-workstation-unlock.
	t.Run("delta_3_disable_workstation_unlock", func(t *testing.T) {
		if _, err := Run(Options{
			Scanner:               scanner,
			ConfigDir:             cfgDir,
			WorkstationUnlockFile: passFile,
			NonInteractive:        true,
			GOOS:                  "linux",
			LookupEnv:             func(string) (string, bool) { return "", false },
			HomeDir:               func() (string, error) { return fakeHome, nil },
		}); err != nil {
			t.Fatalf("enroll workstation unlock: %v", err)
		}
		invEnrolled, err := InspectHost(Options{
			Scanner:   scanner,
			ConfigDir: cfgDir,
			LookupEnv: func(string) (string, bool) { return "", false },
			HomeDir:   func() (string, error) { return fakeHome, nil },
			GOOS:      "linux",
		})
		if err != nil {
			t.Fatalf("InspectHost(enrolled): %v", err)
		}

		wizIntent, err := ResolveIntent(invEnrolled, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			GOOS:        "linux",
			Stdin:       strings.NewReader("3\ny\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta 3 disable): %v", err)
		}
		flagIntent, err := ResolveIntent(invEnrolled, Options{
			Scanner:                  scanner,
			ConfigDir:                cfgDir,
			DisableWorkstationUnlock: true,
			NonInteractive:           true,
			GOOS:                     "linux",
			LookupEnv:                func(string) (string, bool) { return "", false },
			HomeDir:                  func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags disable): %v", err)
		}
		wizPlan, err := BuildPlan(invEnrolled, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(invEnrolled, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_3_disable", wizPlan, flagPlan)
	})

	// Delta Action b (2 responses): configure outbound ndx-ip broker socket == --keep-existing --ndx-broker-socket <sock>.
	t.Run("delta_b_configure_ndx_broker", func(t *testing.T) {
		brokerSock, expectedDevID := startMockNdxBroker(t, 9, 5)
		wizIntent, err := ResolveIntent(inv, Options{
			Scanner:     scanner,
			ConfigDir:   cfgDir,
			ServiceEUID: &euid,
			GOOS:        "linux",
			Stdin:       strings.NewReader("b\n" + brokerSock + "\n"),
			PromptOut:   io.Discard,
			LookupEnv:   func(string) (string, bool) { return "", false },
			HomeDir:     func() (string, error) { return fakeHome, nil },
			IsStdinTTY:  func() bool { return true },
			IsStdoutTTY: func() bool { return true },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(delta b): %v", err)
		}
		flagIntent, err := ResolveIntent(inv, Options{
			Scanner:         scanner,
			ConfigDir:       cfgDir,
			KeepExisting:    true,
			NdxBrokerSocket: brokerSock,
			ServiceEUID:     &euid,
			NonInteractive:  true,
			GOOS:            "linux",
			LookupEnv:       func(string) (string, bool) { return "", false },
			HomeDir:         func() (string, error) { return fakeHome, nil },
		})
		if err != nil {
			t.Fatalf("ResolveIntent(flags delta b): %v", err)
		}
		wizPlan, err := BuildPlan(inv, wizIntent)
		if err != nil {
			t.Fatalf("BuildPlan(wizard): %v", err)
		}
		flagPlan, err := BuildPlan(inv, flagIntent)
		if err != nil {
			t.Fatalf("BuildPlan(flags): %v", err)
		}
		assertNormalizedPlansEqual(t, "delta_b_configure_ndx_broker", wizPlan, flagPlan)
		if wizPlan.NdxBroker == nil || wizPlan.NdxBroker.DeviceID != expectedDevID {
			t.Fatalf("unexpected delta_b NdxBroker plan: %+v", wizPlan.NdxBroker)
		}
	})
}

func TestWizardCancelZeroMutationsAndEndToEndReadinessOutput(t *testing.T) {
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

	// 1. Cancelling at review ("n" or EOF) creates ZERO files anywhere.
	for name, input := range map[string]string{
		"explicit_n": "1\n1,2\n1\n1\nn\n",
		"default_N":  "1\n1,2\n1\n1\n\n",
		"eof_midway": "1\n1,2\n",
	} {
		t.Run("cancel/"+name, func(t *testing.T) {
			cancelCfg := filepath.Join(root, "cancel-"+name)
			_, err := Run(Options{
				Scanner:     scanner,
				ConfigDir:   cancelCfg,
				GOOS:        "linux",
				Stdin:       strings.NewReader(input),
				PromptOut:   io.Discard,
				LookupEnv:   func(string) (string, bool) { return "", false },
				HomeDir:     func() (string, error) { return fakeHome, nil },
				IsStdinTTY:  func() bool { return true },
				IsStdoutTTY: func() bool { return true },
			})
			if !errors.Is(err, ErrSelectionCancelled) {
				t.Fatalf("cancel %s: got %v, want ErrSelectionCancelled", name, err)
			}
			if _, statErr := os.Lstat(cancelCfg); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("cancel %s created %s", name, cancelCfg)
			}
			if _, statErr := os.Lstat(filepath.Join(fakeHome, ".claude", "skills")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("cancel %s created skills dir", name)
			}
		})
	}

	// 2. Full end-to-end fresh wizard apply (workstation unlock + embedded skills +
	// systemd user unit + mocked activation) emits honest readiness & secret-free
	// EquivalentCommand.
	e2eCfg := filepath.Join(root, "e2e-cfg")
	euid := 1000
	isActiveCalls := 0
	runner := &mockServiceRunner{
		runFunc: func(_ context.Context, name string, args ...string) (string, string, error) {
			if name == "systemctl" && len(args) >= 2 && args[1] == "is-active" {
				isActiveCalls++
				if isActiveCalls == 1 {
					return "", "inactive", errors.New("exit status 3")
				}
				return "", "", nil
			}
			return "", "", nil
		},
	}

	var promptOut bytes.Buffer
	res, err := Run(Options{
		Scanner:       scanner,
		ConfigDir:     e2eCfg,
		BinaryPath:    "/usr/local/bin/alchat",
		ServiceRunner: runner,
		ServiceEUID:   &euid,
		GOOS:          "linux",
		Stdin:         strings.NewReader("1\n\n2\n2\ny\n"),
		PromptOut:     &promptOut,
		LookupEnv:     func(string) (string, bool) { return "", false },
		HomeDir:       func() (string, error) { return fakeHome, nil },
		IsStdinTTY:    func() bool { return true },
		IsStdoutTTY:   func() bool { return true },
		Now:           func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("wizard end-to-end apply failed: %v\nprompt:\n%s", err, promptOut.String())
	}
	if res.Status != "ok" || len(res.Provisioned) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Skills == nil || len(res.Skills.Destinations) != 2 || !res.Skills.Changed {
		t.Fatalf("expected 2 reconciled skill destinations, got %+v", res.Skills)
	}
	if res.WorkstationUnlock == nil || !res.WorkstationUnlock.Enabled || !res.WorkstationUnlock.CredentialCreated {
		t.Fatalf("expected workstation unlock created & enrolled, got %+v", res.WorkstationUnlock)
	}
	if res.Service == nil || !res.Service.Written {
		t.Fatalf("expected service unit written, got %+v", res.Service)
	}
	if res.ServiceActivation == nil || !res.ServiceActivation.Active || res.ServiceActivation.Action != ServiceActivationEnabledAndStarted {
		t.Fatalf("expected enabled_and_started activation, got %+v", res.ServiceActivation)
	}
	if !strings.HasPrefix(res.EquivalentCommand, "alchat init --non-interactive ") ||
		!strings.Contains(res.EquivalentCommand, "--harnesses claude-code,codex") ||
		!strings.Contains(res.EquivalentCommand, "--workstation-unlock-file") ||
		!strings.Contains(res.EquivalentCommand, "--install-service") ||
		!strings.Contains(res.EquivalentCommand, "--activate-service") {
		t.Fatalf("unexpected EquivalentCommand: %q", res.EquivalentCommand)
	}

	// Verify ZERO secrets in promptOut, JSON, human output, or EquivalentCommand.
	credPass, err := auth.ReadWorkstationUnlockFile(res.WorkstationUnlock.WorkstationUnlockFile)
	if err != nil {
		t.Fatalf("read generated workstation unlock cred: %v", err)
	}
	var jsonBuf, humanBuf bytes.Buffer
	_ = FormatJSON(&jsonBuf, res)
	_ = FormatHuman(&humanBuf, res)
	if !strings.Contains(humanBuf.String(), "Equivalent non-interactive command:") ||
		!strings.Contains(humanBuf.String(), "Service activation (enabled_and_started):") ||
		!strings.Contains(humanBuf.String(), "Embedded skills") {
		t.Fatalf("human readiness output incomplete:\n%s", humanBuf.String())
	}
	for _, id := range []string{"claude-code", "codex"} {
		kp, err := auth.LoadEncryptedKey(e2eCfg, id, credPass)
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s): %v", id, err)
		}
		seed := kp.PrivateKey.Seed()
		assertNoSecretLeak(t, "promptOut", promptOut.String(), string(credPass), seed)
		assertNoSecretLeak(t, "jsonBuf", jsonBuf.String(), string(credPass), seed)
		assertNoSecretLeak(t, "humanBuf", humanBuf.String(), string(credPass), seed)
		assertNoSecretLeak(t, "equivalent_command", res.EquivalentCommand, string(credPass), seed)
	}
}

func TestWizardControl6eNeverReadsStdinWhenDisallowed(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")

	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}
	inv, err := InspectHost(Options{
		Scanner:   scanner,
		ConfigDir: filepath.Join(root, "cfg"),
		LookupEnv: func(string) (string, bool) { return "", false },
		HomeDir:   func() (string, error) { return fakeHome, nil },
		GOOS:      "linux",
	})
	if err != nil {
		t.Fatalf("InspectHost: %v", err)
	}

	cases := []struct {
		name string
		opts Options
	}{
		{"non_interactive", Options{NonInteractive: true, IsStdinTTY: func() bool { return true }, IsStdoutTTY: func() bool { return true }}},
		{"json", Options{JSONOutput: true, IsStdinTTY: func() bool { return true }, IsStdoutTTY: func() bool { return true }}},
		{"dry_run", Options{DryRun: true, IsStdinTTY: func() bool { return true }, IsStdoutTTY: func() bool { return true }}},
		{"non_tty_stdin", Options{IsStdinTTY: func() bool { return false }, IsStdoutTTY: func() bool { return true }}},
		{"non_tty_stdout", Options{IsStdinTTY: func() bool { return true }, IsStdoutTTY: func() bool { return false }}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			opts.Stdin = errReader{t: t}
			opts.PromptOut = io.Discard
			if _, err := RunWizard(inv, opts); !errors.Is(err, ErrNoHarnessesSelected) {
				t.Fatalf("RunWizard(%s): got %v, want ErrNoHarnessesSelected", tc.name, err)
			}
		})
	}
}
