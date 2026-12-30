//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/installer"
	"github.com/ndx-au/agent-live/internal/skills"
)

func copyFileExecutable(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

// TestP09S05OfflineStaticBinaryEmbeddedSkillsAndControl6b builds a static
// CGO_ENABLED=0 binary, copies it to an isolated directory outside the repo,
// verifies offline 5-skill installation via `alchat init --skills-only`, and
// executes Known-Bad Control 6b through the compiled CLI.
func TestP09S05OfflineStaticBinaryEmbeddedSkillsAndControl6b(t *testing.T) {
	builtBin := buildAlchatBinary(t)

	// Copy compiled binary into a completely separate isolated temp directory
	// outside the repository checkout and run from there with empty PATH.
	isoRoot := shortTestDir(t)
	standaloneBin := filepath.Join(isoRoot, "alchat")
	copyFileExecutable(t, builtBin, standaloneBin)

	fakeHome := filepath.Join(isoRoot, "home")
	emptyBin := filepath.Join(isoRoot, "empty-bin")
	absentCfg := filepath.Join(isoRoot, "never-created-cfg")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(emptyBin, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Offline standalone binary installs all 5 canonical al-chat-* skills
	// with ZERO repo access, ZERO passphrase env, and ZERO keystore/service writes.
	cmd := exec.Command(standaloneBin, "init",
		"--non-interactive",
		"--skills-only",
		"--harnesses", "codex",
		"--config-dir", absentCfg,
		"--json",
	)
	cmd.Dir = isoRoot
	cmd.Env = makeIsolatedEnv(fakeHome, emptyBin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("offline --skills-only failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	var res installer.InstallResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal offline --skills-only JSON: %v\n%s", err, stdout.String())
	}
	if res.Status != "ok" || res.Skills == nil || !res.Skills.SkillsOnly || !res.Skills.Changed {
		t.Fatalf("unexpected offline --skills-only result: %+v", res)
	}
	if len(res.Provisioned) != 0 || res.Service != nil || res.WorkstationUnlock != nil {
		t.Fatalf("--skills-only must not touch keys/service/unlock: %+v", res)
	}
	if _, statErr := os.Lstat(absentCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--skills-only created config dir %s: %v", absentCfg, statErr)
	}

	destDir := filepath.Join(fakeHome, ".agents", "skills")
	for _, skillName := range skills.CanonicalNames() {
		p := filepath.Join(destDir, skillName, "SKILL.md")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing embedded skill %s at %s: %v", skillName, p, err)
		}
		if !strings.Contains(string(data), "name: "+skillName) {
			t.Fatalf("unexpected SKILL.md content for %s", skillName)
		}
	}
	if _, statErr := os.Lstat(filepath.Join(destDir, skills.LegacySkillDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("legacy alchat/ directory must never be installed by embedded bundle")
	}
	manifestPath := filepath.Join(destDir, skills.ManifestFilename)
	if fi, err := os.Stat(manifestPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("manifest %s mode = %v (err=%v), want 0600", manifestPath, fi, err)
	}

	// =========================================================================
	// Known-Bad Control 6b via Real Binary `alchat init --skills-only`
	// =========================================================================

	// 6b-1: Modified managed skill is preserved verbatim + warning emitted.
	// 6b-2: Legacy `alchat/` directory triggers warning WITHOUT auto-deletion!
	t.Run("control_6b_modified_managed_and_legacy_warning", func(t *testing.T) {
		modFile := filepath.Join(destDir, "al-chat-ops", "SKILL.md")
		customContent := []byte("# operator custom al-chat-ops override\n")
		if err := os.WriteFile(modFile, customContent, 0o600); err != nil {
			t.Fatal(err)
		}
		legacyDir := filepath.Join(destDir, skills.LegacySkillDir)
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		legacyFile := filepath.Join(legacyDir, "SKILL.md")
		legacyContent := []byte("# legacy single-file skill preserved\n")
		if err := os.WriteFile(legacyFile, legacyContent, 0o600); err != nil {
			t.Fatal(err)
		}

		c := exec.Command(standaloneBin, "init", "--non-interactive", "--skills-only", "--harnesses", "codex", "--config-dir", absentCfg, "--json")
		c.Dir = isoRoot
		c.Env = makeIsolatedEnv(fakeHome, emptyBin)
		var outBuf, errBuf bytes.Buffer
		c.Stdout = &outBuf
		c.Stderr = &errBuf
		if err := c.Run(); err != nil {
			t.Fatalf("6b modified+legacy run failed: %v\nstdout:\n%s\nstderr:\n%s", err, outBuf.String(), errBuf.String())
		}
		var r installer.InstallResult
		if err := json.Unmarshal(outBuf.Bytes(), &r); err != nil {
			t.Fatalf("unmarshal 6b result: %v\n%s", err, outBuf.String())
		}
		if r.Skills == nil || len(r.Skills.Destinations) != 1 {
			t.Fatalf("unexpected skills result: %+v", r.Skills)
		}
		dest := r.Skills.Destinations[0]
		if !dest.LegacyDetected {
			t.Fatalf("expected legacy_detected=true, got %+v", dest)
		}
		foundPreserved := false
		for _, sp := range dest.Skills {
			if sp.Skill == "al-chat-ops" && sp.Action == skills.ActionPreservedModified {
				foundPreserved = true
			}
		}
		if !foundPreserved {
			t.Fatalf("expected al-chat-ops action=%s, got %+v", skills.ActionPreservedModified, dest.Skills)
		}
		gotMod, _ := os.ReadFile(modFile)
		if !bytes.Equal(gotMod, customContent) {
			t.Fatalf("modified managed skill was overwritten!")
		}
		gotLegacy, err := os.ReadFile(legacyFile)
		if err != nil || !bytes.Equal(gotLegacy, legacyContent) {
			t.Fatalf("legacy alchat/ was deleted or modified: err=%v content=%q", err, string(gotLegacy))
		}
		joinedWarn := strings.Join(r.Warnings, "\n")
		if !strings.Contains(joinedWarn, "al-chat-ops") || !strings.Contains(joinedWarn, "legacy") {
			t.Fatalf("missing modified or legacy warnings: %v", r.Warnings)
		}
	})

	// 6b-3: Unmanaged conflicting skill on a manifest-less destination is preserved with warning.
	t.Run("control_6b_unmanaged_conflict_preserved", func(t *testing.T) {
		conflictHome := filepath.Join(isoRoot, "conflict-home")
		claudeSkills := filepath.Join(conflictHome, ".claude", "skills")
		unmanagedFile := filepath.Join(claudeSkills, "al-chat-setup", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(unmanagedFile), 0o700); err != nil {
			t.Fatal(err)
		}
		unmanagedContent := []byte("# unmanaged user al-chat-setup file\n")
		if err := os.WriteFile(unmanagedFile, unmanagedContent, 0o600); err != nil {
			t.Fatal(err)
		}

		c := exec.Command(standaloneBin, "init", "--non-interactive", "--skills-only", "--harnesses", "claude-code", "--config-dir", absentCfg, "--json")
		c.Dir = isoRoot
		c.Env = makeIsolatedEnv(conflictHome, emptyBin)
		var outBuf, errBuf bytes.Buffer
		c.Stdout = &outBuf
		c.Stderr = &errBuf
		if err := c.Run(); err != nil {
			t.Fatalf("6b unmanaged conflict run failed: %v\nstdout:\n%s\nstderr:\n%s", err, outBuf.String(), errBuf.String())
		}
		var r installer.InstallResult
		if err := json.Unmarshal(outBuf.Bytes(), &r); err != nil {
			t.Fatalf("unmarshal conflict result: %v\n%s", err, outBuf.String())
		}
		foundConflict := false
		for _, sp := range r.Skills.Destinations[0].Skills {
			if sp.Skill == "al-chat-setup" && sp.Action == skills.ActionPreservedConflict {
				foundConflict = true
			}
		}
		if !foundConflict {
			t.Fatalf("expected al-chat-setup action=%s, got %+v", skills.ActionPreservedConflict, r.Skills.Destinations[0].Skills)
		}
		gotUnmanaged, _ := os.ReadFile(unmanagedFile)
		if !bytes.Equal(gotUnmanaged, unmanagedContent) {
			t.Fatalf("unmanaged conflicting skill was overwritten!")
		}
		// Other 4 non-conflicting canonical skills were installed cleanly.
		if _, err := os.Stat(filepath.Join(claudeSkills, "al-chat-orchestrator", "SKILL.md")); err != nil {
			t.Fatalf("expected non-conflicting al-chat-orchestrator to install: %v", err)
		}
	})

	// 6b-4: Corrupt .alchat-skills-manifest.json fails closed with ZERO mutations.
	t.Run("control_6b_corrupt_manifest_fail_closed", func(t *testing.T) {
		corruptHome := filepath.Join(isoRoot, "corrupt-home")
		corruptSkills := filepath.Join(corruptHome, ".agents", "skills")
		if err := os.MkdirAll(corruptSkills, 0o700); err != nil {
			t.Fatal(err)
		}
		badManifest := filepath.Join(corruptSkills, skills.ManifestFilename)
		if err := os.WriteFile(badManifest, []byte("{corrupt-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(badManifest, 0o600)
		before := hashDirTree(t, corruptSkills)

		c := exec.Command(standaloneBin, "init", "--non-interactive", "--skills-only", "--harnesses", "codex", "--config-dir", absentCfg)
		c.Dir = isoRoot
		c.Env = makeIsolatedEnv(corruptHome, emptyBin)
		out, err := c.CombinedOutput()
		if err == nil {
			t.Fatalf("corrupt manifest expected exit 1, got exit 0:\n%s", string(out))
		}
		if !reflect.DeepEqual(before, hashDirTree(t, corruptSkills)) {
			t.Fatalf("corrupt manifest mutated destination tree")
		}
	})

	// 6b-5: Symlinked destination fails closed with ZERO mutations.
	t.Run("control_6b_symlink_target_fail_closed", func(t *testing.T) {
		symHome := filepath.Join(isoRoot, "sym-home")
		outsideTarget := filepath.Join(isoRoot, "outside-target")
		if err := os.MkdirAll(filepath.Join(symHome, ".agents"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outsideTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(symHome, ".agents", "skills")); err != nil {
			t.Fatal(err)
		}

		c := exec.Command(standaloneBin, "init", "--non-interactive", "--skills-only", "--harnesses", "codex", "--config-dir", absentCfg)
		c.Dir = isoRoot
		c.Env = makeIsolatedEnv(symHome, emptyBin)
		out, err := c.CombinedOutput()
		if err == nil {
			t.Fatalf("symlink destination expected exit 1, got exit 0:\n%s", string(out))
		}
		if entries, readErr := os.ReadDir(outsideTarget); readErr != nil || len(entries) != 0 {
			t.Fatalf("symlink target was mutated: entries=%v err=%v", entries, readErr)
		}
	})

	// 6b-6: Conflicting CLI flags fail closed.
	t.Run("cli_flag_conflicts_fail_closed", func(t *testing.T) {
		cases := [][]string{
			{"init", "--non-interactive", "--skills-only", "--no-skills", "--harnesses", "codex"},
			{"init", "--non-interactive", "--skills-only", "--install-service", "--harnesses", "codex"},
			{"init", "--non-interactive", "--skills-only", "--disable-workstation-unlock"},
			{"init", "--non-interactive", "--skills-only", "--workstation-unlock-file", filepath.Join(isoRoot, "w.pass")},
			{"init", "--non-interactive", "--harnesses", "codex", "--activate-service"},
		}
		for _, args := range cases {
			c := exec.Command(standaloneBin, args...)
			c.Dir = isoRoot
			c.Env = makeIsolatedEnv(fakeHome, emptyBin)
			if out, err := c.CombinedOutput(); err == nil {
				t.Fatalf("expected conflict %v to fail closed, got exit 0:\n%s", args, string(out))
			}
		}
	})
}

// TestP09S05RealBinaryActivateServiceAndControl6e verifies --activate-service
// CLI controls (dry-run zero mutations, non-root system refusal preserving
// written unit without invoking sudo, and fail-closed flag coupling) plus
// Control 6e open-pipe behavior with the TTY wizard wired in.
func TestP09S05RealBinaryActivateServiceAndControl6e(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSyntheticExec(t, fakeBin, "claude")

	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("SYNTH_P09S05_ACTIVATE_PASS_7788\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(passFile, 0o600)

	// 1. --activate-service without --install-service fails closed.
	t.Run("activate_without_install_fails_closed", func(t *testing.T) {
		cmd := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--activate-service", "--config-dir", filepath.Join(dir, "cfg-noinst"))
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected exit 1, got exit 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "--activate-service requires --install-service") {
			t.Fatalf("unexpected error output:\n%s", string(out))
		}
	})

	// 2. --dry-run --install-service --service-scope user --activate-service performs ZERO mutations.
	t.Run("dry_run_activate_user_scope_zero_mutations", func(t *testing.T) {
		if runtime.GOOS == "openbsd" {
			t.Skip("OpenBSD supports system scope only")
		}
		dryCfg := filepath.Join(dir, "cfg-dry-act")
		drySvc := filepath.Join(dir, "svc-dry-act")
		cmd := exec.Command(bin, "init",
			"--non-interactive",
			"--dry-run",
			"--harnesses", "claude-code",
			"--no-skills",
			"--config-dir", dryCfg,
			"--install-service",
			"--service-scope", "user",
			"--service-dir", drySvc,
			"--activate-service",
			"--json",
		)
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("dry-run activate failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
		}
		var res installer.InstallResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, stdout.String())
		}
		if res.Status != "planned" || res.ServiceActivation == nil || res.ServiceActivation.Action != installer.ServiceActivationDryRun || res.ServiceActivation.Attempted {
			t.Fatalf("unexpected dry-run activation result: %+v", res)
		}
		if _, statErr := os.Lstat(dryCfg); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("dry-run created %s", dryCfg)
		}
		if _, statErr := os.Lstat(drySvc); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("dry-run created %s", drySvc)
		}
	})

	// 3. Non-root system-scope --activate-service writes unit, NEVER invokes sudo,
	// reports partial_failure + refused_privilege in valid JSON, preserves unit on disk, and exits 1.
	t.Run("non_root_system_scope_refuses_without_sudo_preserves_unit", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("test verifies non-root privilege refusal")
		}
		cfgDir := filepath.Join(dir, "cfg-sys-refuse")
		svcDir := filepath.Join(dir, "svc-sys-refuse")

		// Put a sentinel trap `sudo` and `doas` in fakeBin that would create a marker file if ever called!
		trapMarker := filepath.Join(dir, "sudo-was-called")
		for _, tool := range []string{"sudo", "doas"} {
			script := "#!/bin/sh\necho called > " + trapMarker + "\nexit 0\n"
			p := filepath.Join(fakeBin, tool)
			if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		cmd := exec.Command(bin, "init",
			"--non-interactive",
			"--harnesses", "claude-code",
			"--no-skills",
			"--config-dir", cfgDir,
			"--install-service",
			"--service-scope", "system",
			"--service-dir", svcDir,
			"--activate-service",
			"--json",
		)
		cmd.Env = makeIsolatedEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFile)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			t.Fatalf("non-root system-scope --activate-service expected exit 1, got exit 0\nstdout:\n%s", stdout.String())
		}
		if _, statErr := os.Lstat(trapMarker); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("SECURITY VIOLATION: sudo/doas was invoked during --activate-service!")
		}

		var res installer.InstallResult
		if jsonErr := json.Unmarshal(stdout.Bytes(), &res); jsonErr != nil {
			t.Fatalf("partial-failure stdout must be valid JSON: %v\nstdout:\n%s\nstderr:\n%s", jsonErr, stdout.String(), stderr.String())
		}
		if res.Status != "partial_failure" {
			t.Fatalf("status = %q, want partial_failure", res.Status)
		}
		if res.Service == nil || !res.Service.Written {
			t.Fatalf("expected service.written=true, got %+v", res.Service)
		}
		if res.ServiceActivation == nil || res.ServiceActivation.Action != installer.ServiceActivationRefusedPrivilege || res.ServiceActivation.Attempted || res.ServiceActivation.Active {
			t.Fatalf("unexpected service_activation: %+v", res.ServiceActivation)
		}
		if _, statErr := os.Stat(res.Service.UnitPath); statErr != nil {
			t.Fatalf("written service unit was not preserved at %s: %v", res.Service.UnitPath, statErr)
		}
		if _, err := auth.LoadRegistry(cfgDir); err != nil {
			t.Fatalf("keystore was not preserved on partial activation failure: %v", err)
		}
	})

	// 4. Real-binary Control 6e open-pipe check with wizard + --skills-only wired in.
	t.Run("control_6e_open_pipe_with_wizard_wired", func(t *testing.T) {
		pipeCases := []struct {
			name   string
			args   []string
			wantOK bool
		}{
			{
				name:   "bare_init_wizard_blocked_on_pipe",
				args:   []string{"init", "--config-dir", filepath.Join(dir, "p6e-bare")},
				wantOK: false,
			},
			{
				name:   "skills_only_dry_run_open_pipe",
				args:   []string{"init", "--skills-only", "--dry-run", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p6e-so-dry")},
				wantOK: true,
			},
			{
				name:   "skills_only_apply_open_pipe",
				args:   []string{"init", "--skills-only", "--harnesses", "claude-code", "--config-dir", filepath.Join(dir, "p6e-so-apply")},
				wantOK: true,
			},
		}
		for _, tc := range pipeCases {
			t.Run(tc.name, func(t *testing.T) {
				rPipe, wPipe, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer rPipe.Close()
				defer wPipe.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()

				c := exec.CommandContext(ctx, bin, tc.args...)
				c.Env = makeIsolatedEnv(fakeHome, fakeBin)
				c.Stdin = rPipe
				var outBuf, errBuf bytes.Buffer
				c.Stdout = &outBuf
				c.Stderr = &errBuf
				runErr := c.Run()
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					t.Fatalf("Control 6e violation (%s): blocked on open pipe!\nstdout:\n%s\nstderr:\n%s", tc.name, outBuf.String(), errBuf.String())
				}
				if tc.wantOK && runErr != nil {
					t.Fatalf("%s: expected exit 0, got %v\nstdout:\n%s\nstderr:\n%s", tc.name, runErr, outBuf.String(), errBuf.String())
				}
				if !tc.wantOK && runErr == nil {
					t.Fatalf("%s: expected non-zero exit, got exit 0\nstdout:\n%s", tc.name, outBuf.String())
				}
			})
		}
	})
}
