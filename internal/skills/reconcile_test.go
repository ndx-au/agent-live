package skills

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	deployskills "github.com/ndx-au/agent-live/deploy/skills"
)

func makeTestBundle(t *testing.T, files map[string]string, names []string) *Bundle {
	t.Helper()
	mfs := fstest.MapFS{}
	for p, content := range files {
		mfs[p] = &fstest.MapFile{
			Data: []byte(content),
			Mode: 0o644,
		}
	}
	b, err := NewBundleFromFS(mfs, names)
	if err != nil {
		t.Fatalf("NewBundleFromFS() error: %v", err)
	}
	return b
}

func readManifestJSON(t *testing.T, path string) Manifest {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read manifest %q: %v", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal manifest %q: %v", path, err)
	}
	return m
}

func TestEmbeddedBundleMatchesCanonicalFiveSkillsAndExcludesLegacy(t *testing.T) {
	b, err := EmbeddedBundle()
	if err != nil {
		t.Fatalf("EmbeddedBundle() error: %v", err)
	}
	wantNames := []string{
		"al-chat-orchestrator",
		"al-chat-liaison",
		"al-chat-setup",
		"al-chat-ops",
		"al-chat-wargame",
	}
	if !reflect.DeepEqual(b.SkillNames(), wantNames) {
		t.Fatalf("SkillNames() = %v, want %v", b.SkillNames(), wantNames)
	}
	if b.Version != deployskills.BundleVersion() {
		t.Fatalf("Bundle.Version = %q, want %q", b.Version, deployskills.BundleVersion())
	}
	files := b.FileMap()
	for _, name := range wantNames {
		sf, ok := files[name+"/SKILL.md"]
		if !ok {
			t.Fatalf("missing %s/SKILL.md in embedded bundle", name)
		}
		if !isLowerHexSHA256(sf.SHA256) {
			t.Fatalf("invalid SHA256 %q for %s", sf.SHA256, sf.RelPath)
		}
		raw, err := deployskills.ReadFile(sf.RelPath)
		if err != nil {
			t.Fatalf("deployskills.ReadFile(%q): %v", sf.RelPath, err)
		}
		if !bytes.Equal(sf.Content, raw) {
			t.Fatalf("content mismatch for %q", sf.RelPath)
		}
	}
	for rel := range files {
		if strings.HasPrefix(rel, LegacySkillDir+"/") || rel == LegacySkillDir {
			t.Fatalf("legacy skill path %q must not exist in EmbeddedBundle", rel)
		}
	}

	// Invalid bundle inputs must fail closed.
	if _, err := NewBundleFromFS(nil, wantNames); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle for nil fs, got %v", err)
	}
	if _, err := NewBundleFromFS(fstest.MapFS{}, nil); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle for empty skill list, got %v", err)
	}
	legacyFS := fstest.MapFS{
		"alchat/SKILL.md": {Data: []byte("legacy")},
	}
	if _, err := NewBundleFromFS(legacyFS, []string{"alchat"}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle for legacy alchat skill, got %v", err)
	}
	noSkillMD := fstest.MapFS{
		"al-chat-ops/notes.md": {Data: []byte("no SKILL.md")},
	}
	if _, err := NewBundleFromFS(noSkillMD, []string{"al-chat-ops"}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle when SKILL.md missing, got %v", err)
	}
}

func TestResolveTargetsStandardMappingDeduplicationAndUnsupported(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	xdg := filepath.Join(t.TempDir(), "xdg-config")

	res, err := ResolveTargets(
		[]string{
			"claude-code",
			"codex",
			"antigravity",
			"pi",
			"hermes",
			"opencode",
			"cursor",
			"codex", // duplicate
			"custom-agent",
			"my-bot",
		},
		TargetOptions{
			HomeDir:       home,
			XDGConfigHome: xdg,
		},
	)
	if err != nil {
		t.Fatalf("ResolveTargets() error: %v", err)
	}

	// 7 standard harnesses -> 6 deduplicated directories (codex + pi share ~/.agents/skills).
	wantDests := []TargetDestination{
		{Dir: filepath.Join(home, ".claude", "skills"), Harnesses: []string{"claude-code"}, TrustBase: home},
		{Dir: filepath.Join(home, ".agents", "skills"), Harnesses: []string{"codex", "pi"}, TrustBase: home},
		{Dir: filepath.Join(home, ".gemini", "antigravity-cli", "skills"), Harnesses: []string{"antigravity"}, TrustBase: home},
		{Dir: filepath.Join(home, ".hermes", "skills"), Harnesses: []string{"hermes"}, TrustBase: home},
		{Dir: filepath.Join(xdg, "opencode", "skills"), Harnesses: []string{"opencode"}, TrustBase: xdg},
		{Dir: filepath.Join(home, ".cursor", "skills"), Harnesses: []string{"cursor"}, TrustBase: home},
	}
	if !reflect.DeepEqual(res.Destinations, wantDests) {
		t.Fatalf("Destinations =\n%+v\nwant:\n%+v", res.Destinations, wantDests)
	}

	if len(res.Unsupported) != 2 || res.Unsupported[0].Harness != "custom-agent" || res.Unsupported[1].Harness != "my-bot" {
		t.Fatalf("unexpected Unsupported: %+v", res.Unsupported)
	}

	// Relative XDG_CONFIG_HOME is ignored per XDG spec and falls back to <home>/.config.
	resDefaultXDG, err := ResolveTargets([]string{"opencode"}, TargetOptions{
		HomeDir:       home,
		XDGConfigHome: "relative/path",
	})
	if err != nil {
		t.Fatalf("ResolveTargets(relative xdg) error: %v", err)
	}
	wantOC := filepath.Join(home, ".config", "opencode", "skills")
	if len(resDefaultXDG.Destinations) != 1 || resDefaultXDG.Destinations[0].Dir != wantOC {
		t.Fatalf("opencode default XDG dest = %+v, want %q", resDefaultXDG.Destinations, wantOC)
	}
}

func TestPlanReconcileDryRunIsStrictlyReadOnly(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatalf("EmbeddedBundle(): %v", err)
	}
	base := t.TempDir()
	dest := filepath.Join(base, "home", ".claude", "skills")

	plan, err := PlanReconcile(bundle, dest, ReconcileOptions{
		TrustBase: filepath.Join(base, "home"),
		Harnesses: []string{"claude-code"},
	})
	if err != nil {
		t.Fatalf("PlanReconcile() error: %v", err)
	}
	if plan.DestExists {
		t.Fatal("expected DestExists == false")
	}
	if !plan.Changed || !plan.WillWriteManifest {
		t.Fatalf("expected Changed and WillWriteManifest true, got %+v", plan)
	}
	if len(plan.Skills) != 5 {
		t.Fatalf("planned skill count = %d, want 5", len(plan.Skills))
	}
	for _, sp := range plan.Skills {
		if sp.Action != ActionInstall {
			t.Fatalf("skill %q action = %q, want %q", sp.Skill, sp.Action, ActionInstall)
		}
	}
	// Dry-run MUST NOT create even the intermediate directory.
	if _, statErr := os.Lstat(filepath.Join(base, "home")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("PlanReconcile mutated filesystem: stat(home) = %v", statErr)
	}
}

func TestApplyReconcileFreshInstallIdempotencyAndPermissions(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatalf("EmbeddedBundle(): %v", err)
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(home, ".claude", "skills")

	res1, err := ApplyReconcile(bundle, dest, ReconcileOptions{
		TrustBase: home,
		Harnesses: []string{"claude-code"},
	})
	if err != nil {
		t.Fatalf("first ApplyReconcile() error: %v", err)
	}
	if !res1.Changed || !res1.ManifestWritten {
		t.Fatalf("expected Changed and ManifestWritten true, got %+v", res1)
	}
	if len(res1.Warnings) != 0 {
		t.Fatalf("unexpected warnings on fresh install: %v", res1.Warnings)
	}
	for _, sp := range res1.Skills {
		if sp.Action != ActionInstall {
			t.Fatalf("skill %q action = %q, want install", sp.Skill, sp.Action)
		}
	}

	// Verify deterministic permissions under umask 0022.
	destInfo, err := os.Lstat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if got := destInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("dest dir mode = %04o, want 0700", got)
	}

	manifestPath := filepath.Join(dest, ManifestFilename)
	mInfo, err := os.Lstat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := mInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("manifest mode = %04o, want 0600", got)
	}
	manifest := readManifestJSON(t, manifestPath)
	if manifest.BundleVersion != bundle.Version {
		t.Fatalf("manifest bundle_version = %q, want %q", manifest.BundleVersion, bundle.Version)
	}
	if len(manifest.Files) != len(bundle.FileMap()) {
		t.Fatalf("manifest files count = %d, want %d", len(manifest.Files), len(bundle.FileMap()))
	}

	for _, sf := range bundle.FileMap() {
		full := filepath.Join(dest, filepath.FromSlash(sf.RelPath))
		fi, err := os.Lstat(full)
		if err != nil {
			t.Fatalf("stat installed %q: %v", full, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("installed skill file %q mode = %04o, want 0600", full, fi.Mode().Perm())
		}
		gotBytes, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, sf.Content) {
			t.Fatalf("installed %q content differs from embedded bundle", full)
		}
		if manifest.Files[sf.RelPath] != sf.SHA256 {
			t.Fatalf("manifest hash for %q = %q, want %q", sf.RelPath, manifest.Files[sf.RelPath], sf.SHA256)
		}
	}

	// Ensure legacy alchat was NOT installed.
	if _, err := os.Lstat(filepath.Join(dest, LegacySkillDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy alchat directory must not be installed, stat err=%v", err)
	}

	// Second run MUST be a strict idempotent no-op with zero manifest rewrites.
	origModTime := mInfo.ModTime()
	res2, err := ApplyReconcile(bundle, dest, ReconcileOptions{
		TrustBase: home,
		Harnesses: []string{"claude-code"},
	})
	if err != nil {
		t.Fatalf("second ApplyReconcile() error: %v", err)
	}
	if res2.Changed || res2.ManifestWritten {
		t.Fatalf("expected second run no-op, got %+v", res2)
	}
	for _, sp := range res2.Skills {
		if sp.Action != ActionUnchanged {
			t.Fatalf("second run skill %q action = %q, want unchanged", sp.Skill, sp.Action)
		}
	}
	mInfo2, err := os.Lstat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(mInfo, mInfo2) || !mInfo2.ModTime().Equal(origModTime) {
		t.Fatalf("manifest was unexpectedly rewritten on idempotent run")
	}
}

func TestApplyReconcileUpgradeUnmodifiedAndObsoleteFileCleanup(t *testing.T) {
	names := []string{"al-chat-orchestrator", "al-chat-ops"}
	v1 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md":            "orchestrator v1\n",
		"al-chat-orchestrator/references/keep.md":  "keep v1\n",
		"al-chat-orchestrator/references/stale.md": "stale v1\n",
		"al-chat-ops/SKILL.md":                     "ops v1\n",
	}, names)
	v2 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md":           "orchestrator v2\n",
		"al-chat-orchestrator/references/keep.md": "keep v2\n",
		"al-chat-orchestrator/references/new.md":  "new v2\n",
		"al-chat-ops/SKILL.md":                    "ops v1\n", // unchanged in v2
	}, names)

	dest := filepath.Join(t.TempDir(), "skills")
	if _, err := ApplyReconcile(v1, dest, ReconcileOptions{}); err != nil {
		t.Fatalf("apply v1: %v", err)
	}

	res2, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("apply v2: %v", err)
	}
	if !res2.Changed || !res2.ManifestWritten {
		t.Fatalf("expected v2 upgrade changes, got %+v", res2)
	}
	if res2.Skills[0].Action != ActionUpgrade {
		t.Fatalf("orchestrator action = %q, want upgrade", res2.Skills[0].Action)
	}
	if res2.Skills[1].Action != ActionUnchanged {
		t.Fatalf("ops action = %q, want unchanged", res2.Skills[1].Action)
	}

	// Verify upgraded files, new file, and removed obsolete file.
	gotSkill, err := os.ReadFile(filepath.Join(dest, "al-chat-orchestrator", "SKILL.md"))
	if err != nil || string(gotSkill) != "orchestrator v2\n" {
		t.Fatalf("orchestrator SKILL.md = %q, err=%v", gotSkill, err)
	}
	gotNew, err := os.ReadFile(filepath.Join(dest, "al-chat-orchestrator", "references", "new.md"))
	if err != nil || string(gotNew) != "new v2\n" {
		t.Fatalf("references/new.md = %q, err=%v", gotNew, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "al-chat-orchestrator", "references", "stale.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete stale.md should have been removed, err=%v", err)
	}

	manifest := readManifestJSON(t, filepath.Join(dest, ManifestFilename))
	if manifest.BundleVersion != v2.Version {
		t.Fatalf("manifest version = %q, want %q", manifest.BundleVersion, v2.Version)
	}
	if _, exists := manifest.Files["al-chat-orchestrator/references/stale.md"]; exists {
		t.Fatal("obsolete stale.md must be dropped from manifest")
	}

	// Re-applying v2 is a pure no-op.
	res3, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("re-apply v2: %v", err)
	}
	if res3.Changed || res3.ManifestWritten {
		t.Fatalf("expected no-op after v2 upgrade, got %+v", res3)
	}
}

func TestConsistencyUnitDriftedReferencePreventsMixedRevisionSkill(t *testing.T) {
	names := []string{"al-chat-orchestrator", "al-chat-ops"}
	v1 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md":            "orchestrator v1\n",
		"al-chat-orchestrator/references/guide.md": "guide v1\n",
		"al-chat-ops/SKILL.md":                     "ops v1\n",
	}, names)
	v2 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md":            "orchestrator v2\n",
		"al-chat-orchestrator/references/guide.md": "guide v2\n",
		"al-chat-orchestrator/references/extra.md": "extra v2\n",
		"al-chat-ops/SKILL.md":                     "ops v2\n",
	}, names)

	dest := filepath.Join(t.TempDir(), "skills")
	if _, err := ApplyReconcile(v1, dest, ReconcileOptions{}); err != nil {
		t.Fatalf("apply v1: %v", err)
	}

	// Locally modify ONLY the reference file inside al-chat-orchestrator.
	guidePath := filepath.Join(dest, "al-chat-orchestrator", "references", "guide.md")
	customGuide := "user-customized guide\n"
	if err := os.WriteFile(guidePath, []byte(customGuide), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("apply v2 with drifted ref: %v", err)
	}
	if res.Skills[0].Action != ActionPreservedModified {
		t.Fatalf("orchestrator action = %q, want preserved_modified", res.Skills[0].Action)
	}
	if res.Skills[1].Action != ActionUpgrade {
		t.Fatalf("ops action = %q, want upgrade", res.Skills[1].Action)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected drift warning for modified reference file")
	}

	// Entire al-chat-orchestrator skill MUST remain strictly at v1 + local edit (no mixed revision!).
	gotOrch, _ := os.ReadFile(filepath.Join(dest, "al-chat-orchestrator", "SKILL.md"))
	if string(gotOrch) != "orchestrator v1\n" {
		t.Fatalf("orchestrator SKILL.md was mixed-upgraded to %q", gotOrch)
	}
	gotGuide, _ := os.ReadFile(guidePath)
	if string(gotGuide) != customGuide {
		t.Fatalf("local reference edit lost: got %q", gotGuide)
	}
	if _, err := os.Lstat(filepath.Join(dest, "al-chat-orchestrator", "references", "extra.md")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("extra.md must not be installed into a preserved drifted skill, err=%v", err)
	}

	// Unmodified sibling skill al-chat-ops MUST upgrade cleanly.
	gotOps, _ := os.ReadFile(filepath.Join(dest, "al-chat-ops", "SKILL.md"))
	if string(gotOps) != "ops v2\n" {
		t.Fatalf("al-chat-ops did not upgrade: got %q", gotOps)
	}

	// Manifest MUST retain v1 hashes for al-chat-orchestrator (NEVER custom hash or v2 hash!).
	manifest := readManifestJSON(t, filepath.Join(dest, ManifestFilename))
	v1Files := v1.FileMap()
	if manifest.Files["al-chat-orchestrator/SKILL.md"] != v1Files["al-chat-orchestrator/SKILL.md"].SHA256 {
		t.Fatalf("manifest recorded wrong hash for skipped SKILL.md: %q", manifest.Files["al-chat-orchestrator/SKILL.md"])
	}
	if manifest.Files["al-chat-orchestrator/references/guide.md"] != v1Files["al-chat-orchestrator/references/guide.md"].SHA256 {
		t.Fatalf("manifest recorded modified hash for skipped guide.md: %q", manifest.Files["al-chat-orchestrator/references/guide.md"])
	}
	if manifest.Files["al-chat-orchestrator/references/guide.md"] == sha256Hex([]byte(customGuide)) {
		t.Fatal("manifest must NEVER record locally modified file hash as managed")
	}
	if _, exists := manifest.Files["al-chat-orchestrator/references/extra.md"]; exists {
		t.Fatal("manifest must not record uninstalled extra.md")
	}
}

func TestKnownBadControl6b_ModifiedManagedSkillPreservedAndWarned(t *testing.T) {
	names := []string{"al-chat-orchestrator", "al-chat-ops", "al-chat-liaison"}
	v1 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md": "orch v1\n",
		"al-chat-ops/SKILL.md":          "ops v1\n",
		"al-chat-liaison/SKILL.md":      "liaison v1\n",
	}, names)
	v2 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md": "orch v2\n",
		"al-chat-ops/SKILL.md":          "ops v2\n",
		"al-chat-liaison/SKILL.md":      "liaison v2\n",
	}, names)

	dest := filepath.Join(t.TempDir(), "skills")
	if _, err := ApplyReconcile(v1, dest, ReconcileOptions{}); err != nil {
		t.Fatalf("install v1: %v", err)
	}

	opsPath := filepath.Join(dest, "al-chat-ops", "SKILL.md")
	localEdit := "ops LOCAL CUSTOMIZATION\n"
	if err := os.WriteFile(opsPath, []byte(localEdit), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("apply v2: %v", err)
	}
	if res.Skills[0].Action != ActionUpgrade || res.Skills[1].Action != ActionPreservedModified || res.Skills[2].Action != ActionUpgrade {
		t.Fatalf("unexpected skill actions: %+v", res.Skills)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "al-chat-ops") {
		t.Fatalf("expected drift warning naming al-chat-ops, got %v", res.Warnings)
	}

	gotOps, _ := os.ReadFile(opsPath)
	if string(gotOps) != localEdit {
		t.Fatalf("modified file overwritten: got %q, want %q", gotOps, localEdit)
	}
	gotOrch, _ := os.ReadFile(filepath.Join(dest, "al-chat-orchestrator", "SKILL.md"))
	if string(gotOrch) != "orch v2\n" {
		t.Fatalf("unmodified orchestrator did not upgrade: %q", gotOrch)
	}

	manifest := readManifestJSON(t, filepath.Join(dest, ManifestFilename))
	if manifest.Files["al-chat-ops/SKILL.md"] != v1.FileMap()["al-chat-ops/SKILL.md"].SHA256 {
		t.Fatalf("manifest overwrote skipped file hash: %q", manifest.Files["al-chat-ops/SKILL.md"])
	}

	// Repeat v2 run: local edit STILL preserved and warned, zero writes!
	resAgain, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("repeat v2: %v", err)
	}
	if resAgain.Changed || resAgain.ManifestWritten {
		t.Fatalf("repeat v2 should make no writes, got %+v", resAgain)
	}
	if resAgain.Skills[1].Action != ActionPreservedModified {
		t.Fatalf("repeat v2 lost preserved_modified state: %+v", resAgain.Skills[1])
	}
}

func TestKnownBadControl6b_UnmanagedConflictAndMissingManifestPreserved(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "skills")
	conflictDir := filepath.Join(dest, "al-chat-liaison")
	if err := os.MkdirAll(conflictDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unmanaged := "# Custom unmanaged liaison skill\n"
	conflictPath := filepath.Join(conflictDir, "SKILL.md")
	if err := os.WriteFile(conflictPath, []byte(unmanaged), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(bundle, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile with unmanaged conflict error: %v", err)
	}
	got, _ := os.ReadFile(conflictPath)
	if string(got) != unmanaged {
		t.Fatalf("unmanaged file overwritten: got %q, want %q", got, unmanaged)
	}

	var sawConflict bool
	for _, sp := range res.Skills {
		if sp.Skill == "al-chat-liaison" {
			if sp.Action != ActionPreservedConflict {
				t.Fatalf("al-chat-liaison action = %q, want preserved_conflict", sp.Action)
			}
			sawConflict = true
		} else if sp.Action != ActionInstall {
			t.Fatalf("other skill %q action = %q, want install", sp.Skill, sp.Action)
		}
	}
	if !sawConflict {
		t.Fatal("missing al-chat-liaison plan")
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected warning for unmanaged conflicting file")
	}

	manifest := readManifestJSON(t, filepath.Join(dest, ManifestFilename))
	if _, exists := manifest.Files["al-chat-liaison/SKILL.md"]; exists {
		t.Fatal("unmanaged conflicting file must NOT be recorded in manifest")
	}

	// Missing manifest with existing files that differ from new bundle -> preserve ALL and write nothing.
	v1 := makeTestBundle(t, map[string]string{"al-chat-ops/SKILL.md": "v1\n"}, []string{"al-chat-ops"})
	v2 := makeTestBundle(t, map[string]string{"al-chat-ops/SKILL.md": "v2\n"}, []string{"al-chat-ops"})
	dest2 := filepath.Join(t.TempDir(), "skills2")
	if _, err := ApplyReconcile(v1, dest2, ReconcileOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dest2, ManifestFilename)); err != nil {
		t.Fatal(err)
	}
	resMissing, err := ApplyReconcile(v2, dest2, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile missing manifest error: %v", err)
	}
	if resMissing.Changed || resMissing.ManifestWritten {
		t.Fatalf("missing manifest with existing differing file must not overwrite anything: %+v", resMissing)
	}
	if resMissing.Skills[0].Action != ActionPreservedConflict {
		t.Fatalf("expected preserved_conflict, got %+v", resMissing.Skills[0])
	}
	gotV1, _ := os.ReadFile(filepath.Join(dest2, "al-chat-ops", "SKILL.md"))
	if string(gotV1) != "v1\n" {
		t.Fatalf("existing skill overwritten after missing manifest: %q", gotV1)
	}
	if _, err := os.Lstat(filepath.Join(dest2, ManifestFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty manifest should not be created when zero files are managed, err=%v", err)
	}
}

func TestKnownBadControl6b_CorruptInsecureOrSymlinkManifestFailsClosed(t *testing.T) {
	v1 := makeTestBundle(t, map[string]string{"al-chat-ops/SKILL.md": "ops v1\n"}, []string{"al-chat-ops"})
	v2 := makeTestBundle(t, map[string]string{"al-chat-ops/SKILL.md": "ops v2\n"}, []string{"al-chat-ops"})

	cases := []struct {
		name    string
		setup   func(t *testing.T, dest string)
		wantErr error
	}{
		{
			name: "invalid JSON",
			setup: func(t *testing.T, dest string) {
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "empty file",
			setup: func(t *testing.T, dest string) {
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte("   \n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "unknown JSON field",
			setup: func(t *testing.T, dest string) {
				raw := `{"bundle_version":"sha256:abc","files":{},"unexpected":true}`
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "missing files map",
			setup: func(t *testing.T, dest string) {
				raw := `{"bundle_version":"sha256:abc"}`
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "invalid sha256 digest",
			setup: func(t *testing.T, dest string) {
				raw := `{"bundle_version":"sha256:abc","files":{"al-chat-ops/SKILL.md":"not-a-sha256"}}`
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "path traversal in manifest",
			setup: func(t *testing.T, dest string) {
				h := sha256Hex([]byte("x"))
				raw := `{"bundle_version":"sha256:abc","files":{"../escape/SKILL.md":"` + h + `"}}`
				if err := os.WriteFile(filepath.Join(dest, ManifestFilename), []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrCorruptManifest,
		},
		{
			name: "group/world readable 0644 manifest",
			setup: func(t *testing.T, dest string) {
				if err := os.Chmod(filepath.Join(dest, ManifestFilename), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrInsecurePermissions,
		},
		{
			name: "symlink manifest",
			setup: func(t *testing.T, dest string) {
				outside := filepath.Join(t.TempDir(), "real-manifest.json")
				data, err := os.ReadFile(filepath.Join(dest, ManifestFilename))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(outside, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dest, ManifestFilename)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(dest, ManifestFilename)); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrSymlinkRejected,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "skills")
			if _, err := ApplyReconcile(v1, dest, ReconcileOptions{}); err != nil {
				t.Fatalf("seed v1: %v", err)
			}
			tc.setup(t, dest)

			_, err := ApplyReconcile(v2, dest, ReconcileOptions{})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ApplyReconcile() error = %v, want %v", err, tc.wantErr)
			}
			// Existing v1 skill file MUST remain untouched.
			got, readErr := os.ReadFile(filepath.Join(dest, "al-chat-ops", "SKILL.md"))
			if readErr != nil || string(got) != "ops v1\n" {
				t.Fatalf("skill file was modified despite corrupt/unsafe manifest: got %q, err=%v", got, readErr)
			}
		})
	}
}

func TestKnownBadControl6b_SymlinkAndUnsafeTargetsFailClosed(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("symlink destination root", func(t *testing.T) {
		outside := t.TempDir()
		dest := filepath.Join(t.TempDir(), "skills-link")
		if err := os.Symlink(outside, dest); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{}); !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("expected ErrSymlinkRejected, got %v", err)
		}
		entries, _ := os.ReadDir(outside)
		if len(entries) != 0 {
			t.Fatalf("symlink target directory was mutated: %v", entries)
		}
	})

	t.Run("symlink intermediate parent directory", func(t *testing.T) {
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outside, "skills"), 0o700); err != nil {
			t.Fatal(err)
		}
		home := filepath.Join(t.TempDir(), "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(home, ".claude")); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(home, ".claude", "skills")
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{TrustBase: home}); !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("expected ErrSymlinkRejected on symlink parent, got %v", err)
		}
		entries, _ := os.ReadDir(filepath.Join(outside, "skills"))
		if len(entries) != 0 {
			t.Fatalf("outside target mutated through symlink parent: %v", entries)
		}
	})

	t.Run("symlink skill subdirectory", func(t *testing.T) {
		outside := t.TempDir()
		dest := filepath.Join(t.TempDir(), "skills")
		if err := os.MkdirAll(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dest, "al-chat-orchestrator")); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{}); !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("expected ErrSymlinkRejected for symlink skill subdir, got %v", err)
		}
		entries, _ := os.ReadDir(outside)
		if len(entries) != 0 {
			t.Fatalf("symlink subdir target was mutated: %v", entries)
		}
		// Zero other skills or manifest written because preflight failed closed.
		if _, err := os.Lstat(filepath.Join(dest, ManifestFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("manifest must not be written when a skill subdir is a symlink, err=%v", err)
		}
	})

	t.Run("symlink skill file", func(t *testing.T) {
		outsideFile := filepath.Join(t.TempDir(), "victim.md")
		if err := os.WriteFile(outsideFile, []byte("precious\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(t.TempDir(), "skills")
		if err := os.MkdirAll(filepath.Join(dest, "al-chat-ops"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(dest, "al-chat-ops", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{}); !errors.Is(err, ErrSymlinkRejected) {
			t.Fatalf("expected ErrSymlinkRejected for symlink skill file, got %v", err)
		}
		got, _ := os.ReadFile(outsideFile)
		if string(got) != "precious\n" {
			t.Fatalf("symlink target file was overwritten: %q", got)
		}
	})

	t.Run("world-writable destination rejected", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "skills")
		if err := os.MkdirAll(dest, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dest, 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{}); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0777 dest, got %v", err)
		}
	})

	t.Run("unexpected owner rejected", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "skills")
		if err := os.MkdirAll(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		origEUID := currentEUID
		currentEUID = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { currentEUID = origEUID })

		if _, err := PlanReconcile(bundle, dest, ReconcileOptions{}); !errors.Is(err, ErrUnexpectedOwner) {
			t.Fatalf("expected ErrUnexpectedOwner, got %v", err)
		}
	})

	t.Run("path traversal and root destination rejected", func(t *testing.T) {
		badPaths := []string{
			"",
			"relative/skills",
			"/",
			t.TempDir() + "/a/../b",
		}
		for _, p := range badPaths {
			if _, err := PlanReconcile(bundle, p, ReconcileOptions{}); !errors.Is(err, ErrUnsafeTarget) {
				t.Fatalf("PlanReconcile(%q) = %v, want ErrUnsafeTarget", p, err)
			}
		}
	})
}

func TestKnownBadControl6b_LegacyAlchatSkillWarnsWithoutDeletion(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "skills")
	legacyDir := filepath.Join(dest, LegacySkillDir)
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyContent := "# Legacy alchat skill\n"
	legacyFile := filepath.Join(legacyDir, "SKILL.md")
	if err := os.WriteFile(legacyFile, []byte(legacyContent), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(bundle, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile() with legacy alchat error: %v", err)
	}
	if !res.LegacyDetected || res.LegacyPath != legacyDir {
		t.Fatalf("expected LegacyDetected=true and LegacyPath=%q, got %+v", legacyDir, res)
	}
	var sawLegacyWarn bool
	for _, w := range res.Warnings {
		if strings.Contains(w, LegacySkillDir) && strings.Contains(w, "never auto-deleted") {
			sawLegacyWarn = true
			break
		}
	}
	if !sawLegacyWarn {
		t.Fatalf("expected actionable legacy warning, got %v", res.Warnings)
	}

	// Legacy directory and file MUST remain completely intact.
	gotLegacy, err := os.ReadFile(legacyFile)
	if err != nil || string(gotLegacy) != legacyContent {
		t.Fatalf("legacy skill was deleted or modified: got %q, err=%v", gotLegacy, err)
	}

	// All 5 canonical skills MUST still install cleanly, and manifest excludes legacy alchat.
	manifest := readManifestJSON(t, filepath.Join(dest, ManifestFilename))
	for _, name := range CanonicalNames() {
		if _, ok := manifest.Files[name+"/SKILL.md"]; !ok {
			t.Fatalf("missing canonical skill %q in manifest", name)
		}
	}
	if _, ok := manifest.Files["alchat/SKILL.md"]; ok {
		t.Fatal("legacy alchat must not be recorded in manifest")
	}
}

func TestApplyTargetsSharedDirDeduplicationAndRepair(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	resolved, err := ResolveTargets([]string{"claude-code", "codex", "pi", "custom-worker"}, TargetOptions{
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("ResolveTargets(): %v", err)
	}

	plan, err := PlanTargets(bundle, resolved)
	if err != nil {
		t.Fatalf("PlanTargets(): %v", err)
	}
	if len(plan.Destinations) != 2 {
		t.Fatalf("expected 2 deduplicated destinations, got %d", len(plan.Destinations))
	}
	if len(plan.Unsupported) != 1 || plan.Unsupported[0].Harness != "custom-worker" {
		t.Fatalf("unexpected unsupported list: %+v", plan.Unsupported)
	}

	res, err := ApplyTargets(bundle, resolved)
	if err != nil {
		t.Fatalf("ApplyTargets(): %v", err)
	}
	if len(res.Destinations) != 2 {
		t.Fatalf("expected 2 reconciled destinations, got %d", len(res.Destinations))
	}
	if !reflect.DeepEqual(res.Destinations[1].Harnesses, []string{"codex", "pi"}) {
		t.Fatalf("shared destination harnesses = %v, want [codex pi]", res.Destinations[1].Harnesses)
	}

	// Delete one managed file to verify repair reconciliation restores it cleanly.
	deleted := filepath.Join(home, ".agents", "skills", "al-chat-ops", "SKILL.md")
	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	repairRes, err := ApplyTargets(bundle, resolved)
	if err != nil {
		t.Fatalf("repair ApplyTargets(): %v", err)
	}
	if repairRes.Destinations[0].Changed {
		t.Fatal("healthy claude-code destination should remain unchanged during repair")
	}
	if !repairRes.Destinations[1].Changed {
		t.Fatal("shared destination with missing al-chat-ops should be repaired")
	}
	if _, err := os.Stat(deleted); err != nil {
		t.Fatalf("missing al-chat-ops/SKILL.md was not restored: %v", err)
	}
}

func TestConsistencyUnitModifiedObsoleteFilePreservedAndNoMixedRevision(t *testing.T) {
	names := []string{"al-chat-orchestrator"}
	v1 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md":            "orch v1\n",
		"al-chat-orchestrator/references/stale.md": "stale v1\n",
	}, names)
	v2 := makeTestBundle(t, map[string]string{
		"al-chat-orchestrator/SKILL.md": "orch v2\n",
	}, names)

	dest := filepath.Join(t.TempDir(), "skills")
	if _, err := ApplyReconcile(v1, dest, ReconcileOptions{}); err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(dest, "al-chat-orchestrator", "references", "stale.md")
	customStale := "local edits on obsolete file\n"
	if err := os.WriteFile(stalePath, []byte(customStale), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(v2, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile v2 error: %v", err)
	}
	if res.Skills[0].Action != ActionPreservedModified {
		t.Fatalf("expected preserved_modified, got %+v", res.Skills[0])
	}
	gotStale, err := os.ReadFile(stalePath)
	if err != nil || string(gotStale) != customStale {
		t.Fatalf("modified obsolete file lost: got %q, err=%v", gotStale, err)
	}
	gotSkill, err := os.ReadFile(filepath.Join(dest, "al-chat-orchestrator", "SKILL.md"))
	if err != nil || string(gotSkill) != "orch v1\n" {
		t.Fatalf("SKILL.md mixed-upgraded despite modified obsolete file: got %q, err=%v", gotSkill, err)
	}
}

func TestOfflineEmbeddedBundleOutsideRepoCheckout(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	if err := os.Chdir(emptyDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatalf("EmbeddedBundle() outside repo failed: %v", err)
	}
	dest := filepath.Join(emptyDir, "offline-skills")
	res, err := ApplyReconcile(bundle, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile() outside repo failed: %v", err)
	}
	if !res.Changed || !res.ManifestWritten || len(res.Skills) != 5 {
		t.Fatalf("unexpected offline install result: %+v", res)
	}
}

func TestKnownBadControl6b_LegacySymlinkWarnsWithoutFollowingOrDeleting(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "SKILL.md")
	if err := os.WriteFile(outsideFile, []byte("outside legacy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "skills")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyLink := filepath.Join(dest, LegacySkillDir)
	if err := os.Symlink(outside, legacyLink); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyReconcile(bundle, dest, ReconcileOptions{})
	if err != nil {
		t.Fatalf("ApplyReconcile() with legacy symlink failed: %v", err)
	}
	if !res.LegacyDetected {
		t.Fatal("expected LegacyDetected=true for legacy symlink")
	}
	fi, err := os.Lstat(legacyLink)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("legacy symlink was altered or deleted: fi=%v, err=%v", fi, err)
	}
	got, err := os.ReadFile(outsideFile)
	if err != nil || string(got) != "outside legacy\n" {
		t.Fatalf("outside legacy target was altered: %q, err=%v", got, err)
	}
}

func TestP12S01_UPG0775RemediationAndSafeShellQuoting(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("0775 destination emits safely quoted chmod g-w and umask 0002 guidance", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "bob's home")
		dest := filepath.Join(home, ".agents", "skills")
		if err := os.MkdirAll(filepath.Join(home, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dest, 0o775); err != nil {
			t.Fatal(err)
		}

		_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
		if !errors.Is(err, ErrUnsafeTarget) || !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrUnsafeTarget+ErrInsecurePermissions, got %v", err)
		}
		gotDir, gotCmd, ok := ExtractGroupWritableRemediation(err)
		if !ok {
			t.Fatalf("expected GroupWritableDirError remediation for 0775, got %v", err)
		}
		if gotDir != dest {
			t.Fatalf("remediation dir = %q, want %q", gotDir, dest)
		}
		wantCmd := "chmod g-w " + ShellQuote(dest)
		if gotCmd != wantCmd || !strings.Contains(gotCmd, "'\\''") {
			t.Fatalf("remediation cmd = %q, want %q with escaped single quote", gotCmd, wantCmd)
		}
		if !strings.Contains(err.Error(), "umask 0002") || !strings.Contains(err.Error(), "never auto-chmods") || !strings.Contains(err.Error(), wantCmd) {
			t.Fatalf("error missing umask 0002 / no-auto-chmod / command guidance: %v", err)
		}
	})

	t.Run("0775 intermediate user-owned ancestor emits chmod g-w for ancestor", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		agentsDir := filepath.Join(home, ".agents")
		dest := filepath.Join(agentsDir, "skills")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(agentsDir, 0o775); err != nil {
			t.Fatal(err)
		}

		_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
		if !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions, got %v", err)
		}
		gotDir, gotCmd, ok := ExtractGroupWritableRemediation(err)
		if !ok || gotDir != agentsDir || gotCmd != "chmod g-w "+ShellQuote(agentsDir) {
			t.Fatalf("unexpected ancestor remediation: ok=%v dir=%q cmd=%q err=%v", ok, gotDir, gotCmd, err)
		}
	})

	t.Run("0777 world-writable and 0575 missing owner-rwx do not emit chmod g-w", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o777, 0o575} {
			home := filepath.Join(t.TempDir(), "home")
			dest := filepath.Join(home, ".agents", "skills")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dest, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dest, 0o700) })

			_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
			if !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("mode %04o: expected ErrInsecurePermissions, got %v", mode, err)
			}
			if _, cmd, ok := ExtractGroupWritableRemediation(err); ok {
				t.Fatalf("mode %04o must not suggest chmod g-w (%q)", mode, cmd)
			}
		}
	})
}

func TestP12S01_AncestorTrustAudit(t *testing.T) {
	bundle, err := EmbeddedBundle()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("world-writable 0777 ancestor blocks 0775 dest without chmod g-w hint", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		agentsDir := filepath.Join(home, ".agents")
		dest := filepath.Join(agentsDir, "skills")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dest, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(agentsDir, 0o777); err != nil {
			t.Fatal(err)
		}

		_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
		if !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions, got %v", err)
		}
		if _, cmd, ok := ExtractGroupWritableRemediation(err); ok {
			t.Fatalf("unsafe 0777 ancestor must suppress chmod g-w hint on dest, got %q", cmd)
		}
	})

	t.Run("world-writable 0777 ancestor blocks creation when dest is absent", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		agentsDir := filepath.Join(home, ".agents")
		dest := filepath.Join(agentsDir, "skills")
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(agentsDir, 0o777); err != nil {
			t.Fatal(err)
		}

		if _, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home}); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("PlanReconcile expected ErrInsecurePermissions, got %v", err)
		}
		if _, err := ApplyReconcile(bundle, dest, ReconcileOptions{TrustBase: home}); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("ApplyReconcile expected ErrInsecurePermissions, got %v", err)
		}
		if _, statErr := os.Lstat(dest); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("dest must not be created under unsafe ancestor: %v", statErr)
		}
	})

	t.Run("foreign-owned ancestor fails closed with ErrUnexpectedOwner", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "home")
		agentsDir := filepath.Join(home, ".agents")
		dest := filepath.Join(agentsDir, "skills")
		if err := os.MkdirAll(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		origEUID := currentEUID
		currentEUID = func() int { return os.Geteuid() + 1 }
		t.Cleanup(func() { currentEUID = origEUID })

		_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
		if !errors.Is(err, ErrUnexpectedOwner) {
			t.Fatalf("expected ErrUnexpectedOwner, got %v", err)
		}
		if _, cmd, ok := ExtractGroupWritableRemediation(err); ok {
			t.Fatalf("foreign-owned ancestor must not emit chmod g-w: %q", cmd)
		}
	})

	t.Run("0777 ancestor above TrustBase fails closed", func(t *testing.T) {
		outer := filepath.Join(t.TempDir(), "outer")
		home := filepath.Join(outer, "home")
		dest := filepath.Join(home, ".agents", "skills")
		if err := os.MkdirAll(dest, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outer, 0o777); err != nil {
			t.Fatal(err)
		}

		_, err := PlanReconcile(bundle, dest, ReconcileOptions{TrustBase: home})
		if !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0777 outer ancestor, got %v", err)
		}
		if _, cmd, ok := ExtractGroupWritableRemediation(err); ok {
			t.Fatalf("0777 outer ancestor must not emit chmod g-w: %q", cmd)
		}
	})
}
