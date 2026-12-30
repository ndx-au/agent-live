package skills

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// SkillAction classifies the reconciliation decision for one skill consistency unit.
type SkillAction string

const (
	ActionInstall           SkillAction = "install"
	ActionUpgrade           SkillAction = "upgrade"
	ActionUnchanged         SkillAction = "unchanged"
	ActionPreservedModified SkillAction = "preserved_modified"
	ActionPreservedConflict SkillAction = "preserved_conflict"
)

// Manifest is the on-disk owner-only (0600) JSON schema stored at
// <destDir>/.alchat-skills-manifest.json (PRD FR-43).
type Manifest struct {
	SchemaVersion int               `json:"schema_version,omitempty"`
	BundleVersion string            `json:"bundle_version"`
	Harnesses     []string          `json:"harnesses,omitempty"`
	Files         map[string]string `json:"files"`
}

// ReconcileOptions configures optional path-trust context for PlanReconcile /
// ApplyReconcile.
type ReconcileOptions struct {
	// TrustBase is an optional trusted ancestor directory (such as $HOME or
	// $XDG_CONFIG_HOME) below which every intermediate path segment is checked
	// for symlinks.
	TrustBase string

	// Harnesses records the harness IDs associated with this destination for
	// structured reporting.
	Harnesses []string
}

// SkillPlan captures the deterministic reconciliation plan for one skill
// consistency unit.
type SkillPlan struct {
	Skill         string      `json:"skill"`
	Action        SkillAction `json:"action"`
	WriteFiles    []string    `json:"write_files,omitempty"`
	RemoveFiles   []string    `json:"remove_files,omitempty"`
	ConflictFiles []string    `json:"conflict_files,omitempty"`
	ModifiedFiles []string    `json:"modified_files,omitempty"`
	Warning       string      `json:"warning,omitempty"`
}

// ReconcilePlan is the read-only dry-run plan for a single skills destination.
type ReconcilePlan struct {
	DestDir            string      `json:"dest_dir"`
	Harnesses          []string    `json:"harnesses,omitempty"`
	BundleVersion      string      `json:"bundle_version"`
	ManifestPath       string      `json:"manifest_path"`
	ManifestExists     bool        `json:"manifest_exists"`
	WillWriteManifest  bool        `json:"will_write_manifest"`
	DestExists         bool        `json:"dest_exists"`
	LegacyDetected     bool        `json:"legacy_detected"`
	LegacyPath         string      `json:"legacy_path,omitempty"`
	Changed            bool        `json:"changed"`
	Skills             []SkillPlan `json:"skills"`
	Warnings           []string    `json:"warnings,omitempty"`
	nextManifest       *Manifest
	obsoleteFileHashes map[string]string
}

// ReconcileResult is the outcome produced by ApplyReconcile for a single
// destination directory.
type ReconcileResult struct {
	DestDir         string      `json:"dest_dir"`
	Harnesses       []string    `json:"harnesses,omitempty"`
	BundleVersion   string      `json:"bundle_version"`
	ManifestPath    string      `json:"manifest_path"`
	ManifestWritten bool        `json:"manifest_written"`
	LegacyDetected  bool        `json:"legacy_detected"`
	LegacyPath      string      `json:"legacy_path,omitempty"`
	Changed         bool        `json:"changed"`
	Skills          []SkillPlan `json:"skills"`
	Warnings        []string    `json:"warnings,omitempty"`
}

// BatchPlan is the read-only dry-run plan across multiple deduplicated
// destinations and any unsupported/custom harnesses.
type BatchPlan struct {
	BundleVersion string              `json:"bundle_version"`
	Destinations  []ReconcilePlan     `json:"destinations"`
	Unsupported   []UnsupportedTarget `json:"unsupported,omitempty"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// BatchResult is the aggregated outcome of ApplyTargets across multiple
// deduplicated destinations.
type BatchResult struct {
	BundleVersion string              `json:"bundle_version"`
	Destinations  []ReconcileResult   `json:"destinations"`
	Unsupported   []UnsupportedTarget `json:"unsupported,omitempty"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// PlanReconcile inspects destDir strictly read-only and computes the exact
// reconciliation plan without creating directories or modifying files.
func PlanReconcile(bundle *Bundle, destDir string, opts ReconcileOptions) (*ReconcilePlan, error) {
	if bundle == nil || len(bundle.Skills) == 0 {
		return nil, fmt.Errorf("%w: empty bundle", ErrInvalidBundle)
	}
	if err := validateDestPathSyntax(destDir); err != nil {
		return nil, err
	}
	destClean := filepath.Clean(destDir)
	manifestPath := filepath.Join(destClean, ManifestFilename)

	rootFD, destExists, err := openExistingDestDir(destClean, opts.TrustBase)
	if err != nil {
		return nil, err
	}
	if destExists {
		defer closeFD(rootFD)
	}

	plan := &ReconcilePlan{
		DestDir:            destClean,
		Harnesses:          append([]string(nil), opts.Harnesses...),
		BundleVersion:      bundle.Version,
		ManifestPath:       manifestPath,
		DestExists:         destExists,
		Skills:             make([]SkillPlan, 0, len(bundle.Skills)),
		obsoleteFileHashes: make(map[string]string),
	}

	var prevManifest *Manifest
	if destExists {
		// Warn on legacy alchat directory without following symlinks or deleting it.
		legacyExists, legErr := entryExistsNoFollow(rootFD, LegacySkillDir)
		if legErr != nil {
			return nil, fmt.Errorf("%w: stat legacy %q: %v", ErrUnsafeTarget, filepath.Join(destClean, LegacySkillDir), legErr)
		}
		if legacyExists {
			plan.LegacyDetected = true
			plan.LegacyPath = filepath.Join(destClean, LegacySkillDir)
			plan.Warnings = append(plan.Warnings, fmt.Sprintf(
				"stale legacy %q skill detected at %s; remove it manually after verifying the canonical al-chat-* skills (never auto-deleted)",
				LegacySkillDir, plan.LegacyPath,
			))
		}

		// Load and strictly validate existing manifest (owner-only 0600, non-symlink, valid JSON).
		rawManifest, exists, readErr := readRelFileNoFollow(rootFD, destClean, ManifestFilename, true)
		if readErr != nil {
			return nil, readErr
		}
		if exists {
			parsed, parseErr := parseManifestStrict(rawManifest, manifestPath)
			if parseErr != nil {
				return nil, parseErr
			}
			prevManifest = parsed
			plan.ManifestExists = true
		}
	}

	prevFiles := map[string]string{}
	if prevManifest != nil {
		prevFiles = prevManifest.Files
	}

	// Build nextManifest starting with any unrelated non-bundle entries preserved untouched.
	bundleSkillSet := make(map[string]struct{}, len(bundle.Skills))
	for _, s := range bundle.Skills {
		bundleSkillSet[s.Name] = struct{}{}
	}
	nextFiles := make(map[string]string)
	for rel, hash := range prevFiles {
		skillName := strings.SplitN(rel, "/", 2)[0]
		if _, inBundle := bundleSkillSet[skillName]; !inBundle {
			nextFiles[rel] = hash
		}
	}

	for _, skill := range bundle.Skills {
		sp, skillNextEntries, skillObsolete, skillErr := planSkillUnit(rootFD, destClean, destExists, skill, prevFiles)
		if skillErr != nil {
			return nil, skillErr
		}
		plan.Skills = append(plan.Skills, sp)
		if sp.Warning != "" {
			plan.Warnings = append(plan.Warnings, sp.Warning)
		}
		for k, v := range skillNextEntries {
			nextFiles[k] = v
		}
		for k, v := range skillObsolete {
			plan.obsoleteFileHashes[k] = v
		}
		if sp.Action == ActionInstall || sp.Action == ActionUpgrade {
			plan.Changed = true
		}
	}

	// Only write a manifest if we have managed entries or already had a manifest
	// whose content/version needs updating. Never create an empty manifest when
	// all skills conflicted with unmanaged files on a manifest-less target.
	if len(nextFiles) > 0 || prevManifest != nil {
		var prevHarnesses []string
		if prevManifest != nil {
			prevHarnesses = prevManifest.Harnesses
		}
		nextManifest := &Manifest{
			SchemaVersion: ManifestSchemaVersion,
			BundleVersion: bundle.Version,
			Harnesses:     mergeSortedHarnesses(prevHarnesses, opts.Harnesses),
			Files:         nextFiles,
		}
		plan.nextManifest = nextManifest
		if !manifestsEqual(prevManifest, nextManifest) {
			plan.WillWriteManifest = true
			plan.Changed = true
		}
	}

	return plan, nil
}

// ApplyReconcile executes PlanReconcile and atomically applies all planned
// installations, upgrades, and 0600 manifest updates to destDir. On any
// preflight safety or corrupt-manifest violation, it fails closed with zero
// filesystem mutations.
func ApplyReconcile(bundle *Bundle, destDir string, opts ReconcileOptions) (*ReconcileResult, error) {
	plan, err := PlanReconcile(bundle, destDir, opts)
	if err != nil {
		return nil, err
	}

	res := &ReconcileResult{
		DestDir:        plan.DestDir,
		Harnesses:      append([]string(nil), plan.Harnesses...),
		BundleVersion:  plan.BundleVersion,
		ManifestPath:   plan.ManifestPath,
		LegacyDetected: plan.LegacyDetected,
		LegacyPath:     plan.LegacyPath,
		Changed:        false,
		Skills:         append([]SkillPlan(nil), plan.Skills...),
		Warnings:       append([]string(nil), plan.Warnings...),
	}

	// Pure no-op when nothing needs to be written (true idempotency).
	if !plan.Changed {
		return res, nil
	}

	rootFD, err := ensureDestDir(plan.DestDir, opts.TrustBase)
	if err != nil {
		return nil, err
	}
	defer closeFD(rootFD)

	fileMap := bundle.FileMap()

	for _, sp := range plan.Skills {
		if sp.Action != ActionInstall && sp.Action != ActionUpgrade {
			continue
		}
		for _, rel := range sp.WriteFiles {
			sf, ok := fileMap[rel]
			if !ok {
				return nil, fmt.Errorf("%w: planned file %q missing from bundle", ErrInvalidBundle, rel)
			}
			if err := writeRelFileAtomicNoFollow(rootFD, plan.DestDir, rel, sf.Content, skillFileMode); err != nil {
				return nil, err
			}
			res.Changed = true
		}
		for _, rel := range sp.RemoveFiles {
			expectedHash := plan.obsoleteFileHashes[rel]
			diskBytes, exists, rErr := readRelFileNoFollow(rootFD, plan.DestDir, rel, false)
			if rErr != nil {
				return nil, rErr
			}
			if exists && sha256Hex(diskBytes) == expectedHash {
				if rmErr := removeRelFileNoFollow(rootFD, plan.DestDir, rel); rmErr != nil {
					return nil, rmErr
				}
				res.Changed = true
			}
		}
	}

	if plan.WillWriteManifest && plan.nextManifest != nil {
		raw, mErr := marshalManifest(plan.nextManifest)
		if mErr != nil {
			return nil, fmt.Errorf("marshal skills manifest: %w", mErr)
		}
		if wErr := writeRelFileAtomicNoFollow(rootFD, plan.DestDir, ManifestFilename, raw, manifestFileMode); wErr != nil {
			return nil, wErr
		}
		res.ManifestWritten = true
		res.Changed = true
	}

	return res, nil
}

// PlanTargets computes a read-only dry-run plan across every deduplicated
// destination in resolution.
func PlanTargets(bundle *Bundle, resolution *TargetResolution) (*BatchPlan, error) {
	if bundle == nil || len(bundle.Skills) == 0 {
		return nil, fmt.Errorf("%w: empty bundle", ErrInvalidBundle)
	}
	if resolution == nil {
		return nil, fmt.Errorf("%w: nil target resolution", ErrUnsafeTarget)
	}
	bp := &BatchPlan{
		BundleVersion: bundle.Version,
		Destinations:  make([]ReconcilePlan, 0, len(resolution.Destinations)),
		Unsupported:   append([]UnsupportedTarget(nil), resolution.Unsupported...),
	}
	for _, u := range resolution.Unsupported {
		bp.Warnings = append(bp.Warnings, fmt.Sprintf("harness %q: %s", u.Harness, u.Reason))
	}
	for _, dest := range resolution.Destinations {
		p, err := PlanReconcile(bundle, dest.Dir, ReconcileOptions{
			TrustBase: dest.TrustBase,
			Harnesses: dest.Harnesses,
		})
		if err != nil {
			return nil, fmt.Errorf("destination %s (%s): %w", dest.Dir, strings.Join(dest.Harnesses, ","), err)
		}
		bp.Destinations = append(bp.Destinations, *p)
		bp.Warnings = append(bp.Warnings, p.Warnings...)
	}
	return bp, nil
}

// ApplyTargets reconciles every deduplicated destination in resolution.
func ApplyTargets(bundle *Bundle, resolution *TargetResolution) (*BatchResult, error) {
	if bundle == nil || len(bundle.Skills) == 0 {
		return nil, fmt.Errorf("%w: empty bundle", ErrInvalidBundle)
	}
	if resolution == nil {
		return nil, fmt.Errorf("%w: nil target resolution", ErrUnsafeTarget)
	}
	br := &BatchResult{
		BundleVersion: bundle.Version,
		Destinations:  make([]ReconcileResult, 0, len(resolution.Destinations)),
		Unsupported:   append([]UnsupportedTarget(nil), resolution.Unsupported...),
	}
	for _, u := range resolution.Unsupported {
		br.Warnings = append(br.Warnings, fmt.Sprintf("harness %q: %s", u.Harness, u.Reason))
	}
	for _, dest := range resolution.Destinations {
		r, err := ApplyReconcile(bundle, dest.Dir, ReconcileOptions{
			TrustBase: dest.TrustBase,
			Harnesses: dest.Harnesses,
		})
		if err != nil {
			return nil, fmt.Errorf("destination %s (%s): %w", dest.Dir, strings.Join(dest.Harnesses, ","), err)
		}
		br.Destinations = append(br.Destinations, *r)
		br.Warnings = append(br.Warnings, r.Warnings...)
	}
	return br, nil
}

// planSkillUnit evaluates one skill directory as a single consistency unit so
// a drifted or conflicting file never produces a mixed-revision skill.
func planSkillUnit(
	rootFD int,
	destDir string,
	destExists bool,
	skill SkillSpec,
	prevFiles map[string]string,
) (SkillPlan, map[string]string, map[string]string, error) {
	sp := SkillPlan{
		Skill: skill.Name,
	}

	// Collect any previously managed entries belonging to this skill.
	prefix := skill.Name + "/"
	prevSkillEntries := make(map[string]string)
	for rel, hash := range prevFiles {
		if strings.HasPrefix(rel, prefix) {
			prevSkillEntries[rel] = hash
		}
	}

	if !destExists {
		sp.Action = ActionInstall
		nextEntries := make(map[string]string, len(skill.Files))
		for _, sf := range skill.Files {
			sp.WriteFiles = append(sp.WriteFiles, sf.RelPath)
			nextEntries[sf.RelPath] = sf.SHA256
		}
		return sp, nextEntries, nil, nil
	}

	// Verify skill directory itself (if present) is not a symlink or unsafe.
	if _, err := validateSkillSubdirNoFollow(rootFD, destDir, skill.Name); err != nil {
		return SkillPlan{}, nil, nil, err
	}

	embeddedSet := make(map[string]struct{}, len(skill.Files))
	var (
		writeFiles    []string
		upgradeCount  int
		missingCount  int
		modifiedFiles []string
		conflictFiles []string
		removeFiles   []string
		obsoleteMap   = make(map[string]string)
	)

	for _, sf := range skill.Files {
		embeddedSet[sf.RelPath] = struct{}{}
		prevHash, wasManaged := prevSkillEntries[sf.RelPath]

		diskBytes, exists, err := readRelFileNoFollow(rootFD, destDir, sf.RelPath, false)
		if err != nil {
			return SkillPlan{}, nil, nil, err
		}
		if !exists {
			missingCount++
			writeFiles = append(writeFiles, sf.RelPath)
			continue
		}

		diskHash := sha256Hex(diskBytes)
		switch {
		case diskHash == sf.SHA256:
			// Already identical to embedded content: no-op.
		case wasManaged && diskHash == prevHash:
			// Matches previously recorded managed hash: clean upgrade.
			upgradeCount++
			writeFiles = append(writeFiles, sf.RelPath)
		case wasManaged:
			// Managed file was modified locally: preserve and warn.
			modifiedFiles = append(modifiedFiles, sf.RelPath)
		default:
			// Present without matching manifest entry and differs from embedded: preserve and warn.
			conflictFiles = append(conflictFiles, sf.RelPath)
		}
	}

	// Inspect obsolete previously-managed files belonging to this skill.
	obsoletePaths := make([]string, 0)
	for rel := range prevSkillEntries {
		if _, stillPresent := embeddedSet[rel]; !stillPresent {
			obsoletePaths = append(obsoletePaths, rel)
		}
	}
	sort.Strings(obsoletePaths)

	for _, rel := range obsoletePaths {
		prevHash := prevSkillEntries[rel]
		diskBytes, exists, err := readRelFileNoFollow(rootFD, destDir, rel, false)
		if err != nil {
			return SkillPlan{}, nil, nil, err
		}
		if !exists {
			continue
		}
		if sha256Hex(diskBytes) == prevHash {
			removeFiles = append(removeFiles, rel)
			obsoleteMap[rel] = prevHash
		} else {
			modifiedFiles = append(modifiedFiles, rel)
		}
	}

	// Consistency-unit decision: any modified or conflicting file preserves the
	// ENTIRE skill untouched and retains only prior manifest entries unchanged.
	if len(modifiedFiles) > 0 {
		sort.Strings(modifiedFiles)
		sp.Action = ActionPreservedModified
		sp.ModifiedFiles = modifiedFiles
		if len(conflictFiles) > 0 {
			sort.Strings(conflictFiles)
			sp.ConflictFiles = conflictFiles
		}
		sp.Warning = fmt.Sprintf(
			"preserving skill %q: locally modified managed file(s) %s (not overwritten)",
			skill.Name, strings.Join(modifiedFiles, ", "),
		)
		return sp, copyStringMap(prevSkillEntries), nil, nil
	}

	if len(conflictFiles) > 0 {
		sort.Strings(conflictFiles)
		sp.Action = ActionPreservedConflict
		sp.ConflictFiles = conflictFiles
		sp.Warning = fmt.Sprintf(
			"preserving skill %q: unmanaged conflicting file(s) %s (not overwritten)",
			skill.Name, strings.Join(conflictFiles, ", "),
		)
		return sp, copyStringMap(prevSkillEntries), nil, nil
	}

	nextEntries := make(map[string]string, len(skill.Files))
	for _, sf := range skill.Files {
		nextEntries[sf.RelPath] = sf.SHA256
	}

	if len(writeFiles) == 0 && len(removeFiles) == 0 {
		sp.Action = ActionUnchanged
		return sp, nextEntries, nil, nil
	}

	sort.Strings(writeFiles)
	sort.Strings(removeFiles)
	sp.WriteFiles = writeFiles
	sp.RemoveFiles = removeFiles

	if upgradeCount > 0 || len(removeFiles) > 0 || (len(prevSkillEntries) > 0 && missingCount < len(skill.Files)) {
		sp.Action = ActionUpgrade
	} else {
		sp.Action = ActionInstall
	}

	return sp, nextEntries, obsoleteMap, nil
}

func parseManifestStrict(raw []byte, path string) (*Manifest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", ErrCorruptManifest, path)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: parse %s: %v", ErrCorruptManifest, path, err)
	}
	// Reject trailing non-whitespace tokens.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing content in %s", ErrCorruptManifest, path)
	}
	if m.SchemaVersion != 0 && m.SchemaVersion != ManifestSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %d in %s", ErrCorruptManifest, m.SchemaVersion, path)
	}
	if strings.TrimSpace(m.BundleVersion) == "" {
		return nil, fmt.Errorf("%w: missing bundle_version in %s", ErrCorruptManifest, path)
	}
	for _, h := range m.Harnesses {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" || trimmed != h || strings.ContainsAny(h, "/\\\x00") {
			return nil, fmt.Errorf("%w: invalid harness entry %q in %s", ErrCorruptManifest, h, path)
		}
	}
	if m.Files == nil {
		return nil, fmt.Errorf("%w: missing files map in %s", ErrCorruptManifest, path)
	}
	for rel, hash := range m.Files {
		if err := validateRelSkillPath(rel, ""); err != nil {
			return nil, fmt.Errorf("%w: invalid file path %q in %s: %v", ErrCorruptManifest, rel, path, err)
		}
		if !isLowerHexSHA256(hash) {
			return nil, fmt.Errorf("%w: invalid sha256 digest for %q in %s", ErrCorruptManifest, rel, path)
		}
	}
	return &m, nil
}

func marshalManifest(m *Manifest) ([]byte, error) {
	out := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		BundleVersion: m.BundleVersion,
		Harnesses:     append([]string(nil), m.Harnesses...),
		Files:         m.Files,
	}
	if out.Files == nil {
		out.Files = map[string]string{}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func manifestsEqual(a, b *Manifest) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.BundleVersion != b.BundleVersion || len(a.Files) != len(b.Files) {
		return false
	}
	if !slices.Equal(a.Harnesses, b.Harnesses) {
		return false
	}
	for k, v := range a.Files {
		if b.Files[k] != v {
			return false
		}
	}
	return true
}

func mergeSortedHarnesses(prev, current []string) []string {
	if len(prev) == 0 && len(current) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(prev)+len(current))
	out := make([]string, 0, len(prev)+len(current))
	for _, list := range [][]string{prev, current} {
		for _, raw := range list {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
