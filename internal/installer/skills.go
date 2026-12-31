package installer

import (
	"fmt"
	"strings"

	"github.com/ndx-au/agent-live/internal/skills"
)

// PlannedSkills describes the read-only embedded five-skill reconciliation
// plan attached to InstallPlan (FR-43).
type PlannedSkills struct {
	Skipped       bool                       `json:"skipped,omitempty"`
	SkillsOnly    bool                       `json:"skills_only,omitempty"`
	Harnesses     []string                   `json:"harnesses,omitempty"`
	BundleVersion string                     `json:"bundle_version,omitempty"`
	Changed       bool                       `json:"changed"`
	Destinations  []skills.ReconcilePlan     `json:"destinations,omitempty"`
	Unsupported   []skills.UnsupportedTarget `json:"unsupported,omitempty"`
	Warnings      []string                   `json:"warnings,omitempty"`
}

// SkillsResult summarizes the applied embedded five-skill reconciliation
// outcome attached to InstallResult (FR-43).
type SkillsResult struct {
	Skipped       bool                       `json:"skipped,omitempty"`
	SkillsOnly    bool                       `json:"skills_only,omitempty"`
	Harnesses     []string                   `json:"harnesses,omitempty"`
	BundleVersion string                     `json:"bundle_version,omitempty"`
	Changed       bool                       `json:"changed"`
	Destinations  []skills.ReconcileResult   `json:"destinations,omitempty"`
	Unsupported   []skills.UnsupportedTarget `json:"unsupported,omitempty"`
	Warnings      []string                   `json:"warnings,omitempty"`
}

// planEmbeddedSkills computes the read-only embedded five-skill reconciliation
// plan without mutating disk (FR-43).
func planEmbeddedSkills(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) error {
	if intent.NoSkills && intent.SkillsOnly {
		return fmt.Errorf("%w: conflicting options: --no-skills and --skills-only cannot be combined", ErrInvalidOption)
	}
	if intent.NoSkills {
		plan.Skills = &PlannedSkills{
			Skipped: true,
		}
		return nil
	}

	var skillHarnesses []string
	if intent.SkillsOnly {
		if len(intent.Targets) > 0 {
			skillHarnesses = uniqueTargetKeyIDs(intent.Targets)
		} else {
			// Default --skills-only targets: active provisioned identities first,
			// falling back to detected harnesses on an uninitialized host.
			skillHarnesses = activeIdentityKeyIDs(inv)
			if len(skillHarnesses) == 0 {
				for _, d := range inv.DetectedHarnesses {
					skillHarnesses = append(skillHarnesses, d.KeyID)
				}
			}
		}
		if len(skillHarnesses) == 0 {
			return fmt.Errorf("%w: --skills-only found no provisioned or detected harnesses; pass --harnesses <id,...>", ErrNoHarnessesSelected)
		}
		plan.SelectedHarnesses = append([]string(nil), skillHarnesses...)
	} else {
		// Normal / --keep-existing / --force runs reconcile skills only for
		// explicitly selected harnesses. Pure zero-harness maintenance runs
		// (e.g. --install-service or --disable-workstation-unlock) leave skills
		// untouched unless --skills-only is requested.
		if len(intent.Targets) == 0 {
			return nil
		}
		skillHarnesses = uniqueTargetKeyIDs(intent.Targets)
	}

	bundle := intent.skillsBundle
	if bundle == nil {
		var err error
		bundle, err = skills.EmbeddedBundle()
		if err != nil {
			return fmt.Errorf("load embedded skills bundle: %w", err)
		}
	}

	resolution, err := skills.ResolveTargets(skillHarnesses, skills.TargetOptions{
		HomeDir:       inv.Platform.HomeDir,
		XDGConfigHome: inv.Platform.xdgConfigHome,
		Capabilities:  intent.skillsCapabilities,
	})
	if err != nil {
		return fmt.Errorf("resolve skill destinations: %w", err)
	}

	batchPlan, err := skills.PlanTargets(bundle, resolution)
	if err != nil {
		return fmt.Errorf("plan embedded skills: %w", err)
	}

	changed := false
	for _, dest := range batchPlan.Destinations {
		if dest.Changed {
			changed = true
			break
		}
	}

	plan.Skills = &PlannedSkills{
		SkillsOnly:    intent.SkillsOnly,
		Harnesses:     skillHarnesses,
		BundleVersion: batchPlan.BundleVersion,
		Changed:       changed,
		Destinations:  batchPlan.Destinations,
		Unsupported:   batchPlan.Unsupported,
		Warnings:      append([]string(nil), batchPlan.Warnings...),
	}
	plan.skillsBundle = bundle
	plan.skillsResolution = resolution
	if changed {
		plan.WillMutate = true
	}
	plan.Warnings = appendUniqueStrings(plan.Warnings, batchPlan.Warnings...)
	return nil
}

// applyEmbeddedSkills executes the planned embedded five-skill reconciliation.
func applyEmbeddedSkills(plan *InstallPlan) (*SkillsResult, error) {
	if plan == nil || plan.Skills == nil {
		return nil, nil
	}
	if plan.Skills.Skipped {
		return &SkillsResult{Skipped: true}, nil
	}

	bundle := plan.skillsBundle
	if bundle == nil {
		var err error
		bundle, err = skills.EmbeddedBundle()
		if err != nil {
			return nil, fmt.Errorf("load embedded skills bundle: %w", err)
		}
	}

	resolution := plan.skillsResolution
	if resolution == nil && plan.inventory != nil {
		var caps []skills.TargetCapability
		if plan.intent != nil {
			caps = plan.intent.skillsCapabilities
		}
		var err error
		resolution, err = skills.ResolveTargets(plan.Skills.Harnesses, skills.TargetOptions{
			HomeDir:       plan.inventory.Platform.HomeDir,
			XDGConfigHome: plan.inventory.Platform.xdgConfigHome,
			Capabilities:  caps,
		})
		if err != nil {
			return nil, fmt.Errorf("resolve skill destinations: %w", err)
		}
	}

	batchRes, err := skills.ApplyTargets(bundle, resolution)
	if err != nil {
		return nil, fmt.Errorf("reconcile embedded skills: %w", err)
	}

	changed := false
	for _, dest := range batchRes.Destinations {
		if dest.Changed {
			changed = true
			break
		}
	}

	return &SkillsResult{
		SkillsOnly:    plan.Skills.SkillsOnly,
		Harnesses:     append([]string(nil), plan.Skills.Harnesses...),
		BundleVersion: batchRes.BundleVersion,
		Changed:       changed,
		Destinations:  batchRes.Destinations,
		Unsupported:   batchRes.Unsupported,
		Warnings:      append([]string(nil), batchRes.Warnings...),
	}, nil
}

func uniqueTargetKeyIDs(targets []SelectionTarget) []string {
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		id := strings.TrimSpace(t.KeyID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func activeIdentityKeyIDs(inv *HostInventory) []string {
	if inv == nil {
		return nil
	}
	var out []string
	for _, rec := range inv.Identities {
		if rec.InRegistry && !rec.Revoked {
			out = append(out, rec.KeyID)
		}
	}
	return out
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, existing := range dst {
		seen[existing] = struct{}{}
	}
	for _, item := range items {
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		dst = append(dst, item)
	}
	return dst
}

type skillActionCounts struct {
	installed int
	upgraded  int
	unchanged int
	preserved int
}

func countSkillActions(list []skills.SkillPlan) skillActionCounts {
	var c skillActionCounts
	for _, sp := range list {
		switch sp.Action {
		case skills.ActionInstall:
			c.installed++
		case skills.ActionUpgrade:
			c.upgraded++
		case skills.ActionUnchanged:
			c.unchanged++
		case skills.ActionPreservedModified, skills.ActionPreservedConflict:
			c.preserved++
		}
	}
	return c
}

func shortBundleVersion(v string) string {
	if strings.HasPrefix(v, "sha256:") && len(v) > len("sha256:")+12 {
		return v[:len("sha256:")+12]
	}
	return v
}

// BuildEquivalentCommand formats a secret-free, copy-pasteable
// `alchat init --non-interactive ...` CLI command reproducing intent.
// It never includes passphrases or private key material (FR-45, SEC-05).
func BuildEquivalentCommand(intent *InstallIntent, inv *HostInventory) string {
	if intent == nil {
		return ""
	}
	hasAction := intent.SkillsOnly ||
		len(intent.Targets) > 0 ||
		len(intent.AuthorizeKeys) > 0 ||
		intent.InstallService ||
		strings.TrimSpace(intent.WorkstationUnlockFile) != "" ||
		intent.DisableWorkstationUnlock ||
		strings.TrimSpace(intent.NdxBrokerSocket) != ""
	if !hasAction {
		return ""
	}

	parts := []string{"alchat", "init", "--non-interactive"}

	if intent.SkillsOnly {
		parts = append(parts, "--skills-only")
		if ids := uniqueTargetKeyIDs(intent.Targets); len(ids) > 0 {
			parts = append(parts, "--harnesses", strings.Join(ids, ","))
		}
	} else {
		if ids := uniqueTargetKeyIDs(intent.Targets); len(ids) > 0 {
			parts = append(parts, "--harnesses", strings.Join(ids, ","))
		}
		for _, ak := range intent.AuthorizeKeys {
			parts = append(parts, "--authorize-key", shellQuote(fmt.Sprintf("%s=%s", ak.KeyID, ak.PublicKeyB64)))
		}
		switch intent.ConflictPolicy {
		case ConflictKeepExisting:
			parts = append(parts, "--keep-existing")
		case ConflictForce:
			parts = append(parts, "--force")
		}
		if (len(intent.Targets) > 0 || len(intent.AuthorizeKeys) > 0) && len(intent.AllowedRooms) > 0 &&
			!(len(intent.AllowedRooms) == 1 && intent.AllowedRooms[0] == "*") {
			parts = append(parts, "--rooms", shellQuote(strings.Join(intent.AllowedRooms, ",")))
		}
		if intent.NoSkills {
			parts = append(parts, "--no-skills")
		}
		if p := strings.TrimSpace(intent.WorkstationUnlockFile); p != "" {
			parts = append(parts, "--workstation-unlock-file", shellQuote(p))
		} else if intent.DisableWorkstationUnlock {
			parts = append(parts, "--disable-workstation-unlock")
		}
		if b := strings.TrimSpace(intent.NdxBrokerSocket); b != "" {
			parts = append(parts, "--ndx-broker-socket", shellQuote(b))
		}
		if intent.InstallService {
			parts = append(parts, "--install-service")
			if intent.ServiceScope != "" && (inv == nil || intent.ServiceScope != inv.Platform.DefaultScope) {
				parts = append(parts, "--service-scope", string(intent.ServiceScope))
			}
			if d := strings.TrimSpace(intent.ServiceDir); d != "" {
				parts = append(parts, "--service-dir", shellQuote(d))
			}
			if intent.ActivateService {
				parts = append(parts, "--activate-service")
			}
		}
	}

	cfgDir := strings.TrimSpace(intent.ConfigDir)
	if cfgDir == "" && inv != nil {
		cfgDir = strings.TrimSpace(inv.ConfigDir)
	}
	if cfgDir != "" {
		parts = append(parts, "--config-dir", shellQuote(cfgDir))
	}

	return strings.Join(parts, " ")
}
