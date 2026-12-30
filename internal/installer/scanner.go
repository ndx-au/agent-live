// Package installer implements the interactive and scripted host
// harness-scanning installer (`alchat init` / `alchat install`) for
// agent-live (PRD FR-33, FR-34, OPS-02, OPS-04, SEC-03, SEC-05, SEC-06).
package installer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/skills"
)

// HarnessProbe describes the public detection signals for a known AI agent harness.
// Probes inspect only standard public CLI binary names and standard public config
// directories under $HOME (SEC-06).
type HarnessProbe struct {
	KeyID       string   `json:"key_id"`
	Name        string   `json:"name"`
	Binaries    []string `json:"binaries"`
	ConfigPaths []string `json:"config_paths"`
}

// DetectedHarness holds the deterministic probe result for a single harness.
type DetectedHarness struct {
	KeyID      string   `json:"key_id"`
	Name       string   `json:"name"`
	Detected   bool     `json:"detected"`
	BinaryPath string   `json:"binary_path,omitempty"`
	ConfigDir  string   `json:"config_dir,omitempty"`
	ConfigDirs []string `json:"config_dirs,omitempty"`
	Signals    []string `json:"signals,omitempty"`
}

// StandardHarnesses returns the canonical ordered list of standard public agent
// harnesses probed by `alchat init` / `alchat install` (FR-34).
func StandardHarnesses() []HarnessProbe {
	return []HarnessProbe{
		{
			KeyID:       "claude-code",
			Name:        "Claude Code",
			Binaries:    []string{"claude"},
			ConfigPaths: []string{".claude"},
		},
		{
			KeyID:       "codex",
			Name:        "Codex",
			Binaries:    []string{"codex"},
			ConfigPaths: []string{".codex"},
		},
		{
			KeyID:       "antigravity",
			Name:        "Antigravity",
			Binaries:    []string{"agy"},
			ConfigPaths: []string{filepath.Join(".gemini", "antigravity-cli")},
		},
		{
			KeyID:       "pi",
			Name:        "Pi",
			Binaries:    []string{"pi"},
			ConfigPaths: []string{".pi", ".agents"},
		},
		{
			KeyID:       "hermes",
			Name:        "Hermes",
			Binaries:    []string{"hermes"},
			ConfigPaths: []string{".hermes"},
		},
		{
			KeyID:       "opencode",
			Name:        "OpenCode",
			Binaries:    []string{"opencode"},
			ConfigPaths: []string{filepath.Join(".config", "opencode")},
		},
		{
			KeyID:       "cursor",
			Name:        "Cursor",
			Binaries:    []string{"cursor"},
			ConfigPaths: []string{".cursor"},
		},
	}
}

// StandardHarnessByID looks up a standard harness definition by its canonical key_id.
func StandardHarnessByID(keyID string) (HarnessProbe, bool) {
	for _, h := range StandardHarnesses() {
		if h.KeyID == keyID {
			return h, true
		}
	}
	return HarnessProbe{}, false
}

// ValidateCustomHarnessID validates an arbitrary user-supplied harness key_id
// using the canonical FR-32 rule (^[a-z0-9][a-z0-9._-]{0,63}$, no "..").
func ValidateCustomHarnessID(id string) error {
	return auth.ValidateKeyID(id)
}

// Scanner probes a host for installed public agent harnesses using strictly
// injectable filesystem and PATH helpers so tests stay hermetic.
type Scanner struct {
	// HomeDir overrides the user home directory for config-dir probes.
	// If empty and HomeDirExplicit is false, os.UserHomeDir() is used.
	HomeDir         string
	HomeDirExplicit bool

	// PathDirs overrides $PATH directories searched for executable binaries.
	// A non-nil empty slice ([]string{}) explicitly disables PATH lookup.
	// When both LookPath and PathDirs are nil, os.Getenv("PATH") is split.
	PathDirs []string

	// LookPath overrides binary lookup entirely when non-nil.
	LookPath func(file string) (string, error)

	// Stat overrides os.Stat for config-dir and executable checks when non-nil.
	Stat func(name string) (os.FileInfo, error)

	// GOOS overrides runtime.GOOS when non-empty.
	GOOS string

	// Probes overrides StandardHarnesses() when non-empty.
	Probes []HarnessProbe
}

// ScanAll probes every configured harness and returns deterministic results
// (including harnesses with Detected == false).
func (s Scanner) ScanAll() []DetectedHarness {
	probes := s.Probes
	if len(probes) == 0 {
		probes = StandardHarnesses()
	}

	home := s.resolveHomeDir()
	statFn := s.Stat
	if statFn == nil {
		statFn = os.Stat
	}
	lookPathFn := s.resolveLookPath(statFn)

	results := make([]DetectedHarness, 0, len(probes))
	for _, p := range probes {
		res := DetectedHarness{
			KeyID: p.KeyID,
			Name:  p.Name,
		}

		for _, bin := range p.Binaries {
			if found, err := lookPathFn(bin); err == nil && strings.TrimSpace(found) != "" {
				res.BinaryPath = found
				res.Signals = append(res.Signals, "binary")
				break
			}
		}

		if home != "" {
			for _, rel := range p.ConfigPaths {
				candidate := filepath.Join(home, rel)
				fi, err := statFn(candidate)
				if err == nil && fi != nil && fi.IsDir() {
					if s.Stat == nil && isAlchatManagedSkillsOnlyDirForOtherHarness(candidate, p.KeyID) {
						continue
					}
					res.ConfigDirs = append(res.ConfigDirs, candidate)
				}
			}
			if len(res.ConfigDirs) > 0 {
				res.ConfigDir = res.ConfigDirs[0]
				res.Signals = append(res.Signals, "config_dir")
			}
		}

		res.Detected = res.BinaryPath != "" || len(res.ConfigDirs) > 0
		results = append(results, res)
	}
	return results
}

// Scan probes the host and returns ONLY the detected harnesses in canonical order.
func (s Scanner) Scan() []DetectedHarness {
	all := s.ScanAll()
	detected := make([]DetectedHarness, 0, len(all))
	for _, item := range all {
		if item.Detected {
			detected = append(detected, item)
		}
	}
	return detected
}

// TargetGOOS returns the configured GOOS or runtime.GOOS.
func (s Scanner) TargetGOOS() string {
	if strings.TrimSpace(s.GOOS) != "" {
		return strings.TrimSpace(s.GOOS)
	}
	return runtime.GOOS
}

func (s Scanner) resolveHomeDir() string {
	if s.HomeDirExplicit || strings.TrimSpace(s.HomeDir) != "" {
		return strings.TrimSpace(s.HomeDir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(home)
}

func (s Scanner) resolveLookPath(statFn func(string) (os.FileInfo, error)) func(string) (string, error) {
	if s.LookPath != nil {
		return s.LookPath
	}

	var dirs []string
	if s.PathDirs != nil {
		dirs = s.PathDirs
	} else {
		dirs = SplitPathEnv(os.Getenv("PATH"))
	}

	return func(file string) (string, error) {
		if file == "" || strings.ContainsRune(file, os.PathSeparator) || strings.Contains(file, "/") {
			return "", os.ErrNotExist
		}
		for _, dir := range dirs {
			if strings.TrimSpace(dir) == "" {
				continue
			}
			candidate := filepath.Join(dir, file)
			fi, err := statFn(candidate)
			if err != nil || fi == nil {
				continue
			}
			if fi.IsDir() || !fi.Mode().IsRegular() {
				continue
			}
			if fi.Mode()&0o111 == 0 {
				continue
			}
			return candidate, nil
		}
		return "", os.ErrNotExist
	}
}

// SplitPathEnv splits a PATH environment value into non-empty directory entries
// (skipping blank segments so empty PATH elements never probe ".").
func SplitPathEnv(pathEnv string) []string {
	raw := filepath.SplitList(pathEnv)
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// isAlchatManagedSkillsOnlyDirForOtherHarness reports whether candidate exists
// solely because alchat installed its own embedded skills bundle under
// <candidate>/skills/ for a different harness sharing that directory (e.g.,
// ~/.agents/skills created for codex must not falsely trigger pi detection on a
// host without pi installed, while an existing ~/.agents used for pi remains
// detected).
func isAlchatManagedSkillsOnlyDirForOtherHarness(candidate, probeKeyID string) bool {
	entries, err := os.ReadDir(candidate)
	if err != nil || len(entries) != 1 || entries[0].Name() != "skills" || !entries[0].IsDir() {
		return false
	}
	skillsDir := filepath.Join(candidate, "skills")
	manifestPath := filepath.Join(skillsDir, skills.ManifestFilename)
	fi, err := os.Lstat(manifestPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return false
	}
	var m skills.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	if len(m.Harnesses) == 0 || slices.Contains(m.Harnesses, probeKeyID) {
		return false
	}
	skillEntries, err := os.ReadDir(skillsDir)
	if err != nil || len(skillEntries) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, 6)
	allowed[skills.ManifestFilename] = struct{}{}
	for _, name := range skills.CanonicalNames() {
		allowed[name] = struct{}{}
	}
	for _, e := range skillEntries {
		if _, ok := allowed[e.Name()]; !ok {
			return false
		}
	}
	return true
}
