package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// TargetCapability maps a verified standard agent harness key_id to its
// canonical global skills root directory.
//
// This capability table is intentionally distinct from
// installer.Scanner.ConfigPaths because a harness's config-detection path does
// not necessarily match its canonical global skills root (for example Codex
// and Pi share ~/.agents/skills, and OpenCode uses $XDG_CONFIG_HOME/opencode/skills).
type TargetCapability struct {
	KeyID        string
	Name         string
	RelPath      string // relative to $HOME, or relative to $XDG_CONFIG_HOME when UseXDGConfig is true
	UseXDGConfig bool
	Shared       bool
}

// TargetOptions controls how harness IDs are resolved into destination paths.
type TargetOptions struct {
	// HomeDir overrides os.UserHomeDir() when non-empty.
	HomeDir string

	// XDGConfigHome overrides $XDG_CONFIG_HOME for XDG-aware harnesses (opencode).
	// When empty or non-absolute, defaults to filepath.Join(HomeDir, ".config").
	XDGConfigHome string

	// LookupEnv overrides os.LookupEnv when reading XDG_CONFIG_HOME if
	// XDGConfigHome is empty. When nil and HomeDir is explicitly set,
	// XDG_CONFIG_HOME is not read from the ambient process environment so
	// hermetic tests stay isolated.
	LookupEnv func(string) (string, bool)

	// Capabilities overrides StandardTargetCapabilities() when non-empty.
	Capabilities []TargetCapability
}

// TargetDestination represents one deduplicated skills root directory shared
// by one or more selected harnesses.
type TargetDestination struct {
	Dir       string   `json:"dir"`
	Harnesses []string `json:"harnesses"`
	TrustBase string   `json:"-"` // trusted ancestor (e.g. HomeDir or XDGConfigHome) for intermediate symlink checks
}

// UnsupportedTarget reports a selected harness with no verified automatic
// skills destination so callers can surface it honestly without guessing or
// failing healthy targets.
type UnsupportedTarget struct {
	Harness string `json:"harness"`
	Reason  string `json:"reason"`
}

// TargetResolution holds the deduplicated destinations and unsupported
// harnesses produced by ResolveTargets.
type TargetResolution struct {
	Destinations []TargetDestination `json:"destinations"`
	Unsupported  []UnsupportedTarget `json:"unsupported,omitempty"`
}

// StandardTargetCapabilities returns the verified capability table mapping
// standard public agent harnesses to their canonical global skills directories.
func StandardTargetCapabilities() []TargetCapability {
	return []TargetCapability{
		{
			KeyID:   "claude-code",
			Name:    "Claude Code",
			RelPath: filepath.Join(".claude", "skills"),
		},
		{
			KeyID:   "codex",
			Name:    "Codex",
			RelPath: filepath.Join(".agents", "skills"),
			Shared:  true,
		},
		{
			KeyID:   "antigravity",
			Name:    "Antigravity",
			RelPath: filepath.Join(".gemini", "antigravity-cli", "skills"),
		},
		{
			KeyID:   "pi",
			Name:    "Pi",
			RelPath: filepath.Join(".agents", "skills"),
			Shared:  true,
		},
		{
			KeyID:   "hermes",
			Name:    "Hermes",
			RelPath: filepath.Join(".hermes", "skills"),
		},
		{
			KeyID:        "opencode",
			Name:         "OpenCode",
			RelPath:      filepath.Join("opencode", "skills"),
			UseXDGConfig: true,
		},
		{
			KeyID:   "cursor",
			Name:    "Cursor",
			RelPath: filepath.Join(".cursor", "skills"),
		},
	}
}

// CapabilityForHarness looks up the verified skill destination capability for
// a canonical harness key_id.
func CapabilityForHarness(keyID string) (TargetCapability, bool) {
	id := strings.TrimSpace(keyID)
	for _, cap := range StandardTargetCapabilities() {
		if cap.KeyID == id {
			return cap, true
		}
	}
	return TargetCapability{}, false
}

// ResolveTargets maps harness IDs into deduplicated global skill destinations
// while reporting unknown/custom harnesses in Unsupported without guessing or
// failing healthy targets.
func ResolveTargets(harnesses []string, opts TargetOptions) (*TargetResolution, error) {
	home := strings.TrimSpace(opts.HomeDir)
	homeExplicit := home != ""
	if !homeExplicit {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return nil, fmt.Errorf("%w: %v", ErrMissingHomeDir, err)
		}
		home = strings.TrimSpace(h)
	}
	if err := validateDestPathSyntax(home); err != nil {
		return nil, fmt.Errorf("invalid home directory %q: %w", home, err)
	}
	home = filepath.Clean(home)

	xdgBase := strings.TrimSpace(opts.XDGConfigHome)
	if xdgBase == "" {
		if opts.LookupEnv != nil {
			if v, ok := opts.LookupEnv("XDG_CONFIG_HOME"); ok {
				xdgBase = strings.TrimSpace(v)
			}
		} else if !homeExplicit {
			if v, ok := os.LookupEnv("XDG_CONFIG_HOME"); ok {
				xdgBase = strings.TrimSpace(v)
			}
		}
	}
	// Per XDG Base Directory Specification, ignore non-absolute XDG_CONFIG_HOME.
	if xdgBase == "" || !filepath.IsAbs(xdgBase) || validateDestPathSyntax(xdgBase) != nil {
		xdgBase = filepath.Join(home, ".config")
	} else {
		xdgBase = filepath.Clean(xdgBase)
	}

	caps := opts.Capabilities
	if len(caps) == 0 {
		caps = StandardTargetCapabilities()
	}
	capMap := make(map[string]TargetCapability, len(caps))
	for _, c := range caps {
		capMap[c.KeyID] = c
	}

	res := &TargetResolution{
		Destinations: []TargetDestination{},
	}

	seenHarness := make(map[string]struct{}, len(harnesses))
	dirIndex := make(map[string]int)

	for _, raw := range harnesses {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seenHarness[id]; dup {
			continue
		}
		seenHarness[id] = struct{}{}

		cap, ok := capMap[id]
		if !ok {
			res.Unsupported = append(res.Unsupported, UnsupportedTarget{
				Harness: id,
				Reason:  "no verified automatic global skills destination for custom or unsupported harness; install skills manually if needed",
			})
			continue
		}

		var dir, trustBase string
		if cap.UseXDGConfig {
			dir = filepath.Join(xdgBase, cap.RelPath)
			trustBase = xdgBase
		} else {
			dir = filepath.Join(home, cap.RelPath)
			trustBase = home
		}
		dir = filepath.Clean(dir)

		if idx, exists := dirIndex[dir]; exists {
			res.Destinations[idx].Harnesses = append(res.Destinations[idx].Harnesses, id)
		} else {
			dirIndex[dir] = len(res.Destinations)
			res.Destinations = append(res.Destinations, TargetDestination{
				Dir:       dir,
				Harnesses: []string{id},
				TrustBase: trustBase,
			})
		}
	}

	return res, nil
}
