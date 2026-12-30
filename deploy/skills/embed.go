// Package skills embeds the five canonical portable al-chat-* agent skills
// into the static alchat binary (PRD FR-43, OPS-04) so offline installation
// and reconciliation require no repository checkout or network access.
//
// The legacy alchat/ redirect stub and deploy/skills/README.md are intentionally
// excluded from the embedded bundle.
package skills

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
)

// LegacySkillName is the deprecated single-file skill directory name. It is
// intentionally excluded from the embedded bundle; reconciliation warns when
// it is present in a destination without ever auto-deleting or overwriting it.
const LegacySkillName = "alchat"

// Files embeds all five canonical portable al-chat-* skill directories and
// their portable sub-resources. Legacy alchat/ and README.md are strictly excluded.
//
//go:embed al-chat-orchestrator al-chat-liaison al-chat-setup al-chat-ops al-chat-wargame
var Files embed.FS

var canonicalNames = []string{
	"al-chat-orchestrator",
	"al-chat-liaison",
	"al-chat-setup",
	"al-chat-ops",
	"al-chat-wargame",
}

// CanonicalNames returns a fresh copy of the five canonical skill directory
// names in deterministic order (with al-chat-orchestrator first).
func CanonicalNames() []string {
	out := make([]string, len(canonicalNames))
	copy(out, canonicalNames)
	return out
}

// FileEntry holds one embedded portable skill file and its SHA-256 digest.
type FileEntry struct {
	Skill   string
	Path    string
	SHA256  string
	Content []byte
}

var (
	bundleOnce    sync.Once
	bundleEntries []FileEntry
	bundleVersion string
	bundleErr     error
)

func loadBundle() {
	bundleOnce.Do(func() {
		var entries []FileEntry
		for _, skill := range canonicalNames {
			err := fs.WalkDir(Files, skill, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				data, readErr := Files.ReadFile(p)
				if readErr != nil {
					return fmt.Errorf("read embedded %q: %w", p, readErr)
				}
				sum := sha256.Sum256(data)
				entries = append(entries, FileEntry{
					Skill:   skill,
					Path:    p,
					SHA256:  hex.EncodeToString(sum[:]),
					Content: data,
				})
				return nil
			})
			if err != nil {
				bundleErr = fmt.Errorf("walk embedded skill %q: %w", skill, err)
				return
			}
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Path < entries[j].Path
		})

		h := sha256.New()
		for _, e := range entries {
			h.Write([]byte(e.Path))
			h.Write([]byte{0})
			h.Write([]byte(e.SHA256))
			h.Write([]byte{'\n'})
		}

		bundleEntries = entries
		bundleVersion = "sha256:" + hex.EncodeToString(h.Sum(nil))
	})
}

// BundleVersion returns the deterministic canonical digest (sha256:<hex>)
// covering every embedded file path and content hash across all five canonical
// skills.
func BundleVersion() string {
	loadBundle()
	if bundleErr != nil {
		panic(fmt.Sprintf("deploy/skills: embedded bundle initialization failed: %v", bundleErr))
	}
	return bundleVersion
}

// ListFiles returns a deterministic sorted list of POSIX slash-separated
// relative paths for every file in the embedded five-skill bundle.
func ListFiles() ([]string, error) {
	loadBundle()
	if bundleErr != nil {
		return nil, bundleErr
	}
	out := make([]string, len(bundleEntries))
	for i, e := range bundleEntries {
		out[i] = e.Path
	}
	return out, nil
}

// BundleFiles returns a defensive copy of all embedded FileEntry values sorted
// deterministically by Path.
func BundleFiles() ([]FileEntry, error) {
	loadBundle()
	if bundleErr != nil {
		return nil, bundleErr
	}
	out := make([]FileEntry, len(bundleEntries))
	for i, e := range bundleEntries {
		cp := make([]byte, len(e.Content))
		copy(cp, e.Content)
		out[i] = FileEntry{
			Skill:   e.Skill,
			Path:    e.Path,
			SHA256:  e.SHA256,
			Content: cp,
		}
	}
	return out, nil
}

// ReadFile returns a defensive copy of the embedded file at relPath (POSIX
// slash-separated relative path such as "al-chat-orchestrator/SKILL.md").
func ReadFile(relPath string) ([]byte, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "\\") {
		return nil, fmt.Errorf("invalid embedded skill path %q", relPath)
	}
	cleaned := path.Clean(relPath)
	if cleaned != relPath || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return nil, fmt.Errorf("invalid embedded skill path %q", relPath)
	}
	if cleaned == LegacySkillName || strings.HasPrefix(cleaned, LegacySkillName+"/") {
		return nil, errors.New("legacy alchat skill is excluded from embedded bundle")
	}
	data, err := Files.ReadFile(cleaned)
	if err != nil {
		return nil, err
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return cp, nil
}
