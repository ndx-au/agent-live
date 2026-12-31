// Package skills provides offline access to the embedded canonical five-skill
// bundle, verified per-harness destination resolution with shared-directory
// deduplication, and safe manifest-tracked skill reconciliation (PRD FR-43,
// FR-46, SEC-07, OPS-04).
package skills

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	deployskills "github.com/ndx-au/agent-live/deploy/skills"
)

const (
	// ManifestFilename is the owner-only (0600) manifest stored inside each
	// managed skills destination directory.
	ManifestFilename = ".alchat-skills-manifest.json"

	// LegacySkillDir is the deprecated single-file skill directory name.
	// Reconciliation warns if present and never auto-deletes or overwrites it.
	LegacySkillDir = deployskills.LegacySkillName

	// ManifestSchemaVersion is the current on-disk manifest schema version.
	ManifestSchemaVersion = 1
)

// Sentinel errors returned by internal/skills.
var (
	ErrInvalidBundle       = errors.New("invalid skill bundle")
	ErrUnsafeTarget        = errors.New("unsafe skill destination target")
	ErrSymlinkRejected     = errors.New("symlink rejected")
	ErrInsecurePermissions = errors.New("insecure permissions")
	ErrUnexpectedOwner     = errors.New("unexpected filesystem owner")
	ErrCorruptManifest     = errors.New("corrupt skills manifest")
	ErrMissingHomeDir      = errors.New("unable to determine user home directory")
)

// ShellQuote wraps s in POSIX single quotes, escaping embedded single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// GroupWritableDirError reports a user-owned, non-symlink directory with a safe
// ancestor chain that failed strictly due to group-write permissions (for
// example mode 0775 under Debian/Ubuntu umask 0002 User Private Group defaults).
type GroupWritableDirError struct {
	Path        string
	Mode        os.FileMode
	Remediation string
}

// Error implements error.
func (e *GroupWritableDirError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf(
		"%s: %s: directory %q has mode %04o (group-writable, common on umask 0002 User Private Group setups; alchat never auto-chmods user directories); run: %s",
		ErrUnsafeTarget, ErrInsecurePermissions, e.Path, e.Mode&0o7777, e.Remediation,
	)
}

// Unwrap preserves errors.Is matching against ErrUnsafeTarget and ErrInsecurePermissions.
func (e *GroupWritableDirError) Unwrap() []error {
	return []error{ErrUnsafeTarget, ErrInsecurePermissions}
}

// ExtractGroupWritableRemediation reports whether err wraps a
// *GroupWritableDirError and returns the directory path and safely quoted
// `chmod g-w '<dir>'` command.
func ExtractGroupWritableRemediation(err error) (dir, cmd string, ok bool) {
	var gw *GroupWritableDirError
	if errors.As(err, &gw) && gw != nil {
		return gw.Path, gw.Remediation, true
	}
	return "", "", false
}

// SkillFile represents one portable file belonging to a skill directory.
type SkillFile struct {
	Skill   string
	RelPath string // POSIX slash-separated relative path, e.g. "al-chat-orchestrator/SKILL.md"
	SHA256  string // lowercase 64-hex SHA-256 digest of Content
	Content []byte
}

// SkillSpec groups all portable files belonging to one skill consistency unit.
type SkillSpec struct {
	Name  string
	Files []SkillFile // sorted by RelPath
}

// Bundle is an immutable, validated collection of skills to reconcile.
type Bundle struct {
	Version string      // canonical sha256:<64-hex> over sorted (RelPath, SHA256)
	Skills  []SkillSpec // deterministic order
}

// CanonicalNames returns the five canonical portable skill names in order.
func CanonicalNames() []string {
	return deployskills.CanonicalNames()
}

// EmbeddedBundle returns the validated five-skill bundle embedded into the
// compiled alchat binary via deploy/skills.
func EmbeddedBundle() (*Bundle, error) {
	b, err := NewBundleFromFS(deployskills.Files, deployskills.CanonicalNames())
	if err != nil {
		return nil, err
	}
	if b.Version != deployskills.BundleVersion() {
		return nil, fmt.Errorf("%w: embedded version mismatch (%s != %s)", ErrInvalidBundle, b.Version, deployskills.BundleVersion())
	}
	return b, nil
}

// NewBundleFromFS constructs a validated Bundle from an fs.FS and explicit
// skill directory list. Each skill directory must be a safe single segment
// (excluding legacy "alchat" and hidden names) and must contain at least
// <skill>/SKILL.md.
func NewBundleFromFS(fsys fs.FS, skillNames []string) (*Bundle, error) {
	if fsys == nil {
		return nil, fmt.Errorf("%w: nil filesystem", ErrInvalidBundle)
	}
	if len(skillNames) == 0 {
		return nil, fmt.Errorf("%w: skill list is empty", ErrInvalidBundle)
	}

	seenSkill := make(map[string]struct{}, len(skillNames))
	specs := make([]SkillSpec, 0, len(skillNames))
	var allFiles []SkillFile

	for _, rawName := range skillNames {
		name := strings.TrimSpace(rawName)
		if err := validateSkillName(name); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidBundle, err)
		}
		if _, dup := seenSkill[name]; dup {
			return nil, fmt.Errorf("%w: duplicate skill %q", ErrInvalidBundle, name)
		}
		seenSkill[name] = struct{}{}

		info, err := fs.Stat(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("%w: skill %q: %v", ErrInvalidBundle, name, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: skill %q is not a directory", ErrInvalidBundle, name)
		}

		var files []SkillFile
		hasSkillMD := false
		walkErr := fs.WalkDir(fsys, name, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("symlink %q not permitted in skill bundle", p)
			}
			if d.IsDir() {
				if p != name {
					if err := validateRelSkillPath(p, name); err != nil {
						return err
					}
				}
				return nil
			}
			if err := validateRelSkillPath(p, name); err != nil {
				return err
			}
			data, readErr := fs.ReadFile(fsys, p)
			if readErr != nil {
				return fmt.Errorf("read %q: %w", p, readErr)
			}
			cp := make([]byte, len(data))
			copy(cp, data)
			sum := sha256Hex(cp)
			if p == name+"/SKILL.md" {
				hasSkillMD = true
			}
			files = append(files, SkillFile{
				Skill:   name,
				RelPath: p,
				SHA256:  sum,
				Content: cp,
			})
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidBundle, walkErr)
		}
		if !hasSkillMD {
			return nil, fmt.Errorf("%w: skill %q missing required %s/SKILL.md", ErrInvalidBundle, name, name)
		}

		sort.Slice(files, func(i, j int) bool {
			return files[i].RelPath < files[j].RelPath
		})
		specs = append(specs, SkillSpec{
			Name:  name,
			Files: files,
		})
		allFiles = append(allFiles, files...)
	}

	sort.Slice(allFiles, func(i, j int) bool {
		return allFiles[i].RelPath < allFiles[j].RelPath
	})

	h := sha256.New()
	for _, f := range allFiles {
		h.Write([]byte(f.RelPath))
		h.Write([]byte{0})
		h.Write([]byte(f.SHA256))
		h.Write([]byte{'\n'})
	}

	return &Bundle{
		Version: "sha256:" + hex.EncodeToString(h.Sum(nil)),
		Skills:  specs,
	}, nil
}

// SkillNames returns the ordered skill directory names contained in the bundle.
func (b *Bundle) SkillNames() []string {
	if b == nil {
		return nil
	}
	out := make([]string, len(b.Skills))
	for i, s := range b.Skills {
		out[i] = s.Name
	}
	return out
}

// FileMap returns a fresh map of RelPath -> SkillFile across the bundle.
func (b *Bundle) FileMap() map[string]SkillFile {
	out := make(map[string]SkillFile)
	if b == nil {
		return out
	}
	for _, s := range b.Skills {
		for _, f := range s.Files {
			out[f.RelPath] = f
		}
	}
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateSkillName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid skill name %q", name)
	}
	if name == LegacySkillDir {
		return fmt.Errorf("legacy skill %q cannot be part of canonical bundle", name)
	}
	if strings.HasPrefix(name, ".") {
		return fmt.Errorf("hidden skill name %q is not permitted", name)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("skill name %q must be a single path segment", name)
	}
	return nil
}

func validateRelSkillPath(relPath string, expectedSkill string) error {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.ContainsAny(relPath, "\\\x00") {
		return fmt.Errorf("invalid relative path %q", relPath)
	}
	cleaned := path.Clean(relPath)
	if cleaned != relPath || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("non-canonical or traversing path %q", relPath)
	}
	parts := strings.Split(relPath, "/")
	if len(parts) < 2 {
		return fmt.Errorf("path %q must reside inside a skill directory", relPath)
	}
	if expectedSkill != "" && parts[0] != expectedSkill {
		return fmt.Errorf("path %q escapes skill %q", relPath, expectedSkill)
	}
	if err := validateSkillName(parts[0]); err != nil {
		return err
	}
	for _, seg := range parts[1:] {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return fmt.Errorf("unsafe path segment %q in %q", seg, relPath)
		}
	}
	return nil
}
