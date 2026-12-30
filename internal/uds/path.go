package uds

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MaxSunPathLen is the exclusive upper bound on AF_UNIX sun_path byte length
// portable across macOS, OpenBSD (104-byte sun_path including NUL terminator),
// and Linux (108 bytes). Any path with len(path) >= 104 fails closed before
// touching the filesystem or calling bind().
const MaxSunPathLen = 104

// IsWSL2 detects whether the current host kernel/environment is WSL2.
func IsWSL2() bool {
	if strings.TrimSpace(os.Getenv("WSL_DISTRO_NAME")) != "" ||
		strings.TrimSpace(os.Getenv("WSL_INTEROP")) != "" {
		return true
	}
	for _, procPath := range []string{"/proc/sys/kernel/osrelease", "/proc/version"} {
		data, err := os.ReadFile(procPath)
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(data))
		if strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl") {
			return true
		}
	}
	return false
}

func isUnderMnt(clean string) bool {
	return clean == "/mnt" || strings.HasPrefix(clean, "/mnt/")
}

func isMacOSVarFolders(clean string) bool {
	return clean == "/var/folders" || strings.HasPrefix(clean, "/var/folders/")
}

func resolveExistingPrefix(path string) (string, bool) {
	abs := path
	if !filepath.IsAbs(abs) {
		var err error
		abs, err = filepath.Abs(abs)
		if err != nil {
			return "", false
		}
	}
	cur := filepath.Clean(abs)

	// Walk up to the deepest existing prefix. When a symlink points to a target
	// that does not exist yet (e.g., dangling symlink to /mnt/c/... on WSL2 or
	// /mnt on non-Linux hosts), filepath.EvalSymlinks returns ENOENT; expand
	// that symlink component explicitly via os.Readlink with a bounded hop
	// counter so dangling symlinks cannot bypass WSL2 /mnt/* detection.
	const maxSymlinkHops = 40
	hops := 0
	for {
		var tail []string
		probe := cur
		found := false
		for {
			fi, err := os.Lstat(probe)
			if err == nil {
				found = true
				if resolved, evalErr := filepath.EvalSymlinks(probe); evalErr == nil {
					for i := len(tail) - 1; i >= 0; i-- {
						resolved = filepath.Join(resolved, tail[i])
					}
					return filepath.Clean(resolved), true
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					hops++
					if hops > maxSymlinkHops {
						return "", false
					}
					target, readErr := os.Readlink(probe)
					if readErr != nil {
						return "", false
					}
					if !filepath.IsAbs(target) {
						target = filepath.Join(filepath.Dir(probe), target)
					}
					for i := len(tail) - 1; i >= 0; i-- {
						target = filepath.Join(target, tail[i])
					}
					cur = filepath.Clean(target)
					break
				}
			}
			parent := filepath.Dir(probe)
			if parent == probe {
				return filepath.Clean(cur), found
			}
			tail = append(tail, filepath.Base(probe))
			probe = parent
		}
	}
}

// IsWSLDrvFSPath reports whether socketPath resides under /mnt or /mnt/*,
// which lacks full AF_UNIX, permission, and flock semantics under WSL2 DrvFs.
// Relative paths and existing symlinked ancestors resolving under /mnt/* are
// also detected so WSL2 DrvFs refusal cannot be bypassed.
func IsWSLDrvFSPath(socketPath string) bool {
	clean := filepath.Clean(socketPath)
	if isUnderMnt(clean) {
		return true
	}
	if !filepath.IsAbs(clean) {
		if abs, err := filepath.Abs(clean); err == nil {
			if isUnderMnt(filepath.Clean(abs)) {
				return true
			}
		}
	}
	if resolved, ok := resolveExistingPrefix(clean); ok && isUnderMnt(resolved) {
		return true
	}
	return false
}

// ValidateSocketPath enforces portable sun_path (< 104 bytes) and WSL2 /mnt/*
// path restrictions BEFORE any filesystem access or bind() call.
func ValidateSocketPath(socketPath string, isWSL2 func() bool) (string, error) {
	if strings.TrimSpace(socketPath) == "" {
		return "", fmt.Errorf("%w: empty socket path", ErrInvalidPath)
	}
	if strings.ContainsRune(socketPath, '\x00') {
		return "", fmt.Errorf("%w: socket path contains NUL byte", ErrInvalidPath)
	}
	// Check raw byte length first so overlong inputs never get shortened past
	// the boundary before rejection.
	if len(socketPath) >= MaxSunPathLen {
		return "", fmt.Errorf("%w: len=%d >= %d", ErrPathTooLong, len(socketPath), MaxSunPathLen)
	}

	clean := filepath.Clean(socketPath)
	if clean == "." || clean == "/" || clean == ".." || strings.HasSuffix(socketPath, "/") {
		return "", fmt.Errorf("%w: %q is not a valid socket file path", ErrInvalidPath, socketPath)
	}
	if len(clean) >= MaxSunPathLen {
		return "", fmt.Errorf("%w: len=%d >= %d", ErrPathTooLong, len(clean), MaxSunPathLen)
	}

	if isWSL2 == nil {
		isWSL2 = IsWSL2
	}
	if isWSL2() && IsWSLDrvFSPath(clean) {
		return "", fmt.Errorf("%w: %q", ErrWSLDrvFS, clean)
	}
	return clean, nil
}

// DefaultPathOptions allows deterministic testing of DefaultSocketPath.
type DefaultPathOptions struct {
	Getenv  func(string) string
	Geteuid func() int
	IsWSL2  func() bool
}

// DefaultSocketPath returns a platform-safe default socket path guaranteed to
// be < 104 bytes and avoiding WSL2 /mnt/* DrvFs mounts and deep macOS
// /var/folders/* hierarchies:
//  1. $XDG_RUNTIME_DIR/alchat/live.sock when $XDG_RUNTIME_DIR is set, absolute,
//     not under /var/folders/*, < 104 bytes, and not WSL2 /mnt/*
//  2. /tmp/alchat-<euid>/live.sock otherwise.
func DefaultSocketPath(opts DefaultPathOptions) (string, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	geteuid := opts.Geteuid
	if geteuid == nil {
		geteuid = os.Geteuid
	}
	isWSL2 := opts.IsWSL2
	if isWSL2 == nil {
		isWSL2 = IsWSL2
	}

	if runtimeDir := strings.TrimSpace(getenv("XDG_RUNTIME_DIR")); runtimeDir != "" {
		cleanRuntime := filepath.Clean(runtimeDir)
		if filepath.IsAbs(cleanRuntime) && !isMacOSVarFolders(cleanRuntime) {
			candidate := filepath.Join(cleanRuntime, "alchat", "live.sock")
			if valid, err := ValidateSocketPath(candidate, isWSL2); err == nil {
				return valid, nil
			}
		}
	}

	fallback := fmt.Sprintf("/tmp/alchat-%d/live.sock", geteuid())
	return ValidateSocketPath(fallback, isWSL2)
}
