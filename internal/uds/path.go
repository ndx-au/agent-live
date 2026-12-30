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

// IsWSLDrvFSPath reports whether socketPath resides under /mnt or /mnt/*,
// which lacks full AF_UNIX, permission, and flock semantics under WSL2 DrvFs.
func IsWSLDrvFSPath(socketPath string) bool {
	clean := filepath.Clean(socketPath)
	if clean == "/mnt" || strings.HasPrefix(clean, "/mnt/") {
		return true
	}
	if !filepath.IsAbs(clean) {
		if abs, err := filepath.Abs(clean); err == nil {
			abs = filepath.Clean(abs)
			if abs == "/mnt" || strings.HasPrefix(abs, "/mnt/") {
				return true
			}
		}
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
// be < 104 bytes and avoiding WSL2 /mnt/* DrvFs mounts:
//  1. $XDG_RUNTIME_DIR/alchat/live.sock when set, < 104 bytes, and not WSL2 /mnt/*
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
		candidate := filepath.Join(filepath.Clean(runtimeDir), "alchat", "live.sock")
		if valid, err := ValidateSocketPath(candidate, isWSL2); err == nil {
			return valid, nil
		}
	}

	fallback := fmt.Sprintf("/tmp/alchat-%d/live.sock", geteuid())
	return ValidateSocketPath(fallback, isWSL2)
}
