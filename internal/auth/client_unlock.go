//go:build unix

package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// ClientConfigFile is the isolated client-only workstation unlock
	// enrollment document stored under <config-dir>/client.json (mode 0600,
	// regular non-symlink). alchat serve MUST NEVER open, read, or stat this
	// file (FR-44, SEC-07, OPS-02).
	ClientConfigFile = "client.json"

	maxClientConfigBytes       = 16 * 1024
	workstationCredentialBytes = 32 // 256 bits of CSPRNG entropy (64 hex chars)
)

// currentEUID is overridable in package tests to exercise ownership checks
// deterministically without requiring elevated privileges.
var currentEUID = os.Geteuid

// ClientConfig defines the strict schema for <config-dir>/client.json (FR-44).
// Unknown fields and trailing data are rejected fail-closed.
type ClientConfig struct {
	WorkstationUnlockFile string `json:"workstation_unlock_file"`
}

// ClientConfigPath returns <configDir>/client.json.
func ClientConfigPath(configDir string) string {
	return filepath.Join(configDir, ClientConfigFile)
}

// ValidateWorkstationUnlockPath validates a workstation_unlock_file path before
// any filesystem access. It requires a non-empty, absolute path with no
// leading/trailing whitespace, no control or NUL characters, no raw ".."
// traversal segments, and not the filesystem root.
func ValidateWorkstationUnlockPath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: workstation_unlock_file must be non-empty", ErrInvalidArgument)
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%w: workstation_unlock_file must not have leading or trailing whitespace", ErrInvalidArgument)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: workstation_unlock_file contains disallowed control characters", ErrInvalidArgument)
		}
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("%w: workstation_unlock_file must be an absolute path", ErrInvalidArgument)
	}
	for _, seg := range strings.Split(filepath.ToSlash(raw), "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: workstation_unlock_file must not contain '..' traversal segments", ErrInvalidArgument)
		}
	}
	cleaned := filepath.Clean(raw)
	if cleaned == string(filepath.Separator) || cleaned == "." {
		return "", fmt.Errorf("%w: workstation_unlock_file cannot be filesystem root", ErrInvalidArgument)
	}
	return cleaned, nil
}

func unwrapPathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return pe.Err
	}
	return err
}

func isAllowedSystemRootSymlink(p string, st unix.Stat_t) bool {
	if st.Uid != 0 {
		return false
	}
	switch p {
	case "/tmp", "/var", "/var/run", "/etc":
		return true
	default:
		return false
	}
}

// checkDirAncestorsNoSymlinkEscape walks every existing ancestor component from
// "/" down to targetDir and rejects symlink escapes or non-directory ancestors.
// Known root-owned OS compatibility symlinks (/tmp, /var, /var/run, /etc) are
// permitted only as non-leaf ancestors (never as targetDir itself).
func checkDirAncestorsNoSymlinkEscape(targetDir, label string) error {
	cleanDir := filepath.Clean(targetDir)
	if cleanDir == string(filepath.Separator) {
		return fmt.Errorf("%w: %s parent directory cannot be filesystem root", ErrInsecurePermissions, label)
	}
	parts := strings.Split(strings.TrimPrefix(filepath.ToSlash(cleanDir), "/"), "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		cur += "/" + seg
		var st unix.Stat_t
		if err := unix.Lstat(cur, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				return fmt.Errorf("lstat ancestor of %s: %w", label, os.ErrPermission)
			}
			return fmt.Errorf("lstat ancestor of %s: %w", label, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			if cur == cleanDir || !isAllowedSystemRootSymlink(cur, st) {
				return fmt.Errorf("%w: %w: parent path of %s contains a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
			}
		case unix.S_IFDIR:
			// Safe existing directory ancestor.
		default:
			return fmt.Errorf("%w: ancestor of %s is not a directory", ErrInsecurePermissions, label)
		}
	}
	return nil
}

// openSecureDirFD opens dir with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and validates
// via fstat that it is a directory owned by currentEUID with mode & 0077 == 0.
func openSecureDirFD(dir, label string) (int, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsRune(dir, 0) {
		return -1, fmt.Errorf("%w: invalid %s directory path", ErrInvalidArgument, label)
	}
	cleanDir := filepath.Clean(dir)
	var preSt unix.Stat_t
	if err := unix.Lstat(cleanDir, &preSt); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("stat %s directory: %w", label, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return -1, fmt.Errorf("stat %s directory: %w", label, os.ErrPermission)
		}
		return -1, fmt.Errorf("stat %s directory: %w", label, err)
	}
	if preSt.Mode&unix.S_IFMT == unix.S_IFLNK {
		return -1, fmt.Errorf("%w: %w: %s directory is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
	}
	if preSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, fmt.Errorf("%w: %s path is not a directory", ErrInsecurePermissions, label)
	}
	fd, err := unix.Open(cleanDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("open %s directory: %w", label, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return -1, fmt.Errorf("open %s directory: %w", label, os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: %w: %s directory is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: %s path is not a directory", ErrInsecurePermissions, label)
		}
		return -1, fmt.Errorf("open %s directory: %w", label, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("fstat %s directory: %w", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: %s path is not a directory", ErrInsecurePermissions, label)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: %s directory is owned by uid %d, want %d", ErrInsecurePermissions, label, st.Uid, euid)
	}
	if st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: %s directory has mode %04o, must not allow group/other access", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
	}
	return fd, nil
}

// openSafeParentDirFD opens parentDir with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC
// after verifying no ancestor symlink escapes. It checks directory type,
// current eUID ownership, and permissions:
//   - requireOwnerOnly=true:  strict 0700 (no group/other bits, owner rwx)
//   - requireOwnerOnly=false: not group/world writable (mode & 0022 == 0).
func openSafeParentDirFD(parentDir, label string, requireOwnerOnly bool) (int, error) {
	if err := checkDirAncestorsNoSymlinkEscape(parentDir, label); err != nil {
		return -1, err
	}
	fd, err := unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("parent directory of %s is missing: %w", label, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return -1, fmt.Errorf("open parent directory of %s: %w", label, os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: %w: parent directory of %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: parent path of %s is not a directory", ErrInsecurePermissions, label)
		}
		return -1, fmt.Errorf("open parent directory of %s: %w", label, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("fstat parent directory of %s: %w", label, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: parent path of %s is not a directory", ErrInsecurePermissions, label)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: parent directory of %s is owned by uid %d, want %d", ErrInsecurePermissions, label, st.Uid, euid)
	}
	if requireOwnerOnly {
		if st.Mode&0o077 != 0 {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%w: parent directory of %s has mode %04o, must be owner-only (0700)", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
		}
		if st.Mode&0o700 != 0o700 {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%w: parent directory of %s has mode %04o, owner requires rwx (0700)", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
		}
	} else {
		if st.Mode&0o022 != 0 {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%w: parent directory of %s has mode %04o, must not be group/world writable", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
		}
	}
	return fd, nil
}

// CheckWorkstationUnlockParentSafety performs read-only parent directory and
// ancestor symlink validation for credPath without creating or mutating any
// directories. When the immediate parent does not yet exist and
// requireOwnerOnly is true (fresh credential creation dry-run), ancestor
// symlinks and non-directory ancestors are still verified fail-closed.
func CheckWorkstationUnlockParentSafety(credPath string, requireOwnerOnly bool) error {
	cleanPath, err := ValidateWorkstationUnlockPath(credPath)
	if err != nil {
		return err
	}
	parentDir := filepath.Dir(cleanPath)
	if err := checkDirAncestorsNoSymlinkEscape(parentDir, "workstation_unlock_file"); err != nil {
		return err
	}
	fd, err := openSafeParentDirFD(parentDir, "workstation_unlock_file", requireOwnerOnly)
	if err != nil {
		if requireOwnerOnly && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	_ = unix.Close(fd)
	return nil
}

func validateRegularOwnerOnlyStat(st unix.Stat_t, label string) error {
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: %s is not a regular file", ErrInsecurePermissions, label)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecurePermissions, label, st.Uid, euid)
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, must not allow group/other access (0600)", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
	}
	return nil
}

// LoadClientConfig validates <configDir> (0700, non-symlink, current eUID) and
// <configDir>/client.json (regular non-symlink, 0600, current eUID via FD-based
// O_NOFOLLOW + fstat checks), then parses its strict JSON schema.
//
// Returns os.ErrNotExist if <configDir> or <configDir>/client.json does not
// exist. Any permission, symlink, ownership, JSON, unknown-field, trailing-data,
// or path-syntax violation fails closed.
func LoadClientConfig(configDir string) (*ClientConfig, error) {
	dirFD, err := openSecureDirFD(configDir, "config")
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)

	var preSt unix.Stat_t
	if err := unix.Fstatat(dirFD, ClientConfigFile, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("stat %s: %w", ClientConfigFile, os.ErrPermission)
		}
		return nil, fmt.Errorf("stat %s: %w", ClientConfigFile, err)
	}
	if err := validateRegularOwnerOnlyStat(preSt, ClientConfigFile); err != nil {
		return nil, err
	}

	fileFD, err := unix.Openat(dirFD, ClientConfigFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("open %s: %w", ClientConfigFile, os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, ClientConfigFile)
		}
		return nil, fmt.Errorf("open %s: %w", ClientConfigFile, err)
	}
	f := os.NewFile(uintptr(fileFD), ClientConfigFile)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil {
		return nil, fmt.Errorf("fstat %s: %w", ClientConfigFile, err)
	}
	if err := validateRegularOwnerOnlyStat(st, ClientConfigFile); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxClientConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ClientConfigFile, unwrapPathError(err))
	}
	if len(raw) > maxClientConfigBytes {
		return nil, fmt.Errorf("%w: %s exceeds maximum size", ErrInvalidArgument, ClientConfigFile)
	}

	var cfg ClientConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: invalid %s: %v", ErrInvalidArgument, ClientConfigFile, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: invalid %s: unexpected trailing content", ErrInvalidArgument, ClientConfigFile)
	}

	cleanUnlock, err := ValidateWorkstationUnlockPath(cfg.WorkstationUnlockFile)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", ClientConfigFile, err)
	}
	cfg.WorkstationUnlockFile = cleanUnlock
	return &cfg, nil
}

// readPassphraseFile reads a credential file referenced by an explicit
// passphrase channel (such as ALCHAT_PASSPHRASE_FILE), enforcing regular
// non-symlink, owner-only (mode & 0077 == 0), and current-eUID checks via
// O_NOFOLLOW + O_NONBLOCK + fstat. Error messages strictly name label and
// NEVER disclose filePath or passphrase bytes (FR-33, FR-42, SEC-05, SEC-07).
func readPassphraseFile(filePath, label string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, 0) {
		return nil, fmt.Errorf("%w: invalid %s path", ErrInvalidArgument, label)
	}
	var preSt unix.Stat_t
	if err := unix.Lstat(filePath, &preSt); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%s is missing: %w", label, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("read %s: %w", label, os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: %s path contains a symlink loop", ErrInsecurePermissions, ErrSymlinkRejected, label)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return nil, fmt.Errorf("stat %s: parent path is not a directory (%w)", label, err)
		}
		return nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if err := validateRegularOwnerOnlyStat(preSt, label); err != nil {
		return nil, err
	}

	fd, err := unix.Open(filePath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%s is missing: %w", label, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("read %s: %w", label, os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
		}
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	f := os.NewFile(uintptr(fd), label)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %s: %w", label, err)
	}
	if err := validateRegularOwnerOnlyStat(st, label); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, unwrapPathError(err))
	}
	return raw, nil
}

// ReadWorkstationUnlockFile validates credPath (absolute path, no symlink
// parent escape, safe parent directory, regular non-symlink file via FD-based
// O_NOFOLLOW + fstat, current eUID, mode 0600, non-empty trimmed passphrase)
// and returns the passphrase bytes. Error messages never include the raw
// credential file path or passphrase bytes (SEC-05, SEC-07).
func ReadWorkstationUnlockFile(credPath string) ([]byte, error) {
	cleanPath, err := ValidateWorkstationUnlockPath(credPath)
	if err != nil {
		return nil, err
	}
	parentDir := filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)

	parentFD, err := openSafeParentDirFD(parentDir, "workstation_unlock_file", false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parentFD)

	var preSt unix.Stat_t
	if err := unix.Fstatat(parentFD, baseName, &preSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("workstation_unlock_file is missing: %w", os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("read workstation_unlock_file: %w", os.ErrPermission)
		}
		return nil, fmt.Errorf("stat workstation_unlock_file: %w", err)
	}
	if err := validateRegularOwnerOnlyStat(preSt, "workstation_unlock_file"); err != nil {
		return nil, err
	}

	fileFD, err := unix.Openat(parentFD, baseName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("workstation_unlock_file is missing: %w", os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("read workstation_unlock_file: %w", os.ErrPermission)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: workstation_unlock_file is a symlink", ErrInsecurePermissions, ErrSymlinkRejected)
		}
		return nil, fmt.Errorf("open workstation_unlock_file: %w", err)
	}
	f := os.NewFile(uintptr(fileFD), "workstation_unlock_file")
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil {
		return nil, fmt.Errorf("fstat workstation_unlock_file: %w", err)
	}
	if err := validateRegularOwnerOnlyStat(st, "workstation_unlock_file"); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read workstation_unlock_file: %w", unwrapPathError(err))
	}
	if len(raw) > maxPassphraseBytes {
		zeroBytes(raw)
		return nil, fmt.Errorf("%w: workstation_unlock_file exceeds maximum size", ErrInvalidArgument)
	}

	pass := trimSingleTrailingNewline(raw)
	if len(bytes.TrimSpace(pass)) == 0 {
		zeroBytes(raw)
		return nil, fmt.Errorf("%w: empty passphrase in workstation_unlock_file", ErrPassphraseRequired)
	}
	return pass, nil
}

// SaveClientConfig atomically writes <configDir>/client.json (mode 0600 inside
// validated 0700 configDir) via temp file, chmod 0600, fsync, and rename.
// Refuses symlinks, non-regular existing targets, and invalid paths fail-closed.
func SaveClientConfig(configDir string, cfg *ClientConfig) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("%w: client config is nil", ErrInvalidArgument)
	}
	cleanUnlock, err := ValidateWorkstationUnlockPath(cfg.WorkstationUnlockFile)
	if err != nil {
		return "", err
	}
	if err := ensureSecureDir(configDir); err != nil {
		return "", err
	}
	// Re-validate configDir with currentEUID hook as well.
	dirFD, err := openSecureDirFD(configDir, "config")
	if err != nil {
		return "", err
	}
	var existingSt unix.Stat_t
	statErr := unix.Fstatat(dirFD, ClientConfigFile, &existingSt, unix.AT_SYMLINK_NOFOLLOW)
	_ = unix.Close(dirFD)
	if statErr == nil {
		if existingSt.Mode&unix.S_IFMT == unix.S_IFLNK {
			return "", fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, ClientConfigFile)
		}
		if existingSt.Mode&unix.S_IFMT != unix.S_IFREG {
			return "", fmt.Errorf("%w: %s is not a regular file", ErrInsecurePermissions, ClientConfigFile)
		}
		if int(existingSt.Uid) != currentEUID() {
			return "", fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecurePermissions, ClientConfigFile, existingSt.Uid, currentEUID())
		}
	} else if !errors.Is(statErr, unix.ENOENT) {
		return "", fmt.Errorf("stat %s: %w", ClientConfigFile, statErr)
	}

	normalized := ClientConfig{
		WorkstationUnlockFile: cleanUnlock,
	}
	raw, err := json.MarshalIndent(&normalized, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal %s: %w", ClientConfigFile, err)
	}
	raw = append(raw, '\n')

	clientPath := ClientConfigPath(configDir)
	if err := writeSecureFileAtomic(clientPath, raw); err != nil {
		return "", err
	}
	return clientPath, nil
}

// InspectClientConfigForDisable checks read-only whether <configDir>/client.json
// exists and is a safe removable regular file owned by currentEUID. Returns
// (false, nil) when <configDir> or client.json does not exist.
func InspectClientConfigForDisable(configDir string) (bool, error) {
	dirFD, err := openSecureDirFD(configDir, "config")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(dirFD)

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, ClientConfigFile, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", ClientConfigFile, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return true, fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, ClientConfigFile)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return true, fmt.Errorf("%w: %s is not a regular file", ErrInsecurePermissions, ClientConfigFile)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		return true, fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecurePermissions, ClientConfigFile, st.Uid, euid)
	}
	return true, nil
}

// DisableWorkstationUnlock removes <configDir>/client.json without altering
// encrypted keys, authorized_keys.json, or deleting any credential file on disk
// (FR-44). Returns (false, nil) if enrollment was already absent.
func DisableWorkstationUnlock(configDir string) (bool, error) {
	dirFD, err := openSecureDirFD(configDir, "config")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer unix.Close(dirFD)

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, ClientConfigFile, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", ClientConfigFile, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return false, fmt.Errorf("%w: %w: %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, ClientConfigFile)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("%w: %s is not a regular file", ErrInsecurePermissions, ClientConfigFile)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		return false, fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecurePermissions, ClientConfigFile, st.Uid, euid)
	}

	if err := unix.Unlinkat(dirFD, ClientConfigFile, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("remove %s: %w", ClientConfigFile, err)
	}
	return true, nil
}

// ensureSecureParentDirForCreate creates any missing segments of parentDir with
// mode 0700 without following symlinks, validates that the resulting parentDir
// is a non-symlink 0700 directory owned by currentEUID, and returns an open
// O_NOFOLLOW directory FD.
func ensureSecureParentDirForCreate(parentDir, label string) (int, error) {
	if err := checkDirAncestorsNoSymlinkEscape(parentDir, label); err != nil {
		return -1, err
	}

	cleanParent := filepath.Clean(parentDir)
	existing := cleanParent
	var missing []string
	for {
		var st unix.Stat_t
		err := unix.Lstat(existing, &st)
		if err == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				if existing == cleanParent || !isAllowedSystemRootSymlink(existing, st) {
					return -1, fmt.Errorf("%w: %w: parent path of %s contains a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
				}
			} else if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return -1, fmt.Errorf("%w: ancestor of %s is not a directory", ErrInsecurePermissions, label)
			}
			break
		}
		if !errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("lstat parent of %s: %w", label, err)
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return -1, fmt.Errorf("parent directory of %s cannot be resolved", label)
		}
		missing = append([]string{filepath.Base(existing)}, missing...)
		existing = parent
	}

	if len(missing) == 0 {
		return openSafeParentDirFD(cleanParent, label, true)
	}

	openFlags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	var existSt unix.Stat_t
	if err := unix.Lstat(existing, &existSt); err == nil && !isAllowedSystemRootSymlink(existing, existSt) {
		openFlags |= unix.O_NOFOLLOW
	}
	curFD, err := unix.Open(existing, openFlags, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: %w: ancestor of %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
		}
		return -1, fmt.Errorf("open ancestor of %s: %w", label, err)
	}

	euid := currentEUID()
	for _, seg := range missing {
		created := true
		if mkErr := unix.Mkdirat(curFD, seg, 0o700); mkErr != nil {
			if !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("create parent directory for %s: %w", label, mkErr)
			}
			created = false
		}
		nextFD, openErr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if openErr != nil {
			if errors.Is(openErr, unix.ELOOP) {
				return -1, fmt.Errorf("%w: %w: parent directory of %s is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, label)
			}
			if errors.Is(openErr, unix.ENOTDIR) {
				return -1, fmt.Errorf("%w: parent path of %s is not a directory", ErrInsecurePermissions, label)
			}
			return -1, fmt.Errorf("open created parent directory for %s: %w", label, openErr)
		}
		if created {
			if chErr := unix.Fchmod(nextFD, 0o700); chErr != nil {
				_ = unix.Close(nextFD)
				return -1, fmt.Errorf("chmod parent directory for %s: %w", label, chErr)
			}
		}
		var st unix.Stat_t
		if stErr := unix.Fstat(nextFD, &st); stErr != nil {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("fstat parent directory for %s: %w", label, stErr)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("%w: parent path of %s is not a directory", ErrInsecurePermissions, label)
		}
		if int(st.Uid) != euid {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("%w: parent directory of %s is owned by uid %d, want %d", ErrInsecurePermissions, label, st.Uid, euid)
		}
		if st.Mode&0o077 != 0 || st.Mode&0o700 != 0o700 {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("%w: parent directory of %s has mode %04o, must be 0700", ErrInsecurePermissions, label, uint32(st.Mode)&0o7777)
		}
		curFD = nextFD
	}
	return curFD, nil
}

// CreateWorkstationUnlockFile exclusively creates a new mode-0600 regular
// non-symlink workstation credential file at credPath inside a validated 0700
// parent directory using O_CREAT|O_EXCL|O_NOFOLLOW and 256 bits of crypto/rand
// entropy. It NEVER overwrites an existing file. The caller must zero the
// returned passphrase slice when finished.
func CreateWorkstationUnlockFile(credPath string) ([]byte, error) {
	cleanPath, err := ValidateWorkstationUnlockPath(credPath)
	if err != nil {
		return nil, err
	}
	parentDir := filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)

	parentFD, err := ensureSecureParentDirForCreate(parentDir, "workstation_unlock_file")
	if err != nil {
		return nil, err
	}
	defer unix.Close(parentFD)

	entropy := make([]byte, workstationCredentialBytes)
	if _, err := rand.Read(entropy); err != nil {
		zeroBytes(entropy)
		return nil, fmt.Errorf("generate workstation unlock credential: %w", err)
	}
	pass := make([]byte, hex.EncodedLen(len(entropy)))
	hex.Encode(pass, entropy)
	zeroBytes(entropy)

	payload := make([]byte, len(pass)+1)
	copy(payload, pass)
	payload[len(pass)] = '\n'
	defer zeroBytes(payload)

	fileFD, err := unix.Openat(parentFD, baseName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		zeroBytes(pass)
		if errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("create workstation_unlock_file: %w", os.ErrExist)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: workstation_unlock_file is a symlink", ErrInsecurePermissions, ErrSymlinkRejected)
		}
		return nil, fmt.Errorf("create workstation_unlock_file: %w", err)
	}

	cleanup := func() {
		_ = unix.Unlinkat(parentFD, baseName, 0)
		zeroBytes(pass)
	}

	if err := unix.Fchmod(fileFD, 0o600); err != nil {
		_ = unix.Close(fileFD)
		cleanup()
		return nil, fmt.Errorf("chmod workstation_unlock_file: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil {
		_ = unix.Close(fileFD)
		cleanup()
		return nil, fmt.Errorf("fstat workstation_unlock_file: %w", err)
	}
	if err := validateRegularOwnerOnlyStat(st, "workstation_unlock_file"); err != nil {
		_ = unix.Close(fileFD)
		cleanup()
		return nil, err
	}

	f := os.NewFile(uintptr(fileFD), "workstation_unlock_file")
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		cleanup()
		return nil, fmt.Errorf("write workstation_unlock_file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return nil, fmt.Errorf("fsync workstation_unlock_file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("close workstation_unlock_file: %w", err)
	}
	return pass, nil
}

// VerifyPassphraseForKeys verifies that passphrase successfully decrypts every
// specified encrypted keyfile under <configDir>/keys/<key_id>.key.enc without
// modifying any keyfile or authorized_keys.json (FR-44).
func VerifyPassphraseForKeys(configDir string, keyIDs []string, passphrase []byte) error {
	if len(passphrase) == 0 {
		return fmt.Errorf("%w: passphrase must be non-empty", ErrPassphraseRequired)
	}
	if len(keyIDs) == 0 {
		return fmt.Errorf("%w: at least one key_id is required for compatibility validation", ErrInvalidArgument)
	}
	for _, keyID := range keyIDs {
		kp, err := LoadEncryptedKey(configDir, keyID, passphrase)
		if err != nil {
			return fmt.Errorf("workstation unlock credential is incompatible with existing key %q: %w", keyID, err)
		}
		zeroBytes(kp.PrivateKey)
	}
	return nil
}

// VerifyWorkstationUnlockCompatibility validates credPath and verifies that its
// passphrase successfully decrypts every existing encrypted keyfile listed in
// keyIDs (FR-44). Never modifies keys, authorized_keys.json, or client.json.
func VerifyWorkstationUnlockCompatibility(configDir, credPath string, keyIDs []string) error {
	pass, err := ReadWorkstationUnlockFile(credPath)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	return VerifyPassphraseForKeys(configDir, keyIDs, pass)
}
