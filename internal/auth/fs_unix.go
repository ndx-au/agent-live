//go:build unix

package auth

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// validateSecureDir verifies that dir exists, is not a symlink, is a directory,
// is owned by the current effective UID, and has zero group/world permission bits.
func validateSecureDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %w: directory %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, dir)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("%w: %w: directory %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, dir)
		}
		return fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat directory %q: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrInsecurePermissions, dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory %q is owned by uid %d, want %d", ErrInsecurePermissions, dir, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("%w: directory %q has mode %04o, must not allow group/other access", ErrInsecurePermissions, dir, st.Mode&0o7777)
	}
	return nil
}

// ensureSecureDir creates dir with mode 0700 if absent, then validates it.
// If dir already exists with insecure mode (e.g. 0755) or as a symlink, it
// fails closed without modifying permissions.
func ensureSecureDir(dir string) error {
	if _, err := os.Lstat(dir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(dir)
		if parent != "" && parent != dir {
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return fmt.Errorf("create parent directory %q: %w", parent, err)
			}
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create directory %q: %w", dir, err)
		}
		// Ensure exact 0700 on newly created directory regardless of process umask.
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod directory %q: %w", dir, err)
		}
	}
	return validateSecureDir(dir)
}

// readSecureFile opens a regular, non-symlink file owned by the current effective
// UID with mode & 0077 == 0, and returns its contents.
func readSecureFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %w: file %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: file %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, path)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInsecurePermissions, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%w: file %q is owned by uid %d, want %d", ErrInsecurePermissions, path, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return nil, fmt.Errorf("%w: file %q has mode %04o, must not allow group/other access", ErrInsecurePermissions, path, st.Mode&0o7777)
	}
	return io.ReadAll(f)
}

// ReadPublicKeyFile reads a regular, non-symlink public-key payload file
// bounded to maxBytes without rejecting normal 0644 public-key permissions.
func ReadPublicKeyFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: public-key file path must be non-empty", ErrInvalidArgument)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %w: file %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInsecurePermissions, path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %w: file %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, path)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInsecurePermissions, path)
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: public-key file %q exceeds %d byte limit", ErrInvalidArgument, path, maxBytes)
	}
	return raw, nil
}

// writeSecureFileAtomic writes data to path via temp file + chmod 0600 + fsync +
// rename inside a validated secure parent directory. Rejects overwriting symlinks.
func writeSecureFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := validateSecureDir(dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %w: destination %q is a symlink", ErrInsecurePermissions, ErrSymlinkRejected, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".alchat-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", path, err)
	}
	success = true
	return nil
}
