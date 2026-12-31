//go:build unix

package skills

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	dirCreateMode    = 0o700
	skillFileMode    = 0o600
	manifestFileMode = 0o600
)

// currentEUID is overridable in unit tests to exercise ownership checks
// deterministically without requiring elevated privileges.
var currentEUID = os.Geteuid

func closeFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}

// validateDestPathSyntax rejects empty paths, NUL bytes, filesystem root,
// non-absolute paths, and raw ".." traversal segments before any path cleaning.
func validateDestPathSyntax(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: destination path is empty", ErrUnsafeTarget)
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("%w: destination path contains NUL byte", ErrUnsafeTarget)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%w: destination path %q must be absolute", ErrUnsafeTarget, p)
	}
	// Reject raw ".." segments before filepath.Clean could collapse them.
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return fmt.Errorf("%w: destination path %q contains parent traversal", ErrUnsafeTarget, p)
		}
	}
	cleaned := filepath.Clean(p)
	if cleaned == string(filepath.Separator) || cleaned == "." {
		return fmt.Errorf("%w: destination path %q cannot be filesystem root", ErrUnsafeTarget, p)
	}
	return nil
}

// isOSRootAncestor reports well-known system root directories where OS-level
// symlinks (such as /var -> /private/var on macOS) or root ownership are normal.
func isOSRootAncestor(p string) bool {
	switch filepath.Clean(p) {
	case "/", "/tmp", "/var", "/private", "/private/tmp", "/private/var", "/home", "/Users", "/mnt":
		return true
	default:
		return false
	}
}

// ancestorPaths returns all ancestor directories of cleanPath strictly above
// cleanPath, ordered top-down from filesystem root.
func ancestorPaths(cleanPath string) []string {
	parent := filepath.Dir(cleanPath)
	if parent == cleanPath {
		return nil
	}
	var rev []string
	cur := parent
	for {
		rev = append(rev, cur)
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	out := make([]string, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

// isUnderOrEqual reports whether childClean is equal to or strictly inside
// baseClean.
func isUnderOrEqual(childClean, baseClean string) bool {
	if baseClean == "" {
		return false
	}
	if childClean == baseClean {
		return true
	}
	rel, err := filepath.Rel(baseClean, childClean)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// auditDestAncestors audits every existing ancestor directory of destClean
// top-down from "/" so an attacker-writable or symlinked ancestor can never
// undermine destination checks or trigger misleading remediation hints.
//
// Ancestors strictly above trustBase (or system roots when trustBase is empty)
// allow root-owned non-writable directories and sticky root temp roots (such
// as /tmp 1777) plus OS-level root symlinks. Existing directories at or below
// trustBase (and any non-OS-root parent when trustBase is empty) must be
// non-symlink, user-owned, and non-group/world-writable.
func auditDestAncestors(destClean, trustBase string) error {
	baseClean := ""
	if strings.TrimSpace(trustBase) != "" {
		baseClean = filepath.Clean(trustBase)
	}
	euid := currentEUID()
	ancestors := ancestorPaths(destClean)

	for _, cur := range ancestors {
		strictUserZone := false
		if baseClean != "" && isUnderOrEqual(destClean, baseClean) {
			strictUserZone = isUnderOrEqual(cur, baseClean)
		} else if !isOSRootAncestor(cur) && cur == filepath.Dir(destClean) {
			// When no trustBase was supplied, still enforce strict non-symlink
			// and write-safety checks on the immediate non-OS-root parent.
			strictUserZone = true
		}

		if strictUserZone {
			fi, err := os.Lstat(cur)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil
				}
				return fmt.Errorf("%w: lstat ancestor %q: %v", ErrUnsafeTarget, cur, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %w: path component %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: path component %q is not a directory", ErrUnsafeTarget, cur)
			}
			fd, openErr := unix.Open(cur, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if openErr != nil {
				if errors.Is(openErr, unix.ELOOP) {
					return fmt.Errorf("%w: %w: path component %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
				}
				if errors.Is(openErr, unix.ENOTDIR) {
					return fmt.Errorf("%w: path component %q is not a directory", ErrUnsafeTarget, cur)
				}
				return fmt.Errorf("%w: open ancestor %q: %v", ErrUnsafeTarget, cur, openErr)
			}
			var st unix.Stat_t
			fErr := unix.Fstat(fd, &st)
			_ = unix.Close(fd)
			if fErr != nil {
				return fmt.Errorf("%w: fstat ancestor %q: %v", ErrUnsafeTarget, cur, fErr)
			}
			if err := validateExistingDirStat(cur, st); err != nil {
				return err
			}
			continue
		}

		// Higher/external ancestor check (follows OS root symlinks like /var -> /private/var).
		fi, err := os.Stat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("%w: stat ancestor %q: %v", ErrUnsafeTarget, cur, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: ancestor %q is not a directory", ErrUnsafeTarget, cur)
		}
		var st unix.Stat_t
		if sErr := unix.Stat(cur, &st); sErr != nil {
			return fmt.Errorf("%w: stat ancestor %q: %v", ErrUnsafeTarget, cur, sErr)
		}
		if int(st.Uid) != euid && st.Uid != 0 {
			return fmt.Errorf("%w: %w: ancestor %q is owned by uid %d, want %d or 0", ErrUnsafeTarget, ErrUnexpectedOwner, cur, st.Uid, euid)
		}
		if st.Uid == 0 {
			if st.Mode&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("%w: %w: root ancestor %q has unsafe mode %04o without sticky bit", ErrUnsafeTarget, ErrInsecurePermissions, cur, st.Mode&0o7777)
			}
			continue
		}
		// User-owned ancestor above trustBase: must not be group/world writable.
		if err := validateExistingDirStat(cur, st); err != nil {
			return err
		}
	}
	return nil
}

// validateExistingDirStat verifies a directory Stat_t opened via O_NOFOLLOW:
// directory type, current effective UID ownership, owner rwx, and zero
// group/world write bits. When a user-owned non-symlink directory fails
// strictly due to group-write (0775, no world-write), it returns
// *GroupWritableDirError with a safely quoted `chmod g-w` remediation.
func validateExistingDirStat(path string, st unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, path)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		return fmt.Errorf("%w: %w: directory %q is owned by uid %d, want %d", ErrUnsafeTarget, ErrUnexpectedOwner, path, st.Uid, euid)
	}
	if st.Mode&0o700 != 0o700 {
		return fmt.Errorf("%w: %w: directory %q has mode %04o (owner requires rwx)", ErrUnsafeTarget, ErrInsecurePermissions, path, st.Mode&0o7777)
	}
	if st.Mode&0o022 != 0 {
		if st.Mode&0o002 == 0 && st.Mode&0o020 != 0 {
			return &GroupWritableDirError{
				Path:        path,
				Mode:        os.FileMode(st.Mode & 0o7777),
				Remediation: "chmod g-w " + ShellQuote(path),
			}
		}
		return fmt.Errorf("%w: %w: directory %q has mode %04o (group/world writable)", ErrUnsafeTarget, ErrInsecurePermissions, path, st.Mode&0o7777)
	}
	return nil
}

// validateExistingFileStat verifies a regular file Stat_t opened via O_NOFOLLOW.
// When ownerOnly is true (used for .alchat-skills-manifest.json), group and
// other permission bits must be zero (mode & 0077 == 0). Otherwise group and
// other write bits must be zero (mode & 0022 == 0).
func validateExistingFileStat(path string, st unix.Stat_t, ownerOnly bool) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: %q is not a regular file", ErrUnsafeTarget, path)
	}
	euid := currentEUID()
	if int(st.Uid) != euid {
		return fmt.Errorf("%w: %w: file %q is owned by uid %d, want %d", ErrUnsafeTarget, ErrUnexpectedOwner, path, st.Uid, euid)
	}
	if ownerOnly {
		if st.Mode&0o077 != 0 {
			return fmt.Errorf("%w: %w: file %q has mode %04o, must be owner-only (0600)", ErrUnsafeTarget, ErrInsecurePermissions, path, st.Mode&0o7777)
		}
	} else {
		if st.Mode&0o022 != 0 {
			return fmt.Errorf("%w: %w: file %q has mode %04o (group/world writable)", ErrUnsafeTarget, ErrInsecurePermissions, path, st.Mode&0o7777)
		}
	}
	return nil
}

// openExistingDestDir opens an existing destination root safely without
// following symlinks. Returns (fd, true, nil) if it exists and is valid, or
// (-1, false, nil) if it does not exist yet (after verifying its deepest
// existing ancestor is not a symlink or non-directory).
func openExistingDestDir(destDir, trustBase string) (int, bool, error) {
	if err := validateDestPathSyntax(destDir); err != nil {
		return -1, false, err
	}
	destClean := filepath.Clean(destDir)
	if err := auditDestAncestors(destClean, trustBase); err != nil {
		return -1, false, err
	}

	fi, err := os.Lstat(destClean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if ancErr := validateDeepestExistingAncestor(destClean); ancErr != nil {
				return -1, false, ancErr
			}
			return -1, false, nil
		}
		return -1, false, fmt.Errorf("%w: lstat %q: %v", ErrUnsafeTarget, destClean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return -1, false, fmt.Errorf("%w: %w: destination %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, destClean)
	}
	if !fi.IsDir() {
		return -1, false, fmt.Errorf("%w: destination %q is not a directory", ErrUnsafeTarget, destClean)
	}

	fd, err := unix.Open(destClean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, false, fmt.Errorf("%w: %w: destination %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, destClean)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return -1, false, fmt.Errorf("%w: destination %q is not a directory", ErrUnsafeTarget, destClean)
		}
		return -1, false, fmt.Errorf("%w: open destination %q: %v", ErrUnsafeTarget, destClean, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, false, fmt.Errorf("%w: fstat destination %q: %v", ErrUnsafeTarget, destClean, err)
	}
	if err := validateExistingDirStat(destClean, st); err != nil {
		_ = unix.Close(fd)
		return -1, false, err
	}
	return fd, true, nil
}

// validateDeepestExistingAncestor walks upward from a non-existent destClean
// until the first existing path is found and rejects it if it is a symlink or
// non-directory.
func validateDeepestExistingAncestor(destClean string) error {
	cur := filepath.Dir(destClean)
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %w: ancestor %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: ancestor %q is not a directory", ErrUnsafeTarget, cur)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: lstat ancestor %q: %v", ErrUnsafeTarget, cur, err)
		}
		next := filepath.Dir(cur)
		if next == cur {
			return fmt.Errorf("%w: no existing ancestor for %q", ErrUnsafeTarget, destClean)
		}
		cur = next
	}
}

// ensureDestDir creates destDir (and any missing intermediate directories)
// component-by-component with mode 0700 without following symlinks, then
// returns an open O_NOFOLLOW directory FD validated for ownership and mode.
func ensureDestDir(destDir, trustBase string) (int, error) {
	if err := validateDestPathSyntax(destDir); err != nil {
		return -1, err
	}
	destClean := filepath.Clean(destDir)
	if err := auditDestAncestors(destClean, trustBase); err != nil {
		return -1, err
	}

	// Walk up until we find the deepest existing path.
	var missing []string
	cur := destClean
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return -1, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
			}
			if !fi.IsDir() {
				return -1, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, cur)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return -1, fmt.Errorf("%w: lstat %q: %v", ErrUnsafeTarget, cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return -1, fmt.Errorf("%w: cannot resolve root for %q", ErrUnsafeTarget, destClean)
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}

	curFD, err := unix.Open(cur, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
		}
		return -1, fmt.Errorf("%w: open %q: %v", ErrUnsafeTarget, cur, err)
	}

	// Create each missing directory segment relative to curFD via Mkdirat + Openat(O_NOFOLLOW).
	for i := len(missing) - 1; i >= 0; i-- {
		seg := missing[i]
		cur = filepath.Join(cur, seg)
		if mkErr := unix.Mkdirat(curFD, seg, dirCreateMode); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("create directory %q: %w", cur, mkErr)
		}
		nextFD, openErr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if openErr != nil {
			if errors.Is(openErr, unix.ELOOP) {
				return -1, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, cur)
			}
			if errors.Is(openErr, unix.ENOTDIR) {
				return -1, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, cur)
			}
			return -1, fmt.Errorf("%w: open directory %q: %v", ErrUnsafeTarget, cur, openErr)
		}
		// Enforce deterministic 0700 on newly created directory regardless of umask.
		if chErr := unix.Fchmod(nextFD, dirCreateMode); chErr != nil {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("chmod directory %q: %w", cur, chErr)
		}
		var st unix.Stat_t
		if stErr := unix.Fstat(nextFD, &st); stErr != nil {
			_ = unix.Close(nextFD)
			return -1, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, cur, stErr)
		}
		if vErr := validateExistingDirStat(cur, st); vErr != nil {
			_ = unix.Close(nextFD)
			return -1, vErr
		}
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return -1, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, destClean, err)
	}
	if err := validateExistingDirStat(destClean, st); err != nil {
		_ = unix.Close(curFD)
		return -1, err
	}
	return curFD, nil
}

// entryExistsNoFollow reports whether direct child name exists inside dirFD
// without following symlinks.
func entryExistsNoFollow(dirFD int, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, err
}

// validateSkillSubdirNoFollow validates that direct child dirName under rootFD,
// if present, is a real directory owned by euid and not group/world writable.
// Returns (exists, error).
func validateSkillSubdirNoFollow(rootFD int, destDir, dirName string) (bool, error) {
	fullPath := filepath.Join(destDir, dirName)
	var st unix.Stat_t
	err := unix.Fstatat(rootFD, dirName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("%w: stat %q: %v", ErrUnsafeTarget, fullPath, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return true, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, fullPath)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return true, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, fullPath)
	}
	fd, openErr := unix.Openat(rootFD, dirName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if openErr != nil {
		if errors.Is(openErr, unix.ELOOP) {
			return true, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, fullPath)
		}
		return true, fmt.Errorf("%w: open %q: %v", ErrUnsafeTarget, fullPath, openErr)
	}
	defer unix.Close(fd)

	var fdStat unix.Stat_t
	if fErr := unix.Fstat(fd, &fdStat); fErr != nil {
		return true, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, fullPath, fErr)
	}
	if vErr := validateExistingDirStat(fullPath, fdStat); vErr != nil {
		return true, vErr
	}
	return true, nil
}

// readRelFileNoFollow reads relPath (POSIX slash-separated relative path inside
// rootFD) strictly without following symlinks at any segment. Returns
// (nil, false, nil) when the file or an intermediate directory does not exist.
func readRelFileNoFollow(rootFD int, destDir, relPath string, ownerOnly bool) ([]byte, bool, error) {
	parts := strings.Split(relPath, "/")
	if len(parts) == 0 {
		return nil, false, fmt.Errorf("%w: empty relative path", ErrUnsafeTarget)
	}

	curFD := rootFD
	curPath := destDir
	ownedFD := false
	defer func() {
		if ownedFD && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for _, seg := range parts[:len(parts)-1] {
		curPath = filepath.Join(curPath, seg)
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil, false, nil
			}
			if errors.Is(err, unix.ELOOP) {
				return nil, false, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, curPath)
			}
			if errors.Is(err, unix.ENOTDIR) {
				return nil, false, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, curPath)
			}
			return nil, false, fmt.Errorf("%w: open %q: %v", ErrUnsafeTarget, curPath, err)
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(nextFD, &st); fErr != nil {
			_ = unix.Close(nextFD)
			return nil, false, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, curPath, fErr)
		}
		if vErr := validateExistingDirStat(curPath, st); vErr != nil {
			_ = unix.Close(nextFD)
			return nil, false, vErr
		}
		if ownedFD {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		ownedFD = true
	}

	leaf := parts[len(parts)-1]
	leafPath := filepath.Join(curPath, leaf)

	// Pre-check via Fstatat(AT_SYMLINK_NOFOLLOW) so symlinks and non-regular
	// entries (such as FIFOs that could block on Open) are rejected immediately.
	var lstat unix.Stat_t
	if err := unix.Fstatat(curFD, leaf, &lstat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("%w: stat %q: %v", ErrUnsafeTarget, leafPath, err)
	}
	if lstat.Mode&unix.S_IFMT == unix.S_IFLNK {
		return nil, false, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, leafPath)
	}
	if lstat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, false, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeTarget, leafPath)
	}

	fileFD, err := unix.Openat(curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, false, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, leafPath)
		}
		return nil, false, fmt.Errorf("%w: open %q: %v", ErrUnsafeTarget, leafPath, err)
	}
	f := os.NewFile(uintptr(fileFD), leafPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil {
		return nil, false, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, leafPath, err)
	}
	if err := validateExistingFileStat(leafPath, st, ownerOnly); err != nil {
		return nil, false, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, false, fmt.Errorf("read %q: %w", leafPath, err)
	}
	return data, true, nil
}

// openOrCreateRelDirNoFollow walks/creates nested directories relative to
// rootFD using Mkdirat + Openat(O_NOFOLLOW) and returns an open FD for the
// final directory (caller must close it if closeNeeded is true) plus its path.
func openOrCreateRelDirNoFollow(rootFD int, destDir string, dirParts []string) (int, string, bool, error) {
	if len(dirParts) == 0 {
		return rootFD, destDir, false, nil
	}
	curFD := rootFD
	curPath := destDir
	ownedFD := false
	for _, seg := range dirParts {
		curPath = filepath.Join(curPath, seg)
		created := false
		if mkErr := unix.Mkdirat(curFD, seg, dirCreateMode); mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, unix.EEXIST) {
			if ownedFD {
				_ = unix.Close(curFD)
			}
			return -1, "", false, fmt.Errorf("create directory %q: %w", curPath, mkErr)
		}

		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if ownedFD {
			_ = unix.Close(curFD)
		}
		if err != nil {
			if errors.Is(err, unix.ELOOP) {
				return -1, "", false, fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, curPath)
			}
			if errors.Is(err, unix.ENOTDIR) {
				return -1, "", false, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTarget, curPath)
			}
			return -1, "", false, fmt.Errorf("%w: open directory %q: %v", ErrUnsafeTarget, curPath, err)
		}
		if created {
			if chErr := unix.Fchmod(nextFD, dirCreateMode); chErr != nil {
				_ = unix.Close(nextFD)
				return -1, "", false, fmt.Errorf("chmod directory %q: %w", curPath, chErr)
			}
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(nextFD, &st); fErr != nil {
			_ = unix.Close(nextFD)
			return -1, "", false, fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, curPath, fErr)
		}
		if vErr := validateExistingDirStat(curPath, st); vErr != nil {
			_ = unix.Close(nextFD)
			return -1, "", false, vErr
		}
		curFD = nextFD
		ownedFD = true
	}
	return curFD, curPath, ownedFD, nil
}

// writeRelFileAtomicNoFollow writes data atomically to relPath inside rootFD
// with exact file mode, rejecting symlinks or unsafe directories/targets.
func writeRelFileAtomicNoFollow(rootFD int, destDir, relPath string, data []byte, mode os.FileMode) error {
	parts := strings.Split(relPath, "/")
	if len(parts) == 0 {
		return fmt.Errorf("%w: empty relative path", ErrUnsafeTarget)
	}
	dirParts := parts[:len(parts)-1]
	leaf := parts[len(parts)-1]

	parentFD, parentPath, closeParent, err := openOrCreateRelDirNoFollow(rootFD, destDir, dirParts)
	if err != nil {
		return err
	}
	if closeParent {
		defer unix.Close(parentFD)
	}

	leafPath := filepath.Join(parentPath, leaf)
	var existing unix.Stat_t
	if stErr := unix.Fstatat(parentFD, leaf, &existing, unix.AT_SYMLINK_NOFOLLOW); stErr == nil {
		if existing.Mode&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("%w: %w: destination %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, leafPath)
		}
		if existing.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("%w: destination %q is not a regular file", ErrUnsafeTarget, leafPath)
		}
		if int(existing.Uid) != currentEUID() {
			return fmt.Errorf("%w: %w: destination %q is owned by uid %d, want %d", ErrUnsafeTarget, ErrUnexpectedOwner, leafPath, existing.Uid, currentEUID())
		}
	} else if !errors.Is(stErr, unix.ENOENT) {
		return fmt.Errorf("%w: stat %q: %v", ErrUnsafeTarget, leafPath, stErr)
	}

	tmp, err := os.CreateTemp(parentPath, ".alchat-skills-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", parentPath, err)
	}
	tmpBase := filepath.Base(tmp.Name())
	success := false
	defer func() {
		if !success {
			_ = unix.Unlinkat(parentFD, tmpBase, 0)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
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
	if err := unix.Renameat(parentFD, tmpBase, parentFD, leaf); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", leafPath, err)
	}
	success = true
	return nil
}

// removeRelFileNoFollow removes an existing regular non-symlink file inside
// rootFD after verifying it is not a symlink and is owned by the current UID.
func removeRelFileNoFollow(rootFD int, destDir, relPath string) error {
	parts := strings.Split(relPath, "/")
	if len(parts) < 2 {
		return fmt.Errorf("%w: invalid removal path %q", ErrUnsafeTarget, relPath)
	}
	curFD := rootFD
	curPath := destDir
	ownedFD := false
	defer func() {
		if ownedFD && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for _, seg := range parts[:len(parts)-1] {
		curPath = filepath.Join(curPath, seg)
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if errors.Is(err, unix.ELOOP) {
				return fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, curPath)
			}
			return fmt.Errorf("%w: open %q: %v", ErrUnsafeTarget, curPath, err)
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(nextFD, &st); fErr != nil {
			_ = unix.Close(nextFD)
			return fmt.Errorf("%w: fstat %q: %v", ErrUnsafeTarget, curPath, fErr)
		}
		if vErr := validateExistingDirStat(curPath, st); vErr != nil {
			_ = unix.Close(nextFD)
			return vErr
		}
		if ownedFD {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		ownedFD = true
	}

	leaf := parts[len(parts)-1]
	leafPath := filepath.Join(curPath, leaf)
	var st unix.Stat_t
	if err := unix.Fstatat(curFD, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("%w: stat %q: %v", ErrUnsafeTarget, leafPath, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %w: %q is a symlink", ErrUnsafeTarget, ErrSymlinkRejected, leafPath)
	}
	if err := validateExistingFileStat(leafPath, st, false); err != nil {
		return err
	}
	if err := unix.Unlinkat(curFD, leaf, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove obsolete file %q: %w", leafPath, err)
	}
	return nil
}
