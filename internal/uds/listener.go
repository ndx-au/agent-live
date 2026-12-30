//go:build unix

package uds

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultProbeTimeout = 250 * time.Millisecond
	lockFilePrefix      = "."
	lockFileSuffix      = ".lock"
)

// LockFileName returns the per-socket advisory lockfile name used for the
// socket at socketPath: ".<socket-basename>.lock" in the socket's parent
// directory. Deriving the lock from the socket basename lets several daemon
// sockets (for example --socket and --http-socket) share one hardened parent
// directory while still serializing every bind/stale-probe/unlink race on the
// SAME socket path through an exclusive flock.
func LockFileName(socketPath string) string {
	return lockFilePrefix + filepath.Base(filepath.Clean(socketPath)) + lockFileSuffix
}

// ListenOptions configures hardened AF_UNIX socket creation and lifecycle.
type ListenOptions struct {
	SocketPath   string
	SharedGroup  bool        // false: dir 0700 / socket 0600; true: dir 0700|0750 / socket 0660
	SocketMode   os.FileMode // optional explicit mode: 0600 (default) or 0660 (only with SharedGroup)
	GroupID      *uint32     // optional GID to apply to newly created dir/socket when SharedGroup is true
	WSLDetector  func() bool // optional override for testing WSL2 /mnt/* refusal
	ProbeTimeout time.Duration
}

// Listener wraps a hardened *net.UnixListener with directory flock ownership
// and inode-verified unlink on Close(). When created via WrapActivatedUnixListener
// (e.g., systemd LISTEN_FDS or launchd handoff), externallyManaged is true and
// Close() closes only this process's FD without ever unlinking the socket path.
type Listener struct {
	unixLn            *net.UnixListener
	path              string
	lockPath          string
	lockFD            int
	dev               uint64
	ino               uint64
	externallyManaged bool
	closeOnce         sync.Once
	closeErr          error
}

// WrapActivatedUnixListener wraps an externally activated *net.UnixListener
// (such as one inherited from systemd LISTEN_FDS or macOS launchd). It disables
// Go's stdlib unlink-on-close and ensures Close() NEVER unlinks the service
// manager's socket path.
func WrapActivatedUnixListener(unixLn *net.UnixListener, displayPath string) (*Listener, error) {
	if unixLn == nil {
		return nil, fmt.Errorf("%w: activated unix listener is nil", ErrInvalidPath)
	}
	unixLn.SetUnlinkOnClose(false)

	path := displayPath
	if path == "" {
		if addr := unixLn.Addr(); addr != nil {
			path = addr.String()
		}
	}
	if path == "" {
		path = "<activated-unix-socket>"
	}

	return &Listener{
		unixLn:            unixLn,
		path:              path,
		lockFD:            -1,
		externallyManaged: true,
	}, nil
}

// Listen validates socketPath and its parent directory, acquires an exclusive
// non-blocking directory flock, probes any existing socket for staleness
// (unlinking ONLY on ECONNREFUSED), binds the AF_UNIX socket with restrictive
// permissions, and captures its bound (dev, ino) for safe teardown.
func Listen(opts ListenOptions) (*Listener, error) {
	cleanPath, err := ValidateSocketPath(opts.SocketPath, opts.WSLDetector)
	if err != nil {
		return nil, err
	}

	sockMode, err := resolveSocketMode(opts.SocketMode, opts.SharedGroup)
	if err != nil {
		return nil, err
	}

	probeTimeout := opts.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = defaultProbeTimeout
	}

	parentDir := filepath.Dir(cleanPath)
	dirFD, err := ensureAndOpenSecureParentDir(parentDir, opts.SharedGroup, opts.GroupID, uint32(os.Geteuid()))
	if err != nil {
		return nil, err
	}

	lockName := LockFileName(cleanPath)
	lockFD, err := acquireDirFlock(dirFD, parentDir, lockName, uint32(os.Geteuid()))
	_ = unix.Close(dirFD)
	if err != nil {
		return nil, err
	}

	releaseLock := func() {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
	}

	if err := handleExistingSocketPath(cleanPath, probeTimeout); err != nil {
		releaseLock()
		return nil, err
	}

	addr := &net.UnixAddr{Name: cleanPath, Net: "unix"}
	unixLn, err := net.ListenUnix("unix", addr)
	if err != nil {
		releaseLock()
		return nil, fmt.Errorf("bind unix socket %q: %w", cleanPath, err)
	}
	// Disable Go stdlib blind unlink on Close(); Listener.Close() performs
	// inode-verified unlink instead (SEC-02).
	unixLn.SetUnlinkOnClose(false)

	cleanupAfterBind := func() {
		_ = unixLn.Close()
		_ = os.Remove(cleanPath)
		releaseLock()
	}

	if opts.SharedGroup && opts.GroupID != nil {
		if err := os.Chown(cleanPath, -1, int(*opts.GroupID)); err != nil {
			cleanupAfterBind()
			return nil, fmt.Errorf("chown unix socket %q to gid %d: %w", cleanPath, *opts.GroupID, err)
		}
	}
	if err := os.Chmod(cleanPath, sockMode); err != nil {
		cleanupAfterBind()
		return nil, fmt.Errorf("chmod unix socket %q to %04o: %w", cleanPath, sockMode, err)
	}

	var boundSt unix.Stat_t
	if err := unix.Lstat(cleanPath, &boundSt); err != nil {
		cleanupAfterBind()
		return nil, fmt.Errorf("lstat bound unix socket %q: %w", cleanPath, err)
	}
	if boundSt.Mode&unix.S_IFMT != unix.S_IFSOCK {
		cleanupAfterBind()
		return nil, fmt.Errorf("%w: bound path %q is not a socket", ErrNonSocketPath, cleanPath)
	}

	return &Listener{
		unixLn:   unixLn,
		path:     cleanPath,
		lockPath: filepath.Join(parentDir, lockName),
		lockFD:   lockFD,
		dev:      uint64(boundSt.Dev),
		ino:      uint64(boundSt.Ino),
	}, nil
}

func resolveSocketMode(mode os.FileMode, sharedGroup bool) (os.FileMode, error) {
	if mode == 0 {
		if sharedGroup {
			return 0o660, nil
		}
		return 0o600, nil
	}
	switch mode {
	case 0o600:
		return 0o600, nil
	case 0o660:
		if !sharedGroup {
			return 0, fmt.Errorf("%w: socket mode 0660 requires explicit shared-group mode", ErrInvalidSocketMode)
		}
		return 0o660, nil
	default:
		return 0, fmt.Errorf("%w: mode %04o not permitted (allowed: 0600 or 0660 with shared-group)", ErrInvalidSocketMode, mode)
	}
}

func validateParentDirStat(dir string, st unix.Stat_t, wantUID uint32, sharedGroup bool) error {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrInsecureParentDir, dir)
	}
	if uint32(st.Uid) != wantUID {
		return fmt.Errorf("%w: parent directory %q owned by uid %d, want %d", ErrInsecureParentDir, dir, st.Uid, wantUID)
	}
	perm := uint32(st.Mode) & 0o7777
	if perm&0o022 != 0 {
		return fmt.Errorf("%w: parent directory %q mode %04o must not be group/world writable", ErrInsecureParentDir, dir, perm)
	}
	if perm&0o007 != 0 {
		return fmt.Errorf("%w: parent directory %q mode %04o must not allow world access", ErrInsecureParentDir, dir, perm)
	}
	if !sharedGroup {
		if perm != 0o700 {
			return fmt.Errorf("%w: parent directory %q mode %04o must be 0700", ErrInsecureParentDir, dir, perm)
		}
		return nil
	}
	if perm != 0o700 && perm != 0o750 {
		return fmt.Errorf("%w: parent directory %q mode %04o must be 0700 or 0750 in shared-group mode", ErrInsecureParentDir, dir, perm)
	}
	return nil
}

func ensureAndOpenSecureParentDir(parentDir string, sharedGroup bool, groupID *uint32, wantUID uint32) (int, error) {
	return ensureAndOpenSecureParentDirWithHook(parentDir, sharedGroup, groupID, wantUID, nil)
}

func ensureAndOpenSecureParentDirWithHook(parentDir string, sharedGroup bool, groupID *uint32, wantUID uint32, beforeMkdir func()) (int, error) {
	desiredMode := os.FileMode(0o700)
	if sharedGroup {
		desiredMode = 0o750
	}

	created := false
	fi, err := os.Lstat(parentDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return -1, fmt.Errorf("lstat parent directory %q: %w", parentDir, err)
		}
		ancestor := filepath.Dir(parentDir)
		if ancestor != "" && ancestor != parentDir {
			if mkErr := os.MkdirAll(ancestor, 0o700); mkErr != nil {
				return -1, fmt.Errorf("create ancestor directory %q: %w", ancestor, mkErr)
			}
		}
		if beforeMkdir != nil {
			beforeMkdir()
		}
		mkErr := os.Mkdir(parentDir, desiredMode)
		if mkErr == nil {
			created = true
		} else if !errors.Is(mkErr, os.ErrExist) {
			return -1, fmt.Errorf("create parent directory %q: %w", parentDir, mkErr)
		}
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return -1, fmt.Errorf("%w: parent directory %q is a symlink", ErrInsecureParentDir, parentDir)
	}

	fd, err := unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: parent directory %q is a symlink", ErrInsecureParentDir, parentDir)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: %q is not a directory", ErrInsecureParentDir, parentDir)
		}
		return -1, fmt.Errorf("open parent directory %q: %w", parentDir, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("fstat parent directory %q: %w", parentDir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: %q is not a directory", ErrInsecureParentDir, parentDir)
	}
	if uint32(st.Uid) != wantUID {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: parent directory %q owned by uid %d, want %d", ErrInsecureParentDir, parentDir, st.Uid, wantUID)
	}

	// Only apply FD-based Fchown/Fchmod when we created parentDir ourselves
	// (never on pre-existing dirs or os.ErrExist races) and never weaken or
	// silently sanitize an unexpectedly permissive directory.
	if created {
		perm := uint32(st.Mode) & 0o7777
		if perm&^(uint32(desiredMode)|unix.S_ISGID) == 0 {
			if sharedGroup && groupID != nil {
				if ownErr := unix.Fchown(fd, -1, int(*groupID)); ownErr != nil {
					_ = unix.Close(fd)
					return -1, fmt.Errorf("fchown parent directory %q to gid %d: %w", parentDir, *groupID, ownErr)
				}
			}
			if chErr := unix.Fchmod(fd, uint32(desiredMode)); chErr != nil {
				_ = unix.Close(fd)
				return -1, fmt.Errorf("fchmod parent directory %q to %04o: %w", parentDir, desiredMode, chErr)
			}
			if err := unix.Fstat(fd, &st); err != nil {
				_ = unix.Close(fd)
				return -1, fmt.Errorf("fstat parent directory %q after fchmod: %w", parentDir, err)
			}
		}
	}

	if err := validateParentDirStat(parentDir, st, wantUID, sharedGroup); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func acquireDirFlock(dirFD int, parentDir, lockName string, wantUID uint32) (int, error) {
	if lockName == "" || lockName == lockFilePrefix+lockFileSuffix || filepath.Base(lockName) != lockName {
		return -1, fmt.Errorf("%w: invalid lockfile name %q", ErrInvalidPath, lockName)
	}
	lockFD, err := unix.Openat(dirFD, lockName, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("%w: lockfile in %q is a symlink", ErrInsecureParentDir, parentDir)
		}
		return -1, fmt.Errorf("open directory lockfile in %q: %w", parentDir, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(lockFD, &st); err != nil {
		_ = unix.Close(lockFD)
		return -1, fmt.Errorf("fstat directory lockfile in %q: %w", parentDir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || uint32(st.Uid) != wantUID {
		_ = unix.Close(lockFD)
		return -1, fmt.Errorf("%w: invalid lockfile in %q", ErrInsecureParentDir, parentDir)
	}
	_ = unix.Fchmod(lockFD, 0o600)

	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(lockFD)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return -1, fmt.Errorf("%w: socket lock %q held in %q", ErrSocketBusy, lockName, parentDir)
		}
		return -1, fmt.Errorf("flock directory lockfile in %q: %w", parentDir, err)
	}
	return lockFD, nil
}

func handleExistingSocketPath(socketPath string, probeTimeout time.Duration) error {
	fi, err := os.Lstat(socketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat socket path %q: %w", socketPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrNonSocketPath, socketPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: %q has mode %s", ErrNonSocketPath, socketPath, fi.Mode())
	}

	// Probe connect() before ever unlinking: unlink ONLY on ECONNREFUSED.
	conn, dialErr := net.DialTimeout("unix", socketPath, probeTimeout)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("%w: live listener responded at %q", ErrSocketBusy, socketPath)
	}
	if errors.Is(dialErr, unix.ECONNREFUSED) || errors.Is(dialErr, syscall.ECONNREFUSED) {
		if rmErr := os.Remove(socketPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("remove stale socket %q: %w", socketPath, rmErr)
		}
		return nil
	}
	return fmt.Errorf("%w: connect probe on %q failed with non-ECONNREFUSED error: %v", ErrSocketBusy, socketPath, dialErr)
}

// Accept accepts the next AF_UNIX connection.
func (l *Listener) Accept() (net.Conn, error) {
	return l.unixLn.Accept()
}

// Addr returns the bound Unix socket address.
func (l *Listener) Addr() net.Addr {
	return l.unixLn.Addr()
}

// Path returns the bound Unix socket path.
func (l *Listener) Path() string {
	return l.path
}

// LockPath returns the path of the held advisory directory lockfile.
func (l *Listener) LockPath() string {
	return l.lockPath
}

// Inode returns the captured (dev, ino) of the bound socket inode.
func (l *Listener) Inode() (dev uint64, ino uint64) {
	return l.dev, l.ino
}

// ExternallyManaged reports whether the listener socket was inherited from a
// service manager (systemd LISTEN_FDS / launchd) and therefore must NOT be
// unlinked by alchat on shutdown.
func (l *Listener) ExternallyManaged() bool {
	return l.externallyManaged
}

// Close closes the listening socket, unlinks the socket path ONLY if the
// listener is daemon-managed and its on-disk (dev, ino) still matches the bound
// socket inode, and releases any held directory flock. Safe to call multiple times.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.unixLn.Close()

		if !l.externallyManaged && l.ino != 0 {
			var cur unix.Stat_t
			if err := unix.Lstat(l.path, &cur); err == nil {
				if uint64(cur.Dev) == l.dev && uint64(cur.Ino) == l.ino {
					_ = unix.Unlink(l.path)
				}
			}
		}

		if l.lockFD >= 0 {
			_ = unix.Flock(l.lockFD, unix.LOCK_UN)
			_ = unix.Close(l.lockFD)
			l.lockFD = -1
		}
	})
	return l.closeErr
}
