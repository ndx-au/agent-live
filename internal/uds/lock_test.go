//go:build unix

package uds

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLockFileNameDerivation(t *testing.T) {
	cases := map[string]string{
		"/run/alchat/alchat.sock":      ".alchat.sock.lock",
		"/run/alchat/alchat-http.sock": ".alchat-http.sock.lock",
		"/run/alchat/./pnx1.sock":      ".pnx1.sock.lock",
		"rel/dir/x.sock":               ".x.sock.lock",
	}
	for in, want := range cases {
		if got := LockFileName(in); got != want {
			t.Fatalf("LockFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPerSocketLockSharedParentDir proves that several daemon sockets
// (--socket, --http-socket, and a future P05 ingress socket) can share one
// hardened parent directory, while the per-socket flock, connect stale-probe
// and inode-verified unlink guarantees still hold for each individual path.
func TestPerSocketLockSharedParentDir(t *testing.T) {
	noWSL := func() bool { return false }
	dir := shortTempDir(t)
	grpcSock := filepath.Join(dir, "alchat.sock")
	httpSock := filepath.Join(dir, "http.sock")
	thirdSock := filepath.Join(dir, "pnx1.sock")

	lnGRPC, err := Listen(ListenOptions{SocketPath: grpcSock, WSLDetector: noWSL})
	if err != nil {
		t.Fatalf("Listen grpc socket: %v", err)
	}
	defer lnGRPC.Close()

	// Previously a fixed ".alchat.lock" made this second Listen fail with
	// ErrSocketBusy even though the socket paths differ.
	lnHTTP, err := Listen(ListenOptions{SocketPath: httpSock, WSLDetector: noWSL})
	if err != nil {
		t.Fatalf("Listen http socket in same dir: %v", err)
	}
	defer lnHTTP.Close()

	lnThird, err := Listen(ListenOptions{SocketPath: thirdSock, WSLDetector: noWSL})
	if err != nil {
		t.Fatalf("Listen third socket in same dir: %v", err)
	}

	if got, want := lnGRPC.LockPath(), filepath.Join(dir, ".alchat.sock.lock"); got != want {
		t.Fatalf("grpc LockPath = %q, want %q", got, want)
	}
	if got, want := lnHTTP.LockPath(), filepath.Join(dir, ".http.sock.lock"); got != want {
		t.Fatalf("http LockPath = %q, want %q", got, want)
	}
	for _, lp := range []string{lnGRPC.LockPath(), lnHTTP.LockPath(), lnThird.LockPath()} {
		fi, err := os.Lstat(lp)
		if err != nil {
			t.Fatalf("lstat lockfile %q: %v", lp, err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("lockfile %q mode = %v, want regular 0600", lp, fi.Mode())
		}
	}

	// Known-bad control: a second Listen on an ALREADY-BOUND path in the shared
	// dir still fails closed with ErrSocketBusy (per-socket flock is held).
	for _, sock := range []string{grpcSock, httpSock} {
		if _, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL}); !errors.Is(err, ErrSocketBusy) {
			t.Fatalf("second Listen on %q: expected ErrSocketBusy, got %v", sock, err)
		}
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			t.Fatalf("live listener %q disrupted after rejected Listen: %v", sock, err)
		}
		_ = c.Close()
	}

	// Closing one socket unlinks only its own inode and releases only its own
	// lock; siblings in the same directory keep serving and keep their locks.
	if err := lnThird.Close(); err != nil {
		t.Fatalf("close third: %v", err)
	}
	if _, err := os.Lstat(thirdSock); !os.IsNotExist(err) {
		t.Fatalf("third socket not unlinked on Close: %v", err)
	}
	for _, sock := range []string{grpcSock, httpSock} {
		if _, err := os.Lstat(sock); err != nil {
			t.Fatalf("sibling socket %q removed by unrelated Close: %v", sock, err)
		}
	}
	lnThird2, err := Listen(ListenOptions{SocketPath: thirdSock, WSLDetector: noWSL})
	if err != nil {
		t.Fatalf("re-Listen third after close: %v", err)
	}
	_ = lnThird2.Close()
	if _, err := Listen(ListenOptions{SocketPath: httpSock, WSLDetector: noWSL}); !errors.Is(err, ErrSocketBusy) {
		t.Fatalf("http lock must remain held after sibling close, got %v", err)
	}
}

// TestPerSocketLockHeldBlocksBindEvenWithoutSocket proves the per-socket flock
// (not just the connect probe) still serializes racing startups on one path:
// when another process holds ".<basename>.lock" and no socket inode exists
// yet, Listen fails closed with ErrSocketBusy and creates no socket.
func TestPerSocketLockHeldBlocksBindEvenWithoutSocket(t *testing.T) {
	noWSL := func() bool { return false }
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "race.sock")

	lockPath := filepath.Join(dir, LockFileName(sock))
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("flock: %v", err)
	}

	if _, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL}); !errors.Is(err, ErrSocketBusy) {
		t.Fatalf("Listen with held per-socket lock: expected ErrSocketBusy, got %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket must not be created while lock is held: %v", err)
	}

	// A sibling socket in the same directory is unaffected by that lock.
	other, err := Listen(ListenOptions{SocketPath: filepath.Join(dir, "other.sock"), WSLDetector: noWSL})
	if err != nil {
		t.Fatalf("sibling Listen blocked by unrelated lock: %v", err)
	}
	_ = other.Close()

	// Known-bad control: a symlinked per-socket lockfile fails closed.
	symSock := filepath.Join(dir, "sym.sock")
	if err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, LockFileName(symSock))); err != nil {
		t.Fatalf("symlink lock: %v", err)
	}
	if _, err := Listen(ListenOptions{SocketPath: symSock, WSLDetector: noWSL}); !errors.Is(err, ErrInsecureParentDir) {
		t.Fatalf("symlinked lockfile: expected ErrInsecureParentDir, got %v", err)
	}
}
