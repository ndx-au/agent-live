//go:build unix

package uds

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
)

// shortTempDir creates a short temporary directory guaranteed to keep socket
// paths well under 104 bytes even when TMPDIR is set to /mnt/build/job.XXXXXXXX.
func shortTempDir(t *testing.T) string {
	t.Helper()
	base := os.TempDir()
	dir, err := os.MkdirTemp(base, "u")
	if err != nil {
		t.Fatalf("MkdirTemp(%q): %v", base, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Chmod(%q, 0700): %v", dir, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestValidateSocketPathAndSunPathLimits(t *testing.T) {
	noWSL := func() bool { return false }
	yesWSL := func() bool { return true }

	t.Run("exact boundary 103 passes, 104 and 120 fail before FS access", func(t *testing.T) {
		base := shortTempDir(t)

		// Build a path of exact length 103.
		prefix := base + "/"
		if len(prefix) >= 90 {
			t.Fatalf("test temp dir too long: %q (%d)", prefix, len(prefix))
		}
		p103 := prefix + strings.Repeat("a", 103-len(prefix))
		if len(p103) != 103 {
			t.Fatalf("setup len(p103)=%d", len(p103))
		}
		if got, err := ValidateSocketPath(p103, noWSL); err != nil || got != p103 {
			t.Fatalf("len 103 should pass, got (%q, %v)", got, err)
		}

		// Known-bad control: sun_path length 104 fails closed before creating parent dir.
		nonExistent104Dir := filepath.Join(base, "no104")
		p104 := nonExistent104Dir + "/" + strings.Repeat("b", 104-len(nonExistent104Dir)-1)
		if len(p104) != 104 {
			t.Fatalf("setup len(p104)=%d", len(p104))
		}
		if _, err := Listen(ListenOptions{SocketPath: p104, WSLDetector: noWSL}); !errors.Is(err, ErrPathTooLong) {
			t.Fatalf("expected ErrPathTooLong for len 104, got %v", err)
		}
		if _, statErr := os.Lstat(nonExistent104Dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("Listen must fail closed before creating parent dir; statErr=%v", statErr)
		}

		// Known-bad control: sun_path length 120 fails closed.
		p120 := base + "/" + strings.Repeat("c", 120-len(base)-1)
		if len(p120) != 120 {
			t.Fatalf("setup len(p120)=%d", len(p120))
		}
		if _, err := Listen(ListenOptions{SocketPath: p120, WSLDetector: noWSL}); !errors.Is(err, ErrPathTooLong) {
			t.Fatalf("expected ErrPathTooLong for len 120, got %v", err)
		}
	})

	t.Run("invalid paths fail closed", func(t *testing.T) {
		for _, bad := range []string{"", "   ", "/", ".", "/tmp/bad\x00.sock", "/tmp/dir/"} {
			if _, err := ValidateSocketPath(bad, noWSL); !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("ValidateSocketPath(%q) = %v, want ErrInvalidPath", bad, err)
			}
		}
	})

	t.Run("WSL2 /mnt/* refusal", func(t *testing.T) {
		// Known-bad control: simulated WSL2 refuses /mnt/c/temp/live.sock before FS access.
		if _, err := Listen(ListenOptions{
			SocketPath:  "/mnt/c/temp/live.sock",
			WSLDetector: yesWSL,
		}); !errors.Is(err, ErrWSLDrvFS) {
			t.Fatalf("expected ErrWSLDrvFS on WSL2 /mnt/c, got %v", err)
		}

		// Non-WSL2 native Linux allows /mnt/* mounts (e.g. /mnt/build).
		if _, err := ValidateSocketPath("/mnt/build/a.sock", noWSL); err != nil {
			t.Fatalf("non-WSL2 should permit /mnt/build/a.sock, got %v", err)
		}
	})

	t.Run("DefaultSocketPath", func(t *testing.T) {
		p, err := DefaultSocketPath(DefaultPathOptions{
			Getenv: func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return "/run/user/1000"
				}
				return ""
			},
			Geteuid: func() int { return 1000 },
			IsWSL2:  noWSL,
		})
		if err != nil || p != "/run/user/1000/alchat/live.sock" {
			t.Fatalf("got (%q, %v), want /run/user/1000/alchat/live.sock", p, err)
		}

		// WSL2 with /mnt/c XDG_RUNTIME_DIR falls back cleanly to Linux /tmp path < 104 bytes.
		p, err = DefaultSocketPath(DefaultPathOptions{
			Getenv: func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return "/mnt/c/run"
				}
				return ""
			},
			Geteuid: func() int { return 1000 },
			IsWSL2:  yesWSL,
		})
		if err != nil || p != "/tmp/alchat-1000/live.sock" {
			t.Fatalf("WSL2 fallback got (%q, %v), want /tmp/alchat-1000/live.sock", p, err)
		}
		if len(p) >= MaxSunPathLen {
			t.Fatalf("fallback path too long: %d", len(p))
		}

		// Overlong XDG_RUNTIME_DIR falls back cleanly to short /tmp path.
		p, err = DefaultSocketPath(DefaultPathOptions{
			Getenv: func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return "/" + strings.Repeat("x", 95)
				}
				return ""
			},
			Geteuid: func() int { return 42 },
			IsWSL2:  noWSL,
		})
		if err != nil || p != "/tmp/alchat-42/live.sock" {
			t.Fatalf("overlong fallback got (%q, %v), want /tmp/alchat-42/live.sock", p, err)
		}

		// Relative XDG_RUNTIME_DIR and macOS /var/folders/* are ignored cleanly.
		for _, ignored := range []string{"mnt/c/run", "./relative", "/var/folders/ab/cdef1234/T"} {
			p, err = DefaultSocketPath(DefaultPathOptions{
				Getenv: func(k string) string {
					if k == "XDG_RUNTIME_DIR" {
						return ignored
					}
					return ""
				},
				Geteuid: func() int { return 501 },
				IsWSL2:  yesWSL,
			})
			if err != nil || p != "/tmp/alchat-501/live.sock" {
				t.Fatalf("XDG_RUNTIME_DIR=%q fallback got (%q, %v), want /tmp/alchat-501/live.sock", ignored, p, err)
			}
			if len(p) >= MaxSunPathLen {
				t.Fatalf("fallback path too long: %d", len(p))
			}
		}

		// WSL2 symlink (including dangling symlink) resolving under /mnt/* is refused fail-closed.
		linkBase := shortTempDir(t)
		mntLink := filepath.Join(linkBase, "to-mnt")
		if err := os.Symlink("/mnt", mntLink); err == nil {
			if _, err := ValidateSocketPath(filepath.Join(mntLink, "c", "live.sock"), yesWSL); !errors.Is(err, ErrWSLDrvFS) {
				t.Fatalf("WSL2 symlink under /mnt/*: expected ErrWSLDrvFS, got %v", err)
			}
		}
		danglingMntLink := filepath.Join(linkBase, "to-mnt-dangling")
		if err := os.Symlink("/mnt/c/nonexistent-alchat-dir", danglingMntLink); err == nil {
			if _, err := ValidateSocketPath(filepath.Join(danglingMntLink, "live.sock"), yesWSL); !errors.Is(err, ErrWSLDrvFS) {
				t.Fatalf("WSL2 dangling symlink under /mnt/*: expected ErrWSLDrvFS, got %v", err)
			}
		}
	})

	t.Run("WrapActivatedUnixListener never unlinks externally managed socket on Close", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "managed.sock")
		rawLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			t.Fatalf("ListenUnix: %v", err)
		}
		defer os.Remove(sock)

		wrapped, err := WrapActivatedUnixListener(rawLn, sock)
		if err != nil {
			_ = rawLn.Close()
			t.Fatalf("WrapActivatedUnixListener: %v", err)
		}
		if !wrapped.ExternallyManaged() || wrapped.Path() != sock {
			t.Fatalf("unexpected wrapped state: external=%v path=%q", wrapped.ExternallyManaged(), wrapped.Path())
		}
		if err := wrapped.Close(); err != nil {
			t.Fatalf("wrapped.Close: %v", err)
		}
		if _, statErr := os.Lstat(sock); statErr != nil {
			t.Fatalf("WrapActivatedUnixListener.Close unlinked externally managed socket! statErr=%v", statErr)
		}
		if _, err := WrapActivatedUnixListener(nil, sock); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("nil listener: expected ErrInvalidPath, got %v", err)
		}
	})
}

func TestParentDirValidation(t *testing.T) {
	noWSL := func() bool { return false }

	t.Run("missing parent dir created with exact 0700 or 0750", func(t *testing.T) {
		base := shortTempDir(t)

		d1 := filepath.Join(base, "p700")
		ln1, err := Listen(ListenOptions{
			SocketPath:  filepath.Join(d1, "a.sock"),
			WSLDetector: noWSL,
		})
		if err != nil {
			t.Fatalf("Listen default mode: %v", err)
		}
		defer ln1.Close()

		fi, err := os.Lstat(d1)
		if err != nil {
			t.Fatalf("lstat %q: %v", d1, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("created parent dir mode = %04o, want 0700", fi.Mode().Perm())
		}

		d2 := filepath.Join(base, "p750")
		ln2, err := Listen(ListenOptions{
			SocketPath:  filepath.Join(d2, "b.sock"),
			SharedGroup: true,
			WSLDetector: noWSL,
		})
		if err != nil {
			t.Fatalf("Listen shared-group mode: %v", err)
		}
		defer ln2.Close()

		fi2, err := os.Lstat(d2)
		if err != nil {
			t.Fatalf("lstat %q: %v", d2, err)
		}
		if fi2.Mode().Perm() != 0o750 {
			t.Fatalf("created shared-group parent dir mode = %04o, want 0750", fi2.Mode().Perm())
		}
	})

	t.Run("known-bad permissive parent dirs and symlink fail closed before bind", func(t *testing.T) {
		base := shortTempDir(t)

		badModes := []struct {
			name        string
			mode        os.FileMode
			sharedGroup bool
		}{
			{"mode0777_default", 0o777, false},
			{"mode0755_default", 0o755, false},
			{"mode0750_default", 0o750, false},
			{"mode0770_shared", 0o770, true},
			{"mode0755_shared", 0o755, true},
			{"mode0777_shared", 0o777, true},
		}
		for _, tc := range badModes {
			t.Run(tc.name, func(t *testing.T) {
				dir := filepath.Join(base, tc.name)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.Chmod(dir, tc.mode); err != nil {
					t.Fatalf("chmod: %v", err)
				}
				sock := filepath.Join(dir, "a.sock")
				if _, err := Listen(ListenOptions{
					SocketPath:  sock,
					SharedGroup: tc.sharedGroup,
					WSLDetector: noWSL,
				}); !errors.Is(err, ErrInsecureParentDir) {
					t.Fatalf("mode %04o (shared=%v): expected ErrInsecureParentDir, got %v", tc.mode, tc.sharedGroup, err)
				}
				if _, statErr := os.Lstat(sock); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("socket must not be created when parent dir is rejected; statErr=%v", statErr)
				}
			})
		}

		// Symlink parent directory fails closed.
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		linkDir := filepath.Join(base, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := Listen(ListenOptions{
			SocketPath:  filepath.Join(linkDir, "a.sock"),
			WSLDetector: noWSL,
		}); !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("symlink parent: expected ErrInsecureParentDir, got %v", err)
		}

		// Wrong owner UID fails closed (tested directly via validateParentDirStat).
		st := unix.Stat_t{
			Mode: unix.S_IFDIR | 0o700,
			Uid:  uint32(os.Geteuid()) + 1,
		}
		if err := validateParentDirStat("/fake", st, uint32(os.Geteuid()), false); !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("wrong owner UID: expected ErrInsecureParentDir, got %v", err)
		}
	})
}

func TestFlockLiveClobberAndStaleRecovery(t *testing.T) {
	noWSL := func() bool { return false }

	t.Run("Gate 4c: second uds.Listen fails closed without clobbering live listener", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "live.sock")

		ln1, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("first Listen: %v", err)
		}
		defer ln1.Close()

		accepted := make(chan struct{}, 2)
		go func() {
			for {
				c, err := ln1.Accept()
				if err != nil {
					return
				}
				accepted <- struct{}{}
				_ = c.Close()
			}
		}()

		// Known-bad control: second daemon startup fails closed via flock.
		if _, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL}); !errors.Is(err, ErrSocketBusy) {
			t.Fatalf("second Listen on live socket: expected ErrSocketBusy, got %v", err)
		}

		// Verify live listener was NOT unlinked or disrupted.
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			t.Fatalf("first listener disrupted after failed second Listen: %v", err)
		}
		_ = c.Close()
		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("first listener did not accept client after rejected second Listen")
		}
	})

	t.Run("Gate 4c: connect probe refuses to clobber external live socket without lockfile", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "ext.sock")

		extLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			t.Fatalf("external ListenUnix: %v", err)
		}
		defer extLn.Close()

		// uds.Listen acquires lockfile cleanly, then probes connect() -> sees live listener -> refuses to unlink!
		if _, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL}); !errors.Is(err, ErrSocketBusy) {
			t.Fatalf("Listen against external live socket: expected ErrSocketBusy, got %v", err)
		}

		// Verify external live socket still exists and accepts connections.
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			t.Fatalf("external live listener broken after uds.Listen refusal: %v", err)
		}
		_ = c.Close()
	})

	t.Run("stale socket (ECONNREFUSED) recovered cleanly; regular file refused without unlink", func(t *testing.T) {
		dir := shortTempDir(t)
		staleSock := filepath.Join(dir, "stale.sock")

		// Leave a dead socket behind on disk.
		deadLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: staleSock, Net: "unix"})
		if err != nil {
			t.Fatalf("setup dead socket: %v", err)
		}
		deadLn.SetUnlinkOnClose(false)
		_ = deadLn.Close()

		// Verify probe really sees ECONNREFUSED on the dead socket.
		if _, err := net.DialTimeout("unix", staleSock, time.Second); !errors.Is(err, unix.ECONNREFUSED) {
			t.Fatalf("expected ECONNREFUSED on dead socket, got %v", err)
		}

		// uds.Listen recovers stale socket cleanly.
		ln, err := Listen(ListenOptions{SocketPath: staleSock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen should recover stale socket: %v", err)
		}
		_ = ln.Close()

		// Known-bad control: regular file at socket path fails closed WITHOUT unlinking.
		regPath := filepath.Join(dir, "reg.sock")
		if err := os.WriteFile(regPath, []byte("keep-me"), 0o600); err != nil {
			t.Fatalf("write regular file: %v", err)
		}
		if _, err := Listen(ListenOptions{SocketPath: regPath, WSLDetector: noWSL}); !errors.Is(err, ErrNonSocketPath) {
			t.Fatalf("regular file at socket path: expected ErrNonSocketPath, got %v", err)
		}
		data, err := os.ReadFile(regPath)
		if err != nil || string(data) != "keep-me" {
			t.Fatalf("regular file was modified/unlinked! data=%q err=%v", string(data), err)
		}

		// Known-bad control: symlink at socket path fails closed WITHOUT unlinking symlink or target.
		symPath := filepath.Join(dir, "sym.sock")
		if err := os.Symlink(regPath, symPath); err != nil {
			t.Fatalf("symlink socket path: %v", err)
		}
		if _, err := Listen(ListenOptions{SocketPath: symPath, WSLDetector: noWSL}); !errors.Is(err, ErrNonSocketPath) {
			t.Fatalf("symlink at socket path: expected ErrNonSocketPath, got %v", err)
		}
		if fi, err := os.Lstat(symPath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink at socket path was removed/altered: fi=%v err=%v", fi, err)
		}
	})
}

func TestSocketModesAndInodeVerifiedClose(t *testing.T) {
	noWSL := func() bool { return false }

	t.Run("socket modes 0600 default, 0660 shared-group, invalid modes rejected", func(t *testing.T) {
		dir := shortTempDir(t)

		sock600 := filepath.Join(dir, "s600.sock")
		ln1, err := Listen(ListenOptions{SocketPath: sock600, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen 0600: %v", err)
		}
		fi1, err := os.Lstat(sock600)
		if err != nil {
			t.Fatalf("lstat sock600: %v", err)
		}
		if fi1.Mode().Perm() != 0o600 {
			t.Fatalf("default socket mode = %04o, want 0600", fi1.Mode().Perm())
		}
		_ = ln1.Close()

		// Normal close removes socket inode and releases flock so re-bind succeeds.
		if _, err := os.Lstat(sock600); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected bound socket to be unlinked on Close, statErr=%v", err)
		}

		// Shared-group mode produces 0660.
		dirShared := filepath.Join(shortTempDir(t), "sg")
		sock660 := filepath.Join(dirShared, "s660.sock")
		ln2, err := Listen(ListenOptions{
			SocketPath:  sock660,
			SharedGroup: true,
			WSLDetector: noWSL,
		})
		if err != nil {
			t.Fatalf("Listen 0660: %v", err)
		}
		fi2, err := os.Lstat(sock660)
		if err != nil {
			t.Fatalf("lstat sock660: %v", err)
		}
		if fi2.Mode().Perm() != 0o660 {
			t.Fatalf("shared-group socket mode = %04o, want 0660", fi2.Mode().Perm())
		}
		_ = ln2.Close()

		// Known-bad modes fail closed.
		if _, err := Listen(ListenOptions{SocketPath: sock600, SocketMode: 0o660, SharedGroup: false, WSLDetector: noWSL}); !errors.Is(err, ErrInvalidSocketMode) {
			t.Fatalf("0660 without SharedGroup: expected ErrInvalidSocketMode, got %v", err)
		}
		if _, err := Listen(ListenOptions{SocketPath: sock600, SocketMode: 0o666, SharedGroup: true, WSLDetector: noWSL}); !errors.Is(err, ErrInvalidSocketMode) {
			t.Fatalf("0666 mode: expected ErrInvalidSocketMode, got %v", err)
		}
	})

	t.Run("inode-verified Close leaves replacement file untouched", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "ino.sock")

		ln, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		dev1, ino1 := ln.Inode()
		if ino1 == 0 {
			t.Fatalf("expected non-zero captured inode, got dev=%d ino=%d", dev1, ino1)
		}

		// Replace the path with a distinct inode before calling Close().
		if err := os.Remove(sock); err != nil {
			t.Fatalf("remove original socket: %v", err)
		}
		if err := os.WriteFile(sock, []byte("replacement-inode"), 0o600); err != nil {
			t.Fatalf("write replacement file: %v", err)
		}

		if err := ln.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Idempotent second Close().
		if err := ln.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}

		// Replacement file MUST still exist with its exact contents.
		got, err := os.ReadFile(sock)
		if err != nil || string(got) != "replacement-inode" {
			t.Fatalf("Close unlinked a distinct replacement inode! got=%q err=%v", string(got), err)
		}
	})
}

type wrappedConn struct {
	net.Conn
}

func (w wrappedConn) Unwrap() net.Conn { return w.Conn }

func TestPeerCredAndGRPCServerCredentials(t *testing.T) {
	noWSL := func() bool { return false }

	t.Run("direct ExtractPeerCred, wrapped Unwrap, and non-Unix fail-closed", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "cred.sock")

		ln, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer ln.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		var gotCred PeerCred
		var gotErr error
		go func() {
			defer wg.Done()
			c, err := ln.Accept()
			if err != nil {
				gotErr = err
				return
			}
			defer c.Close()
			gotCred, gotErr = ExtractPeerCred(wrappedConn{Conn: c})
		}()

		client, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()

		wg.Wait()
		if gotErr != nil {
			t.Fatalf("ExtractPeerCred: %v", gotErr)
		}
		if gotCred.UID != uint32(os.Geteuid()) {
			t.Fatalf("UID=%d, want %d", gotCred.UID, os.Geteuid())
		}
		if gotCred.GID != uint32(os.Getegid()) {
			t.Fatalf("GID=%d, want %d", gotCred.GID, os.Getegid())
		}
		if runtime.GOOS == "linux" {
			if gotCred.PID == nil || *gotCred.PID != uint32(os.Getpid()) {
				t.Fatalf("Linux PID=%v, want %d", gotCred.PID, os.Getpid())
			}
		}

		// Known-bad control: non-Unix net.Pipe fails closed.
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		if _, err := ExtractPeerCred(p1); !errors.Is(err, ErrPeerCredUnavailable) {
			t.Fatalf("net.Pipe ExtractPeerCred: expected ErrPeerCredUnavailable, got %v", err)
		}
	})

	t.Run("gRPC ServerCredentials attaches PeerCred and enforces PeerPolicy", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "grpc.sock")

		ln, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer ln.Close()

		var mu sync.Mutex
		var observed PeerCred
		var sawCred bool

		srv := grpc.NewServer(
			grpc.Creds(NewServerCredentials(PeerPolicy{})),
			grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				cred, ok := PeerCredFromContext(ctx)
				mu.Lock()
				observed = cred
				sawCred = ok
				mu.Unlock()
				return handler(ctx, req)
			}),
		)
		hs := health.NewServer()
		hs.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
		grpc_health_v1.RegisterHealthServer(srv, hs)

		go func() { _ = srv.Serve(ln) }()
		defer srv.Stop()

		cc, err := grpc.NewClient(
			"passthrough:///"+sock,
			grpc.WithContextDialer(DialContext),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer cc.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		resp, err := grpc_health_v1.NewHealthClient(cc).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
		if err != nil {
			t.Fatalf("Health.Check: %v", err)
		}
		if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
			t.Fatalf("unexpected health status: %v", resp.GetStatus())
		}

		mu.Lock()
		ok := sawCred
		cred := observed
		mu.Unlock()
		if !ok {
			t.Fatal("expected PeerCredFromContext to succeed")
		}
		if cred.UID != uint32(os.Geteuid()) || cred.GID != uint32(os.Getegid()) {
			t.Fatalf("PeerCredFromContext got uid=%d gid=%d, want uid=%d gid=%d", cred.UID, cred.GID, os.Geteuid(), os.Getegid())
		}
		if runtime.GOOS == "linux" && (cred.PID == nil || *cred.PID != uint32(os.Getpid())) {
			t.Fatalf("PeerCredFromContext PID=%v, want %d", cred.PID, os.Getpid())
		}
	})

	t.Run("known-bad PeerPolicy rejecting caller UID blocks gRPC handshake before RPC execution", func(t *testing.T) {
		dir := shortTempDir(t)
		sock := filepath.Join(dir, "deny.sock")

		ln, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: noWSL})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer ln.Close()

		var rpcInvoked sync.Map
		denyPolicy := PeerPolicy{
			AllowedUIDs: []uint32{uint32(os.Geteuid()) + 1},
		}
		srv := grpc.NewServer(
			grpc.Creds(NewServerCredentials(denyPolicy)),
			grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				rpcInvoked.Store("called", true)
				return handler(ctx, req)
			}),
		)
		hs := health.NewServer()
		hs.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
		grpc_health_v1.RegisterHealthServer(srv, hs)

		go func() { _ = srv.Serve(ln) }()
		defer srv.Stop()

		cc, err := grpc.NewClient(
			"passthrough:///"+sock,
			grpc.WithContextDialer(DialContext),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer cc.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		if _, err := grpc_health_v1.NewHealthClient(cc).Check(ctx, &grpc_health_v1.HealthCheckRequest{}); err == nil {
			t.Fatal("expected Health.Check to fail when caller UID is excluded by PeerPolicy")
		}
		if _, called := rpcInvoked.Load("called"); called {
			t.Fatal("RPC interceptor/handler executed despite PeerPolicy handshake rejection")
		}

		// Also verify direct ServerHandshake error wraps ErrUnauthorizedPeer.
		c1, c2 := socketPair(t)
		defer c1.Close()
		defer c2.Close()
		if _, _, err := NewServerCredentials(denyPolicy).ServerHandshake(c1); !errors.Is(err, ErrUnauthorizedPeer) {
			t.Fatalf("ServerHandshake deny policy: expected ErrUnauthorizedPeer, got %v", err)
		}
	})
}

func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "sp.sock")
	ln, err := Listen(ListenOptions{SocketPath: sock, WSLDetector: func() bool { return false }})
	if err != nil {
		t.Fatalf("socketPair Listen: %v", err)
	}
	defer ln.Close()

	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			ch <- c
		}
	}()
	client, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("socketPair Dial: %v", err)
	}
	server := <-ch
	return server, client
}

func TestPeerPolicyUnitMatrix(t *testing.T) {
	uid := uint32(1000)
	cred := PeerCred{UID: 1000, GID: 2000}

	if !(PeerPolicy{DefaultUID: &uid}).Allows(cred) {
		t.Fatal("default policy should allow matching effective UID")
	}
	other := uint32(1001)
	if (PeerPolicy{DefaultUID: &other}).Allows(cred) {
		t.Fatal("default policy should reject non-matching UID")
	}
	if !(PeerPolicy{AllowedUIDs: []uint32{1000}}).Allows(cred) {
		t.Fatal("AllowedUIDs should allow listed UID")
	}
	if (PeerPolicy{AllowedUIDs: []uint32{1001}}).Allows(cred) {
		t.Fatal("AllowedUIDs should reject unlisted UID")
	}
	if !(PeerPolicy{AllowedGIDs: []uint32{2000}}).Allows(cred) {
		t.Fatal("AllowedGIDs should allow listed GID")
	}
	if (PeerPolicy{AllowedGIDs: []uint32{2001}}).Allows(cred) {
		t.Fatal("AllowedGIDs should reject unlisted GID")
	}
	if !(PeerPolicy{AllowedUIDs: []uint32{9999}, AllowedGIDs: []uint32{2000}}).Allows(cred) {
		t.Fatal("combined UID/GID policy should allow matching GID")
	}
	_ = fmt.Sprintf("verified %d", cred.UID)
}

func TestParentDirTOCTOUAndNoPathMutation(t *testing.T) {
	noWSL := func() bool { return false }
	uid := uint32(os.Geteuid())

	t.Run("pre-existing 0777 dir fails closed without mutating permissions", func(t *testing.T) {
		base := shortTempDir(t)
		dir := filepath.Join(base, "pre777")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatalf("chmod 0777: %v", err)
		}

		if _, err := Listen(ListenOptions{
			SocketPath:  filepath.Join(dir, "a.sock"),
			WSLDetector: noWSL,
		}); !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("expected ErrInsecureParentDir, got %v", err)
		}
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatalf("lstat: %v", err)
		}
		if fi.Mode().Perm() != 0o777 {
			t.Fatalf("pre-existing insecure dir was mutated from 0777 to %04o", fi.Mode().Perm())
		}
	})

	t.Run("pre-existing symlink to 0777 target fails closed without mutating target", func(t *testing.T) {
		base := shortTempDir(t)
		target := filepath.Join(base, "victim")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		if err := os.Chmod(target, 0o777); err != nil {
			t.Fatalf("chmod target 0777: %v", err)
		}
		link := filepath.Join(base, "linkdir")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		if _, err := Listen(ListenOptions{
			SocketPath:  filepath.Join(link, "a.sock"),
			WSLDetector: noWSL,
		}); !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("expected ErrInsecureParentDir for symlink, got %v", err)
		}
		fi, err := os.Lstat(target)
		if err != nil {
			t.Fatalf("lstat target: %v", err)
		}
		if fi.Mode().Perm() != 0o777 {
			t.Fatalf("symlink target was mutated from 0777 to %04o", fi.Mode().Perm())
		}
	})

	t.Run("F03 TOCTOU race: external 0777 dir created before Mkdir fails closed without chmod", func(t *testing.T) {
		base := shortTempDir(t)
		parent := filepath.Join(base, "race777")

		fd, err := ensureAndOpenSecureParentDirWithHook(parent, false, nil, uid, func() {
			if mkErr := os.Mkdir(parent, 0o700); mkErr != nil {
				t.Errorf("hook mkdir: %v", mkErr)
				return
			}
			if chErr := os.Chmod(parent, 0o777); chErr != nil {
				t.Errorf("hook chmod: %v", chErr)
			}
		})
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		if !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("TOCTOU 0777 dir race: expected ErrInsecureParentDir, got fd=%d err=%v", fd, err)
		}
		fi, statErr := os.Lstat(parent)
		if statErr != nil {
			t.Fatalf("lstat raced dir: %v", statErr)
		}
		if fi.Mode().Perm() != 0o777 {
			t.Fatalf("TOCTOU raced dir mode was mutated from 0777 to %04o", fi.Mode().Perm())
		}
	})

	t.Run("F03 TOCTOU race: external symlink to 0777 victim created before Mkdir fails closed without following", func(t *testing.T) {
		base := shortTempDir(t)
		victim := filepath.Join(base, "victim777")
		if err := os.Mkdir(victim, 0o700); err != nil {
			t.Fatalf("mkdir victim: %v", err)
		}
		if err := os.Chmod(victim, 0o777); err != nil {
			t.Fatalf("chmod victim: %v", err)
		}
		parent := filepath.Join(base, "racesym")

		fd, err := ensureAndOpenSecureParentDirWithHook(parent, false, nil, uid, func() {
			if symErr := os.Symlink(victim, parent); symErr != nil {
				t.Errorf("hook symlink: %v", symErr)
			}
		})
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		if !errors.Is(err, ErrInsecureParentDir) {
			t.Fatalf("TOCTOU symlink race: expected ErrInsecureParentDir, got fd=%d err=%v", fd, err)
		}
		fi, statErr := os.Lstat(victim)
		if statErr != nil {
			t.Fatalf("lstat victim: %v", statErr)
		}
		if fi.Mode().Perm() != 0o777 {
			t.Fatalf("TOCTOU symlink race mutated victim dir from 0777 to %04o", fi.Mode().Perm())
		}
	})

	t.Run("F03 TOCTOU race: external 0700 dir in shared-group mode is NOT Fchmodded to 0750", func(t *testing.T) {
		base := shortTempDir(t)
		parent := filepath.Join(base, "race700")

		fd, err := ensureAndOpenSecureParentDirWithHook(parent, true, nil, uid, func() {
			if mkErr := os.Mkdir(parent, 0o700); mkErr != nil {
				t.Errorf("hook mkdir: %v", mkErr)
				return
			}
			if chErr := os.Chmod(parent, 0o700); chErr != nil {
				t.Errorf("hook chmod: %v", chErr)
			}
		})
		if err != nil {
			t.Fatalf("pre-existing 0700 dir should be accepted in shared-group mode: %v", err)
		}
		_ = unix.Close(fd)
		fi, statErr := os.Lstat(parent)
		if statErr != nil {
			t.Fatalf("lstat: %v", statErr)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("os.ErrExist race mutated existing 0700 dir to %04o", fi.Mode().Perm())
		}
	})
}

func encodeOpenBSDPeerCred(uid, gid uint32, pid int32) []byte {
	buf := make([]byte, openBSDSockPeerCredSize)
	binary.NativeEndian.PutUint32(buf[0:4], uid)
	binary.NativeEndian.PutUint32(buf[4:8], gid)
	binary.NativeEndian.PutUint32(buf[8:12], uint32(pid))
	return buf
}

func TestDecodeOpenBSDSockPeerCred(t *testing.T) {
	t.Run("valid non-root peer", func(t *testing.T) {
		cred, err := decodeOpenBSDSockPeerCred(encodeOpenBSDPeerCred(1000, 2000, 4321))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cred.UID != 1000 || cred.GID != 2000 || cred.PID == nil || *cred.PID != 4321 {
			t.Fatalf("got %+v (pid=%v), want uid=1000 gid=2000 pid=4321", cred, cred.PID)
		}
	})

	t.Run("valid root peer with positive pid", func(t *testing.T) {
		cred, err := decodeOpenBSDSockPeerCred(encodeOpenBSDPeerCred(0, 0, 1))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cred.UID != 0 || cred.GID != 0 || cred.PID == nil || *cred.PID != 1 {
			t.Fatalf("got %+v (pid=%v), want uid=0 gid=0 pid=1", cred, cred.PID)
		}
	})

	badCases := []struct {
		name string
		raw  []byte
	}{
		{name: "nil_buffer", raw: nil},
		{name: "empty_buffer", raw: []byte{}},
		{name: "truncated_11_bytes", raw: make([]byte, 11)},
		{name: "zero_filled_must_not_decode_as_root", raw: make([]byte, 12)},
		{name: "zero_pid_with_nonzero_uid", raw: encodeOpenBSDPeerCred(1000, 1000, 0)},
		{name: "negative_pid_minus_one", raw: encodeOpenBSDPeerCred(1000, 1000, -1)},
		{name: "negative_pid_min_int32", raw: encodeOpenBSDPeerCred(1000, 1000, math.MinInt32)},
		{name: "sentinel_uid_max_uint32", raw: encodeOpenBSDPeerCred(math.MaxUint32, 1000, 42)},
		{name: "sentinel_gid_max_uint32", raw: encodeOpenBSDPeerCred(1000, math.MaxUint32, 42)},
		{name: "sentinel_uid_and_gid", raw: encodeOpenBSDPeerCred(math.MaxUint32, math.MaxUint32, 42)},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if cred, err := decodeOpenBSDSockPeerCred(tc.raw); err == nil {
				t.Fatalf("%s: expected fail-closed error, got cred=%+v", tc.name, cred)
			}
		})
	}
}

func TestP12S02_SupplementaryGIDPeerPolicyAndControl6c(t *testing.T) {
	dir := t.TempDir()
	passwdPath := filepath.Join(dir, "passwd")
	groupPath := filepath.Join(dir, "group")

	passwdContent := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/sh",
		"_alchat:x:998:998:alchat daemon:/var/empty:/sbin/nologin",
		"alice:x:1001:1001:Alice:/home/alice:/bin/sh",
		"bob:x:1002:1002:Bob:/home/bob:/bin/sh",
	}, "\n") + "\n"
	groupContent := strings.Join([]string{
		"wheel:x:0:root",
		"_alchat:x:998:alice",
		"staff:x:20:alice,bob",
	}, "\n") + "\n"
	if err := os.WriteFile(passwdPath, []byte(passwdContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groupPath, []byte(groupContent), 0o644); err != nil {
		t.Fatal(err)
	}

	lookup := func(uid uint32) ([]uint32, error) {
		return LookupSupplementaryGIDsFromFiles(passwdPath, groupPath, uid)
	}

	t.Run("supplementary group member allowed even when primary GID differs", func(t *testing.T) {
		policy := PeerPolicy{
			AllowedGIDs:       []uint32{998},
			SupplementaryGIDs: lookup,
		}
		aliceCred := PeerCred{UID: 1001, GID: 1001}
		if !policy.Allows(aliceCred) {
			t.Fatal("alice (supplementary member of _alchat gid=998) must be allowed despite primary gid=1001")
		}
	})

	t.Run("explicit allow_uids allows without requiring supplementary group entry", func(t *testing.T) {
		policy := PeerPolicy{
			AllowedUIDs:       []uint32{1002},
			AllowedGIDs:       []uint32{998},
			SupplementaryGIDs: lookup,
		}
		bobCred := PeerCred{UID: 1002, GID: 1002}
		if !policy.Allows(bobCred) {
			t.Fatal("bob (explicit allow_uids=1002) must be allowed")
		}
	})

	t.Run("Known-Bad Control 6c: non-group peer and disallowed UID/GID fail closed with denial diagnostics", func(t *testing.T) {
		var denials []PeerDenial
		policy := PeerPolicy{
			AllowedUIDs:       []uint32{1003},
			AllowedGIDs:       []uint32{998},
			SupplementaryGIDs: lookup,
			OnDeny: func(d PeerDenial) {
				denials = append(denials, d)
			},
		}
		// bob is in staff (20) and primary gid 1002, NOT in _alchat (998) or allow_uids (1003).
		bobCred := PeerCred{UID: 1002, GID: 1002}
		if policy.EvaluateAndNotify(bobCred) {
			t.Fatal("Control 6c: bob (non-group member, unlisted UID) MUST fail closed")
		}
		// Unknown UID 9999 also fails closed.
		unknownCred := PeerCred{UID: 9999, GID: 9999}
		if policy.EvaluateAndNotify(unknownCred) {
			t.Fatal("Control 6c: unknown UID 9999 MUST fail closed")
		}
		// Lookup error fails closed cleanly.
		errPolicy := PeerPolicy{
			AllowedGIDs: []uint32{998},
			SupplementaryGIDs: func(uint32) ([]uint32, error) {
				return nil, errors.New("simulated unreadable /etc/group")
			},
			OnDeny: func(d PeerDenial) {
				denials = append(denials, d)
			},
		}
		if errPolicy.EvaluateAndNotify(PeerCred{UID: 1001, GID: 1001}) {
			t.Fatal("Control 6c: unreadable group file MUST fail closed")
		}
		if len(denials) != 3 {
			t.Fatalf("expected 3 structured denials, got %d", len(denials))
		}
		if !denials[0].SupplementaryChecked || denials[0].Reason != "uid_and_gid_not_in_allow_policy" {
			t.Fatalf("unexpected denial[0]: %+v", denials[0])
		}
		if !strings.Contains(denials[2].SupplementaryError, "simulated unreadable") {
			t.Fatalf("expected SupplementaryError in denial[2], got %+v", denials[2])
		}
	})

	t.Run("gRPC ServerCredentials allows via supplementary GID and denies Control 6c with OnDeny", func(t *testing.T) {
		euid := uint32(os.Geteuid())
		egid := uint32(os.Getegid())
		sharedGID := egid + 500
		if sharedGID == egid {
			sharedGID++
		}

		// Allow via supplementary GID when primary GID != sharedGID.
		allowCreds := NewServerCredentials(PeerPolicy{
			AllowedGIDs: []uint32{sharedGID},
			SupplementaryGIDs: func(uid uint32) ([]uint32, error) {
				if uid == euid {
					return []uint32{sharedGID}, nil
				}
				return nil, nil
			},
		})
		s1, c1 := socketPair(t)
		defer s1.Close()
		defer c1.Close()
		if _, ai, err := allowCreds.ServerHandshake(s1); err != nil {
			t.Fatalf("ServerHandshake supplementary GID failed: %v", err)
		} else if ai.(AuthInfo).Cred.UID != euid {
			t.Fatalf("unexpected AuthInfo cred: %+v", ai)
		}

		// Control 6c: disallowed UID + non-matching supplementary GID fails handshake and fires OnDeny.
		var sawDeny PeerDenial
		denyCreds := NewServerCredentials(PeerPolicy{
			AllowedUIDs: []uint32{euid + 77},
			AllowedGIDs: []uint32{sharedGID},
			SupplementaryGIDs: func(uint32) ([]uint32, error) {
				return []uint32{egid + 1}, nil
			},
			OnDeny: func(d PeerDenial) { sawDeny = d },
		})
		s2, c2 := socketPair(t)
		defer s2.Close()
		defer c2.Close()
		if _, _, err := denyCreds.ServerHandshake(s2); !errors.Is(err, ErrUnauthorizedPeer) {
			t.Fatalf("Control 6c ServerHandshake expected ErrUnauthorizedPeer, got %v", err)
		}
		if sawDeny.Cred.UID != euid || !sawDeny.SupplementaryChecked || sawDeny.Reason == "" {
			t.Fatalf("Control 6c OnDeny diagnostics incomplete: %+v", sawDeny)
		}
	})
}
