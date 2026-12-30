//go:build unix

package platform

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/uds"
	"golang.org/x/sys/unix"
)

func shortTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "p")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func repoRoot(t *testing.T) string {
	t.Helper()
	// internal/platform -> repo root is ../..
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repo root from %q: %v", wd, err)
	}
	return root
}

func TestNotifyFilesystemAndAbstract(t *testing.T) {
	t.Run("unset NOTIFY_SOCKET is a clean no-op", func(t *testing.T) {
		sent, err := NotifyWithEnv(NotifyStateReady, func(string) (string, bool) { return "", false })
		if err != nil || sent {
			t.Fatalf("unset NOTIFY_SOCKET = (%v, %v), want (false, nil)", sent, err)
		}
		sent, err = NotifyWithEnv(NotifyStateStopping, func(string) (string, bool) { return "", true })
		if err != nil || sent {
			t.Fatalf("empty NOTIFY_SOCKET = (%v, %v), want (false, nil)", sent, err)
		}
	})

	t.Run("filesystem NOTIFY_SOCKET receives READY=1, STATUS=..., STOPPING=1", func(t *testing.T) {
		dir := shortTestDir(t)
		sockPath := filepath.Join(dir, "notify.sock")

		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
		if err != nil {
			t.Fatalf("ListenUnixgram: %v", err)
		}
		defer conn.Close()

		lookup := func(k string) (string, bool) {
			if k == EnvNotifySocket {
				return sockPath, true
			}
			return "", false
		}

		readOne := func() string {
			t.Helper()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 512)
			n, _, err := conn.ReadFromUnix(buf)
			if err != nil {
				t.Fatalf("ReadFromUnix: %v", err)
			}
			return string(buf[:n])
		}

		if sent, err := NotifyWithEnv(NotifyStateReady, lookup); err != nil || !sent {
			t.Fatalf("Notify READY=1: (%v, %v)", sent, err)
		}
		if got := readOne(); got != "READY=1" {
			t.Fatalf("got %q, want READY=1", got)
		}

		if sent, err := NotifyWithEnv("STATUS=serving", lookup); err != nil || !sent {
			t.Fatalf("Notify STATUS: (%v, %v)", sent, err)
		}
		if got := readOne(); got != "STATUS=serving" {
			t.Fatalf("got %q, want STATUS=serving", got)
		}

		if sent, err := NotifyWithEnv(NotifyStateStopping, lookup); err != nil || !sent {
			t.Fatalf("Notify STOPPING=1: (%v, %v)", sent, err)
		}
		if got := readOne(); got != "STOPPING=1" {
			t.Fatalf("got %q, want STOPPING=1", got)
		}
	})

	if runtime.GOOS == "linux" {
		t.Run("Linux abstract @NOTIFY_SOCKET receives READY=1 and STOPPING=1", func(t *testing.T) {
			absAddr := fmt.Sprintf("@alchat-notify-test-%d-%d", os.Getpid(), time.Now().UnixNano())
			conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: absAddr, Net: "unixgram"})
			if err != nil {
				t.Fatalf("ListenUnixgram abstract %q: %v", absAddr, err)
			}
			defer conn.Close()

			lookup := func(k string) (string, bool) {
				if k == EnvNotifySocket {
					return absAddr, true
				}
				return "", false
			}

			for _, want := range []string{NotifyStateReady, NotifyStateStopping} {
				if sent, err := NotifyWithEnv(want, lookup); err != nil || !sent {
					t.Fatalf("abstract Notify(%q): (%v, %v)", want, sent, err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, _, err := conn.ReadFromUnix(buf)
				if err != nil {
					t.Fatalf("ReadFromUnix abstract: %v", err)
				}
				if got := string(buf[:n]); got != want {
					t.Fatalf("abstract notify got %q, want %q", got, want)
				}
			}
		})
	}

	t.Run("invalid NOTIFY_SOCKET fails cleanly", func(t *testing.T) {
		for _, bad := range []string{"relative.sock", "/", "@", "foo/bar.sock"} {
			sent, err := NotifyWithEnv(NotifyStateReady, func(k string) (string, bool) {
				if k == EnvNotifySocket {
					return bad, true
				}
				return "", false
			})
			if sent || !errors.Is(err, ErrInvalidNotifySocket) {
				t.Fatalf("bad NOTIFY_SOCKET %q: got (%v, %v), want ErrInvalidNotifySocket", bad, sent, err)
			}
		}

		// Non-existent filesystem datagram socket returns dial error without panicking.
		sent, err := NotifyWithEnv(NotifyStateReady, func(k string) (string, bool) {
			if k == EnvNotifySocket {
				return filepath.Join(shortTestDir(t), "missing.sock"), true
			}
			return "", false
		})
		if sent || err == nil {
			t.Fatalf("missing NOTIFY_SOCKET: got (%v, %v), want error", sent, err)
		}
	})
}

func TestActivateSystemdSocketValidAndKnownBadControls(t *testing.T) {
	t.Run("unset activation env returns nil listener", func(t *testing.T) {
		act, err := ActivateSocket(ActivateOptions{
			LookupEnv: func(string) (string, bool) { return "", false },
			Unsetenv:  func(string) error { return nil },
			Getpid:    func() int { return 1234 },
		})
		if err != nil || act != nil {
			t.Fatalf("unset env = (%v, %v), want (nil, nil)", act, err)
		}
	})

	t.Run("mismatched LISTEN_PID is ignored without clearing env", func(t *testing.T) {
		env := map[string]string{
			EnvListenPID: "99999",
			EnvListenFDs: "1",
		}
		unsetCalled := false
		act, err := ActivateSocket(ActivateOptions{
			LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			Unsetenv:  func(k string) error { unsetCalled = true; delete(env, k); return nil },
			Getpid:    func() int { return 1234 },
		})
		if err != nil || act != nil {
			t.Fatalf("mismatched PID = (%v, %v), want (nil, nil)", act, err)
		}
		if unsetCalled {
			t.Fatal("mismatched LISTEN_PID must not unset inherited LISTEN_* vars")
		}
	})

	t.Run("LISTEN_FDS=0 returns nil and clears env", func(t *testing.T) {
		env := map[string]string{
			EnvListenPID:     "1234",
			EnvListenFDs:     "0",
			EnvListenFDNames: "",
		}
		act, err := ActivateSocket(ActivateOptions{
			LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			Unsetenv:  func(k string) error { delete(env, k); return nil },
			Getpid:    func() int { return 1234 },
		})
		if err != nil || act != nil {
			t.Fatalf("LISTEN_FDS=0 = (%v, %v), want (nil, nil)", act, err)
		}
		if len(env) != 0 {
			t.Fatalf("expected LISTEN_* vars cleared, remaining: %v", env)
		}
	})

	t.Run("valid LISTEN_FDS=1 adopts AF_UNIX listener, clears env, and never unlinks socket", func(t *testing.T) {
		dir := shortTestDir(t)
		sockPath := filepath.Join(dir, "act.sock")

		origLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
		if err != nil {
			t.Fatalf("ListenUnix: %v", err)
		}
		origLn.SetUnlinkOnClose(false)
		origFile, err := origLn.File()
		if err != nil {
			_ = origLn.Close()
			t.Fatalf("origLn.File: %v", err)
		}
		_ = origLn.Close()
		defer os.Remove(sockPath)

		dupFD, err := unix.FcntlInt(origFile.Fd(), unix.F_DUPFD, 10)
		_ = origFile.Close()
		if err != nil {
			t.Fatalf("F_DUPFD: %v", err)
		}

		env := map[string]string{
			EnvListenPID:     "4242",
			EnvListenFDs:     "1",
			EnvListenFDNames: "alchat-ipc",
		}
		act, err := ActivateSocket(ActivateOptions{
			LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			Unsetenv:  func(k string) error { delete(env, k); return nil },
			Getpid:    func() int { return 4242 },
			StartFD:   dupFD,
			IsWSL2:    func() bool { return false },
		})
		if err != nil {
			t.Fatalf("ActivateSocket valid: %v", err)
		}
		if act == nil || act.Listener == nil {
			t.Fatal("expected non-nil ActivatedListener")
		}
		if act.Source != "systemd" || act.Name != "alchat-ipc" || act.Path != sockPath {
			t.Fatalf("unexpected metadata: %+v", act)
		}
		if !act.Listener.ExternallyManaged() {
			t.Fatal("activated listener must be marked ExternallyManaged")
		}
		if len(env) != 0 {
			t.Fatalf("LISTEN_* vars were not cleared after consumption: %v", env)
		}

		// Verify live connection acceptance & PeerCred on adopted listener.
		accepted := make(chan uds.PeerCred, 1)
		acceptErr := make(chan error, 1)
		go func() {
			c, err := act.Listener.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			defer c.Close()
			cred, err := uds.ExtractPeerCred(c)
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- cred
		}()

		client, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			_ = act.Listener.Close()
			t.Fatalf("Dial activated socket: %v", err)
		}
		defer client.Close()

		select {
		case err := <-acceptErr:
			t.Fatalf("Accept/PeerCred failed: %v", err)
		case cred := <-accepted:
			if cred.UID != uint32(os.Geteuid()) {
				t.Fatalf("PeerCred UID=%d, want %d", cred.UID, os.Geteuid())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for accepted connection")
		}

		// Closing adopted listener MUST NOT unlink the socket path!
		if err := act.Listener.Close(); err != nil {
			t.Fatalf("Listener.Close: %v", err)
		}
		if _, statErr := os.Lstat(sockPath); statErr != nil {
			t.Fatalf("activated socket was unlinked on Close! statErr=%v", statErr)
		}
	})

	t.Run("known-bad control: malformed env and LISTEN_FDS > 1 fail closed", func(t *testing.T) {
		badEnvs := []struct {
			name    string
			env     map[string]string
			wantErr error
		}{
			{
				name:    "LISTEN_FDS_without_LISTEN_PID",
				env:     map[string]string{EnvListenFDs: "1"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "malformed_LISTEN_PID",
				env:     map[string]string{EnvListenPID: "notanint", EnvListenFDs: "1"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "malformed_LISTEN_FDS",
				env:     map[string]string{EnvListenPID: "1234", EnvListenFDs: "two"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "negative_LISTEN_FDS",
				env:     map[string]string{EnvListenPID: "1234", EnvListenFDs: "-1"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "unsupported_LISTEN_FDS_2",
				env:     map[string]string{EnvListenPID: "1234", EnvListenFDs: "2"},
				wantErr: ErrUnsupportedActivation,
			},
			{
				name:    "mismatched_LISTEN_FDNAMES_count",
				env:     map[string]string{EnvListenPID: "1234", EnvListenFDs: "1", EnvListenFDNames: "a:b"},
				wantErr: ErrInvalidActivation,
			},
		}
		for _, tc := range badEnvs {
			t.Run(tc.name, func(t *testing.T) {
				cp := make(map[string]string, len(tc.env))
				for k, v := range tc.env {
					cp[k] = v
				}
				_, err := ActivateSocket(ActivateOptions{
					LookupEnv: func(k string) (string, bool) { v, ok := cp[k]; return v, ok },
					Unsetenv:  func(k string) error { delete(cp, k); return nil },
					Getpid:    func() int { return 1234 },
				})
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("%s: got %v, want %v", tc.name, err, tc.wantErr)
				}
			})
		}
	})

	t.Run("known-bad control: non-Unix / non-listening FDs fail closed", func(t *testing.T) {
		runWithFD := func(t *testing.T, fd int) error {
			t.Helper()
			env := map[string]string{
				EnvListenPID: "7777",
				EnvListenFDs: "1",
			}
			_, err := ActivateSocket(ActivateOptions{
				LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
				Unsetenv:  func(k string) error { delete(env, k); return nil },
				Getpid:    func() int { return 7777 },
				StartFD:   fd,
				IsWSL2:    func() bool { return false },
			})
			return err
		}

		// 1. Regular pipe FD.
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		defer pr.Close()
		defer pw.Close()
		if err := runWithFD(t, int(pr.Fd())); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("pipe FD: expected ErrInvalidActivation, got %v", err)
		}

		// 2. AF_UNIX SOCK_DGRAM socket FD (wrong socket type).
		dgramFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("unix.Socket DGRAM: %v", err)
		}
		unix.CloseOnExec(dgramFD)
		defer unix.Close(dgramFD)
		if err := runWithFD(t, dgramFD); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("SOCK_DGRAM FD: expected ErrInvalidActivation, got %v", err)
		}

		// 3. Unbound / non-listening AF_UNIX SOCK_STREAM FD.
		unlistenFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("unix.Socket STREAM: %v", err)
		}
		unix.CloseOnExec(unlistenFD)
		defer unix.Close(unlistenFD)
		if err := runWithFD(t, unlistenFD); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("non-listening STREAM FD: expected ErrInvalidActivation, got %v", err)
		}

		// 3b. Connected AF_UNIX SOCK_STREAM socketpair FD (not listening).
		spFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("unix.Socketpair: %v", err)
		}
		unix.CloseOnExec(spFDs[0])
		unix.CloseOnExec(spFDs[1])
		defer unix.Close(spFDs[0])
		defer unix.Close(spFDs[1])
		if err := runWithFD(t, spFDs[0]); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("connected socketpair FD: expected ErrInvalidActivation, got %v", err)
		}

		// 4. AF_INET TCP listening socket FD (not AF_UNIX).
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen tcp: %v", err)
		}
		defer tcpLn.Close()
		tcpFile, err := tcpLn.(*net.TCPListener).File()
		if err != nil {
			t.Fatalf("TCPListener.File: %v", err)
		}
		defer tcpFile.Close()
		if err := runWithFD(t, int(tcpFile.Fd())); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("AF_INET TCP FD: expected ErrInvalidActivation, got %v", err)
		}
	})
}

func TestLaunchdHelpersAndDarwinDefaultPath(t *testing.T) {
	p, err := DefaultDarwinSocketPath(501)
	if err != nil {
		t.Fatalf("DefaultDarwinSocketPath: %v", err)
	}
	if p != "/tmp/alchat-501/live.sock" {
		t.Fatalf("DefaultDarwinSocketPath(501) = %q, want /tmp/alchat-501/live.sock", p)
	}
	if len(p) >= uds.MaxSunPathLen {
		t.Fatalf("darwin socket path too long: %d >= %d", len(p), uds.MaxSunPathLen)
	}
	if strings.HasPrefix(p, "/var/folders/") {
		t.Fatalf("darwin default socket path must avoid /var/folders/: %q", p)
	}
	if _, err := DefaultDarwinSocketPath(-1); err == nil {
		t.Fatal("negative euid must fail closed")
	}

	if err := ValidateLaunchdSocketName("Listeners"); err != nil {
		t.Fatalf("valid socket name failed: %v", err)
	}
	for _, bad := range []string{"", "   ", "bad/name", "bad name", strings.Repeat("a", 65)} {
		if err := ValidateLaunchdSocketName(bad); !errors.Is(err, ErrInvalidActivation) {
			t.Fatalf("ValidateLaunchdSocketName(%q) = %v, want ErrInvalidActivation", bad, err)
		}
	}

	// Setting ALCHAT_LAUNCHD_SOCKET_NAME without an activated FD fails closed.
	_, err = ActivateSocket(ActivateOptions{
		LookupEnv: func(k string) (string, bool) {
			if k == EnvLaunchdSocketName {
				return DefaultLaunchdSocketName, true
			}
			return "", false
		},
		Unsetenv: func(string) error { return nil },
	})
	if !errors.Is(err, ErrUnsupportedActivation) {
		t.Fatalf("launchd socket name without FD: got %v, want ErrUnsupportedActivation", err)
	}
}

func TestOpenBSDSandboxPlanMatrix(t *testing.T) {
	t.Run("daemon-managed authenticated mode", func(t *testing.T) {
		plan := BuildOpenBSDSandboxPlan(SandboxConfig{
			AuthReloadEnabled:   true,
			ConfigDir:           "/etc/alchat",
			AuthorizedKeysPath:  "/etc/alchat/authorized_keys.json",
			DenyKeysDir:         "/etc/alchat/keys",
			DaemonManagedSocket: true,
			SocketDir:           "/var/run/alchat",
		})
		if plan.Promises != "stdio unix rpath cpath flock" {
			t.Fatalf("promises = %q, want %q", plan.Promises, "stdio unix rpath cpath flock")
		}
		wantUnveils := []UnveilRule{
			{Path: "/etc/alchat", Perms: "r"},
			{Path: "/etc/alchat/authorized_keys.json", Perms: "r"},
			{Path: "/etc/alchat/keys", Perms: ""},
			{Path: "/var/run/alchat", Perms: "rwc"},
		}
		if len(plan.Unveils) != len(wantUnveils) {
			t.Fatalf("unveils = %+v, want %+v", plan.Unveils, wantUnveils)
		}
		for i := range wantUnveils {
			if plan.Unveils[i] != wantUnveils[i] {
				t.Fatalf("unveil[%d] = %+v, want %+v", i, plan.Unveils[i], wantUnveils[i])
			}
		}
	})

	t.Run("externally-managed authenticated mode omits cpath and flock", func(t *testing.T) {
		plan := BuildOpenBSDSandboxPlan(SandboxConfig{
			AuthReloadEnabled:   true,
			ConfigDir:           "/etc/alchat",
			AuthorizedKeysPath:  "/etc/alchat/authorized_keys.json",
			DaemonManagedSocket: false,
		})
		if plan.Promises != "stdio unix rpath" {
			t.Fatalf("promises = %q, want %q", plan.Promises, "stdio unix rpath")
		}
		if len(plan.Unveils) != 2 {
			t.Fatalf("expected 2 read-only unveils, got %+v", plan.Unveils)
		}
	})

	t.Run("externally-managed insecure-no-auth mode minimal promises", func(t *testing.T) {
		plan := BuildOpenBSDSandboxPlan(SandboxConfig{
			AuthReloadEnabled:   false,
			DaemonManagedSocket: false,
			AllowInet:           true,
		})
		if plan.Promises != "stdio unix inet" {
			t.Fatalf("promises = %q, want %q", plan.Promises, "stdio unix inet")
		}
		if len(plan.Unveils) != 0 {
			t.Fatalf("expected zero unveils, got %+v", plan.Unveils)
		}
	})

	if runtime.GOOS != "openbsd" {
		res, err := ApplyPostBindSandbox(SandboxConfig{AuthReloadEnabled: true, DaemonManagedSocket: true})
		if err != nil || res.Applied {
			t.Fatalf("non-OpenBSD ApplyPostBindSandbox = (%+v, %v), want Applied=false nil err", res, err)
		}
	}
}

// parseSystemdUnit parses [Section] Key=Value lines from a systemd unit file.
func parseSystemdUnit(raw string) map[string]map[string][]string {
	sections := make(map[string]map[string][]string)
	curSection := ""
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			curSection = trimmed[1 : len(trimmed)-1]
			if sections[curSection] == nil {
				sections[curSection] = make(map[string][]string)
			}
			continue
		}
		if curSection == "" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		sections[curSection][k] = append(sections[curSection][k], v)
	}
	return sections
}

func auditSystemdServiceUnit(raw string, systemUnit bool) error {
	sections := parseSystemdUnit(raw)
	svc := sections["Service"]
	if svc == nil {
		return errors.New("missing [Service] section")
	}

	requireExact := func(key, want string) error {
		vals, ok := svc[key]
		if !ok || len(vals) == 0 {
			return fmt.Errorf("missing required directive %s=%s", key, want)
		}
		for _, v := range vals {
			if v == want {
				return nil
			}
		}
		return fmt.Errorf("directive %s=%v does not contain required value %q", key, vals, want)
	}

	required := [][2]string{
		{"Type", "notify"},
		{"NoNewPrivileges", "yes"},
		{"ProtectSystem", "strict"},
		{"PrivateTmp", "yes"},
		{"RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"},
		{"CapabilityBoundingSet", ""},
		{"AmbientCapabilities", ""},
		{"ExecReload", "/bin/kill -HUP $MAINPID"},
		{"RuntimeDirectory", "alchat"},
	}
	if systemUnit {
		required = append(required,
			[2]string{"User", "alchat"},
			[2]string{"RuntimeDirectoryMode", "0750"},
			[2]string{"ProtectHome", "yes"},
		)
	} else {
		required = append(required,
			[2]string{"RuntimeDirectoryMode", "0700"},
		)
	}

	for _, req := range required {
		if err := requireExact(req[0], req[1]); err != nil {
			return err
		}
	}

	// Ensure CapabilityBoundingSet and AmbientCapabilities are strictly empty
	// (no secondary non-empty value granting capabilities).
	for _, capKey := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
		for _, v := range svc[capKey] {
			if v != "" {
				return fmt.Errorf("directive %s must be empty, got %q", capKey, v)
			}
		}
	}

	execStarts := svc["ExecStart"]
	if len(execStarts) != 1 || !strings.Contains(execStarts[0], "alchat serve") {
		return fmt.Errorf("unexpected ExecStart=%v", execStarts)
	}
	if systemUnit && !strings.Contains(execStarts[0], "--socket-mode 0660") {
		return errors.New("system unit with RuntimeDirectoryMode=0750 must configure --socket-mode 0660")
	}
	if !systemUnit && (!strings.Contains(execStarts[0], "%t/alchat/live.sock") || !strings.Contains(execStarts[0], "%h/.config/alchat")) {
		return errors.New("user unit must configure %t/alchat/live.sock and %h/.config/alchat")
	}
	return nil
}

func TestDeployTemplatesAuditAndRegressionControls(t *testing.T) {
	root := repoRoot(t)

	t.Run("systemd service & socket units pass static directive audit", func(t *testing.T) {
		sysRaw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", "alchat.service"))
		if err != nil {
			t.Fatalf("read alchat.service: %v", err)
		}
		if err := auditSystemdServiceUnit(string(sysRaw), true); err != nil {
			t.Fatalf("alchat.service audit failed: %v", err)
		}

		userRaw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", "alchat-user.service"))
		if err != nil {
			t.Fatalf("read alchat-user.service: %v", err)
		}
		if err := auditSystemdServiceUnit(string(userRaw), false); err != nil {
			t.Fatalf("alchat-user.service audit failed: %v", err)
		}

		for _, sockFile := range []struct {
			name   string
			listen string
			mode   string
		}{
			{"alchat.socket", "/run/alchat/live.sock", "0660"},
			{"alchat-user.socket", "%t/alchat/live.sock", "0600"},
		} {
			raw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", sockFile.name))
			if err != nil {
				t.Fatalf("read %s: %v", sockFile.name, err)
			}
			sec := parseSystemdUnit(string(raw))
			sockSec := sec["Socket"]
			if sockSec == nil {
				t.Fatalf("%s missing [Socket] section", sockFile.name)
			}
			if len(sockSec["ListenStream"]) != 1 || sockSec["ListenStream"][0] != sockFile.listen {
				t.Fatalf("%s ListenStream = %v, want %q", sockFile.name, sockSec["ListenStream"], sockFile.listen)
			}
			if len(sockSec["SocketMode"]) != 1 || sockSec["SocketMode"][0] != sockFile.mode {
				t.Fatalf("%s SocketMode = %v, want %q", sockFile.name, sockSec["SocketMode"], sockFile.mode)
			}
		}

		// Known-bad control (Issue #15): hardening directive regression MUST fail audit.
		regressions := []struct {
			name   string
			mutate func(string) string
		}{
			{
				name:   "omit_NoNewPrivileges",
				mutate: func(s string) string { return strings.ReplaceAll(s, "NoNewPrivileges=yes", "") },
			},
			{
				name: "omit_RestrictAddressFamilies",
				mutate: func(s string) string {
					return strings.ReplaceAll(s, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "")
				},
			},
			{
				name: "non_empty_AmbientCapabilities",
				mutate: func(s string) string {
					return strings.ReplaceAll(s, "AmbientCapabilities=", "AmbientCapabilities=CAP_NET_BIND_SERVICE")
				},
			},
			{
				name:   "wrong_Type_simple",
				mutate: func(s string) string { return strings.ReplaceAll(s, "Type=notify", "Type=simple") },
			},
		}
		for _, tc := range regressions {
			t.Run("known_bad_"+tc.name, func(t *testing.T) {
				mutated := tc.mutate(string(sysRaw))
				if err := auditSystemdServiceUnit(mutated, true); err == nil {
					t.Fatalf("known-bad regression %s unexpectedly passed systemd unit audit", tc.name)
				}
			})
		}
	})

	if runtime.GOOS == "linux" {
		if analyzer, err := exec.LookPath("systemd-analyze"); err == nil {
			t.Run("systemd-analyze verify passes on system and user units", func(t *testing.T) {
				tmp := t.TempDir()
				fakeBin := filepath.Join(tmp, "alchat")
				if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatalf("write stub binary: %v", err)
				}

				copyUnit := func(name string) string {
					raw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", name))
					if err != nil {
						t.Fatalf("read %s: %v", name, err)
					}
					patched := strings.ReplaceAll(string(raw), "/usr/local/bin/alchat", fakeBin)
					dst := filepath.Join(tmp, name)
					if err := os.WriteFile(dst, []byte(patched), 0o644); err != nil {
						t.Fatalf("write %s: %v", dst, err)
					}
					return dst
				}

				sysSvc := copyUnit("alchat.service")
				sysSock := copyUnit("alchat.socket")
				if out, err := exec.Command(analyzer, "verify", "--man=no", sysSvc, sysSock).CombinedOutput(); err != nil {
					t.Fatalf("systemd-analyze verify (system) failed: %v\n%s", err, string(out))
				}

				usrSvc := copyUnit("alchat-user.service")
				usrSock := copyUnit("alchat-user.socket")
				if out, err := exec.Command(analyzer, "--user", "verify", "--man=no", usrSvc, usrSock).CombinedOutput(); err != nil {
					t.Fatalf("systemd-analyze --user verify failed: %v\n%s", err, string(out))
				}
			})
		}
	}

	t.Run("OpenBSD rc.d script passes static audit", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "deploy", "openbsd", "rc.d", "alchat"))
		if err != nil {
			t.Fatalf("read deploy/openbsd/rc.d/alchat: %v", err)
		}
		text := string(raw)
		for _, must := range []string{
			"#!/bin/ksh",
			`daemon="/usr/local/bin/alchat"`,
			`daemon_user="_alchat"`,
			`/var/run/alchat/live.sock`,
			`. /etc/rc.d/rc.subr`,
			`rc_bg=YES`,
			`rc_reload=YES`,
			`rc_cmd $1`,
		} {
			if !strings.Contains(text, must) {
				t.Fatalf("deploy/openbsd/rc.d/alchat missing required token %q", must)
			}
		}
		if len("/var/run/alchat/live.sock") >= uds.MaxSunPathLen {
			t.Fatal("OpenBSD socket path exceeds 104 bytes")
		}
	})

	t.Run("macOS launchd plist passes XML and policy audit", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(root, "deploy", "macos", "io.ndx.alchat.plist"))
		if err != nil {
			t.Fatalf("read deploy/macos/io.ndx.alchat.plist: %v", err)
		}

		// Validate well-formed XML via encoding/xml full token walk.
		dec := xml.NewDecoder(bytes.NewReader(raw))
		var rootElem string
		for {
			tok, err := dec.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist XML syntax error: %v", err)
			}
			if se, ok := tok.(xml.StartElement); ok && rootElem == "" {
				rootElem = se.Name.Local
			}
		}
		if rootElem != "plist" {
			t.Fatalf("plist root element = %q, want plist", rootElem)
		}

		text := string(raw)
		for _, must := range []string{
			"<key>Label</key>",
			"<string>io.ndx.alchat</string>",
			"<key>ProgramArguments</key>",
			"<string>/usr/local/bin/alchat</string>",
			"<string>serve</string>",
			"<key>RunAtLoad</key>",
			"<key>KeepAlive</key>",
			"/tmp/alchat-",
		} {
			if !strings.Contains(text, must) {
				t.Fatalf("io.ndx.alchat.plist missing required element %q", must)
			}
		}
		if strings.Contains(text, "<string>/var/folders/") {
			t.Fatal("io.ndx.alchat.plist must never configure a /var/folders/ socket path")
		}
	})
}
