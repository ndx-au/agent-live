//go:build darwin

package platform

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/uds"
	"golang.org/x/sys/unix"
)

func TestActivateLaunchdFDEndToEndDarwin(t *testing.T) {
	t.Run("valid ALCHAT_LAUNCHD_FD adopts AF_UNIX listener with LOCAL_PEERCRED+LOCAL_PEERPID and never unlinks", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "alchat-ld-")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		_ = os.Chmod(dir, 0o700)
		t.Cleanup(func() { _ = os.RemoveAll(dir) })

		sockPath := filepath.Join(dir, "live.sock")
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

		dupFD, err := unix.FcntlInt(origFile.Fd(), unix.F_DUPFD, 12)
		_ = origFile.Close()
		if err != nil {
			t.Fatalf("F_DUPFD: %v", err)
		}

		env := map[string]string{
			EnvLaunchdSocketName: "Listeners",
			EnvLaunchdFD:         strconv.Itoa(dupFD),
		}
		act, err := ActivateSocket(ActivateOptions{
			LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			Unsetenv:  func(k string) error { delete(env, k); return nil },
			IsWSL2:    func() bool { return false },
		})
		if err != nil {
			t.Fatalf("ActivateSocket launchd FD failed: %v", err)
		}
		if act == nil || act.Listener == nil {
			t.Fatal("expected non-nil ActivatedListener")
		}
		if act.Source != "launchd" || act.Name != "Listeners" || act.Path != sockPath {
			t.Fatalf("unexpected launchd metadata: %+v", act)
		}
		if !act.Listener.ExternallyManaged() {
			t.Fatal("launchd-activated listener must be marked ExternallyManaged")
		}
		if len(env) != 0 {
			t.Fatalf("ALCHAT_LAUNCHD_* env vars were not cleared: %v", env)
		}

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
			t.Fatalf("Dial launchd socket: %v", err)
		}
		defer client.Close()

		select {
		case err := <-acceptErr:
			t.Fatalf("Accept/LOCAL_PEERCRED failed: %v", err)
		case cred := <-accepted:
			if cred.UID != uint32(os.Geteuid()) {
				t.Fatalf("LOCAL_PEERCRED UID=%d, want %d", cred.UID, os.Geteuid())
			}
			if cred.PID == nil || *cred.PID != uint32(os.Getpid()) {
				t.Fatalf("LOCAL_PEERPID PID=%v, want %d", cred.PID, os.Getpid())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for launchd accepted connection")
		}

		if err := act.Listener.Close(); err != nil {
			t.Fatalf("Listener.Close: %v", err)
		}
		if _, statErr := os.Lstat(sockPath); statErr != nil {
			t.Fatalf("launchd socket was unlinked on Close! statErr=%v", statErr)
		}
	})

	t.Run("known-bad ALCHAT_LAUNCHD_FD inputs fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			env     map[string]string
			wantErr error
		}{
			{
				name:    "non_integer_fd",
				env:     map[string]string{EnvLaunchdFD: "abc"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "fd_below_3",
				env:     map[string]string{EnvLaunchdFD: "2"},
				wantErr: ErrInvalidActivation,
			},
			{
				name:    "invalid_socket_name_with_fd",
				env:     map[string]string{EnvLaunchdSocketName: "bad/name", EnvLaunchdFD: "10"},
				wantErr: ErrInvalidActivation,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cp := make(map[string]string, len(tc.env))
				for k, v := range tc.env {
					cp[k] = v
				}
				_, err := ActivateSocket(ActivateOptions{
					LookupEnv: func(k string) (string, bool) { v, ok := cp[k]; return v, ok },
					Unsetenv:  func(k string) error { delete(cp, k); return nil },
				})
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("%s: got %v, want %v", tc.name, err, tc.wantErr)
				}
			})
		}
	})
}
