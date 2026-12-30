//go:build unix

// Package platform implements pure-Go (CGO_ENABLED=0) OS service activation,
// readiness notification, and post-bind sandboxing for agent-live (alchat)
// across Linux (systemd), WSL2, OpenBSD (rc.d + unveil/pledge), and macOS
// (launchd).
package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// Standard systemd sd_notify(3) environment variable and payload constants.
const (
	EnvNotifySocket     = "NOTIFY_SOCKET"
	NotifyStateReady    = "READY=1"
	NotifyStateStopping = "STOPPING=1"
	DefaultNotifyTime   = 2 * time.Second
)

// ErrInvalidNotifySocket indicates NOTIFY_SOCKET is set to an unsupported or
// malformed address.
var ErrInvalidNotifySocket = errors.New("invalid NOTIFY_SOCKET")

// SendReady notifies systemd that alchat serve is bound/activated and accepting
// requests (OPS-01). No-op returning (false, nil) when NOTIFY_SOCKET is unset.
func SendReady() (bool, error) {
	return Notify(NotifyStateReady)
}

// SendStopping notifies systemd that alchat serve has begun graceful drain
// (OPS-01). No-op returning (false, nil) when NOTIFY_SOCKET is unset.
func SendStopping() (bool, error) {
	return Notify(NotifyStateStopping)
}

// SendStatus sends a single-line STATUS=... update to systemd if NOTIFY_SOCKET
// is set. Control characters (CR/LF) are stripped to keep the datagram valid.
func SendStatus(status string) (bool, error) {
	clean := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(status))
	if clean == "" {
		return false, nil
	}
	return Notify("STATUS=" + clean)
}

// Notify sends a systemd sd_notify(3) datagram using the process environment's
// NOTIFY_SOCKET. Returns (false, nil) cleanly when NOTIFY_SOCKET is unset.
func Notify(state string) (bool, error) {
	return NotifyWithEnv(state, os.LookupEnv)
}

// NotifyWithEnv sends a systemd sd_notify(3) datagram using lookupEnv to read
// NOTIFY_SOCKET. Supports filesystem Unix datagram sockets ("/...") and Linux
// abstract namespace sockets ("@...").
func NotifyWithEnv(state string, lookupEnv func(string) (string, bool)) (bool, error) {
	if strings.TrimSpace(state) == "" {
		return false, errors.New("sd_notify state must be non-empty")
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	sock, ok := lookupEnv(EnvNotifySocket)
	if !ok || sock == "" {
		return false, nil
	}
	if len(sock) < 2 || (sock[0] != '/' && sock[0] != '@') {
		return false, fmt.Errorf("%w: %q must start with '/' or '@' and be non-empty", ErrInvalidNotifySocket, sock)
	}
	if sock[0] == '@' && runtime.GOOS != "linux" {
		return false, fmt.Errorf("%w: abstract socket %q is only supported on Linux", ErrInvalidNotifySocket, sock)
	}

	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return false, fmt.Errorf("dial NOTIFY_SOCKET %q: %w", sock, err)
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(DefaultNotifyTime))
	payload := []byte(state)
	n, err := conn.Write(payload)
	if err != nil {
		return false, fmt.Errorf("write NOTIFY_SOCKET %q: %w", sock, err)
	}
	if n != len(payload) {
		return false, fmt.Errorf("short write to NOTIFY_SOCKET %q: wrote %d of %d bytes", sock, n, len(payload))
	}
	return true, nil
}
