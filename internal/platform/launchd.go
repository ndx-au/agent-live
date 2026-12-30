package platform

import (
	"fmt"
	"strings"

	"github.com/ndx-au/agent-live/internal/uds"
)

// macOS launchd socket activation environment variables and defaults.
const (
	EnvLaunchdSocketName     = "ALCHAT_LAUNCHD_SOCKET_NAME"
	EnvLaunchdFD             = "ALCHAT_LAUNCHD_FD"
	DefaultLaunchdSocketName = "Listeners"
	maxLaunchdSocketNameLen  = 64
)

// ValidateLaunchdSocketName verifies that a launchd Sockets dictionary key
// is a clean, non-empty ASCII identifier.
func ValidateLaunchdSocketName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > maxLaunchdSocketNameLen {
		return fmt.Errorf("%w: launchd socket name %q must be 1..%d bytes", ErrInvalidActivation, name, maxLaunchdSocketNameLen)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: launchd socket name %q contains invalid character %q", ErrInvalidActivation, name, c)
		}
	}
	return nil
}

// DefaultDarwinSocketPath returns the short (< 104-byte) per-user AF_UNIX
// socket path recommended on macOS (/tmp/alchat-<euid>/live.sock), explicitly
// avoiding deep /var/folders/.../$TMPDIR hierarchies that exceed macOS's
// 104-byte sockaddr_un.sun_path limit.
func DefaultDarwinSocketPath(euid int) (string, error) {
	if euid < 0 {
		return "", fmt.Errorf("%w: negative euid %d", uds.ErrInvalidPath, euid)
	}
	candidate := fmt.Sprintf("/tmp/alchat-%d/live.sock", euid)
	return uds.ValidateSocketPath(candidate, func() bool { return false })
}
