//go:build darwin

package platform

import (
	"fmt"
	"strconv"
	"strings"
)

// activateLaunchdSocket implements CGO_ENABLED=0-compatible launchd socket
// handoff on macOS (darwin/arm64 and darwin/amd64).
//
// Because alchat is built strictly with CGO_ENABLED=0 (ADR 0001) and does not
// link libSystem's C launch_activate_socket(3) directly, two clean macOS
// deployment paths are supported:
//  1. Default LaunchAgent (recommended, deploy/macos/io.ndx.alchat.plist):
//     launchd keeps alchat serve running (RunAtLoad + KeepAlive) while alchat
//     binds its hardened < 104-byte /tmp/alchat-<uid>/live.sock directly.
//  2. FD handoff activation: a launchd wrapper shim invokes
//     launch_activate_socket(3) and execs alchat serve with either standard
//     LISTEN_PID/LISTEN_FDS=1 (handled by activateSystemdSocket) or
//     ALCHAT_LAUNCHD_FD=<fd> (with optional ALCHAT_LAUNCHD_SOCKET_NAME).
func activateLaunchdSocket(opts ActivateOptions) (*ActivatedListener, error) {
	lookup := opts.lookupEnv()
	unset := opts.unsetenv()

	nameRaw, hasName := lookup(EnvLaunchdSocketName)
	fdRaw, hasFD := lookup(EnvLaunchdFD)

	nameTrim := strings.TrimSpace(nameRaw)
	fdTrim := strings.TrimSpace(fdRaw)

	if (!hasName || nameTrim == "") && (!hasFD || fdTrim == "") {
		return nil, nil
	}

	defer func() {
		_ = unset(EnvLaunchdSocketName)
		_ = unset(EnvLaunchdFD)
	}()

	if nameTrim != "" {
		if err := ValidateLaunchdSocketName(nameTrim); err != nil {
			return nil, err
		}
	}

	if !hasFD || fdTrim == "" {
		return nil, fmt.Errorf(
			"%w: %s=%q requested without %s or %s=1; pure-Go CGO_ENABLED=0 builds do not call C launch_activate_socket(3) directly — use the default self-bound LaunchAgent (/tmp/alchat-<uid>/live.sock) or hand off the activated FD via %s / %s=1",
			ErrUnsupportedActivation,
			EnvLaunchdSocketName,
			nameTrim,
			EnvLaunchdFD,
			EnvListenFDs,
			EnvLaunchdFD,
			EnvListenFDs,
		)
	}

	fd, err := strconv.Atoi(fdTrim)
	if err != nil || fd < SDListenFDsStart {
		return nil, fmt.Errorf("%w: malformed %s=%q (must be integer >= %d)", ErrInvalidActivation, EnvLaunchdFD, fdTrim, SDListenFDsStart)
	}

	if nameTrim == "" {
		nameTrim = DefaultLaunchdSocketName
	}
	return adoptActivatedUnixFD(fd, "launchd", nameTrim, opts.IsWSL2)
}
