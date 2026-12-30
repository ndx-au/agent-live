//go:build unix

package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/ndx-au/agent-live/internal/uds"
	"golang.org/x/sys/unix"
)

// Standard systemd sd_listen_fds(3) environment variables and starting FD.
const (
	EnvListenPID     = "LISTEN_PID"
	EnvListenFDs     = "LISTEN_FDS"
	EnvListenFDNames = "LISTEN_FDNAMES"
	SDListenFDsStart = 3
)

// Sentinel errors returned when socket activation is malformed or unsupported.
var (
	ErrInvalidActivation     = errors.New("invalid socket activation environment")
	ErrUnsupportedActivation = errors.New("unsupported socket activation configuration")
)

// ActivatedListener describes a validated AF_UNIX stream listener inherited
// from a service manager (systemd LISTEN_FDS or macOS launchd FD handoff).
type ActivatedListener struct {
	Listener *uds.Listener
	Source   string // "systemd" or "launchd"
	Name     string // optional LISTEN_FDNAMES or ALCHAT_LAUNCHD_SOCKET_NAME
	Path     string // socket path reported by getsockname/Addr
}

// ActivateOptions injects environment and PID providers for deterministic testing.
type ActivateOptions struct {
	LookupEnv func(string) (string, bool)
	Unsetenv  func(string) error
	Getpid    func() int
	StartFD   int         // defaults to SDListenFDsStart (3)
	IsWSL2    func() bool // optional WSL2 detector override
}

func (o ActivateOptions) lookupEnv() func(string) (string, bool) {
	if o.LookupEnv != nil {
		return o.LookupEnv
	}
	return os.LookupEnv
}

func (o ActivateOptions) unsetenv() func(string) error {
	if o.Unsetenv != nil {
		return o.Unsetenv
	}
	return os.Unsetenv
}

func (o ActivateOptions) getpid() int {
	if o.Getpid != nil {
		return o.Getpid()
	}
	return os.Getpid()
}

func (o ActivateOptions) startFD() int {
	if o.StartFD > 0 {
		return o.StartFD
	}
	return SDListenFDsStart
}

// ActivateSocket checks for an inherited listening AF_UNIX socket from systemd
// (LISTEN_PID / LISTEN_FDS / LISTEN_FDNAMES) or macOS launchd handoff.
//
// Returns (nil, nil) when no socket activation is configured for this PID.
// Returns a non-nil error (fail closed) whenever activation is configured for
// this PID but malformed, passes > 1 FD, or passes a non-AF_UNIX / non-listening FD.
func ActivateSocket(opts ActivateOptions) (*ActivatedListener, error) {
	act, err := activateSystemdSocket(opts)
	if err != nil || act != nil {
		return act, err
	}
	return activateLaunchdSocket(opts)
}

func activateSystemdSocket(opts ActivateOptions) (*ActivatedListener, error) {
	lookup := opts.lookupEnv()
	unset := opts.unsetenv()

	pidRaw, hasPID := lookup(EnvListenPID)
	fdsRaw, hasFDs := lookup(EnvListenFDs)
	namesRaw, hasNames := lookup(EnvListenFDNames)

	pidTrim := strings.TrimSpace(pidRaw)
	fdsTrim := strings.TrimSpace(fdsRaw)

	if (!hasPID || pidTrim == "") && (!hasFDs || fdsTrim == "") {
		return nil, nil
	}

	if !hasPID || pidTrim == "" {
		return nil, fmt.Errorf("%w: %s=%q is set without %s", ErrInvalidActivation, EnvListenFDs, fdsTrim, EnvListenPID)
	}

	listenPID, err := strconv.Atoi(pidTrim)
	if err != nil || listenPID <= 0 {
		return nil, fmt.Errorf("%w: malformed %s=%q", ErrInvalidActivation, EnvListenPID, pidTrim)
	}

	// Per sd_listen_fds(3), if LISTEN_PID refers to a different process,
	// ignore inherited activation env vars without unsetting them.
	if listenPID != opts.getpid() {
		return nil, nil
	}

	// Activation targets our PID: always clear LISTEN_* env vars so child
	// processes can never inherit them.
	defer func() {
		_ = unset(EnvListenPID)
		_ = unset(EnvListenFDs)
		_ = unset(EnvListenFDNames)
	}()

	if !hasFDs || fdsTrim == "" {
		return nil, fmt.Errorf("%w: %s=%d is set without %s", ErrInvalidActivation, EnvListenPID, listenPID, EnvListenFDs)
	}

	listenFDs, err := strconv.Atoi(fdsTrim)
	if err != nil || listenFDs < 0 {
		return nil, fmt.Errorf("%w: malformed %s=%q", ErrInvalidActivation, EnvListenFDs, fdsTrim)
	}
	if listenFDs == 0 {
		return nil, nil
	}
	if listenFDs > 1 {
		return nil, fmt.Errorf("%w: %s=%d is unsupported (alchat accepts exactly 1 AF_UNIX listening socket)", ErrUnsupportedActivation, EnvListenFDs, listenFDs)
	}

	fdName := ""
	if hasNames && strings.TrimSpace(namesRaw) != "" {
		parts := strings.Split(namesRaw, ":")
		if len(parts) != listenFDs {
			return nil, fmt.Errorf("%w: %s has %d entries, want %d", ErrInvalidActivation, EnvListenFDNames, len(parts), listenFDs)
		}
		fdName = strings.TrimSpace(parts[0])
	}

	return adoptActivatedUnixFD(opts.startFD(), "systemd", fdName, opts.IsWSL2)
}

// adoptActivatedUnixFD validates that fd is an open AF_UNIX SOCK_STREAM
// listening socket, sets O_CLOEXEC on it, verifies portable sun_path rules
// (if named), and wraps it in an externally-managed *uds.Listener that will
// never unlink the service manager's socket path on Close().
func adoptActivatedUnixFD(fd int, source, name string, isWSL2 func() bool) (*ActivatedListener, error) {
	if fd < SDListenFDsStart {
		return nil, fmt.Errorf("%w: activated fd %d must be >= %d", ErrInvalidActivation, fd, SDListenFDsStart)
	}

	// Ensure O_CLOEXEC is set on the inherited FD immediately; also detects EBADF.
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return nil, fmt.Errorf("%w: fcntl FD_CLOEXEC on fd %d: %v", ErrInvalidActivation, fd, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: fstat fd %d: %v", ErrInvalidActivation, fd, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, fmt.Errorf("%w: fd %d is not a socket (mode=%#o)", ErrInvalidActivation, fd, st.Mode)
	}

	sockType, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return nil, fmt.Errorf("%w: getsockopt SO_TYPE on fd %d: %v", ErrInvalidActivation, fd, err)
	}
	if sockType != unix.SOCK_STREAM {
		return nil, fmt.Errorf("%w: fd %d socket type %d is not SOCK_STREAM", ErrInvalidActivation, fd, sockType)
	}

	sa, err := unix.Getsockname(fd)
	if err != nil {
		return nil, fmt.Errorf("%w: getsockname on fd %d: %v", ErrInvalidActivation, fd, err)
	}
	unixSA, ok := sa.(*unix.SockaddrUnix)
	if !ok {
		return nil, fmt.Errorf("%w: fd %d is not an AF_UNIX socket (%T)", ErrInvalidActivation, fd, sa)
	}

	acceptConn, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil {
		if !errors.Is(err, unix.ENOPROTOOPT) {
			return nil, fmt.Errorf("%w: getsockopt SO_ACCEPTCONN on fd %d: %v", ErrInvalidActivation, fd, err)
		}
		// macOS (XNU) does not support getsockopt(SOL_SOCKET, SO_ACCEPTCONN)
		// and returns ENOPROTOOPT. Fall back to verifying the AF_UNIX stream
		// socket is bound to a non-empty address and is NOT connected to a
		// peer (getpeername must fail with ENOTCONN).
		if unixSA.Name == "" {
			return nil, fmt.Errorf("%w: fd %d is not a bound listening AF_UNIX socket", ErrInvalidActivation, fd)
		}
		if _, peerErr := unix.Getpeername(fd); peerErr == nil {
			return nil, fmt.Errorf("%w: fd %d is a connected socket, not a listening socket", ErrInvalidActivation, fd)
		} else if !errors.Is(peerErr, unix.ENOTCONN) {
			return nil, fmt.Errorf("%w: getpeername on fd %d: %v", ErrInvalidActivation, fd, peerErr)
		}
	} else if acceptConn == 0 {
		return nil, fmt.Errorf("%w: fd %d is not a listening socket", ErrInvalidActivation, fd)
	}

	displayPath := unixSA.Name
	if displayPath != "" && !strings.HasPrefix(displayPath, "@") && !strings.HasPrefix(displayPath, "\x00") {
		validPath, err := uds.ValidateSocketPath(displayPath, isWSL2)
		if err != nil {
			return nil, fmt.Errorf("%w: activated socket path %q: %v", ErrInvalidActivation, displayPath, err)
		}
		displayPath = validPath
	}

	// net.FileListener duplicates fd into Go's non-blocking netpoller with
	// O_CLOEXEC; close the original os.File wrapper immediately so fd is not leaked.
	f := os.NewFile(uintptr(fd), fmt.Sprintf("%s-listen-fd-%d", source, fd))
	rawLn, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: wrap activated fd %d as net.Listener: %v", ErrInvalidActivation, fd, err)
	}

	unixLn, ok := rawLn.(*net.UnixListener)
	if !ok {
		_ = rawLn.Close()
		return nil, fmt.Errorf("%w: activated fd %d did not yield *net.UnixListener (%T)", ErrInvalidActivation, fd, rawLn)
	}

	udsLn, err := uds.WrapActivatedUnixListener(unixLn, displayPath)
	if err != nil {
		_ = unixLn.Close()
		return nil, err
	}

	return &ActivatedListener{
		Listener: udsLn,
		Source:   source,
		Name:     name,
		Path:     udsLn.Path(),
	}, nil
}
