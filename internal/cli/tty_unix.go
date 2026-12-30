//go:build unix

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ndx-au/agent-live/internal/auth"
	"golang.org/x/sys/unix"
)

const maxTTYPassphraseBytes = 4096

// IsTerminal reports whether fd refers to an interactive terminal using pure-Go
// unix termios ioctls (CGO_ENABLED=0 safe across Linux, OpenBSD, and macOS).
func IsTerminal(fd int) bool {
	if fd < 0 {
		return false
	}
	_, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	return err == nil
}

// WriterIsTerminal reports whether w is backed by an *os.File connected to a TTY.
func WriterIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	return IsTerminal(int(f.Fd()))
}

// ReaderIsTerminal reports whether r is backed by an *os.File connected to a TTY.
func ReaderIsTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	return IsTerminal(int(f.Fd()))
}

// ReadPasswordFromFD reads a line from terminal fd with echo disabled via
// termios, restoring terminal attributes before returning.
func ReadPasswordFromFD(fd int, promptOut io.Writer, prompt string) ([]byte, error) {
	oldState, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, fmt.Errorf("%w: stdin is not a TTY", auth.ErrPassphraseRequired)
	}

	newState := *oldState
	newState.Lflag &^= unix.ECHO
	newState.Lflag |= unix.ICANON | unix.ISIG
	newState.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &newState); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, oldState)
		if promptOut != nil {
			_, _ = io.WriteString(promptOut, "\n")
		}
	}()

	if promptOut != nil && prompt != "" {
		if _, err := io.WriteString(promptOut, prompt); err != nil {
			return nil, err
		}
	}

	var buf [1]byte
	out := make([]byte, 0, 64)
	for {
		n, err := unix.Read(fd, buf[:])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			ZeroBytes(out)
			return nil, fmt.Errorf("read passphrase from terminal: %w", err)
		}
		if n == 0 {
			break
		}
		if buf[0] == '\n' || buf[0] == '\r' {
			break
		}
		if len(out) >= maxTTYPassphraseBytes {
			ZeroBytes(out)
			return nil, fmt.Errorf("%w: passphrase exceeds maximum size", auth.ErrInvalidArgument)
		}
		out = append(out, buf[0])
	}
	return out, nil
}
