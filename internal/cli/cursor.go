//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"golang.org/x/sys/unix"
)

const maxCursorFileBytes = 1024 * 1024 // 1 MiB defensive bound

// CursorFile stores workspace-owned daemon epoch and per-room sequence cursors
// persisted exclusively by the CLI (PRD FR-17). The daemon never reads or writes
// cursor files.
type CursorFile struct {
	EpochID string            `json:"epoch_id"`
	Cursors map[string]uint64 `json:"cursors"`
}

// NewCursorFile returns an initialized empty CursorFile.
func NewCursorFile() *CursorFile {
	return &CursorFile{
		Cursors: make(map[string]uint64),
	}
}

// Validate checks that all stored room keys satisfy FR-03 room slug validation.
func (c *CursorFile) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: cursor file is nil", auth.ErrInvalidArgument)
	}
	for room := range c.Cursors {
		if err := hub.ValidateRoom(room); err != nil {
			return fmt.Errorf("invalid room %q in cursor file: %w", room, err)
		}
	}
	return nil
}

// LoadCursorFile loads a workspace-owned --cursor-file.
// A missing file returns (empty CursorFile, false, nil).
// Symlinks, non-regular files (FIFOs, sockets, directories, device nodes),
// insecure permissions (mode & 0077 != 0 or non-owner UID), and malformed JSON
// fail closed immediately without blocking.
func LoadCursorFile(path string) (*CursorFile, bool, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, false, fmt.Errorf("%w: cursor file path must be non-empty", auth.ErrInvalidArgument)
	}
	cleanPath := filepath.Clean(trimmed)

	fi, err := os.Lstat(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewCursorFile(), false, nil
		}
		return nil, false, fmt.Errorf("stat cursor file %q: %w", cleanPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%w: cursor file %q must not be a symlink", auth.ErrSymlinkRejected, cleanPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: cursor file %q must be a regular file", auth.ErrInsecurePermissions, cleanPath)
	}

	fd, err := unix.Open(cleanPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, false, fmt.Errorf("%w: cursor file %q must not be a symlink", auth.ErrSymlinkRejected, cleanPath)
		}
		if errors.Is(err, os.ErrNotExist) {
			return NewCursorFile(), false, nil
		}
		return nil, false, fmt.Errorf("open cursor file %q: %w", cleanPath, err)
	}
	f := os.NewFile(uintptr(fd), cleanPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, false, fmt.Errorf("fstat cursor file %q: %w", cleanPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, false, fmt.Errorf("%w: cursor file %q must be a regular file", auth.ErrInsecurePermissions, cleanPath)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, false, fmt.Errorf("%w: cursor file %q is owned by uid %d, want %d", auth.ErrInsecurePermissions, cleanPath, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return nil, false, fmt.Errorf("%w: cursor file %q has mode %04o, must not allow group/other access", auth.ErrInsecurePermissions, cleanPath, st.Mode&0o7777)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxCursorFileBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read cursor file %q: %w", cleanPath, err)
	}
	if len(raw) > maxCursorFileBytes {
		return nil, false, fmt.Errorf("%w: cursor file %q exceeds %d bytes", auth.ErrInvalidArgument, cleanPath, maxCursorFileBytes)
	}

	var cf CursorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		return nil, false, fmt.Errorf("parse cursor file %q: %w", cleanPath, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("parse cursor file %q: unexpected trailing content", cleanPath)
	}
	if cf.Cursors == nil {
		cf.Cursors = make(map[string]uint64)
	}
	if err := cf.Validate(); err != nil {
		return nil, false, err
	}
	return &cf, true, nil
}

// SaveCursorFile atomically writes cf to path with mode 0600 via temp file +
// fsync + close + rename. Existing symlink or non-regular targets fail closed.
func SaveCursorFile(path string, cf *CursorFile) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("%w: cursor file path must be non-empty", auth.ErrInvalidArgument)
	}
	if err := cf.Validate(); err != nil {
		return err
	}
	cleanPath := filepath.Clean(trimmed)

	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: cursor file %q must not be a symlink", auth.ErrSymlinkRejected, cleanPath)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: cursor file %q must be a regular file", auth.ErrInsecurePermissions, cleanPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat cursor file %q: %w", cleanPath, err)
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create cursor directory %q: %w", dir, err)
	}

	cp := CursorFile{
		EpochID: cf.EpochID,
		Cursors: cf.Cursors,
	}
	if cp.Cursors == nil {
		cp.Cursors = make(map[string]uint64)
	}
	raw, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal cursor file: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".alchat-cursor-*")
	if err != nil {
		return fmt.Errorf("create temp cursor file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	// Enforce exact 0600 mode independent of process umask (PRD FR-17).
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp cursor file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp cursor file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp cursor file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp cursor file: %w", err)
	}

	// Re-check destination immediately before rename to fail closed on symlinks.
	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: cursor file %q must not be a symlink", auth.ErrSymlinkRejected, cleanPath)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: cursor file %q must be a regular file", auth.ErrInsecurePermissions, cleanPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat cursor file %q: %w", cleanPath, err)
	}

	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return fmt.Errorf("rename temp cursor file to %q: %w", cleanPath, err)
	}
	success = true
	return nil
}
