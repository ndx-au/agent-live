//go:build unix

package uds

import (
	"fmt"
	"net"
	"os"
	"slices"
)

// PeerCred carries verified kernel peer credentials extracted from an AF_UNIX
// connection (SEC-03). PID is populated on platforms where the kernel exposes
// it (Linux, OpenBSD, and macOS via LOCAL_PEERPID).
type PeerCred struct {
	UID uint32
	GID uint32
	PID *uint32
}

// Clone returns a copy of PeerCred with an independent PID pointer.
func (p PeerCred) Clone() PeerCred {
	cp := p
	if p.PID != nil {
		pid := *p.PID
		cp.PID = &pid
	}
	return cp
}

// PeerPolicy restricts which local UIDs and/or GIDs may connect over AF_UNIX.
// When both AllowedUIDs and AllowedGIDs are empty, only the daemon's current
// effective UID is permitted (fail-closed single-user default).
type PeerPolicy struct {
	AllowedUIDs []uint32
	AllowedGIDs []uint32
	DefaultUID  *uint32 // optional override for testing; defaults to os.Geteuid()
}

// Allows reports whether cred satisfies the configured PeerPolicy.
func (p PeerPolicy) Allows(cred PeerCred) bool {
	if len(p.AllowedUIDs) == 0 && len(p.AllowedGIDs) == 0 {
		wantUID := uint32(os.Geteuid())
		if p.DefaultUID != nil {
			wantUID = *p.DefaultUID
		}
		return cred.UID == wantUID
	}
	if slices.Contains(p.AllowedUIDs, cred.UID) {
		return true
	}
	if slices.Contains(p.AllowedGIDs, cred.GID) {
		return true
	}
	return false
}

// unwrapUnixConn unwraps nested net.Conn wrappers implementing Unwrap() net.Conn
// to locate the underlying *net.UnixConn.
func unwrapUnixConn(conn net.Conn) (*net.UnixConn, bool) {
	type unwrapper interface {
		Unwrap() net.Conn
	}
	cur := conn
	for depth := 0; depth < 16 && cur != nil; depth++ {
		if uc, ok := cur.(*net.UnixConn); ok {
			return uc, true
		}
		u, ok := cur.(unwrapper)
		if !ok {
			return nil, false
		}
		cur = u.Unwrap()
	}
	return nil, false
}

// ExtractPeerCred extracts immutable kernel peer credentials from an accepted
// AF_UNIX connection. Non-Unix connections fail closed with ErrPeerCredUnavailable.
func ExtractPeerCred(conn net.Conn) (PeerCred, error) {
	uc, ok := unwrapUnixConn(conn)
	if !ok {
		return PeerCred{}, fmt.Errorf("%w: connection is not an AF_UNIX socket", ErrPeerCredUnavailable)
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("%w: syscall conn: %v", ErrPeerCredUnavailable, err)
	}
	var cred PeerCred
	var credErr error
	if err := rawConn.Control(func(fd uintptr) {
		cred, credErr = extractPeerCredFD(int(fd))
	}); err != nil {
		return PeerCred{}, fmt.Errorf("%w: control: %v", ErrPeerCredUnavailable, err)
	}
	if credErr != nil {
		return PeerCred{}, fmt.Errorf("%w: %v", ErrPeerCredUnavailable, credErr)
	}
	return cred, nil
}
