//go:build linux

package uds

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

func extractPeerCredFD(fd int) (PeerCred, error) {
	ucred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return PeerCred{}, fmt.Errorf("getsockopt SO_PEERCRED: %w", err)
	}
	if ucred == nil || ucred.Uid == math.MaxUint32 || ucred.Gid == math.MaxUint32 {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED returned invalid uid/gid")
	}
	cred := PeerCred{
		UID: ucred.Uid,
		GID: ucred.Gid,
	}
	if ucred.Pid > 0 {
		pid := uint32(ucred.Pid)
		cred.PID = &pid
	}
	return cred, nil
}
