//go:build darwin

package uds

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func extractPeerCredFD(fd int) (PeerCred, error) {
	xucred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return PeerCred{}, fmt.Errorf("getsockopt LOCAL_PEERCRED: %w", err)
	}
	if xucred == nil || xucred.Ngroups <= 0 {
		return PeerCred{}, fmt.Errorf("LOCAL_PEERCRED returned no group credentials")
	}
	cred := PeerCred{
		UID: xucred.Uid,
		GID: xucred.Groups[0],
	}
	if pid, pidErr := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID); pidErr == nil && pid > 0 {
		p := uint32(pid)
		cred.PID = &p
	}
	return cred, nil
}
