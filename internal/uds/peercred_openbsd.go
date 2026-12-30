//go:build openbsd

package uds

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"
)

// extractPeerCredFD retrieves OpenBSD's struct sockpeercred { uid_t uid; gid_t gid; pid_t pid; }
// (12 bytes) via SO_PEERCRED using golang.org/x/sys/unix's libc getsockopt
// trampoline (CGO_ENABLED=0 and OpenBSD pinsyscall compatible, zero unsafe).
func extractPeerCredFD(fd int) (PeerCred, error) {
	// IPv6Mreq is 20 bytes (>= 12 bytes for struct sockpeercred on all OpenBSD
	// architectures). OpenBSD's sys_getsockopt writes sizeof(struct sockpeercred)
	// = 12 bytes into the buffer's leading Multiaddr[0:12] in host byte order.
	mreq, err := unix.GetsockoptIPv6Mreq(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return PeerCred{}, fmt.Errorf("getsockopt SO_PEERCRED: %w", err)
	}
	uid := binary.NativeEndian.Uint32(mreq.Multiaddr[0:4])
	gid := binary.NativeEndian.Uint32(mreq.Multiaddr[4:8])
	rawPID := int32(binary.NativeEndian.Uint32(mreq.Multiaddr[8:12]))

	cred := PeerCred{
		UID: uid,
		GID: gid,
	}
	if rawPID > 0 {
		p := uint32(rawPID)
		cred.PID = &p
	}
	return cred, nil
}
