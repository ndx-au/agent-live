//go:build unix

package uds

import (
	"encoding/binary"
	"fmt"
	"math"
)

const openBSDSockPeerCredSize = 12

// decodeOpenBSDSockPeerCred parses OpenBSD's struct sockpeercred
// { uid_t uid; gid_t gid; pid_t pid; } (12 bytes, native host byte order) and
// enforces fail-closed validation: rejects truncated buffers, (uid_t)-1 /
// (gid_t)-1 sentinels, and non-positive pid (connected OpenBSD AF_UNIX peers
// always have pid >= 1, preventing zero-filled buffers from decoding as root).
func decodeOpenBSDSockPeerCred(raw []byte) (PeerCred, error) {
	if len(raw) < openBSDSockPeerCredSize {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED returned truncated sockpeercred (%d bytes, want >= %d)", len(raw), openBSDSockPeerCredSize)
	}
	uid := binary.NativeEndian.Uint32(raw[0:4])
	gid := binary.NativeEndian.Uint32(raw[4:8])
	rawPID := int32(binary.NativeEndian.Uint32(raw[8:12]))

	if rawPID <= 0 || uid == math.MaxUint32 || gid == math.MaxUint32 {
		return PeerCred{}, fmt.Errorf("SO_PEERCRED returned invalid sockpeercred (uid=%d gid=%d pid=%d)", uid, gid, rawPID)
	}
	pid := uint32(rawPID)
	return PeerCred{
		UID: uid,
		GID: gid,
		PID: &pid,
	}, nil
}
