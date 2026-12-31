//go:build unix

package uds

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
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

const maxEtcAuthFileBytes = 4 << 20

// PeerDenial captures structured, non-secret diagnostics when a PeerPolicy
// rejects an AF_UNIX client connection (FR-51).
type PeerDenial struct {
	Cred                 PeerCred
	AllowedUIDs          []uint32
	AllowedGIDs          []uint32
	SupplementaryChecked bool
	SupplementaryGIDs    []uint32
	SupplementaryError   string
	Reason               string
}

// PeerPolicy restricts which local UIDs and/or GIDs may connect over AF_UNIX.
// When both AllowedUIDs and AllowedGIDs are empty, only the daemon's current
// effective UID is permitted (fail-closed single-user default).
//
// When AllowedGIDs is non-empty, both the kernel peer-credential primary GID
// and supplementary group memberships (via SupplementaryGIDs or /etc/passwd +
// /etc/group) are checked under CGO_ENABLED=0 without widening access beyond
// configured group members.
type PeerPolicy struct {
	AllowedUIDs []uint32
	AllowedGIDs []uint32
	DefaultUID  *uint32 // optional override for testing; defaults to os.Geteuid()

	// SupplementaryGIDs optionally overrides reading /etc/passwd and /etc/group
	// to resolve supplementary group IDs for a peer UID (used by tests).
	SupplementaryGIDs func(uid uint32) ([]uint32, error)

	// OnDeny, when non-nil, is invoked with structured diagnostics whenever
	// EvaluateAndNotify rejects an AF_UNIX peer.
	OnDeny func(PeerDenial)
}

// Clone returns a copy of PeerPolicy with independent slice and pointer fields.
func (p PeerPolicy) Clone() PeerPolicy {
	cp := PeerPolicy{
		AllowedUIDs:       append([]uint32(nil), p.AllowedUIDs...),
		AllowedGIDs:       append([]uint32(nil), p.AllowedGIDs...),
		SupplementaryGIDs: p.SupplementaryGIDs,
		OnDeny:            p.OnDeny,
	}
	if p.DefaultUID != nil {
		uid := *p.DefaultUID
		cp.DefaultUID = &uid
	}
	return cp
}

// Allows reports whether cred satisfies the configured PeerPolicy.
func (p PeerPolicy) Allows(cred PeerCred) bool {
	ok, _ := p.Evaluate(cred)
	return ok
}

// EvaluateAndNotify evaluates cred against PeerPolicy and invokes OnDeny when
// rejected.
func (p PeerPolicy) EvaluateAndNotify(cred PeerCred) bool {
	ok, denial := p.Evaluate(cred)
	if !ok && p.OnDeny != nil {
		p.OnDeny(denial)
	}
	return ok
}

// Evaluate checks cred against PeerPolicy and returns structured denial details
// on rejection without mutating or leaking credentials.
func (p PeerPolicy) Evaluate(cred PeerCred) (bool, PeerDenial) {
	if len(p.AllowedUIDs) == 0 && len(p.AllowedGIDs) == 0 {
		wantUID := uint32(os.Geteuid())
		if p.DefaultUID != nil {
			wantUID = *p.DefaultUID
		}
		if cred.UID == wantUID {
			return true, PeerDenial{}
		}
		return false, PeerDenial{
			Cred:        cred.Clone(),
			AllowedUIDs: []uint32{wantUID},
			Reason:      "uid_mismatch_single_user",
		}
	}
	if slices.Contains(p.AllowedUIDs, cred.UID) {
		return true, PeerDenial{}
	}
	if slices.Contains(p.AllowedGIDs, cred.GID) {
		return true, PeerDenial{}
	}

	denial := PeerDenial{
		Cred:        cred.Clone(),
		AllowedUIDs: append([]uint32(nil), p.AllowedUIDs...),
		AllowedGIDs: append([]uint32(nil), p.AllowedGIDs...),
	}
	if len(p.AllowedGIDs) > 0 {
		denial.SupplementaryChecked = true
		lookupFn := p.SupplementaryGIDs
		if lookupFn == nil {
			lookupFn = LookupSupplementaryGIDs
		}
		suppGIDs, err := lookupFn(cred.UID)
		if err != nil {
			denial.SupplementaryError = err.Error()
		} else {
			denial.SupplementaryGIDs = append([]uint32(nil), suppGIDs...)
			for _, g := range suppGIDs {
				if slices.Contains(p.AllowedGIDs, g) {
					return true, PeerDenial{}
				}
			}
		}
		denial.Reason = "uid_and_gid_not_in_allow_policy"
		return false, denial
	}

	denial.Reason = "uid_not_in_allow_uids"
	return false, denial
}

// LookupSupplementaryGIDs resolves supplementary group IDs for uid purely in Go
// (CGO_ENABLED=0 safe on Linux and OpenBSD) by inspecting /etc/passwd and
// /etc/group without consulting NSS or spawning subprocesses.
func LookupSupplementaryGIDs(uid uint32) ([]uint32, error) {
	return LookupSupplementaryGIDsFromFiles("/etc/passwd", "/etc/group", uid)
}

// LookupSupplementaryGIDsFromFiles parses passwdPath and groupPath purely in Go
// to find every group ID in groupPath whose member list contains a user mapped
// to uid in passwdPath. Fail-closed on missing/unreadable files or unknown UIDs.
func LookupSupplementaryGIDsFromFiles(passwdPath, groupPath string, uid uint32) ([]uint32, error) {
	passwdData, err := readBoundedAuthFile(passwdPath)
	if err != nil {
		return nil, err
	}
	usernames := parsePasswdUsernamesForUID(passwdData, uid)
	if len(usernames) == 0 {
		return nil, nil
	}

	groupData, err := readBoundedAuthFile(groupPath)
	if err != nil {
		return nil, err
	}
	return parseGroupMembershipGIDs(groupData, usernames), nil
}

func readBoundedAuthFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEtcAuthFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEtcAuthFileBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxEtcAuthFileBytes)
	}
	return data, nil
}

func parsePasswdUsernamesForUID(data []byte, wantUID uint32) map[string]struct{} {
	users := make(map[string]struct{})
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		if name == "" {
			continue
		}
		parsedUID, err := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 32)
		if err != nil {
			continue
		}
		if uint32(parsedUID) == wantUID {
			users[name] = struct{}{}
		}
	}
	return users
}

func parseGroupMembershipGIDs(data []byte, usernames map[string]struct{}) []uint32 {
	var gids []uint32
	seen := make(map[uint32]struct{})
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		parsedGID, err := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 32)
		if err != nil {
			continue
		}
		members := strings.Split(fields[3], ",")
		matched := false
		for _, rawMem := range members {
			mem := strings.TrimSpace(rawMem)
			if mem == "" {
				continue
			}
			if _, ok := usernames[mem]; ok {
				matched = true
				break
			}
		}
		if matched {
			gid := uint32(parsedGID)
			if _, dup := seen[gid]; !dup {
				seen[gid] = struct{}{}
				gids = append(gids, gid)
			}
		}
	}
	return gids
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
