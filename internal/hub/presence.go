package hub

import (
	"fmt"
	"sort"
	"time"
)

type presenceEntry struct {
	key            string
	room           string
	from           string
	origin         Origin
	state          PresenceState
	note           string
	updatedAt      time.Time
	expiresAt      time.Time // zero when listeningCount > 0 (active wait/watch)
	listeningCount int
}

func makePresenceKey(origin Origin, from string) string {
	return origin.presencePrincipal() + "\x00" + from
}

// presenceTable manages ephemeral presence for a single room.
type presenceTable struct {
	entries          map[string]*presenceEntry
	lastFromByDevice map[string]string // FR-14: ndx_ip device_id -> most recent posted from handle
	lastPeerEnd      time.Time         // latest timestamp a peer left or expired
}

func newPresenceTable() *presenceTable {
	return &presenceTable{
		entries:          make(map[string]*presenceEntry),
		lastFromByDevice: make(map[string]string),
	}
}

func (pt *presenceTable) prune(now time.Time) {
	for k, e := range pt.entries {
		if e.listeningCount > 0 {
			continue
		}
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			if e.expiresAt.After(pt.lastPeerEnd) {
				pt.lastPeerEnd = e.expiresAt
			}
			delete(pt.entries, k)
		}
	}
}

func (pt *presenceTable) activeCount(now time.Time) int {
	pt.prune(now)
	return len(pt.entries)
}

func (pt *presenceTable) recordDeviceFrom(deviceID, from string) {
	if deviceID == "" || from == "" {
		return
	}
	pt.lastFromByDevice[deviceID] = from
}

// resolveFrom resolves a waiter's handle, honoring FR-14 fallback for ndx_ip callers.
func (pt *presenceTable) resolveFrom(origin Origin, from string) string {
	if from != "" {
		return from
	}
	if origin.Type == OriginNdxIP && origin.DeviceID != "" {
		return pt.lastFromByDevice[origin.DeviceID]
	}
	return ""
}

// checkHandleOwnership enforces FR-46 active-handle anti-spoofing reservation:
// after pruning expired leases, if any authenticated origin holds active
// presence (listening, working, or reconnecting) for non-empty handle `from`
// in `room`, any different origin attempting Post, Wait, Watch, or Leave with
// `from` fails closed with ErrHandleInUse without mutating presence.
func (pt *presenceTable) checkHandleOwnership(room string, caller Origin, from string, now time.Time) error {
	if pt == nil || from == "" {
		return nil
	}
	pt.prune(now)
	for _, e := range pt.entries {
		if e.from != from {
			continue
		}
		if !e.origin.isAuthenticated() {
			continue
		}
		if !sameAuthenticatedHandleOwner(e.origin, caller) {
			return fmt.Errorf("%w: handle %q is active in room %q", ErrHandleInUse, from, room)
		}
	}
	return nil
}

// setListening marks a peer as actively listening in the room (Wait/Watch).
// Returns the presence key so callers can transition or drop the exact entry.
func (pt *presenceTable) setListening(room string, origin Origin, from, note string, now time.Time, maxPeers int) (string, error) {
	pt.prune(now)
	key := makePresenceKey(origin, from)
	e, ok := pt.entries[key]
	if !ok {
		if len(pt.entries) >= maxPeers {
			return "", fmt.Errorf("%w: max_peers_per_room (%d) reached for room %q", ErrResourceExhausted, maxPeers, room)
		}
		e = &presenceEntry{
			key:    key,
			room:   room,
			from:   from,
			origin: origin.Clone(),
		}
		pt.entries[key] = e
	}
	e.listeningCount++
	e.state = PresenceListening
	if note != "" {
		e.note = note
	}
	e.updatedAt = now
	e.expiresAt = time.Time{}
	return key, nil
}

// finishListening transitions a listening waiter on exit:
//   - abrupt: immediate removal when no other active waits remain (FR-13 #4)
//   - delivered: working soft TTL lease (FR-13 #2)
//   - timeout: reconnecting grace window (FR-13 #3)
func (pt *presenceTable) finishListening(key string, state PresenceState, ttl time.Duration, abrupt bool, now time.Time) {
	e, ok := pt.entries[key]
	if !ok {
		return
	}
	if e.listeningCount > 0 {
		e.listeningCount--
	}
	if e.listeningCount > 0 {
		// Another active Wait/Watch from the exact same peer keeps it listening.
		e.state = PresenceListening
		e.updatedAt = now
		e.expiresAt = time.Time{}
		return
	}
	if abrupt {
		delete(pt.entries, key)
		if now.After(pt.lastPeerEnd) {
			pt.lastPeerEnd = now
		}
		return
	}
	e.state = state
	e.updatedAt = now
	e.expiresAt = now.Add(ttl)
}

// setWorking transitions/refreshes a peer into working state (on Post or immediate Wait delivery).
func (pt *presenceTable) setWorking(room string, origin Origin, from, note string, lease time.Duration, now time.Time, maxPeers int) error {
	pt.prune(now)
	key := makePresenceKey(origin, from)
	e, ok := pt.entries[key]
	if !ok {
		if len(pt.entries) >= maxPeers {
			return fmt.Errorf("%w: max_peers_per_room (%d) reached for room %q", ErrResourceExhausted, maxPeers, room)
		}
		e = &presenceEntry{
			key:    key,
			room:   room,
			from:   from,
			origin: origin.Clone(),
		}
		pt.entries[key] = e
	}
	if note != "" {
		e.note = note
	}
	e.updatedAt = now
	if e.listeningCount == 0 {
		e.state = PresenceWorking
		e.expiresAt = now.Add(lease)
	}
	return nil
}

// setReconnecting transitions/sets a peer into reconnecting grace (e.g. non-blocking 0ms timeout).
func (pt *presenceTable) setReconnecting(room string, origin Origin, from, note string, grace time.Duration, now time.Time, maxPeers int) error {
	pt.prune(now)
	key := makePresenceKey(origin, from)
	e, ok := pt.entries[key]
	if !ok {
		if len(pt.entries) >= maxPeers {
			return fmt.Errorf("%w: max_peers_per_room (%d) reached for room %q", ErrResourceExhausted, maxPeers, room)
		}
		e = &presenceEntry{
			key:    key,
			room:   room,
			from:   from,
			origin: origin.Clone(),
		}
		pt.entries[key] = e
	}
	if note != "" {
		e.note = note
	}
	e.updatedAt = now
	if e.listeningCount == 0 {
		e.state = PresenceReconnecting
		e.expiresAt = now.Add(grace)
	}
	return nil
}

// remove deletes a peer's presence immediately (Leave / handoff / say --leave).
func (pt *presenceTable) remove(origin Origin, from string, now time.Time) bool {
	pt.prune(now)
	key := makePresenceKey(origin, from)
	if _, ok := pt.entries[key]; ok {
		delete(pt.entries, key)
		if now.After(pt.lastPeerEnd) {
			pt.lastPeerEnd = now
		}
		return true
	}
	return false
}

// countListening returns the number of peers actively in listening state,
// excluding the caller's own (origin, from) key if excludeSelfKey != "".
func (pt *presenceTable) countListening(excludeSelfKey string, now time.Time) int {
	pt.prune(now)
	count := 0
	for k, e := range pt.entries {
		if k == excludeSelfKey {
			continue
		}
		if e.state == PresenceListening && e.listeningCount > 0 {
			count++
		}
	}
	return count
}

// snapshot returns all active peers sorted deterministically.
func (pt *presenceTable) snapshot(now time.Time) []PeerPresence {
	pt.prune(now)
	out := make([]PeerPresence, 0, len(pt.entries))
	for _, e := range pt.entries {
		out = append(out, PeerPresence{
			Room:      e.room,
			From:      e.from,
			Origin:    e.origin.Clone(),
			State:     e.state,
			Note:      e.note,
			UpdatedTS: formatTS(e.updatedAt),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].Origin.presencePrincipal() < out[j].Origin.presencePrincipal()
	})
	return out
}
