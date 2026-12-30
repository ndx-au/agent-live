package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"
)

// randRead is overridden only in internal unit tests to exercise distinct-epoch retries.
var randRead = rand.Read

// generateEpochID creates a cryptographically random 128-bit lowercase hex
// epoch identifier guaranteed distinct from prev.
func generateEpochID(prev string) (string, error) {
	var raw [16]byte
	for {
		if _, err := randRead(raw[:]); err != nil {
			return "", fmt.Errorf("generate epoch_id: %w", err)
		}
		candidate := hex.EncodeToString(raw[:])
		if candidate != prev {
			return candidate, nil
		}
	}
}

// Hub is the shared, race-free, strictly in-memory inter-agent chat engine.
// All transports route through a single Hub instance.
type Hub struct {
	cfg       Config
	startedAt time.Time

	mu                 sync.Mutex
	epochID            string
	shuttingDown       bool
	shutdownCh         chan struct{}
	rooms              map[string]*msgRoom
	deletedHighWater   map[string]uint64 // FR-38: strictly in-memory, bounded at cfg.MaxRooms
	presence           map[string]*presenceTable
	waiters            map[string]map[*waiter]struct{}
	totalBufferedBytes int
	totalBufferedMsgs  uint64
	activeWaiters      int
	evictionsTotal     uint64
	dedupHitsTotal     uint64
	arrivalSeq         uint64
	msgArrivalOrder    map[string]map[uint64]uint64 // room -> seq -> global arrival order for deterministic multi-room batching

	reaperStop chan struct{}
	reaperWG   sync.WaitGroup
}

// New constructs a new Hub with a random 128-bit hex epoch_id.
func New(cfg Config) (*Hub, error) {
	norm, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	epochID, err := generateEpochID("")
	if err != nil {
		return nil, err
	}
	h := &Hub{
		cfg:              norm,
		epochID:          epochID,
		startedAt:        norm.Clock.Now(),
		shutdownCh:       make(chan struct{}),
		rooms:            make(map[string]*msgRoom),
		deletedHighWater: make(map[string]uint64),
		presence:         make(map[string]*presenceTable),
		waiters:          make(map[string]map[*waiter]struct{}),
		msgArrivalOrder:  make(map[string]map[uint64]uint64),
	}
	if !norm.DisableBackgroundReaper {
		h.reaperStop = make(chan struct{})
		h.reaperWG.Add(1)
		go h.reaperLoop()
	}
	return h, nil
}

// EpochID returns the Hub's current 128-bit lowercase hex epoch identifier.
func (h *Hub) EpochID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.epochID
}

func (h *Hub) reaperLoop() {
	defer h.reaperWG.Done()
	for {
		timer := h.cfg.Clock.NewTimer(h.cfg.ReapInterval)
		select {
		case <-h.reaperStop:
			timer.Stop()
			return
		case <-timer.C():
			h.ReapIdle()
		}
	}
}

// ReapIdle reclaims rooms that have had no posts and no active peers for
// room_idle_ttl, and cleans up empty presence/waiter maps. Returns the count
// of reaped message rooms.
func (h *Hub) ReapIdle() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reapIdleLocked(h.cfg.Clock.Now())
}

type deletedRoomRecord struct {
	name      string
	latestSeq uint64
}

func (h *Hub) nextSeqForRoomLocked(name string, r *msgRoom) uint64 {
	if r != nil {
		return r.latestSeq + 1
	}
	if hw := h.deletedHighWater[name]; hw > 0 {
		return hw + 1
	}
	return 1
}

// rotateEpochLocked atomically assigns a fresh 128-bit hex epoch_id distinct
// from the prior epoch, discards obsolete deleted-room high-water records while
// preserving all live rooms and sequences intact, and wakes all active waiters
// and watchers across every room (FR-38).
func (h *Hub) rotateEpochLocked() {
	next, err := generateEpochID(h.epochID)
	if err != nil {
		panic(err)
	}
	h.epochID = next
	h.deletedHighWater = make(map[string]uint64)
	h.wakeAllWaitersLocked()
}

// recordDeletedRoomsLocked tracks high-water sequences for cleared/reaped rooms
// in a bounded in-memory table (capacity cfg.MaxRooms). If inserting new entries
// would exceed cfg.MaxRooms, it atomically rotates epoch_id instead of allowing
// unbounded growth (FR-38).
func (h *Hub) recordDeletedRoomsLocked(deleted []deletedRoomRecord) {
	if len(deleted) == 0 {
		return
	}
	newEntries := 0
	seen := make(map[string]struct{}, len(deleted))
	for _, rec := range deleted {
		if rec.latestSeq == 0 {
			continue
		}
		if _, dup := seen[rec.name]; dup {
			continue
		}
		seen[rec.name] = struct{}{}
		if _, exists := h.deletedHighWater[rec.name]; !exists {
			newEntries++
		}
	}
	if len(h.deletedHighWater)+newEntries > h.cfg.MaxRooms {
		h.rotateEpochLocked()
		return
	}
	for _, rec := range deleted {
		if rec.latestSeq == 0 {
			continue
		}
		if rec.latestSeq > h.deletedHighWater[rec.name] {
			h.deletedHighWater[rec.name] = rec.latestSeq
		}
	}
}

func (h *Hub) reapIdleLocked(now time.Time) int {
	reaped := 0
	var deleted []deletedRoomRecord
	for name, pt := range h.presence {
		pt.prune(now)
		if len(pt.entries) == 0 && len(pt.lastFromByDevice) == 0 && h.rooms[name] == nil {
			delete(h.presence, name)
		}
	}
	for name, r := range h.rooms {
		pt := h.presence[name]
		if pt != nil {
			pt.prune(now)
			if len(pt.entries) > 0 {
				continue
			}
		}
		if len(h.waiters[name]) > 0 {
			continue
		}
		lastActive := r.lastPostAt
		if pt != nil && pt.lastPeerEnd.After(lastActive) {
			lastActive = pt.lastPeerEnd
		}
		if now.Sub(lastActive) >= h.cfg.RoomIdleTTL {
			if r.latestSeq > 0 {
				deleted = append(deleted, deletedRoomRecord{name: name, latestSeq: r.latestSeq})
			}
			h.totalBufferedBytes -= r.bufferedBytes
			h.totalBufferedMsgs -= uint64(len(r.msgs))
			delete(h.rooms, name)
			delete(h.msgArrivalOrder, name)
			if pt != nil && len(pt.entries) == 0 {
				delete(h.presence, name)
			}
			reaped++
		}
	}
	h.recordDeletedRoomsLocked(deleted)
	return reaped
}

func (h *Hub) ensurePresenceLocked(room string) *presenceTable {
	pt, ok := h.presence[room]
	if !ok {
		pt = newPresenceTable()
		h.presence[room] = pt
	}
	return pt
}

func (h *Hub) roomPeersLocked(room string, now time.Time) []PeerPresence {
	pt := h.presence[room]
	if pt == nil {
		return []PeerPresence{}
	}
	peers := pt.snapshot(now)
	if len(pt.entries) == 0 && len(pt.lastFromByDevice) == 0 && h.rooms[room] == nil {
		delete(h.presence, room)
	}
	return peers
}

func (h *Hub) wakeRoomLocked(room string) {
	for w := range h.waiters[room] {
		w.wake()
	}
}

func (h *Hub) wakeAllWaitersLocked() {
	for room := range h.waiters {
		h.wakeRoomLocked(room)
	}
}

func (h *Hub) registerWaiterLocked(rooms []string, w *waiter) {
	for _, name := range rooms {
		set, ok := h.waiters[name]
		if !ok {
			set = make(map[*waiter]struct{})
			h.waiters[name] = set
		}
		set[w] = struct{}{}
	}
	h.activeWaiters++
}

func (h *Hub) unregisterWaiterLocked(rooms []string, w *waiter) {
	for _, name := range rooms {
		if set, ok := h.waiters[name]; ok {
			delete(set, w)
			if len(set) == 0 {
				delete(h.waiters, name)
			}
		}
	}
	h.activeWaiters--
}

// Post appends a validated message to a room (auto-creating the room on first
// post), honors per-room idempotent op_id deduplication, enforces max_rooms and
// max_total_bytes with reap-then-fail-closed semantics, updates two-phase
// presence, and wakes active listeners.
func (h *Hub) Post(req PostRequest) (PostResponse, error) {
	if err := ValidateRoom(req.Room); err != nil {
		return PostResponse{}, err
	}
	if err := ValidateHandle("from", req.From); err != nil {
		return PostResponse{}, err
	}
	if req.To != "" {
		if err := ValidateHandle("to", req.To); err != nil {
			return PostResponse{}, err
		}
	}
	if err := ValidateText(req.Text, h.cfg.MaxMsgBytes); err != nil {
		return PostResponse{}, err
	}
	kind, err := NormalizeKind(req.Kind)
	if err != nil {
		return PostResponse{}, err
	}
	if req.OpID != "" {
		if err := ValidateOpID(req.OpID); err != nil {
			return PostResponse{}, err
		}
	}
	if err := ValidateNote(req.Note, h.cfg.MaxNoteBytes); err != nil {
		return PostResponse{}, err
	}
	if err := req.Origin.Validate(); err != nil {
		return PostResponse{}, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.shuttingDown {
		return PostResponse{}, ErrShuttingDown
	}

	now := h.cfg.Clock.Now()

	// FR-46: Fail closed before dedup/resource mutation if another authenticated
	// origin holds active presence for req.From in req.Room.
	if pt := h.presence[req.Room]; pt != nil {
		if err := pt.checkHandleOwnership(req.Room, req.Origin, req.From, now); err != nil {
			return PostResponse{}, err
		}
	}

	r, exists := h.rooms[req.Room]

	// Check per-room idempotent deduplication before resource/room-creation checks
	// when the room already exists.
	var dKey string
	if req.OpID != "" {
		dKey = req.Origin.dedupKey(req.From, req.OpID)
		if exists {
			if orig, found := r.dedup.get(dKey); found {
				h.dedupHitsTotal++
				return PostResponse{
					Message:      orig,
					EpochID:      h.epochID,
					Deduplicated: true,
					DeliveredTo:  0,
					Peers:        h.roomPeersLocked(req.Room, now),
				}, nil
			}
		}
	}

	// Enforce max_rooms (reap idle first, then fail closed without evicting active neighbors).
	if !exists && len(h.rooms) >= h.cfg.MaxRooms {
		h.reapIdleLocked(now)
		if len(h.rooms) >= h.cfg.MaxRooms {
			return PostResponse{}, fmt.Errorf("%w: max_rooms (%d) reached", ErrResourceExhausted, h.cfg.MaxRooms)
		}
	}

	// Construct candidate message to compute exact accounting size before mutation.
	nextSeq := h.nextSeqForRoomLocked(req.Room, r)
	var sameRoomEvictBytes int
	if exists {
		sameRoomEvictBytes = r.nextEvictedBytes(h.cfg.MaxMsgsPerRoom)
	}
	msg := Message{
		Seq:     nextSeq,
		Room:    req.Room,
		From:    req.From,
		To:      req.To,
		TS:      formatTS(now),
		Text:    req.Text,
		Kind:    kind,
		ReplyTo: req.ReplyTo,
		OpID:    req.OpID,
		Origin:  req.Origin.Clone(),
	}
	msgSize := msg.accountingBytes()
	projectedTotal := h.totalBufferedBytes + msgSize - sameRoomEvictBytes

	// Enforce max_total_bytes (reap idle first, then fail closed without evicting active neighbors).
	if projectedTotal > h.cfg.MaxTotalBytes {
		h.reapIdleLocked(now)
		// Re-check existence in case an unrelated idle room was reaped (current room
		// might also have been idle if it had no posts for TTL and no peers).
		r, exists = h.rooms[req.Room]
		sameRoomEvictBytes = 0
		if exists {
			sameRoomEvictBytes = r.nextEvictedBytes(h.cfg.MaxMsgsPerRoom)
		}
		nextSeq = h.nextSeqForRoomLocked(req.Room, r)
		msg.Seq = nextSeq
		projectedTotal = h.totalBufferedBytes + msgSize - sameRoomEvictBytes
		if projectedTotal > h.cfg.MaxTotalBytes {
			return PostResponse{}, fmt.Errorf("%w: max_total_bytes (%d) exceeded", ErrResourceExhausted, h.cfg.MaxTotalBytes)
		}
	}

	// Create room if needed and consume any deleted-room high-water record (FR-38).
	if !exists {
		r = newMsgRoom(req.Room, h.cfg.OpIDLRUPerRoom, now)
		h.rooms[req.Room] = r
		h.msgArrivalOrder[req.Room] = make(map[uint64]uint64)
		delete(h.deletedHighWater, req.Room)
	}

	// Update ring buffer & global byte/message accounting.
	var evictedSeq uint64
	if len(r.msgs) >= h.cfg.MaxMsgsPerRoom {
		evictedSeq = r.msgs[0].Seq
	}
	evicted, delta := r.append(msg, msgSize, h.cfg.MaxMsgsPerRoom, now)
	h.totalBufferedBytes += delta
	if evicted > 0 {
		h.evictionsTotal += evicted
		delete(h.msgArrivalOrder[req.Room], evictedSeq)
	} else {
		h.totalBufferedMsgs++
	}
	h.arrivalSeq++
	h.msgArrivalOrder[req.Room][msg.Seq] = h.arrivalSeq

	if dKey != "" {
		r.dedup.put(dKey, msg)
	}

	// Presence accounting & delivered_to calculation (FR-12, FR-13, FR-14).
	pt := h.ensurePresenceLocked(req.Room)
	if req.Origin.Type == OriginNdxIP {
		pt.recordDeviceFrom(req.Origin.DeviceID, req.From)
	}
	selfKey := makePresenceKey(req.Origin, req.From)
	deliveredTo := pt.countListening(selfKey, now)

	if req.Leave || kind == KindHandoff {
		pt.remove(req.Origin, req.From, now)
	} else {
		// Best-effort working lease refresh; if room presence is at cap for a new peer,
		// do not fail an already-appended message — wait/presence cap is enforced strictly
		// when registering waiters, and ignored only if peer wasn't already tracked.
		_ = pt.setWorking(req.Room, req.Origin, req.From, req.Note, h.cfg.WorkingLease, now, h.cfg.MaxPeersPerRoom)
	}

	h.wakeRoomLocked(req.Room)

	return PostResponse{
		Message:      msg.Clone(),
		EpochID:      h.epochID,
		Deduplicated: false,
		DeliveredTo:  deliveredTo,
		Peers:        h.roomPeersLocked(req.Room, now),
	}, nil
}

// Read returns messages strictly after req.Since (oldest-to-newest), never
// switching to tail behavior when since == 0 (FR-09).
func (h *Hub) Read(req ReadRequest) (ReadResponse, error) {
	if err := ValidateRoom(req.Room); err != nil {
		return ReadResponse{}, err
	}
	if req.Limit < 0 {
		return ReadResponse{}, fmt.Errorf("%w: limit must be >= 0", ErrInvalidArgument)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	r := h.rooms[req.Room]
	var oldestSeq, latestSeq uint64
	if r != nil {
		oldestSeq = r.oldestSeq()
		latestSeq = r.latestSeq
	}
	peers := h.roomPeersLocked(req.Room, now)

	if req.ExpectedEpoch != "" && req.ExpectedEpoch != h.epochID {
		return ReadResponse{
			Status:      StatusReset,
			EpochID:     h.epochID,
			Room:        req.Room,
			OldestSeq:   oldestSeq,
			LatestSeq:   latestSeq,
			NextSeq:     latestSeq,
			CursorReset: true,
			Messages:    []Message{},
			Peers:       peers,
		}, nil
	}

	since := req.Since
	if req.FromLatest {
		since = latestSeq
	}
	if since > latestSeq {
		return ReadResponse{
			Status:      StatusReset,
			EpochID:     h.epochID,
			Room:        req.Room,
			OldestSeq:   oldestSeq,
			LatestSeq:   latestSeq,
			NextSeq:     latestSeq,
			CursorReset: true,
			Messages:    []Message{},
			Peers:       peers,
		}, nil
	}

	evicted := since > 0 && oldestSeq > 0 && since < oldestSeq-1
	msgs, nextSeq, hasMore := r.readAfter(since, req.Limit, h.cfg.ResponseMaxBytes)
	if msgs == nil {
		msgs = []Message{}
	}

	return ReadResponse{
		Status:      StatusOK,
		EpochID:     h.epochID,
		Room:        req.Room,
		OldestSeq:   oldestSeq,
		LatestSeq:   latestSeq,
		NextSeq:     nextSeq,
		Evicted:     evicted,
		CursorReset: false,
		HasMore:     hasMore,
		Messages:    msgs,
		Peers:       peers,
	}, nil
}

// Tail returns the most recent req.Limit messages in oldest-to-newest order (FR-09).
func (h *Hub) Tail(req TailRequest) (ReadResponse, error) {
	if err := ValidateRoom(req.Room); err != nil {
		return ReadResponse{}, err
	}
	if req.Limit < 0 {
		return ReadResponse{}, fmt.Errorf("%w: limit must be >= 0", ErrInvalidArgument)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	r := h.rooms[req.Room]
	var oldestSeq, latestSeq uint64
	if r != nil {
		oldestSeq = r.oldestSeq()
		latestSeq = r.latestSeq
	}
	peers := h.roomPeersLocked(req.Room, now)

	if req.ExpectedEpoch != "" && req.ExpectedEpoch != h.epochID {
		return ReadResponse{
			Status:      StatusReset,
			EpochID:     h.epochID,
			Room:        req.Room,
			OldestSeq:   oldestSeq,
			LatestSeq:   latestSeq,
			NextSeq:     latestSeq,
			CursorReset: true,
			Messages:    []Message{},
			Peers:       peers,
		}, nil
	}

	msgs, hasMore := r.tail(req.Limit, h.cfg.ResponseMaxBytes)
	if msgs == nil {
		msgs = []Message{}
	}

	return ReadResponse{
		Status:      StatusOK,
		EpochID:     h.epochID,
		Room:        req.Room,
		OldestSeq:   oldestSeq,
		LatestSeq:   latestSeq,
		NextSeq:     latestSeq,
		Evicted:     false,
		CursorReset: false,
		HasMore:     hasMore,
		Messages:    msgs,
		Peers:       peers,
	}, nil
}

func matchesFilter(msg Message, excludeFrom, onlyTo string, includeBroadcast bool) bool {
	if excludeFrom != "" && msg.From == excludeFrom {
		return false
	}
	if onlyTo != "" {
		if msg.To == onlyTo {
			return true
		}
		return includeBroadcast && msg.To == ""
	}
	return true
}

func validateWaitInputs(rooms []RoomCursor, from, excludeFrom, onlyTo, note string, origin Origin, maxNoteBytes int) ([]string, error) {
	if len(rooms) == 0 {
		return nil, fmt.Errorf("%w: at least one room cursor is required", ErrInvalidArgument)
	}
	seen := make(map[string]struct{}, len(rooms))
	names := make([]string, 0, len(rooms))
	for _, rc := range rooms {
		if err := ValidateRoom(rc.Room); err != nil {
			return nil, err
		}
		if _, dup := seen[rc.Room]; dup {
			return nil, fmt.Errorf("%w: duplicate room %q in request", ErrInvalidArgument, rc.Room)
		}
		seen[rc.Room] = struct{}{}
		names = append(names, rc.Room)
	}
	if err := origin.Validate(); err != nil {
		return nil, err
	}
	if from != "" {
		if err := ValidateHandle("from", from); err != nil {
			return nil, err
		}
	} else if origin.Type != OriginNdxIP {
		return nil, fmt.Errorf("%w: from handle is required for %s waiters", ErrInvalidArgument, origin.Type)
	}
	if excludeFrom != "" {
		if err := ValidateHandle("exclude_from", excludeFrom); err != nil {
			return nil, err
		}
	}
	if onlyTo != "" {
		if err := ValidateHandle("only_to", onlyTo); err != nil {
			return nil, err
		}
	}
	if err := ValidateNote(note, maxNoteBytes); err != nil {
		return nil, err
	}
	return names, nil
}

type candidateMsg struct {
	msg     Message
	size    int
	arrival uint64
}

// collectBatchLocked scans unread messages across all requested rooms starting
// after curSince[room], advances curSince past skipped filtered messages, and
// returns a byte- and limit-budgeted batch plus per-room cursor states.
func (h *Hub) collectBatchLocked(
	roomNames []string,
	curSince map[string]uint64,
	evictedMap map[string]bool,
	limit int,
	excludeFrom, onlyTo string,
	includeBroadcast bool,
	now time.Time,
) (batch []Message, cursors map[string]RoomCursorState, anyEvicted bool, anyHasMore bool) {
	candidates := make([]candidateMsg, 0)
	// First advance curSince past any trailing skipped messages if no match exists,
	// while collecting all matching messages with their exact arrival order.
	maxScannedPerRoom := make(map[string]uint64, len(roomNames))
	for _, name := range roomNames {
		r := h.rooms[name]
		since := curSince[name]
		maxScannedPerRoom[name] = since
		if r == nil || len(r.msgs) == 0 {
			continue
		}
		oldest := r.oldestSeq()
		if since > 0 && oldest > 0 && since < oldest-1 {
			evictedMap[name] = true
		}
		arrMap := h.msgArrivalOrder[name]
		for i := range r.msgs {
			m := r.msgs[i]
			if m.Seq <= since {
				continue
			}
			if matchesFilter(m, excludeFrom, onlyTo, includeBroadcast) {
				candidates = append(candidates, candidateMsg{
					msg:     m,
					size:    r.msgSizes[i],
					arrival: arrMap[m.Seq],
				})
			} else {
				// Record highest seq scanned even when filtered out.
				maxScannedPerRoom[name] = m.Seq
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].arrival != candidates[j].arrival {
			return candidates[i].arrival < candidates[j].arrival
		}
		if candidates[i].msg.Room != candidates[j].msg.Room {
			return candidates[i].msg.Room < candidates[j].msg.Room
		}
		return candidates[i].msg.Seq < candidates[j].msg.Seq
	})

	usedBytes := 0
	truncated := false
	roomHasMore := make(map[string]bool, len(roomNames))
	lastReturnedPerRoom := make(map[string]uint64, len(roomNames))
	for _, c := range candidates {
		// Once limit or ResponseMaxBytes defers a candidate, stop adding any further
		// messages to batch so global arrival order and per-room monotonic cursor
		// integrity are strictly preserved (never skipping an oversized message to
		// include a smaller later message).
		if truncated ||
			(limit > 0 && len(batch) >= limit) ||
			(len(batch) > 0 && usedBytes+c.size > h.cfg.ResponseMaxBytes) {
			truncated = true
			roomHasMore[c.msg.Room] = true
			anyHasMore = true
			continue
		}
		batch = append(batch, c.msg.Clone())
		usedBytes += c.size
		if c.msg.Seq > lastReturnedPerRoom[c.msg.Room] {
			lastReturnedPerRoom[c.msg.Room] = c.msg.Seq
		}
	}

	cursors = make(map[string]RoomCursorState, len(roomNames))
	for _, name := range roomNames {
		r := h.rooms[name]
		var oldest, latest uint64
		if r != nil {
			oldest = r.oldestSeq()
			latest = r.latestSeq
		}
		var nextSeq uint64
		if roomHasMore[name] {
			// Stopped mid-room due to limit/byte cap: advance to last returned message
			// in this room (or stay at curSince if none from this room fit in batch).
			if lr := lastReturnedPerRoom[name]; lr > curSince[name] {
				nextSeq = lr
			} else {
				nextSeq = curSince[name]
			}
		} else {
			// All unread messages in this room were either returned or skipped by filter;
			// advance nextSeq to latestSeq so subsequent waits never spin (FR-10).
			nextSeq = latest
			if curSince[name] > nextSeq {
				nextSeq = curSince[name]
			}
			if maxScannedPerRoom[name] > nextSeq {
				nextSeq = maxScannedPerRoom[name]
			}
		}
		curSince[name] = nextSeq
		ev := evictedMap[name]
		if ev {
			anyEvicted = true
		}
		cursors[name] = RoomCursorState{
			Room:      name,
			OldestSeq: oldest,
			LatestSeq: latest,
			NextSeq:   nextSeq,
			Evicted:   ev,
			HasMore:   roomHasMore[name],
			Peers:     h.roomPeersLocked(name, now),
		}
	}
	return batch, cursors, anyEvicted, anyHasMore
}

func populateWaitTopLevel(resp *WaitResponse, roomNames []string) {
	if resp.Messages == nil {
		resp.Messages = []Message{}
	}
	if len(roomNames) == 1 {
		name := roomNames[0]
		cs := resp.Cursors[name]
		resp.Room = name
		resp.OldestSeq = cs.OldestSeq
		resp.LatestSeq = cs.LatestSeq
		resp.NextSeq = cs.NextSeq
		resp.Evicted = cs.Evicted
		resp.CursorReset = cs.CursorReset
		resp.HasMore = cs.HasMore
		resp.Peers = cs.Peers
		if resp.Peers == nil {
			resp.Peers = []PeerPresence{}
		}
		return
	}
	// Multi-room wait: aggregate unique peers across requested rooms in deterministic order.
	allPeers := make([]PeerPresence, 0)
	for _, name := range roomNames {
		allPeers = append(allPeers, resp.Cursors[name].Peers...)
	}
	resp.Peers = allPeers
}

func (h *Hub) buildResetCursorsLocked(roomNames []string, curSince map[string]uint64, forceAllReset bool, now time.Time) (map[string]RoomCursorState, bool) {
	cursors := make(map[string]RoomCursorState, len(roomNames))
	anyReset := forceAllReset
	for _, name := range roomNames {
		r := h.rooms[name]
		var oldest, latest uint64
		if r != nil {
			oldest = r.oldestSeq()
			latest = r.latestSeq
		}
		reset := forceAllReset || curSince[name] > latest
		if reset {
			anyReset = true
		}
		nextSeq := curSince[name]
		if reset {
			nextSeq = latest
		}
		cursors[name] = RoomCursorState{
			Room:        name,
			OldestSeq:   oldest,
			LatestSeq:   latest,
			NextSeq:     nextSeq,
			CursorReset: reset,
			Peers:       h.roomPeersLocked(name, now),
		}
	}
	return cursors, anyReset
}

// Wait blocks across one or more rooms until matching unread messages arrive,
// a cursor/epoch reset occurs, the hub shuts down, timeout elapses, or ctx is
// cancelled (FR-05, FR-10, FR-13, FR-14).
func (h *Hub) Wait(ctx context.Context, req WaitRequest) (WaitResponse, error) {
	roomNames, err := validateWaitInputs(req.Rooms, req.From, req.ExcludeFrom, req.OnlyTo, req.Note, req.Origin, h.cfg.MaxNoteBytes)
	if err != nil {
		return WaitResponse{}, err
	}
	if req.Timeout < 0 {
		return WaitResponse{}, fmt.Errorf("%w: timeout must be >= 0", ErrInvalidArgument)
	}
	if req.Limit < 0 {
		return WaitResponse{}, fmt.Errorf("%w: limit must be >= 0", ErrInvalidArgument)
	}
	timeout := req.Timeout
	if timeout > h.cfg.MaxLocalWait {
		timeout = h.cfg.MaxLocalWait
	}

	h.mu.Lock()
	now := h.cfg.Clock.Now()

	if h.shuttingDown {
		epochID := h.epochID
		cursors, _ := h.buildResetCursorsLocked(roomNames, make(map[string]uint64), false, now)
		h.mu.Unlock()
		resp := WaitResponse{
			Status:  StatusShuttingDown,
			EpochID: epochID,
			Cursors: cursors,
		}
		populateWaitTopLevel(&resp, roomNames)
		return resp, nil
	}

	// FR-46: Reject Wait across all requested rooms before mutating presence if
	// another authenticated origin holds active presence for the caller's handle.
	for _, name := range roomNames {
		if pt := h.presence[name]; pt != nil {
			resolvedFrom := pt.resolveFrom(req.Origin, req.From)
			if err := pt.checkHandleOwnership(name, req.Origin, resolvedFrom, now); err != nil {
				h.mu.Unlock()
				return WaitResponse{}, err
			}
		}
	}

	curSince := make(map[string]uint64, len(roomNames))
	evictedMap := make(map[string]bool, len(roomNames))
	for _, rc := range req.Rooms {
		if rc.FromLatest {
			if r := h.rooms[rc.Room]; r != nil {
				curSince[rc.Room] = r.latestSeq
			} else {
				curSince[rc.Room] = 0
			}
		} else {
			curSince[rc.Room] = rc.Since
		}
	}

	// Immediate 0ms reset on expected_epoch mismatch or since > latest_seq (FR-05).
	if req.ExpectedEpoch != "" && req.ExpectedEpoch != h.epochID {
		epochID := h.epochID
		cursors, _ := h.buildResetCursorsLocked(roomNames, curSince, true, now)
		h.mu.Unlock()
		resp := WaitResponse{
			Status:      StatusReset,
			EpochID:     epochID,
			CursorReset: true,
			Cursors:     cursors,
		}
		populateWaitTopLevel(&resp, roomNames)
		return resp, nil
	}
	if cursors, anyReset := h.buildResetCursorsLocked(roomNames, curSince, false, now); anyReset {
		epochID := h.epochID
		h.mu.Unlock()
		resp := WaitResponse{
			Status:      StatusReset,
			EpochID:     epochID,
			CursorReset: true,
			Cursors:     cursors,
		}
		populateWaitTopLevel(&resp, roomNames)
		return resp, nil
	}

	// Fast path: check if matching messages are already unread.
	batch, cursors, anyEvicted, anyHasMore := h.collectBatchLocked(
		roomNames, curSince, evictedMap, req.Limit,
		req.ExcludeFrom, req.OnlyTo, req.IncludeBroadcast, now,
	)
	if len(batch) > 0 {
		// Clean Wait delivery transitions peer to working lease (FR-13 #2).
		for _, name := range roomNames {
			pt := h.ensurePresenceLocked(name)
			resolvedFrom := pt.resolveFrom(req.Origin, req.From)
			if err := pt.setWorking(name, req.Origin, resolvedFrom, req.Note, h.cfg.WorkingLease, now, h.cfg.MaxPeersPerRoom); err != nil {
				h.mu.Unlock()
				return WaitResponse{}, err
			}
			cs := cursors[name]
			cs.Peers = h.roomPeersLocked(name, now)
			cursors[name] = cs
		}
		epochID := h.epochID
		h.mu.Unlock()
		resp := WaitResponse{
			Status:   StatusOK,
			EpochID:  epochID,
			Evicted:  anyEvicted,
			HasMore:  anyHasMore,
			Messages: batch,
			Cursors:  cursors,
		}
		populateWaitTopLevel(&resp, roomNames)
		return resp, nil
	}

	// Non-blocking 0ms wait timeout (e.g. PNX1 remaining_ms <= 2000 fallback).
	if timeout == 0 {
		for _, name := range roomNames {
			pt := h.ensurePresenceLocked(name)
			resolvedFrom := pt.resolveFrom(req.Origin, req.From)
			if err := pt.setReconnecting(name, req.Origin, resolvedFrom, req.Note, h.cfg.TimeoutGrace, now, h.cfg.MaxPeersPerRoom); err != nil {
				h.mu.Unlock()
				return WaitResponse{}, err
			}
			cs := cursors[name]
			cs.Peers = h.roomPeersLocked(name, now)
			cursors[name] = cs
		}
		epochID := h.epochID
		h.mu.Unlock()
		resp := WaitResponse{
			Status:   StatusTimeout,
			EpochID:  epochID,
			Evicted:  anyEvicted,
			Messages: []Message{},
			Cursors:  cursors,
		}
		populateWaitTopLevel(&resp, roomNames)
		return resp, nil
	}

	// Register listening presence across all requested rooms before blocking.
	presenceKeys := make(map[string]string, len(roomNames))
	for _, name := range roomNames {
		pt := h.ensurePresenceLocked(name)
		resolvedFrom := pt.resolveFrom(req.Origin, req.From)
		pKey, err := pt.setListening(name, req.Origin, resolvedFrom, req.Note, now, h.cfg.MaxPeersPerRoom)
		if err != nil {
			// Roll back partial registrations in earlier rooms.
			for prevRoom, prevKey := range presenceKeys {
				if prevPT := h.presence[prevRoom]; prevPT != nil {
					prevPT.finishListening(prevKey, "", 0, true, now)
				}
			}
			h.mu.Unlock()
			return WaitResponse{}, err
		}
		presenceKeys[name] = pKey
	}

	w := newWaiter()
	h.registerWaiterLocked(roomNames, w)
	shutdownCh := h.shutdownCh
	h.mu.Unlock()

	timer := h.cfg.Clock.NewTimer(timeout)
	defer timer.Stop()

	finishPresenceLocked := func(state PresenceState, ttl time.Duration, abrupt bool, t time.Time) {
		for _, name := range roomNames {
			if pt := h.presence[name]; pt != nil {
				pt.finishListening(presenceKeys[name], state, ttl, abrupt, t)
			}
		}
	}

	for {
		select {
		case <-shutdownCh:
			h.mu.Lock()
			tNow := h.cfg.Clock.Now()
			epochID := h.epochID
			h.unregisterWaiterLocked(roomNames, w)
			finishPresenceLocked("", 0, true, tNow)
			cursors, _ := h.buildResetCursorsLocked(roomNames, curSince, false, tNow)
			h.mu.Unlock()
			resp := WaitResponse{
				Status:   StatusShuttingDown,
				EpochID:  epochID,
				Evicted:  anyEvicted,
				Messages: []Message{},
				Cursors:  cursors,
			}
			populateWaitTopLevel(&resp, roomNames)
			return resp, nil

		case <-ctx.Done():
			// Abrupt client disconnect / cancellation: drop presence immediately (FR-13 #4).
			h.mu.Lock()
			tNow := h.cfg.Clock.Now()
			h.unregisterWaiterLocked(roomNames, w)
			finishPresenceLocked("", 0, true, tNow)
			h.mu.Unlock()
			return WaitResponse{}, ctx.Err()

		case <-w.notify:
			h.mu.Lock()
			tNow := h.cfg.Clock.Now()
			epochID := h.epochID
			if h.shuttingDown {
				h.unregisterWaiterLocked(roomNames, w)
				finishPresenceLocked("", 0, true, tNow)
				cursors, _ := h.buildResetCursorsLocked(roomNames, curSince, false, tNow)
				h.mu.Unlock()
				resp := WaitResponse{
					Status:   StatusShuttingDown,
					EpochID:  epochID,
					Evicted:  anyEvicted,
					Messages: []Message{},
					Cursors:  cursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Check whether overflow epoch rotation invalidated an epoch-bearing cursor (FR-38).
			if req.ExpectedEpoch != "" && req.ExpectedEpoch != epochID {
				h.unregisterWaiterLocked(roomNames, w)
				finishPresenceLocked(PresenceReconnecting, h.cfg.TimeoutGrace, false, tNow)
				resetCursors, _ := h.buildResetCursorsLocked(roomNames, curSince, true, tNow)
				h.mu.Unlock()
				resp := WaitResponse{
					Status:      StatusReset,
					EpochID:     epochID,
					Evicted:     anyEvicted,
					CursorReset: true,
					Messages:    []Message{},
					Cursors:     resetCursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Check whether Clear reset any watched room while waiting.
			if resetCursors, anyReset := h.buildResetCursorsLocked(roomNames, curSince, false, tNow); anyReset {
				h.unregisterWaiterLocked(roomNames, w)
				finishPresenceLocked(PresenceReconnecting, h.cfg.TimeoutGrace, false, tNow)
				for _, name := range roomNames {
					cs := resetCursors[name]
					cs.Peers = h.roomPeersLocked(name, tNow)
					resetCursors[name] = cs
				}
				h.mu.Unlock()
				resp := WaitResponse{
					Status:      StatusReset,
					EpochID:     epochID,
					Evicted:     anyEvicted,
					CursorReset: true,
					Messages:    []Message{},
					Cursors:     resetCursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			batch, cursors, evNow, hasMore := h.collectBatchLocked(
				roomNames, curSince, evictedMap, req.Limit,
				req.ExcludeFrom, req.OnlyTo, req.IncludeBroadcast, tNow,
			)
			if evNow {
				anyEvicted = true
			}
			if len(batch) > 0 {
				h.unregisterWaiterLocked(roomNames, w)
				finishPresenceLocked(PresenceWorking, h.cfg.WorkingLease, false, tNow)
				for _, name := range roomNames {
					cs := cursors[name]
					cs.Peers = h.roomPeersLocked(name, tNow)
					cursors[name] = cs
				}
				h.mu.Unlock()
				resp := WaitResponse{
					Status:   StatusOK,
					EpochID:  epochID,
					Evicted:  anyEvicted,
					HasMore:  hasMore,
					Messages: batch,
					Cursors:  cursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			h.mu.Unlock()

		case <-timer.C():
			h.mu.Lock()
			tNow := h.cfg.Clock.Now()
			epochID := h.epochID
			h.unregisterWaiterLocked(roomNames, w)
			if h.shuttingDown {
				finishPresenceLocked("", 0, true, tNow)
				cursors, _ := h.buildResetCursorsLocked(roomNames, curSince, false, tNow)
				h.mu.Unlock()
				resp := WaitResponse{
					Status:   StatusShuttingDown,
					EpochID:  epochID,
					Evicted:  anyEvicted,
					Messages: []Message{},
					Cursors:  cursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Check whether overflow epoch rotation invalidated an epoch-bearing cursor concurrently with timer expiry (FR-38).
			if req.ExpectedEpoch != "" && req.ExpectedEpoch != epochID {
				finishPresenceLocked(PresenceReconnecting, h.cfg.TimeoutGrace, false, tNow)
				resetCursors, _ := h.buildResetCursorsLocked(roomNames, curSince, true, tNow)
				h.mu.Unlock()
				resp := WaitResponse{
					Status:      StatusReset,
					EpochID:     epochID,
					Evicted:     anyEvicted,
					CursorReset: true,
					Messages:    []Message{},
					Cursors:     resetCursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Check whether Clear reset any watched room concurrently with timer expiry.
			if resetCursors, anyReset := h.buildResetCursorsLocked(roomNames, curSince, false, tNow); anyReset {
				finishPresenceLocked(PresenceReconnecting, h.cfg.TimeoutGrace, false, tNow)
				for _, name := range roomNames {
					cs := resetCursors[name]
					cs.Peers = h.roomPeersLocked(name, tNow)
					resetCursors[name] = cs
				}
				h.mu.Unlock()
				resp := WaitResponse{
					Status:      StatusReset,
					EpochID:     epochID,
					Evicted:     anyEvicted,
					CursorReset: true,
					Messages:    []Message{},
					Cursors:     resetCursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Final check in case a message arrived concurrently with timer expiry.
			batch, cursors, evNow, hasMore := h.collectBatchLocked(
				roomNames, curSince, evictedMap, req.Limit,
				req.ExcludeFrom, req.OnlyTo, req.IncludeBroadcast, tNow,
			)
			if evNow {
				anyEvicted = true
			}
			if len(batch) > 0 {
				finishPresenceLocked(PresenceWorking, h.cfg.WorkingLease, false, tNow)
				for _, name := range roomNames {
					cs := cursors[name]
					cs.Peers = h.roomPeersLocked(name, tNow)
					cursors[name] = cs
				}
				h.mu.Unlock()
				resp := WaitResponse{
					Status:   StatusOK,
					EpochID:  epochID,
					Evicted:  anyEvicted,
					HasMore:  hasMore,
					Messages: batch,
					Cursors:  cursors,
				}
				populateWaitTopLevel(&resp, roomNames)
				return resp, nil
			}
			// Clean 0-message timeout -> reconnecting grace (FR-13 #3).
			finishPresenceLocked(PresenceReconnecting, h.cfg.TimeoutGrace, false, tNow)
			for _, name := range roomNames {
				cs := cursors[name]
				cs.Peers = h.roomPeersLocked(name, tNow)
				cursors[name] = cs
			}
			h.mu.Unlock()
			resp := WaitResponse{
				Status:   StatusTimeout,
				EpochID:  epochID,
				Evicted:  anyEvicted,
				Messages: []Message{},
				Cursors:  cursors,
			}
			populateWaitTopLevel(&resp, roomNames)
			return resp, nil
		}
	}
}

// Watch continuously streams matching messages across one or more rooms via
// emit until ctx is cancelled, a cursor/epoch reset occurs, the hub shuts down,
// or emit returns an error. Watch never holds h.mu while calling emit.
func (h *Hub) Watch(ctx context.Context, req WatchRequest, emit func(WatchEvent) error) error {
	if emit == nil {
		return fmt.Errorf("%w: emit callback is required", ErrInvalidArgument)
	}
	roomNames, err := validateWaitInputs(req.Rooms, req.From, req.ExcludeFrom, req.OnlyTo, req.Note, req.Origin, h.cfg.MaxNoteBytes)
	if err != nil {
		return err
	}

	notifyReady := func() {
		if req.OnReady != nil {
			req.OnReady()
		}
	}

	h.mu.Lock()
	now := h.cfg.Clock.Now()

	if h.shuttingDown {
		epochID := h.epochID
		h.mu.Unlock()
		notifyReady()
		return emit(WatchEvent{
			Status:  StatusShuttingDown,
			EpochID: epochID,
		})
	}

	// FR-46: Reject Watch across all requested rooms before mutating presence if
	// another authenticated origin holds active presence for the caller's handle.
	for _, name := range roomNames {
		if pt := h.presence[name]; pt != nil {
			resolvedFrom := pt.resolveFrom(req.Origin, req.From)
			if err := pt.checkHandleOwnership(name, req.Origin, resolvedFrom, now); err != nil {
				h.mu.Unlock()
				return err
			}
		}
	}

	curSince := make(map[string]uint64, len(roomNames))
	evictedMap := make(map[string]bool, len(roomNames))
	for _, rc := range req.Rooms {
		if rc.FromLatest {
			if r := h.rooms[rc.Room]; r != nil {
				curSince[rc.Room] = r.latestSeq
			} else {
				curSince[rc.Room] = 0
			}
		} else {
			curSince[rc.Room] = rc.Since
		}
	}

	if req.ExpectedEpoch != "" && req.ExpectedEpoch != h.epochID {
		epochID := h.epochID
		cursors, _ := h.buildResetCursorsLocked(roomNames, curSince, true, now)
		h.mu.Unlock()
		notifyReady()
		cs := cursors[roomNames[0]]
		return emit(WatchEvent{
			Status:      StatusReset,
			EpochID:     epochID,
			Cursor:      &cs,
			CursorReset: true,
		})
	}
	if cursors, anyReset := h.buildResetCursorsLocked(roomNames, curSince, false, now); anyReset {
		epochID := h.epochID
		h.mu.Unlock()
		notifyReady()
		var resetCursor RoomCursorState
		for _, name := range roomNames {
			if cursors[name].CursorReset {
				resetCursor = cursors[name]
				break
			}
		}
		return emit(WatchEvent{
			Status:      StatusReset,
			EpochID:     epochID,
			Cursor:      &resetCursor,
			CursorReset: true,
		})
	}

	// Register listening presence and waiter BEFORE draining initial unread messages
	// so no message posted between initial drain and select can be missed.
	presenceKeys := make(map[string]string, len(roomNames))
	for _, name := range roomNames {
		pt := h.ensurePresenceLocked(name)
		resolvedFrom := pt.resolveFrom(req.Origin, req.From)
		pKey, err := pt.setListening(name, req.Origin, resolvedFrom, req.Note, now, h.cfg.MaxPeersPerRoom)
		if err != nil {
			for prevRoom, prevKey := range presenceKeys {
				if prevPT := h.presence[prevRoom]; prevPT != nil {
					prevPT.finishListening(prevKey, "", 0, true, now)
				}
			}
			h.mu.Unlock()
			return err
		}
		presenceKeys[name] = pKey
	}

	w := newWaiter()
	h.registerWaiterLocked(roomNames, w)
	shutdownCh := h.shutdownCh
	h.mu.Unlock()

	cleanup := func() {
		h.mu.Lock()
		tNow := h.cfg.Clock.Now()
		h.unregisterWaiterLocked(roomNames, w)
		for _, name := range roomNames {
			if pt := h.presence[name]; pt != nil {
				pt.finishListening(presenceKeys[name], "", 0, true, tNow)
			}
		}
		h.mu.Unlock()
	}
	defer cleanup()
	notifyReady()

	drainAndEmit := func() (done bool, err error) {
		for {
			h.mu.Lock()
			tNow := h.cfg.Clock.Now()
			epochID := h.epochID
			if h.shuttingDown {
				h.mu.Unlock()
				return true, emit(WatchEvent{
					Status:  StatusShuttingDown,
					EpochID: epochID,
				})
			}
			if req.ExpectedEpoch != "" && req.ExpectedEpoch != epochID {
				resetCursors, _ := h.buildResetCursorsLocked(roomNames, curSince, true, tNow)
				h.mu.Unlock()
				cs := resetCursors[roomNames[0]]
				return true, emit(WatchEvent{
					Status:      StatusReset,
					EpochID:     epochID,
					Cursor:      &cs,
					CursorReset: true,
				})
			}
			if resetCursors, anyReset := h.buildResetCursorsLocked(roomNames, curSince, false, tNow); anyReset {
				h.mu.Unlock()
				var resetCursor RoomCursorState
				for _, name := range roomNames {
					if resetCursors[name].CursorReset {
						resetCursor = resetCursors[name]
						break
					}
				}
				return true, emit(WatchEvent{
					Status:      StatusReset,
					EpochID:     epochID,
					Cursor:      &resetCursor,
					CursorReset: true,
				})
			}
			batch, cursors, _, hasMore := h.collectBatchLocked(
				roomNames, curSince, evictedMap, 0,
				req.ExcludeFrom, req.OnlyTo, req.IncludeBroadcast, tNow,
			)
			// Snapshot per-room eviction flags once and clear them so subsequent events
			// do not repeat stale eviction markers.
			evFlags := make(map[string]bool, len(roomNames))
			for _, name := range roomNames {
				evFlags[name] = evictedMap[name]
				evictedMap[name] = false
			}
			h.mu.Unlock()

			for i := range batch {
				m := batch[i]
				cs := cursors[m.Room]
				ev := evFlags[m.Room]
				evFlags[m.Room] = false
				if err := emit(WatchEvent{
					Status:  StatusOK,
					EpochID: epochID,
					Message: &m,
					Cursor:  &cs,
					Evicted: ev,
				}); err != nil {
					return true, err
				}
			}
			if !hasMore {
				return false, nil
			}
		}
	}

	if done, err := drainAndEmit(); done || err != nil {
		return err
	}

	for {
		select {
		case <-shutdownCh:
			return emit(WatchEvent{
				Status:  StatusShuttingDown,
				EpochID: h.EpochID(),
			})
		case <-ctx.Done():
			return ctx.Err()
		case <-w.notify:
			if done, err := drainAndEmit(); done || err != nil {
				return err
			}
		}
	}
}

// ListRooms returns sorted summaries for all active message rooms.
func (h *Hub) ListRooms() ListRoomsResponse {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	out := make([]RoomSummary, 0, len(h.rooms))
	for name, r := range h.rooms {
		peerCount := 0
		if pt := h.presence[name]; pt != nil {
			peerCount = pt.activeCount(now)
		}
		idleMS := now.Sub(r.lastPostAt).Milliseconds()
		if idleMS < 0 {
			idleMS = 0
		}
		out = append(out, RoomSummary{
			Room:          name,
			Count:         len(r.msgs),
			OldestSeq:     r.oldestSeq(),
			LatestSeq:     r.latestSeq,
			PeerCount:     peerCount,
			IdleMS:        idleMS,
			BufferedBytes: r.bufferedBytes,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Room < out[j].Room })
	return ListRoomsResponse{
		EpochID: h.epochID,
		Rooms:   out,
	}
}

// Who returns the active peers for a validated room.
func (h *Hub) Who(room string) (WhoResponse, error) {
	if err := ValidateRoom(room); err != nil {
		return WhoResponse{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	return WhoResponse{
		EpochID: h.epochID,
		Room:    room,
		Peers:   h.roomPeersLocked(room, now),
	}, nil
}

// Leave immediately removes a peer's presence entry from the specified room (FR-13 #5).
func (h *Hub) Leave(req LeaveRequest) (LeaveResponse, error) {
	if err := ValidateRoom(req.Room); err != nil {
		return LeaveResponse{}, err
	}
	if err := ValidateHandle("from", req.From); err != nil {
		return LeaveResponse{}, err
	}
	if err := req.Origin.Validate(); err != nil {
		return LeaveResponse{}, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	pt := h.presence[req.Room]
	if pt == nil {
		return LeaveResponse{Removed: false, EpochID: h.epochID}, nil
	}
	// FR-46: Reject Leave if another authenticated origin holds active presence for req.From.
	if err := pt.checkHandleOwnership(req.Room, req.Origin, req.From, now); err != nil {
		return LeaveResponse{}, err
	}
	removed := pt.remove(req.Origin, req.From, now)
	if len(pt.entries) == 0 && len(pt.lastFromByDevice) == 0 && h.rooms[req.Room] == nil {
		delete(h.presence, req.Room)
	}
	return LeaveResponse{Removed: removed, EpochID: h.epochID}, nil
}

// Clear deletes one room's ring buffer or all rooms locally. Requires explicit
// Room or All=true (FR-16). Wakes blocked waiters so held cursors receive
// immediate cursor_reset.
func (h *Hub) Clear(req ClearRequest) (ClearResponse, error) {
	if req.All && req.Room != "" {
		return ClearResponse{}, fmt.Errorf("%w: specify either room or all, not both", ErrInvalidArgument)
	}
	if !req.All {
		if req.Room == "" {
			return ClearResponse{}, fmt.Errorf("%w: clear requires room or all=true", ErrInvalidArgument)
		}
		if err := ValidateRoom(req.Room); err != nil {
			return ClearResponse{}, err
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.shuttingDown {
		return ClearResponse{}, ErrShuttingDown
	}

	clearedRooms, clearedMsgs := h.clearLocked(req)
	return ClearResponse{
		ClearedRooms:    clearedRooms,
		ClearedMessages: clearedMsgs,
		EpochID:         h.epochID,
	}, nil
}

func (h *Hub) clearLocked(req ClearRequest) (clearedRooms int, clearedMsgs uint64) {
	if req.All {
		var deleted []deletedRoomRecord
		clearedNames := make([]string, 0, len(h.rooms))
		for name, r := range h.rooms {
			clearedRooms++
			clearedMsgs += uint64(len(r.msgs))
			if r.latestSeq > 0 {
				deleted = append(deleted, deletedRoomRecord{name: name, latestSeq: r.latestSeq})
			}
			h.totalBufferedBytes -= r.bufferedBytes
			h.totalBufferedMsgs -= uint64(len(r.msgs))
			delete(h.rooms, name)
			delete(h.msgArrivalOrder, name)
			clearedNames = append(clearedNames, name)
		}
		h.recordDeletedRoomsLocked(deleted)
		for _, name := range clearedNames {
			h.wakeRoomLocked(name)
		}
		return clearedRooms, clearedMsgs
	}
	if r, ok := h.rooms[req.Room]; ok {
		clearedRooms = 1
		clearedMsgs = uint64(len(r.msgs))
		var deleted []deletedRoomRecord
		if r.latestSeq > 0 {
			deleted = append(deleted, deletedRoomRecord{name: req.Room, latestSeq: r.latestSeq})
		}
		h.totalBufferedBytes -= r.bufferedBytes
		h.totalBufferedMsgs -= uint64(len(r.msgs))
		delete(h.rooms, req.Room)
		delete(h.msgArrivalOrder, req.Room)
		h.recordDeletedRoomsLocked(deleted)
		h.wakeRoomLocked(req.Room)
	}
	return clearedRooms, clearedMsgs
}

// Health returns a point-in-time snapshot of Hub state and resource counters.
func (h *Hub) Health() HealthSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.cfg.Clock.Now()
	activePeers := 0
	for _, pt := range h.presence {
		activePeers += pt.activeCount(now)
	}
	uptimeMS := now.Sub(h.startedAt).Milliseconds()
	if uptimeMS < 0 {
		uptimeMS = 0
	}
	return HealthSnapshot{
		EpochID:          h.epochID,
		ShuttingDown:     h.shuttingDown,
		ActiveRooms:      len(h.rooms),
		BufferedMessages: h.totalBufferedMsgs,
		BufferedBytes:    h.totalBufferedBytes,
		ActiveWaiters:    h.activeWaiters,
		ActivePeers:      activePeers,
		EvictionsTotal:   h.evictionsTotal,
		DedupHitsTotal:   h.dedupHitsTotal,
		UptimeMS:         uptimeMS,
	}
}

// Shutdown stops accepting new writes, stops the background reaper goroutine,
// and wakes all blocked Wait and Watch callers immediately with shutting_down.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	if h.shuttingDown {
		h.mu.Unlock()
		return
	}
	h.shuttingDown = true
	close(h.shutdownCh)
	if h.reaperStop != nil {
		close(h.reaperStop)
	}
	h.wakeAllWaitersLocked()
	h.mu.Unlock()

	h.reaperWG.Wait()
}
