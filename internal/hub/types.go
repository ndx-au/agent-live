// Package hub implements the stateless, bounded, in-memory inter-agent chat
// engine for agent-live (alchat). It performs zero filesystem reads or writes.
package hub

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Default and hard-cap resource limits from PRD Section 5.
const (
	DefaultMaxRooms         = 256
	DefaultMaxMsgsPerRoom   = 500
	DefaultMaxMsgBytes      = 16 * 1024
	HardMaxMsgBytes         = 32 * 1024
	DefaultMaxTotalBytes    = 64 * 1024 * 1024
	DefaultRoomIdleTTL      = 24 * time.Hour
	DefaultOpIDLRUPerRoom   = 256
	DefaultMaxPeersPerRoom  = 128
	DefaultMaxNoteBytes     = 120
	DefaultResponseMaxBytes = 512 * 1024
	DefaultMaxLocalWait     = 600 * time.Second
	DefaultWorkingLease     = 60 * time.Second
	HardMaxWorkingLease     = 300 * time.Second
	DefaultTimeoutGrace     = 10 * time.Second
	DefaultReapInterval     = 1 * time.Minute

	TimestampFormat = "2006-01-02T15:04:05.000Z"
)

// Sentinel errors returned by Hub operations.
var (
	ErrInvalidArgument   = errors.New("invalid argument")
	ErrMessageTooLarge   = errors.New("message exceeds max_msg_bytes")
	ErrResourceExhausted = errors.New("resource exhausted")
	ErrShuttingDown      = errors.New("hub shutting down")
	ErrHandleInUse       = errors.New("handle already in use by another origin")
)

// MessageKind classifies a v1 chat message (FR-07).
type MessageKind string

const (
	KindChat     MessageKind = "chat"
	KindQuestion MessageKind = "question"
	KindDecision MessageKind = "decision"
	KindStatus   MessageKind = "status"
	KindHandoff  MessageKind = "handoff"
)

// ResponseStatus is the uniform status reported by Read, Tail, Wait, and Watch.
type ResponseStatus string

const (
	StatusOK           ResponseStatus = "ok"
	StatusTimeout      ResponseStatus = "timeout"
	StatusReset        ResponseStatus = "reset"
	StatusShuttingDown ResponseStatus = "shutting_down"
)

// PresenceState represents the two-phase ephemeral peer presence state machine.
type PresenceState string

const (
	PresenceListening    PresenceState = "listening"
	PresenceWorking      PresenceState = "working"
	PresenceReconnecting PresenceState = "reconnecting"
)

// OriginType identifies the transport/authentication origin of a caller.
type OriginType string

const (
	OriginLocal    OriginType = "local"
	OriginLoopback OriginType = "loopback"
	OriginNdxIP    OriginType = "ndx_ip"
)

// Origin is immutable and stamped exclusively by the server transport layer.
type Origin struct {
	Type     OriginType `json:"type"`
	UID      uint32     `json:"uid,omitempty"`
	PID      *uint32    `json:"pid,omitempty"`
	KeyID    string     `json:"key_id,omitempty"`
	DeviceID string     `json:"device_id,omitempty"`
}

// Clone returns a deep copy of Origin so callers cannot mutate stored pointers.
func (o Origin) Clone() Origin {
	cp := o
	if o.PID != nil {
		pid := *o.PID
		cp.PID = &pid
	}
	return cp
}

// Validate checks that the Origin carries the fields required by its type.
func (o Origin) Validate() error {
	switch o.Type {
	case OriginLocal:
		return nil
	case OriginLoopback:
		return nil
	case OriginNdxIP:
		if strings.TrimSpace(o.DeviceID) == "" {
			return fmt.Errorf("%w: ndx_ip origin requires device_id", ErrInvalidArgument)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported origin type %q", ErrInvalidArgument, o.Type)
	}
}

// dedupKey returns the per-room idempotency key per FR-08.
// Authenticated origins deduplicate on (origin_principal, op_id) regardless of
// `from`; unauthenticated loopback falls back to (origin, from, op_id).
func (o Origin) dedupKey(from, opID string) string {
	switch o.Type {
	case OriginLocal:
		return fmt.Sprintf("local:%d:%s\x00%s", o.UID, o.KeyID, opID)
	case OriginLoopback:
		if o.KeyID != "" {
			return fmt.Sprintf("loopback:%s\x00%s", o.KeyID, opID)
		}
		return fmt.Sprintf("loopback-unauth\x00%s\x00%s", from, opID)
	case OriginNdxIP:
		return fmt.Sprintf("ndx_ip:%s\x00%s", o.DeviceID, opID)
	default:
		return fmt.Sprintf("other:%s\x00%s\x00%s", o.Type, from, opID)
	}
}

// presencePrincipal returns a canonical string identifying this origin for
// presence keying.
func (o Origin) presencePrincipal() string {
	switch o.Type {
	case OriginLocal:
		return fmt.Sprintf("local:%d:%s", o.UID, o.KeyID)
	case OriginLoopback:
		return fmt.Sprintf("loopback:%s", o.KeyID)
	case OriginNdxIP:
		return fmt.Sprintf("ndx_ip:%s", o.DeviceID)
	default:
		return string(o.Type)
	}
}

// authenticatedPrincipalKey returns the canonical credential-centric
// equivalence-class key for active-handle anti-spoofing reservation (FR-46,
// ADR 0002):
//   - Authenticated local UDS and authenticated loopback TCP (KeyID != ""):
//     ("key:" + KeyID, true) — preserving UID in message/presence provenance and
//     SO_PEERCRED transport admission while guaranteeing reflexivity, symmetry,
//     and transitivity across UDS and loopback transports.
//   - Verified ndx_ip (OriginNdxIP with DeviceID != ""):
//     ("ndx_ip:" + DeviceID, true).
//   - Unauthenticated (--insecure-no-auth, empty KeyID / DeviceID): ("", false).
func (o Origin) authenticatedPrincipalKey() (string, bool) {
	switch o.Type {
	case OriginLocal, OriginLoopback:
		if o.KeyID == "" {
			return "", false
		}
		return "key:" + o.KeyID, true
	case OriginNdxIP:
		if o.DeviceID == "" {
			return "", false
		}
		return "ndx_ip:" + o.DeviceID, true
	default:
		return "", false
	}
}

// isAuthenticated reports whether o carries a verified cryptographic or remote
// overlay identity (local with key_id, loopback with key_id, or ndx_ip with
// device_id). Unauthenticated --insecure-no-auth origins return false.
func (o Origin) isAuthenticated() bool {
	_, ok := o.authenticatedPrincipalKey()
	return ok
}

// sameAuthenticatedHandleOwner reports whether caller represents the same
// authenticated principal as holder for active-handle anti-spoofing reservation
// (FR-46, ADR 0002).
//   - If holder is unauthenticated (--insecure-no-auth), returns true to
//     preserve existing best-effort local semantics.
//   - If holder is authenticated, returns true iff caller resolves to the exact
//     same canonical authenticatedPrincipalKey (reflexive, symmetric, and
//     transitive by construction).
func sameAuthenticatedHandleOwner(holder, caller Origin) bool {
	holderKey, holderAuth := holder.authenticatedPrincipalKey()
	if !holderAuth {
		return true
	}
	callerKey, callerAuth := caller.authenticatedPrincipalKey()
	return callerAuth && holderKey == callerKey
}

// Message is the fixed lean v1 chat envelope (FR-07). Freeform meta maps are
// explicitly excluded.
type Message struct {
	Seq     uint64      `json:"seq"`
	Room    string      `json:"room"`
	From    string      `json:"from"`
	To      string      `json:"to,omitempty"`
	TS      string      `json:"ts"`
	Text    string      `json:"text"`
	Kind    MessageKind `json:"kind"`
	ReplyTo uint64      `json:"reply_to,omitempty"`
	OpID    string      `json:"op_id,omitempty"`
	Origin  Origin      `json:"origin"`
}

// Clone returns an independent copy of Message.
func (m Message) Clone() Message {
	m.Origin = m.Origin.Clone()
	return m
}

// accountingBytes returns a deterministic, conservative byte count for a stored
// message used for global max_total_bytes accounting and response batch budgets.
func (m Message) accountingBytes() int {
	return len(m.Room) +
		len(m.From) +
		len(m.To) +
		len(m.TS) +
		len(m.Text) +
		len(m.Kind) +
		len(m.OpID) +
		len(m.Origin.Type) +
		len(m.Origin.KeyID) +
		len(m.Origin.DeviceID) +
		128
}

// PeerPresence describes one active peer in a room.
type PeerPresence struct {
	Room      string        `json:"room"`
	From      string        `json:"from"`
	Origin    Origin        `json:"origin"`
	State     PresenceState `json:"state"`
	Note      string        `json:"note,omitempty"`
	UpdatedTS string        `json:"updated_ts"`
}

// Clone returns an independent copy of PeerPresence.
func (p PeerPresence) Clone() PeerPresence {
	p.Origin = p.Origin.Clone()
	return p
}

// RoomCursor selects a starting sequence in a room for Wait or Watch.
type RoomCursor struct {
	Room       string
	Since      uint64
	FromLatest bool
}

// RoomCursorState reports cursor, eviction, reset, and presence state for a room.
type RoomCursorState struct {
	Room        string         `json:"room"`
	OldestSeq   uint64         `json:"oldest_seq"`
	LatestSeq   uint64         `json:"latest_seq"`
	NextSeq     uint64         `json:"next_seq"`
	Evicted     bool           `json:"evicted"`
	CursorReset bool           `json:"cursor_reset"`
	HasMore     bool           `json:"has_more"`
	Peers       []PeerPresence `json:"peers,omitempty"`
}

// PostRequest carries the inputs to Hub.Post.
type PostRequest struct {
	Room    string
	From    string
	To      string
	Text    string
	Kind    MessageKind
	ReplyTo uint64
	OpID    string
	Note    string
	Leave   bool
	Origin  Origin
}

// PostResponse is returned by Hub.Post.
type PostResponse struct {
	Message      Message        `json:"message"`
	EpochID      string         `json:"epoch_id"`
	Deduplicated bool           `json:"deduplicated"`
	DeliveredTo  int            `json:"delivered_to"`
	Peers        []PeerPresence `json:"peers"`
}

// ReadRequest carries the inputs to Hub.Read (strictly seq > since, oldest-to-newest).
type ReadRequest struct {
	Room          string
	Since         uint64
	FromLatest    bool
	Limit         int
	ExpectedEpoch string
}

// ReadResponse is returned by Hub.Read and Hub.Tail.
type ReadResponse struct {
	Status      ResponseStatus `json:"status"`
	EpochID     string         `json:"epoch_id"`
	Room        string         `json:"room"`
	OldestSeq   uint64         `json:"oldest_seq"`
	LatestSeq   uint64         `json:"latest_seq"`
	NextSeq     uint64         `json:"next_seq"`
	Evicted     bool           `json:"evicted"`
	CursorReset bool           `json:"cursor_reset"`
	HasMore     bool           `json:"has_more"`
	Messages    []Message      `json:"messages"`
	Peers       []PeerPresence `json:"peers"`
}

// TailRequest carries the inputs to Hub.Tail (most recent N messages, oldest-to-newest).
type TailRequest struct {
	Room          string
	Limit         int
	ExpectedEpoch string
}

// WaitRequest carries the inputs to single- or multi-room Hub.Wait.
type WaitRequest struct {
	Rooms            []RoomCursor
	From             string
	ExpectedEpoch    string
	Timeout          time.Duration
	Limit            int
	ExcludeFrom      string
	OnlyTo           string
	IncludeBroadcast bool
	Note             string
	Origin           Origin
}

// WaitResponse is returned by Hub.Wait.
type WaitResponse struct {
	Status      ResponseStatus             `json:"status"`
	EpochID     string                     `json:"epoch_id"`
	Room        string                     `json:"room,omitempty"`
	OldestSeq   uint64                     `json:"oldest_seq,omitempty"`
	LatestSeq   uint64                     `json:"latest_seq,omitempty"`
	NextSeq     uint64                     `json:"next_seq,omitempty"`
	Evicted     bool                       `json:"evicted"`
	CursorReset bool                       `json:"cursor_reset"`
	HasMore     bool                       `json:"has_more"`
	Messages    []Message                  `json:"messages"`
	Peers       []PeerPresence             `json:"peers"`
	Cursors     map[string]RoomCursorState `json:"cursors"`
}

// WatchRequest carries the inputs to streaming Hub.Watch.
type WatchRequest struct {
	Rooms            []RoomCursor
	From             string
	ExpectedEpoch    string
	ExcludeFrom      string
	OnlyTo           string
	IncludeBroadcast bool
	Note             string
	Origin           Origin
	// OnReady, if non-nil, is invoked once synchronous setup validation,
	// active-handle ownership checks, and waiter/presence registration have
	// succeeded (or immediately before emitting a terminal StatusReset or
	// StatusShuttingDown event). Transports such as HTTP SSE use it to delay
	// committing 200 streaming headers until pre-stream errors (for example
	// ErrHandleInUse -> 403 or ErrResourceExhausted -> 429) are ruled out.
	OnReady func()
}

// WatchEvent is emitted by Hub.Watch for each matching message or control transition.
type WatchEvent struct {
	Status      ResponseStatus   `json:"status"`
	EpochID     string           `json:"epoch_id"`
	Message     *Message         `json:"message,omitempty"`
	Cursor      *RoomCursorState `json:"cursor,omitempty"`
	Evicted     bool             `json:"evicted"`
	CursorReset bool             `json:"cursor_reset"`
}

// RoomSummary describes one active room in ListRoomsResponse.
type RoomSummary struct {
	Room          string `json:"room"`
	Count         int    `json:"count"`
	OldestSeq     uint64 `json:"oldest_seq"`
	LatestSeq     uint64 `json:"latest_seq"`
	PeerCount     int    `json:"peer_count"`
	IdleMS        int64  `json:"idle_ms"`
	BufferedBytes int    `json:"buffered_bytes"`
}

// ListRoomsResponse is returned by Hub.ListRooms.
type ListRoomsResponse struct {
	EpochID string        `json:"epoch_id"`
	Rooms   []RoomSummary `json:"rooms"`
}

// WhoResponse is returned by Hub.Who.
type WhoResponse struct {
	EpochID string         `json:"epoch_id"`
	Room    string         `json:"room"`
	Peers   []PeerPresence `json:"peers"`
}

// LeaveRequest clears a caller's presence in one room immediately.
type LeaveRequest struct {
	Room   string
	From   string
	Origin Origin
}

// LeaveResponse is returned by Hub.Leave.
type LeaveResponse struct {
	Removed bool   `json:"removed"`
	EpochID string `json:"epoch_id"`
}

// ClearRequest clears either one named room or all rooms locally.
type ClearRequest struct {
	Room string
	All  bool
}

// ClearResponse is returned by Hub.Clear.
type ClearResponse struct {
	ClearedRooms    int    `json:"cleared_rooms"`
	ClearedMessages uint64 `json:"cleared_messages"`
	EpochID         string `json:"epoch_id"`
}

// HealthSnapshot reports point-in-time Hub metrics and status.
type HealthSnapshot struct {
	EpochID          string `json:"epoch_id"`
	ShuttingDown     bool   `json:"shutting_down"`
	ActiveRooms      int    `json:"active_rooms"`
	BufferedMessages uint64 `json:"buffered_messages"`
	BufferedBytes    int    `json:"buffered_bytes"`
	ActiveWaiters    int    `json:"active_waiters"`
	ActivePeers      int    `json:"active_peers"`
	EvictionsTotal   uint64 `json:"evictions_total"`
	DedupHitsTotal   uint64 `json:"dedup_hits_total"`
	UptimeMS         int64  `json:"uptime_ms"`
}

// Clock abstracts time and timers for deterministic unit tests.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer abstracts *time.Timer.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) Timer {
	return &realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r *realTimer) C() <-chan time.Time { return r.t.C }
func (r *realTimer) Stop() bool          { return r.t.Stop() }

// Config bounds every in-memory structure in Hub (PRD Section 5).
type Config struct {
	MaxRooms                int
	MaxMsgsPerRoom          int
	MaxMsgBytes             int
	MaxTotalBytes           int
	RoomIdleTTL             time.Duration
	OpIDLRUPerRoom          int
	MaxPeersPerRoom         int
	MaxNoteBytes            int
	ResponseMaxBytes        int
	MaxLocalWait            time.Duration
	WorkingLease            time.Duration
	TimeoutGrace            time.Duration
	ReapInterval            time.Duration
	DisableBackgroundReaper bool
	Clock                   Clock
}

// DefaultConfig returns a Config populated with PRD Section 5 defaults.
func DefaultConfig() Config {
	return Config{
		MaxRooms:         DefaultMaxRooms,
		MaxMsgsPerRoom:   DefaultMaxMsgsPerRoom,
		MaxMsgBytes:      DefaultMaxMsgBytes,
		MaxTotalBytes:    DefaultMaxTotalBytes,
		RoomIdleTTL:      DefaultRoomIdleTTL,
		OpIDLRUPerRoom:   DefaultOpIDLRUPerRoom,
		MaxPeersPerRoom:  DefaultMaxPeersPerRoom,
		MaxNoteBytes:     DefaultMaxNoteBytes,
		ResponseMaxBytes: DefaultResponseMaxBytes,
		MaxLocalWait:     DefaultMaxLocalWait,
		WorkingLease:     DefaultWorkingLease,
		TimeoutGrace:     DefaultTimeoutGrace,
		ReapInterval:     DefaultReapInterval,
		Clock:            realClock{},
	}
}

func normalizeConfig(cfg Config) (Config, error) {
	def := DefaultConfig()
	if cfg.MaxRooms == 0 {
		cfg.MaxRooms = def.MaxRooms
	}
	if cfg.MaxMsgsPerRoom == 0 {
		cfg.MaxMsgsPerRoom = def.MaxMsgsPerRoom
	}
	if cfg.MaxMsgBytes == 0 {
		cfg.MaxMsgBytes = def.MaxMsgBytes
	}
	if cfg.MaxTotalBytes == 0 {
		cfg.MaxTotalBytes = def.MaxTotalBytes
	}
	if cfg.RoomIdleTTL == 0 {
		cfg.RoomIdleTTL = def.RoomIdleTTL
	}
	if cfg.OpIDLRUPerRoom == 0 {
		cfg.OpIDLRUPerRoom = def.OpIDLRUPerRoom
	}
	if cfg.MaxPeersPerRoom == 0 {
		cfg.MaxPeersPerRoom = def.MaxPeersPerRoom
	}
	if cfg.MaxNoteBytes == 0 {
		cfg.MaxNoteBytes = def.MaxNoteBytes
	}
	if cfg.ResponseMaxBytes == 0 {
		cfg.ResponseMaxBytes = def.ResponseMaxBytes
	}
	if cfg.MaxLocalWait == 0 {
		cfg.MaxLocalWait = def.MaxLocalWait
	}
	if cfg.WorkingLease == 0 {
		cfg.WorkingLease = def.WorkingLease
	}
	if cfg.TimeoutGrace == 0 {
		cfg.TimeoutGrace = def.TimeoutGrace
	}
	if cfg.ReapInterval == 0 {
		cfg.ReapInterval = def.ReapInterval
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}

	if cfg.MaxRooms < 1 || cfg.MaxMsgsPerRoom < 1 || cfg.MaxMsgBytes < 1 ||
		cfg.MaxTotalBytes < 1 || cfg.RoomIdleTTL <= 0 || cfg.OpIDLRUPerRoom < 1 ||
		cfg.MaxPeersPerRoom < 1 || cfg.MaxNoteBytes < 1 || cfg.ResponseMaxBytes < 1 ||
		cfg.MaxLocalWait <= 0 || cfg.WorkingLease <= 0 || cfg.TimeoutGrace <= 0 ||
		cfg.ReapInterval <= 0 {
		return Config{}, fmt.Errorf("%w: hub config bounds must be positive", ErrInvalidArgument)
	}
	if cfg.MaxMsgBytes > HardMaxMsgBytes {
		return Config{}, fmt.Errorf("%w: max_msg_bytes %d exceeds hard ceiling %d", ErrInvalidArgument, cfg.MaxMsgBytes, HardMaxMsgBytes)
	}
	if cfg.WorkingLease > HardMaxWorkingLease {
		return Config{}, fmt.Errorf("%w: working_lease %s exceeds hard ceiling %s", ErrInvalidArgument, cfg.WorkingLease, HardMaxWorkingLease)
	}
	return cfg, nil
}

// ValidateRoom enforces FR-03: ^[a-z0-9][a-z0-9._-]{0,63}$ with no "..", "/", or whitespace.
func ValidateRoom(room string) error {
	if len(room) < 1 || len(room) > 64 {
		return fmt.Errorf("%w: room slug must be 1..64 bytes", ErrInvalidArgument)
	}
	if !isLowerAlnum(room[0]) {
		return fmt.Errorf("%w: room slug must start with [a-z0-9]", ErrInvalidArgument)
	}
	if strings.Contains(room, "..") {
		return fmt.Errorf("%w: room slug must not contain '..'", ErrInvalidArgument)
	}
	for i := 0; i < len(room); i++ {
		c := room[i]
		if !isLowerAlnum(c) && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("%w: invalid character in room slug", ErrInvalidArgument)
		}
	}
	return nil
}

// ValidateHandle enforces FR-07: ^[A-Za-z0-9._-]{1,64}$.
func ValidateHandle(field, handle string) error {
	if len(handle) < 1 || len(handle) > 64 {
		return fmt.Errorf("%w: %s must be 1..64 bytes", ErrInvalidArgument, field)
	}
	for i := 0; i < len(handle); i++ {
		c := handle[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("%w: invalid character in %s", ErrInvalidArgument, field)
		}
	}
	return nil
}

// ValidateOpID enforces FR-07: ^[A-Za-z0-9._:-]{1,128}$.
func ValidateOpID(opID string) error {
	if len(opID) < 1 || len(opID) > 128 {
		return fmt.Errorf("%w: op_id must be 1..128 bytes", ErrInvalidArgument)
	}
	for i := 0; i < len(opID); i++ {
		c := opID[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != ':' && c != '-' {
			return fmt.Errorf("%w: invalid character in op_id", ErrInvalidArgument)
		}
	}
	return nil
}

// NormalizeKind validates and defaults MessageKind (FR-07).
func NormalizeKind(kind MessageKind) (MessageKind, error) {
	if kind == "" {
		return KindChat, nil
	}
	switch kind {
	case KindChat, KindQuestion, KindDecision, KindStatus, KindHandoff:
		return kind, nil
	default:
		return "", fmt.Errorf("%w: invalid message kind %q", ErrInvalidArgument, kind)
	}
}

// ValidateNote enforces FR-11: valid UTF-8 and <= maxNoteBytes.
func ValidateNote(note string, maxNoteBytes int) error {
	if note == "" {
		return nil
	}
	if !utf8.ValidString(note) {
		return fmt.Errorf("%w: note must be valid UTF-8", ErrInvalidArgument)
	}
	if len(note) > maxNoteBytes {
		return fmt.Errorf("%w: note exceeds %d bytes", ErrInvalidArgument, maxNoteBytes)
	}
	return nil
}

// ValidateText enforces FR-07: valid UTF-8, non-empty when trimmed, <= maxMsgBytes.
func ValidateText(text string, maxMsgBytes int) error {
	if !utf8.ValidString(text) {
		return fmt.Errorf("%w: text must be valid UTF-8", ErrInvalidArgument)
	}
	if len(text) > maxMsgBytes {
		return fmt.Errorf("%w: %d > %d", ErrMessageTooLarge, len(text), maxMsgBytes)
	}
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("%w: text must be non-empty", ErrInvalidArgument)
	}
	return nil
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isAlnum(c byte) bool {
	return isLowerAlnum(c) || (c >= 'A' && c <= 'Z')
}

func formatTS(t time.Time) string {
	return t.UTC().Format(TimestampFormat)
}
