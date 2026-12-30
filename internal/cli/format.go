package cli

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
)

func protoStatusString(s agentlivev1.ResponseStatus) string {
	switch s {
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_OK:
		return "ok"
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT:
		return "timeout"
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET:
		return "reset"
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN:
		return "shutting_down"
	default:
		return "error"
	}
}

func protoKindString(k agentlivev1.MessageKind) string {
	switch k {
	case agentlivev1.MessageKind_MESSAGE_KIND_CHAT, agentlivev1.MessageKind_MESSAGE_KIND_UNSPECIFIED:
		return "chat"
	case agentlivev1.MessageKind_MESSAGE_KIND_QUESTION:
		return "question"
	case agentlivev1.MessageKind_MESSAGE_KIND_DECISION:
		return "decision"
	case agentlivev1.MessageKind_MESSAGE_KIND_STATUS:
		return "status"
	case agentlivev1.MessageKind_MESSAGE_KIND_HANDOFF:
		return "handoff"
	default:
		return "chat"
	}
}

func parseProtoKind(raw string) (agentlivev1.MessageKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "chat":
		return agentlivev1.MessageKind_MESSAGE_KIND_CHAT, nil
	case "question":
		return agentlivev1.MessageKind_MESSAGE_KIND_QUESTION, nil
	case "decision":
		return agentlivev1.MessageKind_MESSAGE_KIND_DECISION, nil
	case "status":
		return agentlivev1.MessageKind_MESSAGE_KIND_STATUS, nil
	case "handoff":
		return agentlivev1.MessageKind_MESSAGE_KIND_HANDOFF, nil
	default:
		return agentlivev1.MessageKind_MESSAGE_KIND_UNSPECIFIED, fmt.Errorf("invalid --kind %q (allowed: chat, question, decision, status, handoff)", raw)
	}
}

func protoPresenceString(s agentlivev1.PresenceState) string {
	switch s {
	case agentlivev1.PresenceState_PRESENCE_STATE_LISTENING:
		return "listening"
	case agentlivev1.PresenceState_PRESENCE_STATE_WORKING:
		return "working"
	case agentlivev1.PresenceState_PRESENCE_STATE_RECONNECTING:
		return "reconnecting"
	default:
		return "unknown"
	}
}

// OriginJSON mirrors PRD FR-07 origin JSON encoding.
type OriginJSON struct {
	Type     string  `json:"type"`
	UID      *uint32 `json:"uid,omitempty"`
	PID      *uint32 `json:"pid,omitempty"`
	KeyID    string  `json:"key_id,omitempty"`
	DeviceID string  `json:"device_id,omitempty"`
}

func originToJSON(o *agentlivev1.Origin) *OriginJSON {
	if o == nil {
		return nil
	}
	switch src := o.GetSource().(type) {
	case *agentlivev1.Origin_Local:
		uid := src.Local.GetUid()
		out := &OriginJSON{
			Type:  "local",
			UID:   &uid,
			KeyID: src.Local.GetKeyId(),
		}
		if src.Local.Pid != nil {
			pid := src.Local.GetPid()
			out.PID = &pid
		}
		return out
	case *agentlivev1.Origin_Loopback:
		return &OriginJSON{
			Type:  "loopback",
			KeyID: src.Loopback.GetKeyId(),
		}
	case *agentlivev1.Origin_NdxIp:
		return &OriginJSON{
			Type:     "ndx_ip",
			DeviceID: src.NdxIp.GetDeviceId(),
		}
	default:
		return nil
	}
}

// MessageJSON mirrors PRD FR-07 lean v1 message envelope.
type MessageJSON struct {
	Seq     uint64      `json:"seq"`
	Room    string      `json:"room"`
	From    string      `json:"from"`
	To      string      `json:"to,omitempty"`
	TS      string      `json:"ts"`
	Text    string      `json:"text"`
	Kind    string      `json:"kind"`
	ReplyTo uint64      `json:"reply_to,omitempty"`
	OpID    string      `json:"op_id,omitempty"`
	Origin  *OriginJSON `json:"origin,omitempty"`
}

func messageToJSON(m *agentlivev1.Message) *MessageJSON {
	if m == nil {
		return nil
	}
	return &MessageJSON{
		Seq:     m.GetSeq(),
		Room:    m.GetRoom(),
		From:    m.GetFrom(),
		To:      m.GetTo(),
		TS:      m.GetTs(),
		Text:    m.GetText(),
		Kind:    protoKindString(m.GetKind()),
		ReplyTo: m.GetReplyTo(),
		OpID:    m.GetOpId(),
		Origin:  originToJSON(m.GetOrigin()),
	}
}

func messagesToJSON(msgs []*agentlivev1.Message) []MessageJSON {
	out := make([]MessageJSON, 0, len(msgs))
	for _, m := range msgs {
		if mj := messageToJSON(m); mj != nil {
			out = append(out, *mj)
		}
	}
	return out
}

// PeerJSON mirrors PRD FR-12 presence entry encoding.
type PeerJSON struct {
	Room      string      `json:"room"`
	From      string      `json:"from"`
	Origin    *OriginJSON `json:"origin,omitempty"`
	State     string      `json:"state"`
	Note      string      `json:"note,omitempty"`
	UpdatedTS string      `json:"updated_ts"`
}

func peersToJSON(peers []*agentlivev1.PeerPresence) []PeerJSON {
	out := make([]PeerJSON, 0, len(peers))
	for _, p := range peers {
		if p == nil {
			continue
		}
		out = append(out, PeerJSON{
			Room:      p.GetRoom(),
			From:      p.GetFrom(),
			Origin:    originToJSON(p.GetOrigin()),
			State:     protoPresenceString(p.GetState()),
			Note:      p.GetNote(),
			UpdatedTS: p.GetUpdatedTs(),
		})
	}
	return out
}

// CursorStateJSON mirrors RoomCursorState.
type CursorStateJSON struct {
	Room        string     `json:"room"`
	OldestSeq   uint64     `json:"oldest_seq"`
	LatestSeq   uint64     `json:"latest_seq"`
	NextSeq     uint64     `json:"next_seq"`
	Evicted     bool       `json:"evicted"`
	CursorReset bool       `json:"cursor_reset"`
	HasMore     bool       `json:"has_more"`
	Peers       []PeerJSON `json:"peers"`
}

func cursorStateToJSON(cs *agentlivev1.RoomCursorState) *CursorStateJSON {
	if cs == nil {
		return nil
	}
	return &CursorStateJSON{
		Room:        cs.GetRoom(),
		OldestSeq:   cs.GetOldestSeq(),
		LatestSeq:   cs.GetLatestSeq(),
		NextSeq:     cs.GetNextSeq(),
		Evicted:     cs.GetEvicted(),
		CursorReset: cs.GetCursorReset(),
		HasMore:     cs.GetHasMore(),
		Peers:       peersToJSON(cs.GetPeers()),
	}
}

func cursorsMapToJSON(in map[string]*agentlivev1.RoomCursorState) map[string]CursorStateJSON {
	out := make(map[string]CursorStateJSON, len(in))
	for k, v := range in {
		if cj := cursorStateToJSON(v); cj != nil {
			out[k] = *cj
		}
	}
	return out
}

// DestinationJSON identifies the effective delivery target for a post receipt (FR-35).
type DestinationJSON struct {
	Mode string `json:"mode"`
	Peer string `json:"peer,omitempty"`
	Via  string `json:"via,omitempty"`
}

func effectiveDestination(cfg resolvedClientConfig) *DestinationJSON {
	if cfg.peer == "" {
		return &DestinationJSON{Mode: "local"}
	}
	via := "daemon"
	if cfg.directBroker != "" {
		via = "direct-broker"
	}
	return &DestinationJSON{
		Mode: "peer",
		Peer: cfg.peer,
		Via:  via,
	}
}

func (d *DestinationJSON) humanLabel() string {
	if d == nil || d.Mode == "" || d.Mode == "local" {
		return "local"
	}
	peer := sanitizeTerminalInline(d.Peer)
	if d.Via != "" {
		return fmt.Sprintf("peer:%s(%s)", peer, sanitizeTerminalInline(d.Via))
	}
	return fmt.Sprintf("peer:%s", peer)
}

type sayOutputJSON struct {
	Status       string           `json:"status"`
	EpochID      string           `json:"epoch_id"`
	Destination  *DestinationJSON `json:"destination,omitempty"`
	Deduplicated bool             `json:"deduplicated"`
	DeliveredTo  uint32           `json:"delivered_to"`
	Message      *MessageJSON     `json:"message"`
	Peers        []PeerJSON       `json:"peers"`
}

type readOutputJSON struct {
	Status      string        `json:"status"`
	EpochID     string        `json:"epoch_id"`
	Room        string        `json:"room"`
	OldestSeq   uint64        `json:"oldest_seq"`
	LatestSeq   uint64        `json:"latest_seq"`
	NextSeq     uint64        `json:"next_seq"`
	Evicted     bool          `json:"evicted"`
	CursorReset bool          `json:"cursor_reset"`
	HasMore     bool          `json:"has_more"`
	Messages    []MessageJSON `json:"messages"`
	Peers       []PeerJSON    `json:"peers"`
}

type postedMetaJSON struct {
	Seq          uint64           `json:"seq,omitempty"`
	Room         string           `json:"room,omitempty"`
	OpID         string           `json:"op_id,omitempty"`
	Message      *MessageJSON     `json:"message"`
	EpochID      string           `json:"epoch_id"`
	Destination  *DestinationJSON `json:"destination,omitempty"`
	Deduplicated bool             `json:"deduplicated"`
	DeliveredTo  uint32           `json:"delivered_to"`
}

// askWaitFailedJSON is emitted when `alchat ask` succeeds on Post and fails
// during the subsequent Wait (FR-37), preserving the posted receipt so callers
// can resume waiting without re-posting duplicates.
type askWaitFailedJSON struct {
	Status      string           `json:"status"`
	Error       string           `json:"error"`
	Interrupted bool             `json:"interrupted,omitempty"`
	EpochID     string           `json:"epoch_id"`
	Room        string           `json:"room"`
	OpID        string           `json:"op_id,omitempty"`
	Destination *DestinationJSON `json:"destination,omitempty"`
	Posted      *postedMetaJSON  `json:"posted"`
	ResumeHint  string           `json:"resume_hint,omitempty"`
}

func buildAskResumeHint(room, from string, seq uint64, epochID, peer string) string {
	parts := []string{
		"alchat", "wait",
		"--room", sanitizeTerminalInline(room),
		"--from", sanitizeTerminalInline(from),
		"--since", strconv.FormatUint(seq, 10),
	}
	if epochID != "" {
		parts = append(parts, "--epoch", sanitizeTerminalInline(epochID))
	}
	parts = append(parts, "--exclude-self")
	if peer != "" {
		parts = append(parts, "--peer", sanitizeTerminalInline(peer))
	}
	return strings.Join(parts, " ")
}

type waitOutputJSON struct {
	Status      string                     `json:"status"`
	EpochID     string                     `json:"epoch_id"`
	Destination *DestinationJSON           `json:"destination,omitempty"`
	Room        string                     `json:"room,omitempty"`
	OldestSeq   *uint64                    `json:"oldest_seq,omitempty"`
	LatestSeq   *uint64                    `json:"latest_seq,omitempty"`
	NextSeq     *uint64                    `json:"next_seq,omitempty"`
	Evicted     bool                       `json:"evicted"`
	CursorReset bool                       `json:"cursor_reset"`
	HasMore     bool                       `json:"has_more"`
	Posted      *postedMetaJSON            `json:"posted,omitempty"`
	Messages    []MessageJSON              `json:"messages"`
	Peers       []PeerJSON                 `json:"peers"`
	Cursors     map[string]CursorStateJSON `json:"cursors"`
}

type watchEventJSON struct {
	Status      string           `json:"status"`
	EpochID     string           `json:"epoch_id"`
	Message     *MessageJSON     `json:"message,omitempty"`
	Cursor      *CursorStateJSON `json:"cursor,omitempty"`
	Evicted     bool             `json:"evicted"`
	CursorReset bool             `json:"cursor_reset"`
}

type roomSummaryJSON struct {
	Room          string `json:"room"`
	Count         uint32 `json:"count"`
	OldestSeq     uint64 `json:"oldest_seq"`
	LatestSeq     uint64 `json:"latest_seq"`
	PeerCount     uint32 `json:"peer_count"`
	IdleMS        uint64 `json:"idle_ms"`
	BufferedBytes uint64 `json:"buffered_bytes"`
}

type roomsOutputJSON struct {
	Status  string            `json:"status"`
	EpochID string            `json:"epoch_id"`
	Rooms   []roomSummaryJSON `json:"rooms"`
}

type whoOutputJSON struct {
	Status  string     `json:"status"`
	EpochID string     `json:"epoch_id"`
	Room    string     `json:"room"`
	Peers   []PeerJSON `json:"peers"`
}

type leaveOutputJSON struct {
	Status  string `json:"status"`
	EpochID string `json:"epoch_id"`
	Room    string `json:"room"`
	From    string `json:"from"`
	Removed bool   `json:"removed"`
}

type clearOutputJSON struct {
	Status          string `json:"status"`
	EpochID         string `json:"epoch_id"`
	ClearedRooms    uint32 `json:"cleared_rooms"`
	ClearedMessages uint64 `json:"cleared_messages"`
}

type statusOutputJSON struct {
	Status           string   `json:"status"`
	Version          string   `json:"version"`
	EpochID          string   `json:"epoch_id"`
	AuthRequired     bool     `json:"auth_required"`
	AuthMode         string   `json:"auth_mode"`
	Endpoints        []string `json:"endpoints"`
	ActiveRooms      uint32   `json:"active_rooms"`
	BufferedMessages uint64   `json:"buffered_messages"`
	BufferedBytes    uint64   `json:"buffered_bytes"`
	ActiveWaiters    uint32   `json:"active_waiters"`
	ActivePeers      uint32   `json:"active_peers"`
	EvictionsTotal   uint64   `json:"evictions_total"`
	DedupHitsTotal   uint64   `json:"dedup_hits_total"`
	UptimeMS         uint64   `json:"uptime_ms"`
	HeapAllocBytes   uint64   `json:"heap_alloc_bytes"`
}

func validateWaitExitFlags(strictExit bool, timeoutExitSet bool, timeoutExitCode int) error {
	if strictExit && timeoutExitSet {
		return errors.New("conflicting flags: --strict-exit cannot be combined with --timeout-exit-code")
	}
	if timeoutExitSet && (timeoutExitCode < 0 || timeoutExitCode > 255) {
		return fmt.Errorf("--timeout-exit-code must be in 0..255, got %d", timeoutExitCode)
	}
	return nil
}

func waitExitCode(st agentlivev1.ResponseStatus, strictExit bool, timeoutExitSet bool, timeoutExitCode int) int {
	switch st {
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_OK:
		return 0
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT:
		if timeoutExitSet {
			return timeoutExitCode
		}
		if strictExit {
			return 2
		}
		return 0
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET, agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN:
		return 3
	default:
		return 1
	}
}

func readExitCode(st agentlivev1.ResponseStatus) int {
	switch st {
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_OK:
		return 0
	case agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET, agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN:
		return 3
	default:
		return 1
	}
}

func isUnsafeTerminalRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch r {
	case '\u061c', '\u200e', '\u200f', '\u2028', '\u2029':
		return true
	}
	if (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
		return true
	}
	return false
}

func appendEscapedTerminalRune(b *strings.Builder, r rune) {
	switch r {
	case '\t':
		b.WriteString(`\t`)
	case '\n':
		b.WriteString(`\n`)
	case '\r':
		b.WriteString(`\r`)
	default:
		if r < 0x80 {
			fmt.Fprintf(b, `\x%02x`, r)
		} else {
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
}

// sanitizeTerminalInline escapes ANSI escape sequences, C0/DEL/C1 control
// characters, Unicode line/paragraph separators, and bidi controls for
// single-line human-readable terminal fields (FR-36).
func sanitizeTerminalInline(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		if isUnsafeTerminalRune(r) {
			appendEscapedTerminalRune(&b, r)
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// sanitizeTerminalQuoted sanitizes s for double-quoted single-line human fields
// (e.g. note="...") while preventing quote breakout or raw terminal controls.
func sanitizeTerminalQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case isUnsafeTerminalRune(r):
			appendEscapedTerminalRune(&b, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// sanitizeTerminalMultiline renders multiline human-readable message bodies
// safely: CRLF is normalized to LF, every line is terminal-sanitized, and
// continuation lines are prefixed with "  | " so embedded newlines cannot
// forge top-level transcript lines (FR-36).
func sanitizeTerminalMultiline(s string) string {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) == 1 {
		return sanitizeTerminalInline(lines[0])
	}
	var b strings.Builder
	b.Grow(len(s) + len(lines)*4)
	b.WriteString(sanitizeTerminalInline(lines[0]))
	for _, line := range lines[1:] {
		sanitized := sanitizeTerminalInline(line)
		if sanitized == "" {
			b.WriteString("\n  |")
		} else {
			b.WriteString("\n  | ")
			b.WriteString(sanitized)
		}
	}
	return b.String()
}

func printHumanMessage(w io.Writer, m MessageJSON) error {
	target := ""
	if m.To != "" {
		target = " -> " + sanitizeTerminalInline(m.To)
	}
	keyInfo := ""
	if m.Origin != nil && m.Origin.KeyID != "" {
		keyInfo = " (key=" + sanitizeTerminalInline(m.Origin.KeyID) + ")"
	}
	replyInfo := ""
	if m.ReplyTo > 0 {
		replyInfo = fmt.Sprintf(" [reply:#%d]", m.ReplyTo)
	}
	_, err := fmt.Fprintf(w, "[%s #%d %s] %s%s%s%s: %s\n",
		sanitizeTerminalInline(m.Room),
		m.Seq,
		sanitizeTerminalInline(m.Kind),
		sanitizeTerminalInline(m.From),
		target,
		keyInfo,
		replyInfo,
		sanitizeTerminalMultiline(m.Text),
	)
	return err
}

func printHumanWait(w io.Writer, out waitOutputJSON) error {
	if out.Posted != nil && out.Posted.Message != nil {
		if _, err := fmt.Fprintf(w, "posted %s #%d (destination=%s delivered_to=%d)\n",
			sanitizeTerminalInline(out.Posted.Message.Room),
			out.Posted.Message.Seq,
			out.Posted.Destination.humanLabel(),
			out.Posted.DeliveredTo,
		); err != nil {
			return err
		}
	}
	for _, m := range out.Messages {
		if err := printHumanMessage(w, m); err != nil {
			return err
		}
	}
	if len(out.Messages) == 0 {
		if out.Room != "" && out.NextSeq != nil {
			if _, err := fmt.Fprintf(w, "status=%s room=%s next_seq=%d epoch=%s\n",
				sanitizeTerminalInline(out.Status),
				sanitizeTerminalInline(out.Room),
				*out.NextSeq,
				sanitizeTerminalInline(out.EpochID),
			); err != nil {
				return err
			}
		} else {
			roomKeys := make([]string, 0, len(out.Cursors))
			for k := range out.Cursors {
				roomKeys = append(roomKeys, k)
			}
			sort.Strings(roomKeys)
			parts := make([]string, 0, len(roomKeys))
			for _, k := range roomKeys {
				parts = append(parts, fmt.Sprintf("%s:%d", sanitizeTerminalInline(k), out.Cursors[k].NextSeq))
			}
			if _, err := fmt.Fprintf(w, "status=%s cursors=%s epoch=%s\n",
				sanitizeTerminalInline(out.Status),
				strings.Join(parts, ","),
				sanitizeTerminalInline(out.EpochID),
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func printHumanAskWaitFailed(w io.Writer, out askWaitFailedJSON) error {
	var seq uint64
	var deliveredTo uint32
	if out.Posted != nil {
		seq = out.Posted.Seq
		if seq == 0 && out.Posted.Message != nil {
			seq = out.Posted.Message.Seq
		}
		deliveredTo = out.Posted.DeliveredTo
	}
	if _, err := fmt.Fprintf(w, "posted %s #%d (destination=%s epoch=%s op_id=%s delivered_to=%d)\n",
		sanitizeTerminalInline(out.Room),
		seq,
		out.Destination.humanLabel(),
		sanitizeTerminalInline(out.EpochID),
		sanitizeTerminalInline(out.OpID),
		deliveredTo,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "status=%s error=%s\n",
		sanitizeTerminalInline(out.Status),
		sanitizeTerminalInline(out.Error),
	); err != nil {
		return err
	}
	if out.ResumeHint != "" {
		if _, err := fmt.Fprintf(w, "resume: %s\n", sanitizeTerminalInline(out.ResumeHint)); err != nil {
			return err
		}
	}
	return nil
}
