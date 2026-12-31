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

type sayUncertainJSON struct {
	Status      string           `json:"status"`
	Uncertain   bool             `json:"uncertain"`
	Error       string           `json:"error"`
	Room        string           `json:"room"`
	OpID        string           `json:"op_id"`
	Destination *DestinationJSON `json:"destination,omitempty"`
	InspectHint string           `json:"inspect_hint,omitempty"`
	InspectArgs []string         `json:"inspect_args,omitempty"`
	RetryHint   string           `json:"retry_hint,omitempty"`
	RetryArgs   []string         `json:"retry_args,omitempty"`
}

// askWaitFailedJSON is emitted when `alchat ask` succeeds on Post and fails
// during the subsequent Wait ("posted_but_wait_failed"), OR when Post returns
// an incomplete/inconsistent acknowledgement ("post_ack_uncertain") (FR-37),
// preserving recovery metadata so callers do not blindly re-post duplicates.
type askWaitFailedJSON struct {
	Status      string           `json:"status"`
	Error       string           `json:"error"`
	Interrupted bool             `json:"interrupted,omitempty"`
	EpochID     string           `json:"epoch_id,omitempty"`
	Room        string           `json:"room"`
	OpID        string           `json:"op_id,omitempty"`
	Destination *DestinationJSON `json:"destination,omitempty"`
	Posted      *postedMetaJSON  `json:"posted,omitempty"`
	ResumeHint  string           `json:"resume_hint,omitempty"`
	ResumeArgs  []string         `json:"resume_args,omitempty"`
	InspectHint string           `json:"inspect_hint,omitempty"`
	InspectArgs []string         `json:"inspect_args,omitempty"`
}

// askRecoveryOptions captures the original routing, transport, authentication,
// and wait-selection options for constructing faithful `alchat wait` resume or
// `alchat read --tail` inspection recovery instructions (FR-37 / F04 / F05).
type askRecoveryOptions struct {
	Room             string
	From             string
	Seq              uint64
	EpochID          string
	OnlyTo           string
	IncludeBroadcast bool
	CursorFile       string
	Limit            uint32
	Peer             string
	DirectBroker     string
	ConfigPath       string
	ConfigDir        string
	Socket           string
	KeyID            string
	InsecureNoAuth   bool
}

func appendAskTransportArgs(args []string, opts askRecoveryOptions) []string {
	if opts.Peer != "" {
		args = append(args, "--peer", opts.Peer)
	}
	if opts.DirectBroker != "" {
		args = append(args, "--direct-broker", opts.DirectBroker)
	}
	if opts.ConfigPath != "" {
		args = append(args, "--config", opts.ConfigPath)
	}
	if opts.ConfigDir != "" {
		args = append(args, "--config-dir", opts.ConfigDir)
	}
	if opts.Socket != "" && opts.DirectBroker == "" {
		args = append(args, "--socket", opts.Socket)
	}
	if opts.KeyID != "" {
		args = append(args, "--key", opts.KeyID)
	}
	if opts.InsecureNoAuth && opts.DirectBroker == "" {
		args = append(args, "--insecure-no-auth")
	}
	return args
}

func buildAskResumeArgs(opts askRecoveryOptions) []string {
	args := []string{
		"alchat", "wait",
		"--room", opts.Room,
		"--from", opts.From,
		"--since", strconv.FormatUint(opts.Seq, 10),
	}
	if opts.EpochID != "" {
		args = append(args, "--epoch", opts.EpochID)
	}
	args = append(args, "--exclude-self")
	if opts.OnlyTo != "" {
		args = append(args, "--only-to", opts.OnlyTo)
	}
	if opts.IncludeBroadcast {
		args = append(args, "--include-broadcast")
	}
	if opts.CursorFile != "" {
		args = append(args, "--cursor-file", opts.CursorFile)
	}
	if opts.Limit > 0 {
		args = append(args, "--limit", strconv.FormatUint(uint64(opts.Limit), 10))
	}
	return appendAskTransportArgs(args, opts)
}

func buildAskInspectArgs(opts askRecoveryOptions) []string {
	args := []string{
		"alchat", "read",
		"--room", opts.Room,
		"--tail", "20",
	}
	return appendAskTransportArgs(args, opts)
}

func buildSayRetryArgs(opts askRecoveryOptions, opID string) []string {
	args := []string{
		"alchat", "say",
		"--room", opts.Room,
		"--from", opts.From,
	}
	if opID != "" {
		args = append(args, "--op-id", opID)
	}
	return appendAskTransportArgs(args, opts)
}

func isShellSafeArg(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '/' || c == ':' || c == ',' || c == '@' || c == '+' || c == '=' || c == '-':
		default:
			return false
		}
	}
	return true
}

func shellQuoteArg(s string) string {
	if isShellSafeArg(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatShellCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuoteArg(a)
	}
	return strings.Join(quoted, " ")
}

func buildAskResumeHint(opts askRecoveryOptions) string {
	return formatShellCommand(buildAskResumeArgs(opts))
}

func buildAskInspectHint(opts askRecoveryOptions) string {
	return formatShellCommand(buildAskInspectArgs(opts))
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

// ClientStatusJSON reports non-secret local client identity selection and
// unlock-source classifications on `alchat status` (FR-42, SEC-05, SEC-07).
// It is kept structurally separate from server-verified authorization and
// registry truth and never discloses passphrases, credential file paths, or
// raw runtime marker environment values.
type ClientStatusJSON struct {
	KeyID        string       `json:"key_id,omitempty"`
	KeySource    KeySource    `json:"key_source"`
	From         string       `json:"from,omitempty"`
	FromSource   FromSource   `json:"from_source"`
	UnlockSource UnlockSource `json:"unlock_source"`
}

type statusOutputJSON struct {
	Status             string            `json:"status"`
	Version            string            `json:"version"`
	EpochID            string            `json:"epoch_id"`
	AuthRequired       bool              `json:"auth_required"`
	AuthMode           string            `json:"auth_mode"`
	Endpoints          []string          `json:"endpoints"`
	ActiveRooms        uint32            `json:"active_rooms"`
	BufferedMessages   uint64            `json:"buffered_messages"`
	BufferedBytes      uint64            `json:"buffered_bytes"`
	ActiveWaiters      uint32            `json:"active_waiters"`
	ActivePeers        uint32            `json:"active_peers"`
	EvictionsTotal     uint64            `json:"evictions_total"`
	DedupHitsTotal     uint64            `json:"dedup_hits_total"`
	UptimeMS           uint64            `json:"uptime_ms"`
	HeapAllocBytes     uint64            `json:"heap_alloc_bytes"`
	RegistryGeneration uint64            `json:"registry_generation"`
	RegistryHash       string            `json:"registry_hash"`
	RegistryLoadedAt   string            `json:"registry_loaded_at"`
	Client             *ClientStatusJSON `json:"client"`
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

// SanitizeTerminalInline escapes ANSI escape sequences, C0/DEL/C1 control
// characters, Unicode line/paragraph separators, and bidi controls for
// single-line human-readable terminal fields and CLI diagnostics (FR-36).
func SanitizeTerminalInline(s string) string {
	return sanitizeTerminalInline(s)
}

// SanitizeTerminalQuoted escapes terminal controls and double quotes for
// double-quoted single-line human output and diagnostics (FR-36).
func SanitizeTerminalQuoted(s string) string {
	return sanitizeTerminalQuoted(s)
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

const humanShortNDIPrefixLen = 12

func isASCIIHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// formatHumanOrigin formats an immutable server-stamped Origin into a compact,
// terminal-sanitized badge displayed directly alongside declared handles in
// --human output (FR-46, FR-36).
func formatHumanOrigin(o *OriginJSON) string {
	if o == nil {
		return ""
	}
	switch o.Type {
	case "local":
		if o.KeyID != "" {
			return "[key:" + sanitizeTerminalInline(o.KeyID) + "]"
		}
		if o.UID != nil {
			return fmt.Sprintf("[local:uid=%d]", *o.UID)
		}
		return "[local]"
	case "loopback":
		if o.KeyID != "" {
			return "[key:" + sanitizeTerminalInline(o.KeyID) + "]"
		}
		return "[loopback]"
	case "ndx_ip":
		dev := strings.TrimSpace(o.DeviceID)
		if strings.HasPrefix(dev, "ndi:") {
			rest := dev[len("ndi:"):]
			if isASCIIHexString(rest) && len(rest) > humanShortNDIPrefixLen {
				return "[ndi:" + strings.ToLower(rest[:humanShortNDIPrefixLen]) + "]"
			}
			return "[ndi:" + sanitizeTerminalInline(rest) + "]"
		}
		if dev != "" {
			return "[ndx_ip:" + sanitizeTerminalInline(dev) + "]"
		}
		return "[ndx_ip]"
	default:
		if o.KeyID != "" {
			return "[key:" + sanitizeTerminalInline(o.KeyID) + "]"
		}
		if o.DeviceID != "" {
			return "[origin:" + sanitizeTerminalInline(o.DeviceID) + "]"
		}
		if o.Type != "" {
			return "[" + sanitizeTerminalInline(o.Type) + "]"
		}
		return ""
	}
}

func formatHumanHandleWithOrigin(from string, origin *OriginJSON) string {
	handle := sanitizeTerminalInline(from)
	if badge := formatHumanOrigin(origin); badge != "" {
		return handle + " " + badge
	}
	return handle
}

func printHumanPeer(w io.Writer, p PeerJSON) error {
	actor := formatHumanHandleWithOrigin(p.From, p.Origin)
	if p.Note != "" {
		_, err := fmt.Fprintf(w, "%s\tstate=%s\tnote=\"%s\"\tupdated=%s\n",
			actor,
			sanitizeTerminalInline(p.State),
			sanitizeTerminalQuoted(p.Note),
			sanitizeTerminalInline(p.UpdatedTS))
		return err
	}
	_, err := fmt.Fprintf(w, "%s\tstate=%s\tupdated=%s\n",
		actor,
		sanitizeTerminalInline(p.State),
		sanitizeTerminalInline(p.UpdatedTS))
	return err
}

func printHumanMessage(w io.Writer, m MessageJSON) error {
	target := ""
	if m.To != "" {
		target = " -> " + sanitizeTerminalInline(m.To)
	}
	replyInfo := ""
	if m.ReplyTo > 0 {
		replyInfo = fmt.Sprintf(" [reply:#%d]", m.ReplyTo)
	}
	_, err := fmt.Fprintf(w, "[%s #%d %s] %s%s%s: %s\n",
		sanitizeTerminalInline(m.Room),
		m.Seq,
		sanitizeTerminalInline(m.Kind),
		formatHumanHandleWithOrigin(m.From, m.Origin),
		target,
		replyInfo,
		sanitizeTerminalMultiline(m.Text),
	)
	return err
}

func printHumanWait(w io.Writer, out waitOutputJSON) error {
	if out.Posted != nil && out.Posted.Message != nil {
		if _, err := fmt.Fprintf(w, "posted %s #%d (destination=%s delivered_to=%d [listening peers at accept; 0 on deduplicated replay])\n",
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
	if out.Posted != nil {
		seq := out.Posted.Seq
		if seq == 0 && out.Posted.Message != nil {
			seq = out.Posted.Message.Seq
		}
		if _, err := fmt.Fprintf(w, "posted %s #%d (destination=%s epoch=%s op_id=%s delivered_to=%d [listening peers at accept; 0 on deduplicated replay])\n",
			sanitizeTerminalInline(out.Room),
			seq,
			out.Destination.humanLabel(),
			sanitizeTerminalInline(out.EpochID),
			sanitizeTerminalInline(out.OpID),
			out.Posted.DeliveredTo,
		); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "post_ack_uncertain %s (destination=%s op_id=%s)\n",
			sanitizeTerminalInline(out.Room),
			out.Destination.humanLabel(),
			sanitizeTerminalInline(out.OpID),
		); err != nil {
			return err
		}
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
	if out.InspectHint != "" {
		if _, err := fmt.Fprintf(w, "inspect (do not re-post blindly): %s\n", sanitizeTerminalInline(out.InspectHint)); err != nil {
			return err
		}
	}
	return nil
}

func printHumanSayUncertain(w io.Writer, out sayUncertainJSON) error {
	if _, err := fmt.Fprintf(w, "post_ack_uncertain %s (destination=%s op_id=%s uncertain=%t)\n",
		sanitizeTerminalInline(out.Room),
		out.Destination.humanLabel(),
		sanitizeTerminalInline(out.OpID),
		out.Uncertain,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "status=%s error=%s\n",
		sanitizeTerminalInline(out.Status),
		sanitizeTerminalInline(out.Error),
	); err != nil {
		return err
	}
	if out.InspectHint != "" {
		if _, err := fmt.Fprintf(w, "inspect (do not re-post blindly): %s\n", sanitizeTerminalInline(out.InspectHint)); err != nil {
			return err
		}
	}
	if out.RetryHint != "" {
		if _, err := fmt.Fprintf(w, "manual retry (deduplicates via --op-id): %s\n", sanitizeTerminalInline(out.RetryHint)); err != nil {
			return err
		}
	}
	return nil
}
