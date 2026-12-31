//go:build unix

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var dialChatFn = dialChat

func generateAskOpID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "op_" + hex.EncodeToString(b[:]), nil
}

const (
	defaultWaitTimeout  = 30 * time.Second
	defaultUnaryTimeout = 15 * time.Second
	maxStdinTextBytes   = hub.HardMaxMsgBytes + 1024
)

type sinceSpec struct {
	set        bool
	since      uint64
	fromLatest bool
}

func parseSinceSpec(raw string) (sinceSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return sinceSpec{}, errors.New("--since must be 0, a positive sequence number, or 'latest'")
	}
	if strings.EqualFold(s, "latest") {
		return sinceSpec{set: true, fromLatest: true}, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return sinceSpec{}, fmt.Errorf("invalid --since %q (expected 0, <N>, or latest)", raw)
	}
	return sinceSpec{set: true, since: v}, nil
}

// parseWaitTimeout accepts plain non-negative seconds (e.g. "30", "120", "0.5")
// per PRD FR-16 as well as Go duration strings (e.g. "500ms", "2m", "1m30s").
func parseWaitTimeout(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("--timeout must be non-empty")
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		if math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
			return 0, fmt.Errorf("invalid --timeout %q: must be non-negative", raw)
		}
		if secs == 0 {
			return 0, nil
		}
		maxSecs := float64(math.MaxUint32) / 1000.0
		if secs > maxSecs {
			return 0, fmt.Errorf("invalid --timeout %q: exceeds maximum supported duration", raw)
		}
		d := time.Duration(secs * float64(time.Second))
		if d == 0 {
			d = time.Millisecond
		}
		if d.Milliseconds() > math.MaxUint32 {
			return 0, fmt.Errorf("invalid --timeout %q: exceeds maximum supported duration", raw)
		}
		return d, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid --timeout %q (expected seconds like 30 or duration like 500ms/2m)", raw)
	}
	if d < 0 {
		return 0, fmt.Errorf("invalid --timeout %q: must be non-negative", raw)
	}
	if d > 0 && d < time.Millisecond {
		d = time.Millisecond
	}
	if d.Milliseconds() > math.MaxUint32 {
		return 0, fmt.Errorf("invalid --timeout %q: exceeds maximum supported duration", raw)
	}
	return d, nil
}

func validateLimitFlag(set bool, val uint) (uint32, error) {
	if !set {
		return 0, nil
	}
	if val == 0 || uint64(val) > math.MaxInt32 {
		return 0, fmt.Errorf("--limit must be between 1 and %d, got %d", math.MaxInt32, val)
	}
	return uint32(val), nil
}

func validateTailFlag(tailN int) (uint32, error) {
	if tailN <= 0 || int64(tailN) > math.MaxInt32 {
		return 0, fmt.Errorf("--tail must be between 1 and %d, got %d", math.MaxInt32, tailN)
	}
	return uint32(tailN), nil
}

func resolveRoomsSelection(singleRoom string, singleSet bool, multiRooms string, multiSet bool) ([]string, error) {
	if singleSet && multiSet {
		return nil, errors.New("conflicting flags: specify either --room or --rooms, not both")
	}
	if !singleSet && !multiSet {
		return nil, errors.New("either --room <room> or --rooms <r1,r2,...> is required")
	}
	if singleSet {
		r := strings.TrimSpace(singleRoom)
		if err := hub.ValidateRoom(r); err != nil {
			return nil, fmt.Errorf("--room %q: %w", singleRoom, err)
		}
		return []string{r}, nil
	}
	parts := strings.Split(multiRooms, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		r := strings.TrimSpace(p)
		if r == "" {
			return nil, fmt.Errorf("empty room entry in --rooms %q", multiRooms)
		}
		if err := hub.ValidateRoom(r); err != nil {
			return nil, fmt.Errorf("--rooms entry %q: %w", r, err)
		}
		if _, dup := seen[r]; dup {
			return nil, fmt.Errorf("duplicate room %q in --rooms", r)
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("--rooms must specify at least one room")
	}
	return out, nil
}

// terminatedByDoubleDash reports whether fs.Parse(rawArgs) stopped because of
// an explicit standalone "--" option terminator (as opposed to a flag value
// equal to "--", such as "--note --").
func terminatedByDoubleDash(fs *flag.FlagSet, rawArgs []string) bool {
	consumed := len(rawArgs) - fs.NArg()
	if consumed <= 0 {
		return false
	}
	type boolFlag interface {
		IsBoolFlag() bool
	}
	i := 0
	for i < consumed {
		s := rawArgs[i]
		if len(s) < 2 || s[0] != '-' {
			return false
		}
		numMinuses := 1
		if s[1] == '-' {
			numMinuses++
			if len(s) == 2 {
				return i == consumed-1
			}
		}
		name := s[numMinuses:]
		if strings.IndexByte(name, '=') >= 0 {
			i++
			continue
		}
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				i++
				continue
			}
		}
		i += 2
	}
	return false
}

// findMisplacedFlag inspects positional arguments left unparsed by fs.Parse
// (unless "--" explicitly terminated option parsing) and returns ONLY the flag
// name of the first token matching a registered flag on fs or help alias
// (-h/--help). Any "=value" suffix is stripped so diagnostics never echo
// sensitive option values such as --note=<secret> or -note=<secret> (F02).
func findMisplacedFlag(fs *flag.FlagSet, rawArgs []string) (string, bool) {
	pos := fs.Args()
	if len(pos) == 0 || terminatedByDoubleDash(fs, rawArgs) {
		return "", false
	}
	for _, tok := range pos {
		if len(tok) < 2 || tok[0] != '-' {
			continue
		}
		trimmed := tok[1:]
		if strings.HasPrefix(trimmed, "-") {
			trimmed = trimmed[1:]
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "-") {
			continue
		}
		name := trimmed
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		if name == "" {
			continue
		}
		flagOnly := tok
		if eq := strings.IndexByte(flagOnly, '='); eq >= 0 {
			flagOnly = flagOnly[:eq]
		}
		if name == "h" || name == "help" || fs.Lookup(name) != nil {
			return flagOnly, true
		}
	}
	return "", false
}

// parseSubcommandFlags suppresses raw unsanitized stdlib flag output during
// parsing, renders usage only for explicit --help/-h, and emits a terminal-
// sanitized diagnostic on parse errors (F03, FR-36).
func parseSubcommandFlags(fs *flag.FlagSet, args []string, cmdLabel string, ioCfg IO) (help bool, ok bool) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(ioCfg.Stderr)
			if fs.Usage != nil {
				fs.Usage()
			}
			return true, false
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdLabel, SanitizeError(err))
		return false, false
	}
	return false, true
}

// reportUnexpectedPositionalArgs emits an actionable diagnostic without echoing
// raw positional argument vectors or option values (F02, F03, SEC-05).
func reportUnexpectedPositionalArgs(fs *flag.FlagSet, rawArgs []string, cmdLabel string, ioCfg IO) {
	if tok, ok := findMisplacedFlag(fs, rawArgs); ok {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: unexpected positional arguments (%d, including misplaced flag %s); place all flags directly after 'alchat %s'\n",
			cmdLabel, fs.NArg(), sanitizeTerminalInline(tok), cmdLabel)
		return
	}
	fmt.Fprintf(ioCfg.Stderr, "alchat %s: unexpected positional arguments (%d); this command accepts flags only\n", cmdLabel, fs.NArg())
}

// validatePostAck verifies that a PostResponse carries a usable, consistent
// acknowledgement before constructing a receipt or follow-up Wait cursor (F04).
func validatePostAck(resp *agentlivev1.PostResponse, expectedRoom, submittedOpID string) error {
	if resp == nil || resp.GetMessage() == nil {
		return errors.New("incomplete post acknowledgement: missing message")
	}
	seq := resp.GetMessage().GetSeq()
	epoch := strings.TrimSpace(resp.GetEpochId())
	if seq < 1 && epoch == "" {
		return errors.New("incomplete post acknowledgement: missing message seq and epoch_id")
	}
	if seq < 1 {
		return errors.New("incomplete post acknowledgement: missing or zero message seq")
	}
	if epoch == "" {
		return errors.New("incomplete post acknowledgement: missing epoch_id")
	}
	if msgRoom := strings.TrimSpace(resp.GetMessage().GetRoom()); msgRoom != "" && msgRoom != expectedRoom {
		return fmt.Errorf("inconsistent post acknowledgement: returned room %q does not match requested room %q", msgRoom, expectedRoom)
	}
	if submittedOpID != "" {
		if respOpID := strings.TrimSpace(resp.GetMessage().GetOpId()); respOpID != "" && respOpID != submittedOpID {
			return errors.New("inconsistent post acknowledgement: returned op_id does not match submitted op_id")
		}
	}
	return nil
}

func readMessageText(positional []string, stdinFlag bool, ioCfg IO) (string, error) {
	if stdinFlag && len(positional) > 0 {
		return "", errors.New("conflicting inputs: cannot combine --stdin with positional message text")
	}
	if len(positional) > 0 {
		text := strings.Join(positional, " ")
		if strings.TrimSpace(text) == "" {
			return "", errors.New("message text must be non-empty")
		}
		return text, nil
	}
	if !stdinFlag && ioCfg.IsStdinTTY() {
		return "", errors.New("message text is required (pass inline text, --stdin, or pipe stdin)")
	}
	raw, err := io.ReadAll(io.LimitReader(ioCfg.Stdin, maxStdinTextBytes+1))
	if err != nil {
		return "", fmt.Errorf("read message text from stdin: %w", err)
	}
	if len(raw) > maxStdinTextBytes {
		return "", fmt.Errorf("stdin message exceeds maximum supported size (%d bytes)", hub.HardMaxMsgBytes)
	}
	text := string(raw)
	text = strings.TrimSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\r")
	if strings.TrimSpace(text) == "" {
		return "", errors.New("message text from stdin must be non-empty")
	}
	return text, nil
}

func signalContext() (context.Context, func(), func() os.Signal) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	var (
		mu      sync.Mutex
		lastSig os.Signal
		once    sync.Once
	)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-sigCh:
			mu.Lock()
			lastSig = sig
			mu.Unlock()
			cancel()
		case <-done:
		}
	}()

	stop := func() {
		once.Do(func() {
			signal.Stop(sigCh)
			close(done)
			cancel()
		})
	}
	gotSig := func() os.Signal {
		mu.Lock()
		defer mu.Unlock()
		return lastSig
	}
	return ctx, stop, gotSig
}

// closeConnOnCancel closes conn immediately if ctx is canceled (e.g. SIGINT),
// ensuring the daemon observes immediate AF_UNIX disconnect for FR-20.
func closeConnOnCancel(ctx context.Context, conn *chatConn) func() {
	done := make(chan struct{})
	var closeOnce sync.Once
	go func() {
		select {
		case <-ctx.Done():
			closeOnce.Do(func() {
				if conn != nil {
					conn.Close()
				}
			})
		case <-done:
		}
	}()
	return func() {
		close(done)
		closeOnce.Do(func() {
			if conn != nil {
				conn.Close()
			}
		})
	}
}

func signalExitCode(sig os.Signal) int {
	if s, ok := sig.(syscall.Signal); ok {
		return 128 + int(s)
	}
	return 130
}

func buildRoomCursors(rooms []string, since sinceSpec, cf *CursorFile, cfExisted bool) []*agentlivev1.RoomCursor {
	out := make([]*agentlivev1.RoomCursor, len(rooms))
	for i, room := range rooms {
		rc := &agentlivev1.RoomCursor{Room: room}
		if since.set {
			rc.Since = since.since
			rc.FromLatest = since.fromLatest
		} else if cfExisted && cf != nil {
			if savedSeq, ok := cf.Cursors[room]; ok {
				rc.Since = savedSeq
			}
		}
		out[i] = rc
	}
	return out
}

func persistCursorProgress(cursorPath string, cf *CursorFile, epochID string, updates map[string]uint64) error {
	if cursorPath == "" {
		return nil
	}
	if cf == nil {
		cf = NewCursorFile()
	}
	if cf.EpochID != "" && epochID != "" && cf.EpochID != epochID {
		cf.Cursors = make(map[string]uint64, len(updates))
	}
	if epochID != "" {
		cf.EpochID = epochID
	}
	if cf.Cursors == nil {
		cf.Cursors = make(map[string]uint64, len(updates))
	}
	for room, seq := range updates {
		cf.Cursors[room] = seq
	}
	return SaveCursorFile(cursorPath, cf)
}

func extractWaitCursorUpdates(resp *agentlivev1.WaitResponse) map[string]uint64 {
	updates := make(map[string]uint64)
	for room, cs := range resp.GetCursors() {
		if cs != nil && room != "" {
			updates[room] = cs.GetNextSeq()
		}
	}
	if len(updates) == 0 && resp.GetRoom() != "" {
		updates[resp.GetRoom()] = resp.GetNextSeq()
	}
	return updates
}

func buildWaitOutput(resp *agentlivev1.WaitResponse, singleRoom bool, posted *postedMetaJSON) waitOutputJSON {
	out := waitOutputJSON{
		Status:      protoStatusString(resp.GetStatus()),
		EpochID:     resp.GetEpochId(),
		Evicted:     resp.GetEvicted(),
		CursorReset: resp.GetCursorReset(),
		HasMore:     resp.GetHasMore(),
		Posted:      posted,
		Messages:    messagesToJSON(resp.GetMessages()),
		Peers:       peersToJSON(resp.GetPeers()),
		Cursors:     cursorsMapToJSON(resp.GetCursors()),
	}
	if posted != nil {
		out.Destination = posted.Destination
	}
	if singleRoom || resp.GetRoom() != "" {
		out.Room = resp.GetRoom()
		oldest := resp.GetOldestSeq()
		latest := resp.GetLatestSeq()
		next := resp.GetNextSeq()
		out.OldestSeq = &oldest
		out.LatestSeq = &latest
		out.NextSeq = &next
	}
	return out
}

func isConfirmedPostRejection(err error) bool {
	if err == nil {
		return false
	}
	switch status.Code(err) {
	case codes.InvalidArgument,
		codes.PermissionDenied,
		codes.Unauthenticated,
		codes.ResourceExhausted,
		codes.FailedPrecondition,
		codes.Unimplemented,
		codes.NotFound,
		codes.AlreadyExists:
		return true
	default:
		return false
	}
}

func buildAskRecoveryOptions(cleanRoom, fromHandle, onlyTo string, includeBroadcast bool, cursorFile string, limitU32 uint32, cfg resolvedClientConfig, common clientFlagValues, setFlags map[string]bool) askRecoveryOptions {
	opts := askRecoveryOptions{
		Room:             cleanRoom,
		From:             fromHandle,
		OnlyTo:           onlyTo,
		IncludeBroadcast: includeBroadcast,
		CursorFile:       cursorFile,
		Limit:            limitU32,
		Peer:             cfg.peer,
		DirectBroker:     cfg.directBroker,
	}
	if setFlags["config"] {
		opts.ConfigPath = strings.TrimSpace(common.configPath)
	}
	if setFlags["config-dir"] {
		opts.ConfigDir = strings.TrimSpace(common.configDir)
	}
	if setFlags["socket"] {
		opts.Socket = strings.TrimSpace(common.socket)
	}
	if setFlags["key"] {
		opts.KeyID = strings.TrimSpace(common.keyID)
	} else if cfg.hasAuthenticatedLocalKey() {
		opts.KeyID = cfg.keyID
	}
	if setFlags["insecure-no-auth"] && common.insecureNoAuth {
		opts.InsecureNoAuth = true
	}
	return opts
}

// RunSay implements `alchat say` (FR-16, FR-19).
func RunSay(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("say", flag.ContinueOnError)

	var (
		common         clientFlagValues
		room           string
		from           string
		to             string
		kindStr        string
		replyTo        uint64
		opID           string
		note           string
		leave          bool
		allowSensitive bool
		stdinFlag      bool
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Target room slug (required)")
	fs.StringVar(&from, "from", "", "Sender handle (env: ALCHAT_FROM; default: authenticated local key_id)")
	fs.StringVar(&to, "to", "", "Optional target peer handle")
	fs.StringVar(&kindStr, "kind", "chat", "Message kind: chat, question, decision, status, or handoff")
	fs.Uint64Var(&replyTo, "reply-to", 0, "Optional sequence number being replied to")
	fs.StringVar(&opID, "op-id", "", "Optional idempotency token (auto-generated when omitted)")
	fs.StringVar(&note, "note", "", "Optional short presence status note (<= 120 bytes)")
	fs.BoolVar(&leave, "leave", false, "Clear caller presence immediately after posting")
	fs.BoolVar(&allowSensitive, "allow-sensitive", false, "Override client-side secret-pattern guard for sanitized examples/tests")
	fs.BoolVar(&stdinFlag, "stdin", false, "Read multiline message text from stdin")

	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintln(out, "Usage: alchat say [flags] [text]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Posts a signed message to a room. Place all flags before positional message text")
		fmt.Fprintln(out, "(or use -- before literal text).")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Receipt & idempotency notes:")
		fmt.Fprintln(out, "  delivered_to reports the count of other listening presence entries observed")
		fmt.Fprintln(out, "  when the hub accepted a new message (not woken waiters or recipient ack);")
		fmt.Fprintln(out, "  deduplicated replays return delivered_to=0.")
		fmt.Fprintln(out, "  If --op-id is omitted, alchat say generates one before Post. On post-dispatch")
		fmt.Fprintln(out, "  transport or acknowledgement uncertainty, say fails closed without auto-retry,")
		fmt.Fprintln(out, "  emitting post_ack_uncertain with uncertain=true, op_id, room, and destination")
		fmt.Fprintln(out, "  (dedup window is per-room, per-epoch, bounded 256-entry LRU).")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Flags:")
		fs.PrintDefaults()
	}

	if help, ok := parseSubcommandFlags(fs, args, "say", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if tok, ok := findMisplacedFlag(fs, args); ok {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: misplaced flag %s after message text\nPlace flags before the message, or use -- before literal text.\n", sanitizeTerminalInline(tok))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}
	if err := hub.ValidateRoom(strings.TrimSpace(room)); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: --room: %s\n", SanitizeError(err))
		return 1
	}
	fromHandle, _, err := resolveFromHandle(setFlags["from"], from, cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}
	kind, err := parseProtoKind(kindStr)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}
	text, err := readMessageText(fs.Args(), stdinFlag, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}

	// FR-19 / FR-36: Fail closed BEFORE unlocking/dialing if text or --note matches a secret pattern.
	if err := CheckSensitiveText(text, allowSensitive); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}
	if err := CheckSensitiveNote(note, allowSensitive, true); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}

	// Ensure op_id is established before Post so uncertain post-dispatch errors
	// always report an idempotency token for inspection and safe manual retry.
	cleanRoom := strings.TrimSpace(room)
	cleanOpID := strings.TrimSpace(opID)
	if cleanOpID == "" {
		cleanOpID, err = generateAskOpID()
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat say: generate op_id: %s\n", SanitizeError(err))
			return 1
		}
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, gotSig := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	dest := effectiveDestination(cfg)
	recoveryOpts := buildAskRecoveryOptions(cleanRoom, fromHandle, "", false, "", 0, cfg, common, setFlags)
	emitSayUncertain := func(postErr error, sig os.Signal) int {
		inspectArgs := buildAskInspectArgs(recoveryOpts)
		inspectHint := formatShellCommand(inspectArgs)
		retryArgs := buildSayRetryArgs(recoveryOpts, cleanOpID)
		retryHint := formatShellCommand(retryArgs)
		uncertain := sayUncertainJSON{
			Status:      "post_ack_uncertain",
			Uncertain:   true,
			Error:       SanitizeError(postErr),
			Room:        cleanRoom,
			OpID:        cleanOpID,
			Destination: dest,
			InspectHint: inspectHint,
			InspectArgs: inspectArgs,
			RetryHint:   retryHint,
			RetryArgs:   retryArgs,
		}
		var writeErr error
		if cfg.format == FormatHuman {
			writeErr = printHumanSayUncertain(ioCfg.Stdout, uncertain)
		} else {
			writeErr = writeJSON(ioCfg.Stdout, uncertain)
		}
		if writeErr != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat say: uncertain post outcome and failed to write stdout receipt (%s): room=%s op_id=%s destination=%s uncertain=true inspect=%s retry=%s err=%s\n",
				SanitizeError(writeErr),
				sanitizeTerminalInline(cleanRoom),
				sanitizeTerminalInline(cleanOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(inspectHint),
				sanitizeTerminalInline(retryHint),
				SanitizeError(postErr),
			)
		} else {
			fmt.Fprintf(ioCfg.Stderr, "alchat say: uncertain post outcome (room=%s op_id=%s destination=%s uncertain=true; do not retry blindly — inspect via '%s' or manually retry with '--op-id %s'): %s\n",
				sanitizeTerminalInline(cleanRoom),
				sanitizeTerminalInline(cleanOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(inspectHint),
				sanitizeTerminalInline(cleanOpID),
				SanitizeError(postErr),
			)
		}
		if sig != nil {
			return signalExitCode(sig)
		}
		return 1
	}

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.Post(rpcCtx, &agentlivev1.PostRequest{
		Room:    cleanRoom,
		From:    fromHandle,
		To:      strings.TrimSpace(to),
		Text:    text,
		Kind:    kind,
		ReplyTo: replyTo,
		OpId:    cleanOpID,
		Note:    note,
		Leave:   leave,
		Peer:    cfg.peer,
	})
	if err != nil {
		sig := gotSig()
		if sig == nil && isConfirmedPostRejection(err) {
			fmt.Fprintf(ioCfg.Stderr, "alchat say: %s\n", SanitizeError(err))
			return 1
		}
		return emitSayUncertain(err, sig)
	}
	if ackErr := validatePostAck(resp, cleanRoom, cleanOpID); ackErr != nil {
		return emitSayUncertain(ackErr, nil)
	}

	msgJSON := messageToJSON(resp.GetMessage())
	if msgJSON != nil && msgJSON.OpID == "" {
		msgJSON.OpID = cleanOpID
	}
	out := sayOutputJSON{
		Status:       "ok",
		EpochID:      resp.GetEpochId(),
		Destination:  dest,
		Deduplicated: resp.GetDeduplicated(),
		DeliveredTo:  resp.GetDeliveredTo(),
		Message:      msgJSON,
		Peers:        peersToJSON(resp.GetPeers()),
	}
	if cfg.format == FormatHuman {
		if out.Message != nil {
			if err := printHumanMessage(ioCfg.Stdout, *out.Message); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat say: write output: %s\n", SanitizeError(err))
				return 1
			}
		}
		if _, err := fmt.Fprintf(ioCfg.Stdout, "destination=%s delivered_to=%d (listening peers at accept; 0 on deduplicated replay) deduplicated=%t epoch=%s\n",
			out.Destination.humanLabel(), out.DeliveredTo, out.Deduplicated, sanitizeTerminalInline(out.EpochID)); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat say: write output: %s\n", SanitizeError(err))
			return 1
		}
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat say: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}

// RunWait implements `alchat wait` (FR-16, FR-17, FR-18, FR-20).
func RunWait(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)

	var (
		common           clientFlagValues
		room             string
		roomsCSV         string
		from             string
		sinceStr         string
		cursorFile       string
		epoch            string
		timeoutStr       string
		limit            uint
		excludeSelf      bool
		onlyTo           string
		includeBroadcast bool
		note             string
		strictExit       bool
		timeoutExitCode  int
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Single room slug to wait on")
	fs.StringVar(&roomsCSV, "rooms", "", "Comma-separated room slugs for multi-room wait")
	fs.StringVar(&from, "from", "", "Waiter handle (env: ALCHAT_FROM; default: authenticated local key_id)")
	fs.StringVar(&sinceStr, "since", "", "Starting sequence: 0, <N>, or latest")
	fs.StringVar(&cursorFile, "cursor-file", "", "Workspace-owned atomic JSON cursor file (mode 0600)")
	fs.StringVar(&epoch, "epoch", "", "Expected daemon epoch_id")
	fs.StringVar(&timeoutStr, "timeout", "30s", "Wait timeout in seconds (e.g. 120) or duration (e.g. 2m, 500ms)")
	fs.UintVar(&limit, "limit", 0, "Maximum messages to return (1..2147483647; omit for daemon default)")
	fs.BoolVar(&excludeSelf, "exclude-self", false, "Ignore messages whose from matches --from")
	fs.StringVar(&onlyTo, "only-to", "", "Wake only on messages addressed to this handle")
	fs.BoolVar(&includeBroadcast, "include-broadcast", false, "When --only-to is set, also wake on untargeted broadcasts")
	fs.StringVar(&note, "note", "", "Optional short presence status note (<= 120 bytes)")
	fs.BoolVar(&strictExit, "strict-exit", false, "Exit 2 on clean timeout instead of harness-safe 0")
	fs.IntVar(&timeoutExitCode, "timeout-exit-code", -1, "Explicit exit code (0..255) on clean timeout")

	if help, ok := parseSubcommandFlags(fs, args, "wait", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "wait", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}
	if err := validateWaitExitFlags(strictExit, setFlags["timeout-exit-code"], timeoutExitCode); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}
	rooms, err := resolveRoomsSelection(room, setFlags["room"], roomsCSV, setFlags["rooms"])
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}
	fromHandle, _, err := resolveFromHandle(setFlags["from"], from, cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}
	// FR-36: Fail closed BEFORE unlocking/dialing if --note matches a secret pattern.
	if err := CheckSensitiveNote(note, false, false); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}

	var since sinceSpec
	if setFlags["since"] {
		since, err = parseSinceSpec(sinceStr)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
			return 1
		}
	}

	waitTimeout := defaultWaitTimeout
	if setFlags["timeout"] {
		waitTimeout, err = parseWaitTimeout(timeoutStr)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
			return 1
		}
	}
	limitU32, err := validateLimitFlag(setFlags["limit"], limit)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}

	var (
		cf        *CursorFile
		cfExisted bool
	)
	if setFlags["cursor-file"] {
		cursorFile = strings.TrimSpace(cursorFile)
		cf, cfExisted, err = LoadCursorFile(cursorFile)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
			return 1
		}
	}

	expectedEpoch := strings.TrimSpace(epoch)
	if !setFlags["epoch"] && cfExisted && cf.EpochID != "" {
		expectedEpoch = cf.EpochID
	}

	excludeFrom := ""
	if excludeSelf {
		excludeFrom = fromHandle
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, gotSig := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, waitTimeout+15*time.Second)
	defer cancel()

	resp, err := conn.client.Wait(rpcCtx, &agentlivev1.WaitRequest{
		Rooms:            buildRoomCursors(rooms, since, cf, cfExisted),
		From:             fromHandle,
		ExpectedEpoch:    expectedEpoch,
		TimeoutMs:        uint32(waitTimeout.Milliseconds()),
		Limit:            limitU32,
		ExcludeFrom:      excludeFrom,
		OnlyTo:           strings.TrimSpace(onlyTo),
		IncludeBroadcast: includeBroadcast,
		Note:             note,
		Peer:             cfg.peer,
	})
	if err != nil {
		if sig := gotSig(); sig != nil {
			return signalExitCode(sig)
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat wait: %s\n", SanitizeError(err))
		return 1
	}

	out := buildWaitOutput(resp, len(rooms) == 1, nil)
	if cfg.format == FormatHuman {
		if err := printHumanWait(ioCfg.Stdout, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: write output: %s\n", SanitizeError(err))
			return 1
		}
	} else {
		if err := writeJSON(ioCfg.Stdout, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: write output: %s\n", SanitizeError(err))
			return 1
		}
	}

	// Atomically advance cursor file ONLY AFTER stdout write succeeds, and ONLY
	// on ok or clean timeout (which may have advanced next_seq past filtered
	// chatter). Never overwrite on reset or shutting_down.
	if cursorFile != "" && (resp.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || resp.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT) {
		if err := persistCursorProgress(cursorFile, cf, resp.GetEpochId(), extractWaitCursorUpdates(resp)); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat wait: save cursor file: %s\n", SanitizeError(err))
			return 1
		}
	}
	return waitExitCode(resp.GetStatus(), strictExit, setFlags["timeout-exit-code"], timeoutExitCode)
}

// RunAsk implements `alchat ask` — sequential Post followed by Wait starting
// from the posted (epoch_id, seq) with exclude_from = from (zero self-echo).
// If Post succeeds and Wait fails or is interrupted, RunAsk emits a structured
// recoverable posted receipt so callers can resume waiting without re-posting
// duplicates (FR-16, FR-18, FR-19, FR-36, FR-37).
func RunAsk(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)

	var (
		common           clientFlagValues
		room             string
		from             string
		to               string
		kindStr          string
		replyTo          uint64
		opID             string
		note             string
		timeoutStr       string
		limit            uint
		cursorFile       string
		onlyTo           string
		includeBroadcast bool
		allowSensitive   bool
		stdinFlag        bool
		strictExit       bool
		timeoutExitCode  int
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Target room slug (required)")
	fs.StringVar(&from, "from", "", "Sender/waiter handle (env: ALCHAT_FROM; default: authenticated local key_id)")
	fs.StringVar(&to, "to", "", "Optional target peer handle")
	fs.StringVar(&kindStr, "kind", "question", "Message kind: chat, question, decision, status, or handoff")
	fs.Uint64Var(&replyTo, "reply-to", 0, "Optional sequence number being replied to")
	fs.StringVar(&opID, "op-id", "", "Optional idempotency token")
	fs.StringVar(&note, "note", "", "Optional short presence status note (<= 120 bytes)")
	fs.StringVar(&timeoutStr, "timeout", "30s", "Wait timeout in seconds (e.g. 120) or duration (e.g. 2m, 500ms)")
	fs.UintVar(&limit, "limit", 0, "Maximum reply messages to return (1..2147483647; omit for daemon default)")
	fs.StringVar(&cursorFile, "cursor-file", "", "Workspace-owned atomic JSON cursor file (mode 0600)")
	fs.StringVar(&onlyTo, "only-to", "", "Wake only on replies addressed to this handle")
	fs.BoolVar(&includeBroadcast, "include-broadcast", false, "When --only-to is set, also wake on untargeted broadcasts")
	fs.BoolVar(&allowSensitive, "allow-sensitive", false, "Override client-side secret-pattern guard for sanitized examples/tests")
	fs.BoolVar(&stdinFlag, "stdin", false, "Read multiline message text from stdin")
	fs.BoolVar(&strictExit, "strict-exit", false, "Exit 2 on clean timeout instead of harness-safe 0")
	fs.IntVar(&timeoutExitCode, "timeout-exit-code", -1, "Explicit exit code (0..255) on clean timeout")

	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintln(out, "Usage: alchat ask [flags] [text]")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Sequentially executes Post followed by Wait starting from the posted")
		fmt.Fprintln(out, "(epoch_id, seq) cursor with exclude_from = --from (zero self-echo).")
		fmt.Fprintln(out, "Place all flags before positional message text (or use -- before literal text).")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Partial-failure recovery (FR-37): ask is not a single distributed transaction.")
		fmt.Fprintln(out, "delivered_to reports listening presence entries observed when the hub accepted")
		fmt.Fprintln(out, "the message (not woken waiters or recipient ack; 0 on deduplicated replay).")
		fmt.Fprintln(out, "If Post succeeds and Wait fails or is interrupted, ask emits a structured")
		fmt.Fprintln(out, "posted_but_wait_failed receipt carrying posted (epoch_id, seq, op_id, destination)")
		fmt.Fprintln(out, "and resume_hint/resume_args so callers resume with 'alchat wait' without re-posting.")
		fmt.Fprintln(out, "If Post returns an incomplete or inconsistent acknowledgement, ask fails closed")
		fmt.Fprintln(out, "with post_ack_uncertain and advises inspection via 'alchat read --tail'.")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Flags:")
		fs.PrintDefaults()
	}

	if help, ok := parseSubcommandFlags(fs, args, "ask", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if tok, ok := findMisplacedFlag(fs, args); ok {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: misplaced flag %s after message text\nPlace flags before the message, or use -- before literal text.\n", sanitizeTerminalInline(tok))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	if err := validateWaitExitFlags(strictExit, setFlags["timeout-exit-code"], timeoutExitCode); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	cleanRoom := strings.TrimSpace(room)
	if err := hub.ValidateRoom(cleanRoom); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: --room: %s\n", SanitizeError(err))
		return 1
	}
	fromHandle, _, err := resolveFromHandle(setFlags["from"], from, cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	kind, err := parseProtoKind(kindStr)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	waitTimeout := defaultWaitTimeout
	if setFlags["timeout"] {
		waitTimeout, err = parseWaitTimeout(timeoutStr)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
			return 1
		}
	}
	limitU32, err := validateLimitFlag(setFlags["limit"], limit)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	text, err := readMessageText(fs.Args(), stdinFlag, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}

	// FR-19 / FR-36: Fail closed BEFORE unlocking/dialing/posting if text or --note matches a secret pattern.
	if err := CheckSensitiveText(text, allowSensitive); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	if err := CheckSensitiveNote(note, allowSensitive, true); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}

	// FR-37: Ensure op_id is established before Post so partial-failure receipts
	// always include the idempotency token used for both local and remote posts.
	cleanOpID := strings.TrimSpace(opID)
	if cleanOpID == "" {
		cleanOpID, err = generateAskOpID()
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: generate op_id: %s\n", SanitizeError(err))
			return 1
		}
	}

	var cf *CursorFile
	if setFlags["cursor-file"] {
		cursorFile = strings.TrimSpace(cursorFile)
		cf, _, err = LoadCursorFile(cursorFile)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
			return 1
		}
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, gotSig := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	dest := effectiveDestination(cfg)
	recoveryOpts := buildAskRecoveryOptions(cleanRoom, fromHandle, strings.TrimSpace(onlyTo), includeBroadcast, cursorFile, limitU32, cfg, common, setFlags)

	emitUncertainAck := func(ackErr error) int {
		inspectArgs := buildAskInspectArgs(recoveryOpts)
		inspectHint := formatShellCommand(inspectArgs)
		uncertain := askWaitFailedJSON{
			Status:      "post_ack_uncertain",
			Error:       ackErr.Error(),
			Room:        cleanRoom,
			OpID:        cleanOpID,
			Destination: dest,
			InspectHint: inspectHint,
			InspectArgs: inspectArgs,
		}
		var writeErr error
		if cfg.format == FormatHuman {
			writeErr = printHumanAskWaitFailed(ioCfg.Stdout, uncertain)
		} else {
			writeErr = writeJSON(ioCfg.Stdout, uncertain)
		}
		if writeErr != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: failed to write uncertain-ack receipt to stdout (%s); recoverable metadata: status=%s room=%s op_id=%s destination=%s inspect=%s; ack_error=%s\n",
				SanitizeError(writeErr),
				sanitizeTerminalInline(uncertain.Status),
				sanitizeTerminalInline(cleanRoom),
				sanitizeTerminalInline(cleanOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(inspectHint),
				SanitizeError(ackErr),
			)
		} else {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: post acknowledgement incomplete or inconsistent (room=%s op_id=%s destination=%s; do not repost, inspect with '%s'): %s\n",
				sanitizeTerminalInline(cleanRoom),
				sanitizeTerminalInline(cleanOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(inspectHint),
				SanitizeError(ackErr),
			)
		}
		return 1
	}

	postCtx, postCancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	postResp, err := conn.client.Post(postCtx, &agentlivev1.PostRequest{
		Room:    cleanRoom,
		From:    fromHandle,
		To:      strings.TrimSpace(to),
		Text:    text,
		Kind:    kind,
		ReplyTo: replyTo,
		OpId:    cleanOpID,
		Note:    note,
		Peer:    cfg.peer,
	})
	postCancel()
	if err != nil {
		if sig := gotSig(); sig != nil {
			return signalExitCode(sig)
		}
		// F04: codes.DataLoss indicates a remote C2 HTTP 200/201 returned an
		// incomplete or inconsistent acknowledgement after dispatch; fail closed
		// without entering Wait or auto-reposting, preserving submitted op_id.
		if status.Code(err) == codes.DataLoss {
			return emitUncertainAck(err)
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat ask: post failed: %s\n", SanitizeError(err))
		return 1
	}
	if ackErr := validatePostAck(postResp, cleanRoom, cleanOpID); ackErr != nil {
		return emitUncertainAck(ackErr)
	}

	postedMsg := postResp.GetMessage()
	postedSeq := postedMsg.GetSeq()
	postedEpoch := strings.TrimSpace(postResp.GetEpochId())
	// Always preserve the caller's submitted op_id (validated equal when returned).
	effectiveOpID := cleanOpID
	postedMsgJSON := messageToJSON(postedMsg)
	if postedMsgJSON != nil && postedMsgJSON.OpID == "" {
		postedMsgJSON.OpID = effectiveOpID
	}
	postedMeta := &postedMetaJSON{
		Seq:          postedSeq,
		Room:         cleanRoom,
		OpID:         effectiveOpID,
		Message:      postedMsgJSON,
		EpochID:      postedEpoch,
		Destination:  dest,
		Deduplicated: postResp.GetDeduplicated(),
		DeliveredTo:  postResp.GetDeliveredTo(),
	}

	waitCtx, waitCancel := context.WithTimeout(sigCtx, waitTimeout+15*time.Second)
	waitResp, err := conn.client.Wait(waitCtx, &agentlivev1.WaitRequest{
		Rooms: []*agentlivev1.RoomCursor{{
			Room:  cleanRoom,
			Since: postedSeq,
		}},
		From:             fromHandle,
		ExpectedEpoch:    postedEpoch,
		TimeoutMs:        uint32(waitTimeout.Milliseconds()),
		Limit:            limitU32,
		ExcludeFrom:      fromHandle, // Guarantees zero self-echo (Known-Bad Control 3c).
		OnlyTo:           strings.TrimSpace(onlyTo),
		IncludeBroadcast: includeBroadcast,
		Note:             note,
		Peer:             cfg.peer,
	})
	waitCancel()
	if err != nil {
		// FR-37: Post succeeded and Wait failed or was interrupted; emit a
		// recoverable structured posted receipt preserving all routing,
		// transport, and wait-selection flags so callers resume waiting
		// instead of re-posting duplicates.
		sig := gotSig()
		waitErrMsg := err.Error()
		if sig != nil {
			waitErrMsg = fmt.Sprintf("interrupted by signal %s: %v", sig, err)
		}
		recoveryOpts.Seq = postedSeq
		recoveryOpts.EpochID = postedEpoch
		resumeArgs := buildAskResumeArgs(recoveryOpts)
		resumeHint := formatShellCommand(resumeArgs)
		partial := askWaitFailedJSON{
			Status:      "posted_but_wait_failed",
			Error:       waitErrMsg,
			Interrupted: sig != nil,
			EpochID:     postedEpoch,
			Room:        cleanRoom,
			OpID:        effectiveOpID,
			Destination: dest,
			Posted:      postedMeta,
			ResumeHint:  resumeHint,
			ResumeArgs:  resumeArgs,
		}
		var writeErr error
		if cfg.format == FormatHuman {
			writeErr = printHumanAskWaitFailed(ioCfg.Stdout, partial)
		} else {
			writeErr = writeJSON(ioCfg.Stdout, partial)
		}
		if writeErr != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: failed to write partial-delivery receipt to stdout (%s); recoverable receipt: status=%s room=%s seq=%d epoch=%s op_id=%s destination=%s resume=%s; wait_error=%s\n",
				SanitizeError(writeErr),
				sanitizeTerminalInline(partial.Status),
				sanitizeTerminalInline(cleanRoom),
				postedSeq,
				sanitizeTerminalInline(postedEpoch),
				sanitizeTerminalInline(effectiveOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(resumeHint),
				sanitizeTerminalInline(RedactSensitiveText(waitErrMsg)),
			)
		} else {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: post succeeded (room=%s seq=%d epoch=%s op_id=%s destination=%s) but wait failed: %s\n",
				sanitizeTerminalInline(cleanRoom),
				postedSeq,
				sanitizeTerminalInline(postedEpoch),
				sanitizeTerminalInline(effectiveOpID),
				dest.humanLabel(),
				sanitizeTerminalInline(RedactSensitiveText(waitErrMsg)),
			)
		}
		if sig != nil {
			return signalExitCode(sig)
		}
		return 1
	}

	out := buildWaitOutput(waitResp, true, postedMeta)
	if cfg.format == FormatHuman {
		if err := printHumanWait(ioCfg.Stdout, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: write output: %s\n", SanitizeError(err))
			return 1
		}
	} else {
		if err := writeJSON(ioCfg.Stdout, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: write output: %s\n", SanitizeError(err))
			return 1
		}
	}

	if cursorFile != "" && (waitResp.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || waitResp.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT) {
		if err := persistCursorProgress(cursorFile, cf, waitResp.GetEpochId(), extractWaitCursorUpdates(waitResp)); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat ask: save cursor file: %s\n", SanitizeError(err))
			return 1
		}
	}
	return waitExitCode(waitResp.GetStatus(), strictExit, setFlags["timeout-exit-code"], timeoutExitCode)
}

// RunWatch implements `alchat watch` — continuous signed NDJSON streaming (FR-16, FR-18, FR-20).
func RunWatch(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)

	var (
		common           clientFlagValues
		room             string
		roomsCSV         string
		from             string
		sinceStr         string
		cursorFile       string
		epoch            string
		excludeSelf      bool
		onlyTo           string
		includeBroadcast bool
		note             string
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Single room slug to watch")
	fs.StringVar(&roomsCSV, "rooms", "", "Comma-separated room slugs for multi-room watch")
	fs.StringVar(&from, "from", "", "Watcher handle (env: ALCHAT_FROM; default: authenticated local key_id)")
	fs.StringVar(&sinceStr, "since", "", "Starting sequence: 0, <N>, or latest")
	fs.StringVar(&cursorFile, "cursor-file", "", "Workspace-owned atomic JSON cursor file (mode 0600)")
	fs.StringVar(&epoch, "epoch", "", "Expected daemon epoch_id")
	fs.BoolVar(&excludeSelf, "exclude-self", false, "Ignore messages whose from matches --from")
	fs.StringVar(&onlyTo, "only-to", "", "Stream only messages addressed to this handle")
	fs.BoolVar(&includeBroadcast, "include-broadcast", false, "When --only-to is set, also stream untargeted broadcasts")
	fs.StringVar(&note, "note", "", "Optional short presence status note (<= 120 bytes)")

	if help, ok := parseSubcommandFlags(fs, args, "watch", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "watch", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}
	rooms, err := resolveRoomsSelection(room, setFlags["room"], roomsCSV, setFlags["rooms"])
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}
	fromHandle, _, err := resolveFromHandle(setFlags["from"], from, cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}
	// FR-36: Fail closed BEFORE unlocking/dialing if --note matches a secret pattern.
	if err := CheckSensitiveNote(note, false, false); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}

	var since sinceSpec
	if setFlags["since"] {
		since, err = parseSinceSpec(sinceStr)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
			return 1
		}
	}

	var (
		cf        *CursorFile
		cfExisted bool
	)
	if setFlags["cursor-file"] {
		cursorFile = strings.TrimSpace(cursorFile)
		cf, cfExisted, err = LoadCursorFile(cursorFile)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
			return 1
		}
	}

	expectedEpoch := strings.TrimSpace(epoch)
	if !setFlags["epoch"] && cfExisted && cf.EpochID != "" {
		expectedEpoch = cf.EpochID
	}

	excludeFrom := ""
	if excludeSelf {
		excludeFrom = fromHandle
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, gotSig := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	req := &agentlivev1.WatchRequest{
		Rooms:            buildRoomCursors(rooms, since, cf, cfExisted),
		From:             fromHandle,
		ExpectedEpoch:    expectedEpoch,
		ExcludeFrom:      excludeFrom,
		OnlyTo:           strings.TrimSpace(onlyTo),
		IncludeBroadcast: includeBroadcast,
		Note:             note,
		Peer:             cfg.peer,
	}

	handleEvent := func(ev *agentlivev1.WatchEvent) (int, bool) {
		out := watchEventJSON{
			Status:      protoStatusString(ev.GetStatus()),
			EpochID:     ev.GetEpochId(),
			Message:     messageToJSON(ev.GetMessage()),
			Cursor:      cursorStateToJSON(ev.GetCursor()),
			Evicted:     ev.GetEvicted(),
			CursorReset: ev.GetCursorReset(),
		}
		if cfg.format == FormatHuman {
			if out.Message != nil {
				if err := printHumanMessage(ioCfg.Stdout, *out.Message); err != nil {
					fmt.Fprintf(ioCfg.Stderr, "alchat watch: write output: %s\n", SanitizeError(err))
					return 1, true
				}
			} else {
				if _, err := fmt.Fprintf(ioCfg.Stdout, "status=%s epoch=%s cursor_reset=%t\n",
					sanitizeTerminalInline(out.Status), sanitizeTerminalInline(out.EpochID), out.CursorReset); err != nil {
					fmt.Fprintf(ioCfg.Stderr, "alchat watch: write output: %s\n", SanitizeError(err))
					return 1, true
				}
			}
		} else {
			if err := writeJSON(ioCfg.Stdout, out); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat watch: write output: %s\n", SanitizeError(err))
				return 1, true
			}
		}

		if ev.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET ||
			ev.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
			return 3, true
		}

		// Persist cursor ONLY AFTER stdout write succeeds, advancing strictly to
		// the emitted message's seq (never jumping ahead to batch-end next_seq).
		if cursorFile != "" && ev.GetStatus() == agentlivev1.ResponseStatus_RESPONSE_STATUS_OK {
			updates := make(map[string]uint64)
			if msg := ev.GetMessage(); msg != nil && msg.GetRoom() != "" && msg.GetSeq() > 0 {
				updates[msg.GetRoom()] = msg.GetSeq()
			} else if cs := ev.GetCursor(); cs != nil && cs.GetRoom() != "" {
				updates[cs.GetRoom()] = cs.GetNextSeq()
			}
			if len(updates) > 0 {
				if err := persistCursorProgress(cursorFile, cf, ev.GetEpochId(), updates); err != nil {
					fmt.Fprintf(ioCfg.Stderr, "alchat watch: save cursor file: %s\n", SanitizeError(err))
					return 1, true
				}
			}
		}
		return 0, false
	}

	if conn.directProxy != nil {
		var exitCode int
		var errStopWatch = errors.New("stop watch")
		err = conn.directProxy.Watch(sigCtx, req, func(ev *agentlivev1.WatchEvent) error {
			code, done := handleEvent(ev)
			if done {
				exitCode = code
				return errStopWatch
			}
			return nil
		})
		if errors.Is(err, errStopWatch) {
			return exitCode
		}
		if err != nil {
			if gotSig() != nil || sigCtx.Err() != nil {
				return 0
			}
			fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
			return 1
		}
		return 0
	}

	var stream interface {
		Recv() (*agentlivev1.WatchEvent, error)
	}
	if conn.kp != nil {
		stream, err = grpcserver.WatchSigned(sigCtx, conn.client, conn.kp, req, nil)
	} else {
		stream, err = conn.client.Watch(sigCtx, req)
	}
	if err != nil {
		if gotSig() != nil {
			return 0
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
		return 1
	}

	for {
		ev, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || gotSig() != nil || sigCtx.Err() != nil {
				return 0
			}
			fmt.Fprintf(ioCfg.Stderr, "alchat watch: %s\n", SanitizeError(err))
			return 1
		}
		if code, done := handleEvent(ev); done {
			return code
		}
	}
}

// RunRead implements `alchat read` — strictly disambiguating Read (--since / --cursor-file)
// vs Tail (--tail <N>) (FR-09, FR-16, Known-Bad Control 3e).
func RunRead(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("read", flag.ContinueOnError)

	var (
		common     clientFlagValues
		room       string
		sinceStr   string
		tailN      int
		cursorFile string
		epoch      string
		limit      uint
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Target room slug (required)")
	fs.StringVar(&sinceStr, "since", "", "Read strictly after sequence: 0, <N>, or latest (mutually exclusive with --tail)")
	fs.IntVar(&tailN, "tail", 0, "Return most recent N messages oldest-to-newest (mutually exclusive with --since)")
	fs.StringVar(&cursorFile, "cursor-file", "", "Workspace-owned atomic JSON cursor file (mode 0600)")
	fs.StringVar(&epoch, "epoch", "", "Expected daemon epoch_id (for --since / --cursor-file reads)")
	fs.UintVar(&limit, "limit", 0, "Maximum messages to return for --since reads (1..2147483647; omit for daemon default)")

	if help, ok := parseSubcommandFlags(fs, args, "read", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "read", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
		return 1
	}
	cleanRoom := strings.TrimSpace(room)
	if err := hub.ValidateRoom(cleanRoom); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat read: --room: %s\n", SanitizeError(err))
		return 1
	}

	// Known-Bad Control 3e: strictly reject both --since and --tail, or neither.
	if setFlags["since"] && setFlags["tail"] {
		fmt.Fprintln(ioCfg.Stderr, "alchat read: conflicting flags: --since and --tail are mutually exclusive")
		return 1
	}
	if !setFlags["since"] && !setFlags["tail"] && !setFlags["cursor-file"] {
		fmt.Fprintln(ioCfg.Stderr, "alchat read: specify either --since 0|<N>|latest, --cursor-file <path>, or --tail <N>")
		return 1
	}
	var tailU32 uint32
	if setFlags["tail"] {
		tailU32, err = validateTailFlag(tailN)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
			return 1
		}
	}
	if setFlags["tail"] && setFlags["epoch"] {
		fmt.Fprintln(ioCfg.Stderr, "alchat read: --epoch cannot be combined with --tail (use --since or --cursor-file for epoch-checked reads)")
		return 1
	}
	if setFlags["tail"] && setFlags["limit"] {
		fmt.Fprintln(ioCfg.Stderr, "alchat read: --limit cannot be combined with --tail (--tail <N> already specifies the count)")
		return 1
	}
	limitU32, err := validateLimitFlag(setFlags["limit"], limit)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
		return 1
	}

	var (
		cf        *CursorFile
		cfExisted bool
	)
	if setFlags["cursor-file"] {
		cursorFile = strings.TrimSpace(cursorFile)
		cf, cfExisted, err = LoadCursorFile(cursorFile)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
			return 1
		}
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	var out readOutputJSON
	var respStatus agentlivev1.ResponseStatus

	if setFlags["tail"] {
		resp, err := conn.client.Tail(rpcCtx, &agentlivev1.TailRequest{
			Room:  cleanRoom,
			Limit: tailU32,
			Peer:  cfg.peer,
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
			return 1
		}
		respStatus = resp.GetStatus()
		out = readOutputJSON{
			Status:      protoStatusString(respStatus),
			EpochID:     resp.GetEpochId(),
			Room:        resp.GetRoom(),
			OldestSeq:   resp.GetOldestSeq(),
			LatestSeq:   resp.GetLatestSeq(),
			NextSeq:     resp.GetNextSeq(),
			Evicted:     resp.GetEvicted(),
			CursorReset: resp.GetCursorReset(),
			HasMore:     resp.GetHasMore(),
			Messages:    messagesToJSON(resp.GetMessages()),
			Peers:       peersToJSON(resp.GetPeers()),
		}
	} else {
		var since sinceSpec
		if setFlags["since"] {
			since, err = parseSinceSpec(sinceStr)
			if err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
				return 1
			}
		} else if cfExisted {
			if savedSeq, ok := cf.Cursors[cleanRoom]; ok {
				since = sinceSpec{set: true, since: savedSeq}
			}
		}
		expectedEpoch := strings.TrimSpace(epoch)
		if !setFlags["epoch"] && cfExisted && cf.EpochID != "" {
			expectedEpoch = cf.EpochID
		}
		resp, err := conn.client.Read(rpcCtx, &agentlivev1.ReadRequest{
			Room:          cleanRoom,
			Since:         since.since,
			FromLatest:    since.fromLatest,
			Limit:         limitU32,
			ExpectedEpoch: expectedEpoch,
			Peer:          cfg.peer,
		})
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: %s\n", SanitizeError(err))
			return 1
		}
		respStatus = resp.GetStatus()
		out = readOutputJSON{
			Status:      protoStatusString(respStatus),
			EpochID:     resp.GetEpochId(),
			Room:        resp.GetRoom(),
			OldestSeq:   resp.GetOldestSeq(),
			LatestSeq:   resp.GetLatestSeq(),
			NextSeq:     resp.GetNextSeq(),
			Evicted:     resp.GetEvicted(),
			CursorReset: resp.GetCursorReset(),
			HasMore:     resp.GetHasMore(),
			Messages:    messagesToJSON(resp.GetMessages()),
			Peers:       peersToJSON(resp.GetPeers()),
		}
	}

	if cfg.format == FormatHuman {
		for _, m := range out.Messages {
			if err := printHumanMessage(ioCfg.Stdout, m); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat read: write output: %s\n", SanitizeError(err))
				return 1
			}
		}
		if len(out.Messages) == 0 {
			if _, err := fmt.Fprintf(ioCfg.Stdout, "status=%s room=%s oldest=%d latest=%d next_seq=%d epoch=%s\n",
				sanitizeTerminalInline(out.Status), sanitizeTerminalInline(out.Room), out.OldestSeq, out.LatestSeq, out.NextSeq, sanitizeTerminalInline(out.EpochID)); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat read: write output: %s\n", SanitizeError(err))
				return 1
			}
		}
	} else {
		if err := writeJSON(ioCfg.Stdout, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: write output: %s\n", SanitizeError(err))
			return 1
		}
	}

	if cursorFile != "" && respStatus == agentlivev1.ResponseStatus_RESPONSE_STATUS_OK {
		if err := persistCursorProgress(cursorFile, cf, out.EpochID, map[string]uint64{cleanRoom: out.NextSeq}); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat read: save cursor file: %s\n", SanitizeError(err))
			return 1
		}
	}
	return readExitCode(respStatus)
}

// RunRooms implements `alchat rooms` (FR-16).
func RunRooms(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("rooms", flag.ContinueOnError)

	var common clientFlagValues
	registerClientFlags(fs, &common, true)

	if help, ok := parseSubcommandFlags(fs, args, "rooms", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "rooms", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat rooms: %s\n", SanitizeError(err))
		return 1
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat rooms: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.ListRooms(rpcCtx, &agentlivev1.ListRoomsRequest{Peer: cfg.peer})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat rooms: %s\n", SanitizeError(err))
		return 1
	}

	rooms := make([]roomSummaryJSON, 0, len(resp.GetRooms()))
	for _, r := range resp.GetRooms() {
		rooms = append(rooms, roomSummaryJSON{
			Room:          r.GetRoom(),
			Count:         r.GetCount(),
			OldestSeq:     r.GetOldestSeq(),
			LatestSeq:     r.GetLatestSeq(),
			PeerCount:     r.GetPeerCount(),
			IdleMS:        r.GetIdleMs(),
			BufferedBytes: r.GetBufferedBytes(),
		})
	}
	out := roomsOutputJSON{
		Status:  "ok",
		EpochID: resp.GetEpochId(),
		Rooms:   rooms,
	}
	if cfg.format == FormatHuman {
		if len(out.Rooms) == 0 {
			fmt.Fprintln(ioCfg.Stdout, "No active rooms.")
			return 0
		}
		for _, r := range out.Rooms {
			fmt.Fprintf(ioCfg.Stdout, "%s\tmsgs=%d\tseq=%d..%d\tpeers=%d\tidle_ms=%d\tbytes=%d\n",
				sanitizeTerminalInline(r.Room), r.Count, r.OldestSeq, r.LatestSeq, r.PeerCount, r.IdleMS, r.BufferedBytes)
		}
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat rooms: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}

// RunWho implements `alchat who` (FR-12, FR-16).
func RunWho(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("who", flag.ContinueOnError)

	var (
		common clientFlagValues
		room   string
	)
	registerClientFlags(fs, &common, true)
	fs.StringVar(&room, "room", "", "Target room slug (required)")

	if help, ok := parseSubcommandFlags(fs, args, "who", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "who", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat who: %s\n", SanitizeError(err))
		return 1
	}
	cleanRoom := strings.TrimSpace(room)
	if err := hub.ValidateRoom(cleanRoom); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat who: --room: %s\n", SanitizeError(err))
		return 1
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat who: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.Who(rpcCtx, &agentlivev1.WhoRequest{Room: cleanRoom, Peer: cfg.peer})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat who: %s\n", SanitizeError(err))
		return 1
	}

	out := whoOutputJSON{
		Status:  "ok",
		EpochID: resp.GetEpochId(),
		Room:    resp.GetRoom(),
		Peers:   peersToJSON(resp.GetPeers()),
	}
	if cfg.format == FormatHuman {
		if len(out.Peers) == 0 {
			fmt.Fprintf(ioCfg.Stdout, "No active peers in %s.\n", sanitizeTerminalInline(out.Room))
			return 0
		}
		for _, p := range out.Peers {
			if err := printHumanPeer(ioCfg.Stdout, p); err != nil {
				fmt.Fprintf(ioCfg.Stderr, "alchat who: write output: %s\n", SanitizeError(err))
				return 1
			}
		}
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat who: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}

// RunLeave implements `alchat leave` (FR-13, FR-16).
func RunLeave(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("leave", flag.ContinueOnError)

	var (
		common clientFlagValues
		room   string
		from   string
	)
	registerClientFlags(fs, &common, false)
	fs.StringVar(&room, "room", "", "Target room slug (required)")
	fs.StringVar(&from, "from", "", "Handle to clear presence for (env: ALCHAT_FROM; default: authenticated local key_id)")

	if help, ok := parseSubcommandFlags(fs, args, "leave", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "leave", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: %s\n", SanitizeError(err))
		return 1
	}
	cleanRoom := strings.TrimSpace(room)
	if err := hub.ValidateRoom(cleanRoom); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: --room: %s\n", SanitizeError(err))
		return 1
	}
	fromHandle, _, err := resolveFromHandle(setFlags["from"], from, cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: %s\n", SanitizeError(err))
		return 1
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.Leave(rpcCtx, &agentlivev1.LeaveRequest{
		Room: cleanRoom,
		From: fromHandle,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: %s\n", SanitizeError(err))
		return 1
	}

	out := leaveOutputJSON{
		Status:  "ok",
		EpochID: resp.GetEpochId(),
		Room:    cleanRoom,
		From:    fromHandle,
		Removed: resp.GetRemoved(),
	}
	if cfg.format == FormatHuman {
		fmt.Fprintf(ioCfg.Stdout, "leave room=%s from=%s removed=%t epoch=%s\n",
			sanitizeTerminalInline(out.Room), sanitizeTerminalInline(out.From), out.Removed, sanitizeTerminalInline(out.EpochID))
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat leave: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}

// RunClear implements `alchat clear` (FR-16, Known-Bad Control 3e).
func RunClear(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("clear", flag.ContinueOnError)

	var (
		common clientFlagValues
		room   string
		all    bool
	)
	registerClientFlags(fs, &common, false)
	fs.StringVar(&room, "room", "", "Single room slug to clear locally (mutually exclusive with --all)")
	fs.BoolVar(&all, "all", false, "Clear all rooms locally (mutually exclusive with --room)")

	if help, ok := parseSubcommandFlags(fs, args, "clear", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "clear", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat clear: %s\n", SanitizeError(err))
		return 1
	}
	// FR-16 / Known-Bad Control 3a: strictly reject --peer and --direct-broker, missing target, or conflicting target.
	if cfg.peer != "" || cfg.directBroker != "" {
		fmt.Fprintln(ioCfg.Stderr, "alchat clear: --peer and --direct-broker are not permitted (clear is strictly local-only)")
		return 1
	}
	if setFlags["room"] && all {
		fmt.Fprintln(ioCfg.Stderr, "alchat clear: conflicting flags: specify either --room <room> or --all, not both")
		return 1
	}
	if setFlags["room"] && strings.TrimSpace(room) == "" {
		fmt.Fprintln(ioCfg.Stderr, "alchat clear: --room must be non-empty")
		return 1
	}
	hasRoom := setFlags["room"] && strings.TrimSpace(room) != ""
	if !hasRoom && !all {
		fmt.Fprintln(ioCfg.Stderr, "alchat clear: explicit target required: specify either --room <room> or --all")
		return 1
	}
	cleanRoom := strings.TrimSpace(room)
	if hasRoom {
		if err := hub.ValidateRoom(cleanRoom); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat clear: --room: %s\n", SanitizeError(err))
			return 1
		}
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat clear: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.Clear(rpcCtx, &agentlivev1.ClearRequest{
		Room: cleanRoom,
		All:  all,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat clear: %s\n", SanitizeError(err))
		return 1
	}

	out := clearOutputJSON{
		Status:          "ok",
		EpochID:         resp.GetEpochId(),
		ClearedRooms:    resp.GetClearedRooms(),
		ClearedMessages: resp.GetClearedMessages(),
	}
	if cfg.format == FormatHuman {
		fmt.Fprintf(ioCfg.Stdout, "cleared rooms=%d messages=%d epoch=%s\n", out.ClearedRooms, out.ClearedMessages, sanitizeTerminalInline(out.EpochID))
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat clear: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}

// RunStatus implements `alchat status` (FR-16, OPS-03).
func RunStatus(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	fs := flag.NewFlagSet("status", flag.ContinueOnError)

	var common clientFlagValues
	registerClientFlags(fs, &common, false)

	if help, ok := parseSubcommandFlags(fs, args, "status", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "status", ioCfg)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := resolveClientConfig(common, setFlags, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat status: %s\n", SanitizeError(err))
		return 1
	}
	if err := rejectRemotePeerStatus(cfg.peer, cfg.directBroker); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat status: %s\n", SanitizeError(err))
		return 1
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat status: %s\n", SanitizeError(err))
		return 1
	}
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, conn)()

	rpcCtx, cancel := context.WithTimeout(sigCtx, defaultUnaryTimeout)
	defer cancel()

	resp, err := conn.client.Status(rpcCtx, &agentlivev1.StatusRequest{Peer: cfg.peer})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat status: %s\n", SanitizeError(err))
		return 1
	}

	endpoints := append([]string{}, resp.GetEndpoints()...)
	clientDiag := buildStatusClientDiagnostics(cfg, conn, ioCfg)
	out := statusOutputJSON{
		Status:             "ok",
		Version:            resp.GetVersion(),
		EpochID:            resp.GetEpochId(),
		AuthRequired:       resp.GetAuthRequired(),
		AuthMode:           resp.GetAuthMode(),
		Endpoints:          endpoints,
		ActiveRooms:        resp.GetActiveRooms(),
		BufferedMessages:   resp.GetBufferedMessages(),
		BufferedBytes:      resp.GetBufferedBytes(),
		ActiveWaiters:      resp.GetActiveWaiters(),
		ActivePeers:        resp.GetActivePeers(),
		EvictionsTotal:     resp.GetEvictionsTotal(),
		DedupHitsTotal:     resp.GetDedupHitsTotal(),
		UptimeMS:           resp.GetUptimeMs(),
		HeapAllocBytes:     resp.GetHeapAllocBytes(),
		RegistryGeneration: resp.GetRegistryGeneration(),
		RegistryHash:       resp.GetRegistryHash(),
		RegistryLoadedAt:   resp.GetRegistryLoadedAt(),
		Client:             clientDiag,
	}
	if cfg.format == FormatHuman {
		cleanEndpoints := make([]string, len(out.Endpoints))
		for i, ep := range out.Endpoints {
			cleanEndpoints[i] = sanitizeTerminalInline(ep)
		}
		fmt.Fprintf(ioCfg.Stdout, "alchat %s status=ok epoch=%s auth=%s (required=%t)\n",
			sanitizeTerminalInline(out.Version), sanitizeTerminalInline(out.EpochID), sanitizeTerminalInline(out.AuthMode), out.AuthRequired)
		fmt.Fprintf(ioCfg.Stdout, "  endpoints: %s\n", strings.Join(cleanEndpoints, ", "))
		if out.RegistryGeneration > 0 || out.RegistryHash != "" || out.RegistryLoadedAt != "" {
			fmt.Fprintf(ioCfg.Stdout, "  registry: generation=%d hash=%s loaded_at=%s\n",
				out.RegistryGeneration, sanitizeTerminalInline(out.RegistryHash), sanitizeTerminalInline(out.RegistryLoadedAt))
		} else {
			fmt.Fprintf(ioCfg.Stdout, "  registry: generation=0 hash=- loaded_at=-\n")
		}
		fmt.Fprintf(ioCfg.Stdout, "  rooms=%d messages=%d bytes=%d waiters=%d peers=%d\n",
			out.ActiveRooms, out.BufferedMessages, out.BufferedBytes, out.ActiveWaiters, out.ActivePeers)
		fmt.Fprintf(ioCfg.Stdout, "  evictions=%d dedup_hits=%d uptime_ms=%d heap_bytes=%d\n",
			out.EvictionsTotal, out.DedupHitsTotal, out.UptimeMS, out.HeapAllocBytes)
		clientKey := "-"
		if out.Client.KeyID != "" {
			clientKey = sanitizeTerminalInline(out.Client.KeyID)
		}
		clientFrom := "-"
		if out.Client.From != "" {
			clientFrom = sanitizeTerminalInline(out.Client.From)
		}
		fmt.Fprintf(ioCfg.Stdout, "  client (local selection): key_id=%s (source=%s) from=%s (source=%s) unlock=%s\n",
			clientKey,
			sanitizeTerminalInline(string(out.Client.KeySource)),
			clientFrom,
			sanitizeTerminalInline(string(out.Client.FromSource)),
			sanitizeTerminalInline(string(out.Client.UnlockSource)),
		)
		return 0
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat status: write output: %s\n", SanitizeError(err))
		return 1
	}
	return 0
}
