//go:build unix

package grpcserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func waitForPeerPresence(t *testing.T, h *hub.Hub, room, from string, wantPresent bool, wantState hub.PresenceState, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		who, err := h.Who(room)
		if err == nil {
			anyFound := false
			matched := false
			for _, p := range who.Peers {
				if p.From == from {
					anyFound = true
					if wantState == "" || p.State == wantState {
						matched = true
						break
					}
				}
			}
			if wantPresent && matched {
				return
			}
			if !wantPresent && !anyFound {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	who, _ := h.Who(room)
	t.Fatalf("peer %q in room %q presence check failed (wantPresent=%v wantState=%q); current peers=%+v", from, room, wantPresent, wantState, who.Peers)
}

func startDualTransportTestServers(
	t *testing.T,
	reg *auth.Registry,
	brokerCfg *BrokerProxyConfig,
	insecureNoAuth bool,
) (
	h *hub.Hub,
	verifier *auth.Verifier,
	configDir string,
	udsSock string,
	tcpAddr string,
	logBuf *syncBuffer,
) {
	t.Helper()
	dir := shortDir(t)
	configDir = filepath.Join(dir, "cfg")
	udsSock = filepath.Join(dir, "u.sock")

	if !insecureNoAuth {
		if _, err := auth.SaveRegistry(configDir, reg); err != nil {
			t.Fatalf("SaveRegistry: %v", err)
		}
		var err error
		verifier, err = auth.NewVerifierFromDir(configDir, auth.VerifierConfig{})
		if err != nil {
			t.Fatalf("NewVerifierFromDir: %v", err)
		}
	}

	var err error
	h, err = hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	logBuf = &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	udsSrv, err := New(Config{
		Hub:             h,
		Verifier:        verifier,
		InsecureNoAuth:  insecureNoAuth,
		Transport:       TransportUnix,
		SkipHubShutdown: true,
		Version:         "test-p08",
		Logger:          logger,
		BrokerProxy:     brokerCfg,
	})
	if err != nil {
		t.Fatalf("New(unix): %v", err)
	}
	udsLn, err := uds.Listen(uds.ListenOptions{
		SocketPath:  udsSock,
		WSLDetector: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}

	tcpSrv, err := New(Config{
		Hub:             h,
		Verifier:        verifier,
		InsecureNoAuth:  insecureNoAuth,
		Transport:       TransportLoopbackTCP,
		SkipHubShutdown: true,
		Version:         "test-p08",
		Logger:          logger,
		BrokerProxy:     brokerCfg,
	})
	if err != nil {
		_ = udsLn.Close()
		t.Fatalf("New(tcp): %v", err)
	}
	tcpLn, err := ListenLoopbackTCP("127.0.0.1:0")
	if err != nil {
		_ = udsLn.Close()
		t.Fatalf("ListenLoopbackTCP: %v", err)
	}
	tcpAddr = tcpLn.Addr().String()

	udsDone := make(chan error, 1)
	tcpDone := make(chan error, 1)
	go func() { udsDone <- udsSrv.Serve(udsLn) }()
	go func() { tcpDone <- tcpSrv.Serve(tcpLn) }()

	t.Cleanup(func() {
		h.Shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = udsSrv.Shutdown(ctx)
		_ = tcpSrv.Shutdown(ctx)
		<-udsDone
		<-tcpDone
	})
	return h, verifier, configDir, udsSock, tcpAddr, logBuf
}

// p08MockBroker serves /broker/v1/* for both /v1/rooms and /v1/rooms/{r}/wait/{s}/{t},
// counting active and total remote wait polls to verify immediate abort on reload.
type p08MockBroker struct {
	sockPath string
	ln       net.Listener
	srv      *http.Server

	mu            sync.Mutex
	rooms         map[string][]pnx1MessageJSON
	notifyCh      chan struct{}
	nonces        map[string]bool
	nextNonce     atomic.Uint64
	activeWaits   atomic.Int64
	totalWaits    atomic.Int64
	waitStartedCh chan struct{}
	epochID       string
	remoteID      brokerclient.ID
	remoteNDI     string
	localNDI      string
}

func startP08MockBroker(t *testing.T) *p08MockBroker {
	t.Helper()
	dir := shortDir(t)
	sock := filepath.Join(dir, "brk.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	localNDI := brokerclient.FormatDeviceID(brokerclient.ID{0x11})
	remoteID := brokerclient.ID{0x22}
	remoteNDI := brokerclient.FormatDeviceID(remoteID)

	mb := &p08MockBroker{
		sockPath:      sock,
		ln:            ln,
		rooms:         make(map[string][]pnx1MessageJSON),
		notifyCh:      make(chan struct{}),
		nonces:        make(map[string]bool),
		waitStartedCh: make(chan struct{}, 32),
		epochID:       "epoch-remote-p08",
		remoteID:      remoteID,
		remoteNDI:     remoteNDI,
		localNDI:      localNDI,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/broker/v1/identity", mb.handleIdentity)
	mux.HandleFunc("/broker/v1/resolve", mb.handleResolve)
	mux.HandleFunc("/broker/v1/verify", mb.handleVerify)
	mux.HandleFunc("/broker/v1/call", mb.handleCall)
	mb.srv = &http.Server{Handler: mux}
	go func() { _ = mb.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = mb.srv.Close()
		_ = ln.Close()
	})
	return mb
}

func (m *p08MockBroker) Post(room, from, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seq := uint64(len(m.rooms[room]) + 1)
	m.rooms[room] = append(m.rooms[room], pnx1MessageJSON{
		Seq:  seq,
		Room: room,
		From: from,
		TS:   time.Now().UTC().Format(hub.TimestampFormat),
		Text: text,
		Kind: hub.KindChat,
		Origin: pnx1OriginJSON{
			Type:     hub.OriginNdxIP,
			DeviceID: m.remoteNDI,
		},
	})
	close(m.notifyCh)
	m.notifyCh = make(chan struct{})
}

func (m *p08MockBroker) issueNonce() string {
	n := fmt.Sprintf("p08n-%d", m.nextNonce.Add(1))
	m.mu.Lock()
	m.nonces[n] = true
	m.mu.Unlock()
	return n
}

func (m *p08MockBroker) consumeNonce(n string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok := m.nonces[n]
	delete(m.nonces, n)
	return ok
}

func (m *p08MockBroker) handleIdentity(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(brokerclient.NonceHeader, m.issueNonce())
	_ = json.NewEncoder(w).Encode(brokerclient.Summary{
		DeviceID:   m.localNDI,
		Address:    netip.MustParseAddr("fd00::1"),
		Generation: 1,
		Peers:      1,
	})
}

func (m *p08MockBroker) handleResolve(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.Discovery{
		DeviceID: m.remoteNDI,
		Services: []brokerclient.ServiceRecord{
			{Node: m.remoteID, Name: "agent-live-read", Protocol: 1, Port: 1, Actions: []string{"read"}, Class: 1},
			{Node: m.remoteID, Name: "agent-live-write", Protocol: 1, Port: 2, Actions: []string{"post"}, Class: 2},
		},
	})
}

func (m *p08MockBroker) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !m.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		http.Error(w, "REPLAY", http.StatusForbidden)
		return
	}
	var req brokerclient.VerifyRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.VerifiedService{
		Ref:        req.ServiceRef,
		Peer:       brokerclient.PeerIdentity{Device: m.remoteID, Address: netip.MustParseAddr("fd00::2")},
		Generation: 1,
	})
}

func (m *p08MockBroker) handleCall(w http.ResponseWriter, r *http.Request) {
	if !m.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		http.Error(w, "REPLAY", http.StatusForbidden)
		return
	}
	var call brokerclient.Call
	if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
		http.Error(w, "ENCODING", http.StatusForbidden)
		return
	}

	if call.Path == "/v1/rooms" {
		m.mu.Lock()
		summaries := make([]hub.RoomSummary, 0, len(m.rooms))
		for name, msgs := range m.rooms {
			var oldest, latest uint64
			if len(msgs) > 0 {
				oldest = msgs[0].Seq
				latest = msgs[len(msgs)-1].Seq
			}
			summaries = append(summaries, hub.RoomSummary{
				Room:          name,
				Count:         len(msgs),
				OldestSeq:     oldest,
				LatestSeq:     latest,
				PeerCount:     1,
				BufferedBytes: len(msgs) * 64,
			})
		}
		m.mu.Unlock()
		sort.Slice(summaries, func(i, j int) bool { return summaries[i].Room < summaries[j].Room })
		body, _ := json.Marshal(hub.ListRoomsResponse{
			EpochID: m.epochID,
			Rooms:   summaries,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(brokerclient.Response{Status: http.StatusOK, Body: body})
		return
	}

	parts := strings.Split(strings.TrimPrefix(call.Path, "/"), "/")
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "rooms" || parts[3] != "wait" {
		http.Error(w, "BAD_PATH", http.StatusBadRequest)
		return
	}
	room := parts[2]
	since, _ := strconv.ParseUint(parts[4], 10, 64)
	timeoutMS, _ := strconv.ParseInt(parts[5], 10, 64)

	m.totalWaits.Add(1)
	m.activeWaits.Add(1)
	defer m.activeWaits.Add(-1)
	select {
	case m.waitStartedCh <- struct{}{}:
	default:
	}

	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	for {
		m.mu.Lock()
		all := m.rooms[room]
		latest := uint64(len(all))
		var msgs []pnx1MessageJSON
		for _, msg := range all {
			if msg.Seq > since {
				msgs = append(msgs, msg)
			}
		}
		ch := m.notifyCh
		m.mu.Unlock()

		if len(msgs) > 0 || timeoutMS == 0 || !time.Now().Before(deadline) {
			st := hub.StatusOK
			nextSeq := since
			if len(msgs) > 0 {
				nextSeq = msgs[len(msgs)-1].Seq
			} else {
				st = hub.StatusTimeout
			}
			var oldest uint64
			if latest > 0 {
				oldest = 1
			}
			body, _ := json.Marshal(pnx1WaitJSON{
				Status:    st,
				EpochID:   m.epochID,
				Room:      room,
				OldestSeq: oldest,
				LatestSeq: latest,
				NextSeq:   nextSeq,
				Messages:  msgs,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(brokerclient.Response{Status: http.StatusOK, Body: body})
			return
		}

		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-ch:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Gate 4 & Control 6c: Live Verifier.Reload() terminates active UDS gRPC and
// loopback TCP gRPC Wait/Watch subscriptions (including multi-room ACL
// narrowing and key removal) within <= 2s, clears listening presence
// immediately (no working lease), preserves unaffected subscribers, retains
// historical origin.key_id, and logs zero sensitive bodies/notes.
func TestReloadRevocationAndACLNarrowingTerminatesLiveSubscriptions(t *testing.T) {
	now := time.Now().UTC()
	kpRevoke := makeKeyPair(t, "revoke-sub")
	kpRemove := makeKeyPair(t, "remove-sub")
	kpNarrow := makeKeyPair(t, "narrow-sub")
	kpControl := makeKeyPair(t, "control-ok")

	reg := auth.NewRegistry()
	for _, item := range []struct {
		kp    *auth.KeyPair
		rooms []string
	}{
		{kpRevoke, []string{"*"}},
		{kpRemove, []string{"*"}},
		{kpNarrow, []string{"room-a", "room-b"}},
		{kpControl, []string{"*"}},
	} {
		if _, err := reg.Add(item.kp.KeyID, "test", item.kp.PublicKey, item.rooms, now); err != nil {
			t.Fatalf("reg.Add(%s): %v", item.kp.KeyID, err)
		}
	}

	h, verifier, cfgDir, udsSock, tcpAddr, logBuf := startDualTransportTestServers(t, reg, nil, false)

	dialUDS := func(kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := DialUnix(udsSock, kp)
		if err != nil {
			t.Fatalf("DialUnix(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}
	dialTCP := func(kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := DialLoopbackTCP(tcpAddr, kp)
		if err != nil {
			t.Fatalf("DialLoopbackTCP(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}

	udsRevoke := dialUDS(kpRevoke)
	tcpRevoke := dialTCP(kpRevoke)
	udsRemove := dialUDS(kpRemove)
	udsNarrow := dialUDS(kpNarrow)
	tcpNarrow := dialTCP(kpNarrow)
	udsControl := dialUDS(kpControl)

	// Seed a historical message from kpRevoke before revocation; verify its
	// origin.key_id remains immutable after reload.
	const secretBody = "SENSITIVE_HISTORY_BODY_DO_NOT_LOG_98765"
	const secretNote = "SENSITIVE_PRESENCE_NOTE_DO_NOT_LOG_54321"
	postResp, err := udsRevoke.Post(context.Background(), &agentlivev1.PostRequest{
		Room:  "room-a",
		From:  "hist-author",
		Text:  secretBody,
		Note:  secretNote,
		Leave: true,
	})
	if err != nil {
		t.Fatalf("seed Post: %v", err)
	}
	histSeq := postResp.GetMessage().GetSeq()

	// Start active Wait and Watch subscriptions across UDS and loopback TCP.
	type waitRes struct {
		resp *agentlivev1.WaitResponse
		err  error
		at   time.Time
	}
	type watchRes struct {
		msgs []*agentlivev1.Message
		err  error
		at   time.Time
	}

	startWait := func(c agentlivev1.ChatServiceClient, from string, rooms ...string) chan waitRes {
		ch := make(chan waitRes, 1)
		cursors := make([]*agentlivev1.RoomCursor, len(rooms))
		for i, r := range rooms {
			cursors[i] = &agentlivev1.RoomCursor{Room: r, FromLatest: true}
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resp, err := c.Wait(ctx, &agentlivev1.WaitRequest{
				Rooms:     cursors,
				From:      from,
				TimeoutMs: 12000,
				Note:      secretNote,
			})
			ch <- waitRes{resp: resp, err: err, at: time.Now()}
		}()
		return ch
	}

	startWatch := func(c agentlivev1.ChatServiceClient, kp *auth.KeyPair, from string, rooms ...string) (chan watchRes, chan *agentlivev1.Message, context.CancelFunc) {
		ch := make(chan watchRes, 1)
		msgCh := make(chan *agentlivev1.Message, 8)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cursors := make([]*agentlivev1.RoomCursor, len(rooms))
		for i, r := range rooms {
			cursors[i] = &agentlivev1.RoomCursor{Room: r, FromLatest: true}
		}
		go func() {
			defer cancel()
			st, err := WatchSigned(ctx, c, kp, &agentlivev1.WatchRequest{
				Rooms: cursors,
				From:  from,
				Note:  secretNote,
			}, nil)
			if err != nil {
				ch <- watchRes{err: err, at: time.Now()}
				return
			}
			var msgs []*agentlivev1.Message
			for {
				ev, err := st.Recv()
				if err != nil {
					ch <- watchRes{msgs: msgs, err: err, at: time.Now()}
					return
				}
				if ev.GetMessage() != nil {
					msgs = append(msgs, ev.GetMessage())
					select {
					case msgCh <- ev.GetMessage():
					default:
					}
				}
			}
		}()
		return ch, msgCh, cancel
	}

	udsWaitRevokeCh := startWait(udsRevoke, "w-uds-rev", "room-a")
	tcpWaitRevokeCh := startWait(tcpRevoke, "w-tcp-rev", "room-a")
	udsWatchRevokeCh, _, _ := startWatch(udsRevoke, kpRevoke, "s-uds-rev", "room-a")
	tcpWatchRevokeCh, _, _ := startWatch(tcpRevoke, kpRevoke, "s-tcp-rev", "room-a")
	udsWaitRemoveCh := startWait(udsRemove, "w-uds-rem", "room-a")
	// Multi-room subscription on room-a + room-b where room-b will be dropped!
	udsWaitNarrowCh := startWait(udsNarrow, "w-uds-nar", "room-a", "room-b")
	tcpWatchNarrowCh, _, _ := startWatch(tcpNarrow, kpNarrow, "s-tcp-nar", "room-a", "room-b")
	// Unaffected control subscriber that must remain connected and receive post.
	controlWaitCh := startWait(udsControl, "w-ctrl", "room-a")
	controlWatchCh, controlWatchMsgCh, cancelControlWatch := startWatch(udsControl, kpControl, "s-ctrl", "room-a")
	defer cancelControlWatch()

	// Confirm explicit listening readiness for every subscriber before reload.
	for _, peer := range []struct {
		room string
		from string
	}{
		{"room-a", "w-uds-rev"},
		{"room-a", "w-tcp-rev"},
		{"room-a", "s-uds-rev"},
		{"room-a", "s-tcp-rev"},
		{"room-a", "w-uds-rem"},
		{"room-a", "w-uds-nar"},
		{"room-b", "w-uds-nar"},
		{"room-a", "s-tcp-nar"},
		{"room-b", "s-tcp-nar"},
		{"room-a", "w-ctrl"},
		{"room-a", "s-ctrl"},
	} {
		waitForPeerPresence(t, h, peer.room, peer.from, true, hub.PresenceListening, 2*time.Second)
	}

	// Known-bad malformed reload must NOT disturb active subscriptions.
	if err := os.WriteFile(auth.RegistryPath(cfgDir), []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt registry: %v", err)
	}
	if err := verifier.Reload(); err == nil {
		t.Fatalf("expected Reload on corrupt authorized_keys.json to fail")
	}
	select {
	case r := <-udsWaitRevokeCh:
		t.Fatalf("malformed reload unexpectedly terminated active Wait: %+v", r)
	case <-time.After(60 * time.Millisecond):
	}

	// Commit updated registry: revoke kpRevoke, remove kpRemove, narrow kpNarrow
	// to ["room-a"] (dropping room-b), keep kpControl intact.
	nextReg := auth.NewRegistry()
	if _, err := nextReg.Add(kpRevoke.KeyID, "test", kpRevoke.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("nextReg.Add(revoke): %v", err)
	}
	if err := nextReg.Revoke(kpRevoke.KeyID); err != nil {
		t.Fatalf("nextReg.Revoke: %v", err)
	}
	if _, err := nextReg.Add(kpNarrow.KeyID, "test", kpNarrow.PublicKey, []string{"room-a"}, now); err != nil {
		t.Fatalf("nextReg.Add(narrow): %v", err)
	}
	if _, err := nextReg.Add(kpControl.KeyID, "test", kpControl.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("nextReg.Add(control): %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, nextReg); err != nil {
		t.Fatalf("SaveRegistry(next): %v", err)
	}

	reloadStart := time.Now()
	if err := verifier.Reload(); err != nil {
		t.Fatalf("verifier.Reload: %v", err)
	}

	expectWaitCode := func(label string, ch chan waitRes, want codes.Code) {
		t.Helper()
		select {
		case res := <-ch:
			elapsed := res.at.Sub(reloadStart)
			if status.Code(res.err) != want {
				t.Fatalf("%s: err=%v (code=%s), want %s", label, res.err, status.Code(res.err), want)
			}
			if res.resp != nil && len(res.resp.GetMessages()) > 0 {
				t.Fatalf("%s: received post-revocation messages: %+v", label, res.resp.GetMessages())
			}
			if elapsed > 2*time.Second {
				t.Fatalf("%s: termination took %s > 2s", label, elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s after reload", label)
		}
	}

	expectWatchCode := func(label string, ch chan watchRes, want codes.Code) {
		t.Helper()
		select {
		case res := <-ch:
			elapsed := res.at.Sub(reloadStart)
			if status.Code(res.err) != want {
				t.Fatalf("%s: err=%v (code=%s), want %s", label, res.err, status.Code(res.err), want)
			}
			if len(res.msgs) > 0 {
				t.Fatalf("%s: received post-revocation messages: %+v", label, res.msgs)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("%s: termination took %s > 2s", label, elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s after reload", label)
		}
	}

	expectWaitCode("UDS Wait revoked", udsWaitRevokeCh, codes.Unauthenticated)
	expectWaitCode("TCP Wait revoked", tcpWaitRevokeCh, codes.Unauthenticated)
	expectWatchCode("UDS Watch revoked", udsWatchRevokeCh, codes.Unauthenticated)
	expectWatchCode("TCP Watch revoked", tcpWatchRevokeCh, codes.Unauthenticated)
	expectWaitCode("UDS Wait removed", udsWaitRemoveCh, codes.Unauthenticated)
	expectWaitCode("UDS Wait multi-room narrowed", udsWaitNarrowCh, codes.PermissionDenied)
	expectWatchCode("TCP Watch multi-room narrowed", tcpWatchNarrowCh, codes.PermissionDenied)

	// Listening presence for every terminated subscriber MUST be cleared
	// immediately with zero working lease.
	for _, gone := range []struct {
		room string
		from string
	}{
		{"room-a", "w-uds-rev"},
		{"room-a", "w-tcp-rev"},
		{"room-a", "s-uds-rev"},
		{"room-a", "s-tcp-rev"},
		{"room-a", "w-uds-rem"},
		{"room-a", "w-uds-nar"},
		{"room-b", "w-uds-nar"},
		{"room-a", "s-tcp-nar"},
		{"room-b", "s-tcp-nar"},
	} {
		waitForPeerPresence(t, h, gone.room, gone.from, false, "", 500*time.Millisecond)
	}

	// Post a new message after reload: unaffected control subscribers receive it!
	if _, err := udsControl.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "room-a",
		From: "poster",
		Text: "post-reload-delivery",
	}); err != nil {
		t.Fatalf("post-reload Post: %v", err)
	}

	select {
	case res := <-controlWaitCh:
		if res.err != nil || len(res.resp.GetMessages()) != 1 || res.resp.GetMessages()[0].GetText() != "post-reload-delivery" {
			t.Fatalf("unaffected control Wait failed: resp=%+v err=%v", res.resp, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("unaffected control Wait did not receive post-reload message")
	}

	// Wait deterministically for the unaffected control Watch stream to receive
	// the post-reload message BEFORE canceling it.
	select {
	case m := <-controlWatchMsgCh:
		if m.GetText() != "post-reload-delivery" {
			t.Fatalf("unaffected control Watch received unexpected message %q", m.GetText())
		}
	case res := <-controlWatchCh:
		t.Fatalf("unaffected control Watch terminated prematurely: msgs=%+v err=%v", res.msgs, res.err)
	case <-time.After(2 * time.Second):
		t.Fatalf("unaffected control Watch did not receive post-reload message within 2s")
	}

	cancelControlWatch()
	select {
	case res := <-controlWatchCh:
		if len(res.msgs) != 1 || res.msgs[0].GetText() != "post-reload-delivery" {
			t.Fatalf("unaffected control Watch msgs=%+v err=%v", res.msgs, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("unaffected control Watch did not finish")
	}

	// Historical message from kpRevoke MUST remain intact with immutable origin.key_id.
	rd, err := udsControl.Read(context.Background(), &agentlivev1.ReadRequest{Room: "room-a", Since: 0})
	if err != nil {
		t.Fatalf("Read room-a: %v", err)
	}
	foundHist := false
	for _, m := range rd.GetMessages() {
		if m.GetSeq() == histSeq {
			foundHist = true
			if m.GetOrigin().GetLocal().GetKeyId() != kpRevoke.KeyID {
				t.Fatalf("historical origin.key_id altered: got %+v, want %q", m.GetOrigin(), kpRevoke.KeyID)
			}
		}
	}
	if !foundHist {
		t.Fatalf("historical message seq=%d missing after revocation", histSeq)
	}

	// SEC-05 log hygiene: zero message body or note strings in server logs.
	logs := logBuf.String()
	for _, forbidden := range []string{secretBody, secretNote} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 violation: sensitive substring %q appeared in gRPC server logs", forbidden)
		}
	}
}

// Gate 4 & Control 6c (--peer proxy): Live Verifier.Reload() revoking or
// narrowing a key terminates active daemon-proxied --peer Wait and Watch
// subscriptions within <= 2s and immediately aborts in-flight remote broker
// polling.
func TestReloadRevocationTerminatesPeerProxySubscriptions(t *testing.T) {
	mb := startP08MockBroker(t)
	bc, err := brokerclient.New(mb.sockPath)
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	defer bc.Close()

	now := time.Now().UTC()
	kpRev := makeKeyPair(t, "peer-revoke")
	kpNar := makeKeyPair(t, "peer-narrow")

	reg := auth.NewRegistry()
	if _, err := reg.Add(kpRev.KeyID, "test", kpRev.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("reg.Add(rev): %v", err)
	}
	if _, err := reg.Add(kpNar.KeyID, "test", kpNar.PublicKey, []string{"sandbox-a", "sandbox-b"}, now); err != nil {
		t.Fatalf("reg.Add(nar): %v", err)
	}

	_, verifier, cfgDir, udsSock, _, _ := startDualTransportTestServers(t, reg, &BrokerProxyConfig{
		Client: bc,
		Peers:  map[string]string{"remote": mb.remoteNDI},
	}, false)

	ccRev, err := DialUnix(udsSock, kpRev)
	if err != nil {
		t.Fatalf("DialUnix(rev): %v", err)
	}
	defer ccRev.Close()
	cRev := agentlivev1.NewChatServiceClient(ccRev)

	ccNar, err := DialUnix(udsSock, kpNar)
	if err != nil {
		t.Fatalf("DialUnix(nar): %v", err)
	}
	defer ccNar.Close()
	cNar := agentlivev1.NewChatServiceClient(ccNar)

	waitErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := cRev.Wait(ctx, &agentlivev1.WaitRequest{
			Peer:      "remote",
			Rooms:     []*agentlivev1.RoomCursor{{Room: "sandbox-a", Since: 0}},
			From:      "remote-waiter",
			TimeoutMs: 15000,
		})
		waitErrCh <- err
	}()

	watchErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		st, err := WatchSigned(ctx, cNar, kpNar, &agentlivev1.WatchRequest{
			Peer: "remote",
			Rooms: []*agentlivev1.RoomCursor{
				{Room: "sandbox-a", Since: 0},
				{Room: "sandbox-b", Since: 0},
			},
			From: "remote-watcher",
		}, nil)
		if err != nil {
			watchErrCh <- err
			return
		}
		for {
			_, err := st.Recv()
			if err != nil {
				watchErrCh <- err
				return
			}
		}
	}()

	// Confirm both remote broker polls are actively in-flight before reload.
	deadline := time.Now().Add(3 * time.Second)
	for mb.activeWaits.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected 2 active broker wait calls, got %d (total=%d)", mb.activeWaits.Load(), mb.totalWaits.Load())
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Revoke kpRev and narrow kpNar to ["sandbox-a"] (dropping sandbox-b).
	nextReg := auth.NewRegistry()
	_, _ = nextReg.Add(kpRev.KeyID, "test", kpRev.PublicKey, []string{"*"}, now)
	_ = nextReg.Revoke(kpRev.KeyID)
	_, _ = nextReg.Add(kpNar.KeyID, "test", kpNar.PublicKey, []string{"sandbox-a"}, now)
	if _, err := auth.SaveRegistry(cfgDir, nextReg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	reloadStart := time.Now()
	if err := verifier.Reload(); err != nil {
		t.Fatalf("verifier.Reload: %v", err)
	}

	select {
	case err := <-waitErrCh:
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("--peer Wait after revoke: err=%v (code=%s), want Unauthenticated", err, status.Code(err))
		}
		if time.Since(reloadStart) > 2*time.Second {
			t.Fatalf("--peer Wait termination exceeded 2s")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("--peer Wait did not terminate within 2s after reload")
	}

	select {
	case err := <-watchErrCh:
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("--peer Watch after ACL narrowing: err=%v (code=%s), want PermissionDenied", err, status.Code(err))
		}
		if time.Since(reloadStart) > 2*time.Second {
			t.Fatalf("--peer Watch termination exceeded 2s")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("--peer Watch did not terminate within 2s after reload")
	}

	// Verify in-flight remote broker polls aborted and no further polls occur.
	pollDeadline := time.Now().Add(1 * time.Second)
	for mb.activeWaits.Load() > 0 {
		if time.Now().After(pollDeadline) {
			t.Fatalf("expected active broker waits to drop to 0, still %d", mb.activeWaits.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	countAfter := mb.totalWaits.Load()
	time.Sleep(120 * time.Millisecond)
	if mb.totalWaits.Load() != countAfter {
		t.Fatalf("broker poll continued after reload: before=%d after=%d", countAfter, mb.totalWaits.Load())
	}
}

// Gate 5 & Control 6d: Authenticated ListRooms filters returned rooms and
// per-room stats by the caller's effective allowed_rooms ACL across UDS gRPC,
// loopback TCP gRPC, and daemon-proxied --peer ListRooms.
func TestListRoomsACLFilteringAcrossTransports(t *testing.T) {
	mb := startP08MockBroker(t)
	mb.Post("prod-secrets", "remote-op", "top-secret-remote")
	mb.Post("ops-internal", "remote-op", "internal-remote")
	mb.Post("sandbox-a", "remote-op", "sandbox-remote")

	bc, err := brokerclient.New(mb.sockPath)
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	defer bc.Close()

	now := time.Now().UTC()
	kpAdmin := makeKeyPair(t, "admin-wild")
	kpSandbox := makeKeyPair(t, "sandbox-bot")
	kpNone := makeKeyPair(t, "other-only")

	reg := auth.NewRegistry()
	_, _ = reg.Add(kpAdmin.KeyID, "test", kpAdmin.PublicKey, []string{"*"}, now)
	_, _ = reg.Add(kpSandbox.KeyID, "test", kpSandbox.PublicKey, []string{"sandbox-*"}, now)
	_, _ = reg.Add(kpNone.KeyID, "test", kpNone.PublicKey, []string{"nomatch-*"}, now)

	_, _, _, udsSock, tcpAddr, _ := startDualTransportTestServers(t, reg, &BrokerProxyConfig{
		Client: bc,
		Peers:  map[string]string{"remote": mb.remoteNDI},
	}, false)

	dialUDS := func(kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := DialUnix(udsSock, kp)
		if err != nil {
			t.Fatalf("DialUnix(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}
	dialTCP := func(kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := DialLoopbackTCP(tcpAddr, kp)
		if err != nil {
			t.Fatalf("DialLoopbackTCP(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}

	adminUDS := dialUDS(kpAdmin)
	adminTCP := dialTCP(kpAdmin)
	sandboxUDS := dialUDS(kpSandbox)
	sandboxTCP := dialTCP(kpSandbox)
	noneUDS := dialUDS(kpNone)

	// Populate local rooms: prod-secrets, ops-internal, sandbox-a.
	for _, rm := range []string{"prod-secrets", "ops-internal", "sandbox-a"} {
		if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
			Room: rm,
			From: "seeder",
			Text: "hello-" + rm,
		}); err != nil {
			t.Fatalf("seed local room %s: %v", rm, err)
		}
	}

	extractNames := func(resp *agentlivev1.ListRoomsResponse) []string {
		names := make([]string, len(resp.GetRooms()))
		for i, r := range resp.GetRooms() {
			names[i] = r.GetRoom()
		}
		return names
	}

	checkRooms := func(label string, client agentlivev1.ChatServiceClient, peer string, want []string) {
		t.Helper()
		resp, err := client.ListRooms(context.Background(), &agentlivev1.ListRoomsRequest{Peer: peer})
		if err != nil {
			t.Fatalf("%s ListRooms: %v", label, err)
		}
		got := extractNames(resp)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s ListRooms = %v, want %v (full=%+v)", label, got, want, resp.GetRooms())
		}
	}

	// Wildcard admin sees all 3 rooms locally (UDS & TCP) and on --peer remote.
	allThree := []string{"ops-internal", "prod-secrets", "sandbox-a"}
	checkRooms("admin UDS local", adminUDS, "", allThree)
	checkRooms("admin TCP local", adminTCP, "", allThree)
	checkRooms("admin UDS --peer", adminUDS, "remote", allThree)
	checkRooms("admin TCP --peer", adminTCP, "remote", allThree)

	// Control 6d: sandbox-* restricted key sees ONLY sandbox-a everywhere.
	onlySandbox := []string{"sandbox-a"}
	checkRooms("sandbox UDS local", sandboxUDS, "", onlySandbox)
	checkRooms("sandbox TCP local", sandboxTCP, "", onlySandbox)
	checkRooms("sandbox UDS --peer", sandboxUDS, "remote", onlySandbox)
	checkRooms("sandbox TCP --peer", sandboxTCP, "remote", onlySandbox)

	// Zero-match restricted key sees 0 rooms locally and on --peer.
	checkRooms("none UDS local", noneUDS, "", nil)
	checkRooms("none UDS --peer", noneUDS, "remote", nil)
}

// Gate 5 & Control 6e (FR-46 & SEC-07): Cross-origin Post/Wait/Watch/Leave
// against an active handle returns codes.PermissionDenied across UDS gRPC and
// loopback TCP gRPC without disturbing holder presence; holder can rename
// cleanly after Leave; declared from="admin" never alters origin.key_id or
// privileges and never evades live revocation.
func TestFR46ActiveHandleAntiSpoofingAndDeclaredFromIndependence(t *testing.T) {
	now := time.Now().UTC()
	kpAdmin := makeKeyPair(t, "admin")
	kpSandbox := makeKeyPair(t, "sandbox-bot")

	reg := auth.NewRegistry()
	_, _ = reg.Add(kpAdmin.KeyID, "test", kpAdmin.PublicKey, []string{"*"}, now)
	_, _ = reg.Add(kpSandbox.KeyID, "test", kpSandbox.PublicKey, []string{"sandbox-*"}, now)

	h, verifier, cfgDir, udsSock, tcpAddr, _ := startDualTransportTestServers(t, reg, nil, false)

	ccAdminUDS, err := DialUnix(udsSock, kpAdmin)
	if err != nil {
		t.Fatalf("DialUnix(admin): %v", err)
	}
	defer ccAdminUDS.Close()
	adminUDS := agentlivev1.NewChatServiceClient(ccAdminUDS)

	ccSandboxUDS, err := DialUnix(udsSock, kpSandbox)
	if err != nil {
		t.Fatalf("DialUnix(sandbox): %v", err)
	}
	defer ccSandboxUDS.Close()
	sandboxUDS := agentlivev1.NewChatServiceClient(ccSandboxUDS)

	ccSandboxTCP, err := DialLoopbackTCP(tcpAddr, kpSandbox)
	if err != nil {
		t.Fatalf("DialLoopbackTCP(sandbox): %v", err)
	}
	defer ccSandboxTCP.Close()
	sandboxTCP := agentlivev1.NewChatServiceClient(ccSandboxTCP)

	// 1. Admin holds active listening presence as handle "lead" in "sandbox-1".
	holdCtx, cancelHold := context.WithCancel(context.Background())
	holdDone := make(chan error, 1)
	go func() {
		_, err := adminUDS.Wait(holdCtx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "sandbox-1", Since: 0}},
			From:      "lead",
			TimeoutMs: 15000,
		})
		holdDone <- err
	}()
	waitForPeerPresence(t, h, "sandbox-1", "lead", true, hub.PresenceListening, 2*time.Second)

	// 2. Sandbox key attempting Post, Wait, Watch, Leave as "lead" over BOTH
	// UDS gRPC and loopback TCP gRPC fails closed with codes.PermissionDenied.
	for _, tc := range []struct {
		name   string
		client agentlivev1.ChatServiceClient
	}{
		{"UDS", sandboxUDS},
		{"LoopbackTCP", sandboxTCP},
	} {
		if _, err := tc.client.Post(context.Background(), &agentlivev1.PostRequest{
			Room: "sandbox-1",
			From: "lead",
			Text: "spoofed-" + tc.name,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s spoofed Post code = %s (%v), want PermissionDenied", tc.name, status.Code(err), err)
		}

		if _, err := tc.client.Wait(context.Background(), &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "sandbox-1", Since: 0}},
			From:      "lead",
			TimeoutMs: 500,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s spoofed Wait code = %s (%v), want PermissionDenied", tc.name, status.Code(err), err)
		}

		wCtx, wCancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := WatchSigned(wCtx, tc.client, kpSandbox, &agentlivev1.WatchRequest{
			Rooms: []*agentlivev1.RoomCursor{{Room: "sandbox-1", Since: 0}},
			From:  "lead",
		}, nil)
		if err == nil {
			_, err = st.Recv()
		}
		wCancel()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s spoofed Watch code = %s (%v), want PermissionDenied", tc.name, status.Code(err), err)
		}

		if _, err := tc.client.Leave(context.Background(), &agentlivev1.LeaveRequest{
			Room: "sandbox-1",
			From: "lead",
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s spoofed Leave code = %s (%v), want PermissionDenied", tc.name, status.Code(err), err)
		}
	}

	// Verify admin's presence is untouched and zero spoofed messages exist.
	whoResp, err := adminUDS.Who(context.Background(), &agentlivev1.WhoRequest{Room: "sandbox-1"})
	if err != nil {
		t.Fatalf("Who: %v", err)
	}
	if len(whoResp.GetPeers()) != 1 || whoResp.GetPeers()[0].GetFrom() != "lead" || whoResp.GetPeers()[0].GetOrigin().GetLocal().GetKeyId() != "admin" {
		t.Fatalf("admin presence disturbed: %+v", whoResp.GetPeers())
	}
	rd, err := adminUDS.Read(context.Background(), &agentlivev1.ReadRequest{Room: "sandbox-1", Since: 0})
	if err != nil || len(rd.GetMessages()) != 0 {
		t.Fatalf("expected 0 messages after spoof attempts, got %+v err=%v", rd.GetMessages(), err)
	}

	// Admin cancels wait and leaves cleanly, then renames to "lead-v2".
	cancelHold()
	<-holdDone
	if _, err := adminUDS.Leave(context.Background(), &agentlivev1.LeaveRequest{Room: "sandbox-1", From: "lead"}); err != nil {
		t.Fatalf("admin Leave: %v", err)
	}
	if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "sandbox-1",
		From: "lead-v2",
		Text: "renamed cleanly",
	}); err != nil {
		t.Fatalf("admin renamed Post: %v", err)
	}

	// 3. Control 6e (SEC-07): sandbox-bot declares from="admin" (matching wildcard key ID).
	// - Posted message in sandbox-1 carries origin.key_id == "sandbox-bot".
	// - prod-secrets remains denied/hidden across Post, Wait, ListRooms.
	// - Revoking sandbox-bot terminates its active subscription even while admin stays active.
	if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "prod-secrets",
		From: "ops",
		Text: "classified",
	}); err != nil {
		t.Fatalf("seed prod-secrets: %v", err)
	}

	pResp, err := sandboxUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "sandbox-1",
		From: "admin",
		Text: "claiming admin handle",
	})
	if err != nil {
		t.Fatalf("sandbox Post with from=admin: %v", err)
	}
	if got := pResp.GetMessage().GetOrigin().GetLocal().GetKeyId(); got != "sandbox-bot" {
		t.Fatalf("origin.key_id = %q, want sandbox-bot", got)
	}
	if _, err := sandboxUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "prod-secrets",
		From: "admin",
		Text: "should be denied",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("sandbox Post to prod-secrets with from=admin code = %s, want PermissionDenied", status.Code(err))
	}
	if _, err := sandboxUDS.Wait(context.Background(), &agentlivev1.WaitRequest{
		Rooms:     []*agentlivev1.RoomCursor{{Room: "prod-secrets", Since: 0}},
		From:      "admin",
		TimeoutMs: 500,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("sandbox Wait on prod-secrets with from=admin code = %s, want PermissionDenied", status.Code(err))
	}
	lr, err := sandboxUDS.ListRooms(context.Background(), &agentlivev1.ListRoomsRequest{})
	if err != nil {
		t.Fatalf("sandbox ListRooms: %v", err)
	}
	for _, r := range lr.GetRooms() {
		if r.GetRoom() == "prod-secrets" {
			t.Fatalf("sandbox-bot saw forbidden room prod-secrets in ListRooms")
		}
	}

	// Active subscription by sandbox-bot declaring from="admin" MUST terminate
	// when sandbox-bot is revoked even though key "admin" stays active.
	sbWaitErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := sandboxUDS.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "sandbox-1", FromLatest: true}},
			From:      "admin",
			TimeoutMs: 10000,
		})
		sbWaitErr <- err
	}()
	waitForPeerPresence(t, h, "sandbox-1", "admin", true, hub.PresenceListening, 2*time.Second)

	nextReg := auth.NewRegistry()
	_, _ = nextReg.Add(kpAdmin.KeyID, "test", kpAdmin.PublicKey, []string{"*"}, now)
	_, _ = nextReg.Add(kpSandbox.KeyID, "test", kpSandbox.PublicKey, []string{"sandbox-*"}, now)
	_ = nextReg.Revoke(kpSandbox.KeyID)
	if _, err := auth.SaveRegistry(cfgDir, nextReg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if err := verifier.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	select {
	case err := <-sbWaitErr:
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("sandbox-bot Wait(from=admin) after revoking sandbox-bot: err=%v, want Unauthenticated", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("sandbox-bot Wait(from=admin) did not terminate after revoking sandbox-bot")
	}

	// Confirm admin key still works uninterrupted.
	if _, err := adminUDS.ListRooms(context.Background(), &agentlivev1.ListRoomsRequest{}); err != nil {
		t.Fatalf("admin key unexpectedly affected: %v", err)
	}
	_ = errors.Is(io.EOF, io.EOF)
}
