//go:build unix

package grpcserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/hub"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeWaitBroker struct {
	sockPath string
	ln       net.Listener
	srv      *http.Server

	mu             sync.Mutex
	rooms          map[string][]pnx1MessageJSON
	notifyCh       chan struct{}
	nextNonce      atomic.Uint64
	nonces         map[string]bool
	epochID        string
	remoteID       brokerclient.ID
	remoteNDI      string
	localNDI       string
	waitCalls      []string
	waitNotify     sync.Mutex
	blockingWaitCh chan string
}

func startFakeWaitBroker(t *testing.T) *fakeWaitBroker {
	t.Helper()
	dir, err := os.MkdirTemp("", "grfwb-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "b.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	localNDI := brokerclient.FormatDeviceID(brokerclient.ID{0x01})
	remoteID := brokerclient.ID{0x02}
	remoteNDI := brokerclient.FormatDeviceID(remoteID)

	fb := &fakeWaitBroker{
		sockPath:       sock,
		ln:             ln,
		rooms:          make(map[string][]pnx1MessageJSON),
		notifyCh:       make(chan struct{}),
		nonces:         make(map[string]bool),
		epochID:        "epoch-fake-1",
		remoteID:       remoteID,
		remoteNDI:      remoteNDI,
		localNDI:       localNDI,
		blockingWaitCh: make(chan string, 32),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/broker/v1/identity", fb.handleIdentity)
	mux.HandleFunc("/broker/v1/resolve", fb.handleResolve)
	mux.HandleFunc("/broker/v1/verify", fb.handleVerify)
	mux.HandleFunc("/broker/v1/call", fb.handleCall)
	fb.srv = &http.Server{Handler: mux}
	go func() { _ = fb.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = fb.srv.Close()
		_ = ln.Close()
	})
	return fb
}

func (f *fakeWaitBroker) Post(room, from, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seq := uint64(len(f.rooms[room]) + 1)
	f.rooms[room] = append(f.rooms[room], pnx1MessageJSON{
		Seq:  seq,
		Room: room,
		From: from,
		TS:   time.Now().UTC().Format(time.RFC3339Nano),
		Text: text,
		Kind: hub.KindChat,
	})
	close(f.notifyCh)
	f.notifyCh = make(chan struct{})
}

func (f *fakeWaitBroker) issueNonce() string {
	n := fmt.Sprintf("n-%d", f.nextNonce.Add(1))
	f.mu.Lock()
	f.nonces[n] = true
	f.mu.Unlock()
	return n
}

func (f *fakeWaitBroker) consumeNonce(n string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	ok := f.nonces[n]
	delete(f.nonces, n)
	return ok
}

func (f *fakeWaitBroker) handleIdentity(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(brokerclient.NonceHeader, f.issueNonce())
	_ = json.NewEncoder(w).Encode(brokerclient.Summary{
		DeviceID:   f.localNDI,
		Address:    netip.MustParseAddr("fd00::1"),
		Generation: 1,
		Peers:      1,
	})
}

func (f *fakeWaitBroker) handleResolve(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.Discovery{
		DeviceID: f.remoteNDI,
		Services: []brokerclient.ServiceRecord{
			{Node: f.remoteID, Name: "agent-live-read", Protocol: 1, Port: 1, Actions: []string{"read"}, Class: 1},
		},
	})
}

func (f *fakeWaitBroker) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !f.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		http.Error(w, "REPLAY", http.StatusForbidden)
		return
	}
	var req brokerclient.VerifyRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(brokerclient.VerifiedService{
		Ref:        req.ServiceRef,
		Peer:       brokerclient.PeerIdentity{Device: f.remoteID, Address: netip.MustParseAddr("fd00::2")},
		Generation: 1,
	})
}

func (f *fakeWaitBroker) handleCall(w http.ResponseWriter, r *http.Request) {
	if !f.consumeNonce(r.Header.Get(brokerclient.NonceHeader)) {
		http.Error(w, "REPLAY", http.StatusForbidden)
		return
	}
	var call brokerclient.Call
	if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
		http.Error(w, "ENCODING", http.StatusForbidden)
		return
	}

	// Parse /v1/rooms/<room>/wait/<since>/<timeout_ms>
	parts := strings.Split(strings.TrimPrefix(call.Path, "/"), "/")
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "rooms" || parts[3] != "wait" {
		http.Error(w, "BAD_PATH", http.StatusBadRequest)
		return
	}
	room := parts[2]
	since, _ := strconv.ParseUint(parts[4], 10, 64)
	timeoutMS, _ := strconv.ParseInt(parts[5], 10, 64)

	f.waitNotify.Lock()
	f.waitCalls = append(f.waitCalls, call.Path)
	f.waitNotify.Unlock()

	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	for {
		f.mu.Lock()
		all := f.rooms[room]
		latest := uint64(len(all))
		var msgs []pnx1MessageJSON
		for _, m := range all {
			if m.Seq > since {
				msgs = append(msgs, m)
			}
		}
		ch := f.notifyCh
		f.mu.Unlock()

		if len(msgs) > 0 || timeoutMS == 0 || !time.Now().Before(deadline) {
			statusVal := hub.StatusOK
			nextSeq := since
			if len(msgs) > 0 {
				nextSeq = msgs[len(msgs)-1].Seq
			} else {
				statusVal = hub.StatusTimeout
			}
			var oldest uint64
			if latest > 0 {
				oldest = 1
			}
			body, _ := json.Marshal(pnx1WaitJSON{
				Status:    statusVal,
				EpochID:   f.epochID,
				Room:      room,
				OldestSeq: oldest,
				LatestSeq: latest,
				NextSeq:   nextSeq,
				Messages:  msgs,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(brokerclient.Response{
				Status: http.StatusOK,
				Body:   body,
			})
			return
		}

		rem := time.Until(deadline)
		select {
		case f.blockingWaitCh <- room:
		default:
		}
		timer := time.NewTimer(rem)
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

func TestBrokerProxyMultiRoomWaitAndWatchF03(t *testing.T) {
	fb := startFakeWaitBroker(t)
	bc, err := brokerclient.New(fb.sockPath)
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	defer bc.Close()

	proxy, err := NewBrokerProxy(BrokerProxyConfig{
		Client: bc,
		Peers:  map[string]string{"peer-b": fb.remoteNDI},
	})
	if err != nil {
		t.Fatalf("NewBrokerProxy: %v", err)
	}

	// 1. Pre-buffered room 2 with quiet room 1 and timeout <= 1.5s: must sweep non-blockingly first.
	fb.Post("ready-b", "bob", "ready-1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	resp, err := proxy.Wait(ctx, &agentlivev1.WaitRequest{
		Peer: "peer-b",
		Rooms: []*agentlivev1.RoomCursor{
			{Room: "quiet-a", Since: 0},
			{Room: "ready-b", Since: 0},
		},
		From:      "alice",
		TimeoutMs: 1500,
	})
	if err != nil {
		t.Fatalf("Wait 1: %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("Wait 1 took %s (expected immediate sweep)", time.Since(start))
	}
	if resp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || len(resp.GetMessages()) != 1 || resp.GetMessages()[0].GetRoom() != "ready-b" {
		t.Fatalf("unexpected Wait 1 resp: %+v", resp)
	}
	if resp.GetCursors()["quiet-a"].GetNextSeq() != 0 || resp.GetCursors()["ready-b"].GetNextSeq() != 1 {
		t.Fatalf("unexpected Wait 1 cursors: %+v", resp.GetCursors())
	}

	// 2. Blocking budget sharing when timeout <= 1.5s: quiet room 1 must NOT starve room 2
	//    when a message arrives in room 2 while room 1 is actively blocking.
	for len(fb.blockingWaitCh) > 0 {
		<-fb.blockingWaitCh
	}
	postDone := make(chan struct{})
	go func() {
		defer close(postDone)
		select {
		case <-fb.blockingWaitCh:
			fb.Post("ready-b", "bob", "ready-2-live")
		case <-ctx.Done():
		}
	}()
	resp, err = proxy.Wait(ctx, &agentlivev1.WaitRequest{
		Peer: "peer-b",
		Rooms: []*agentlivev1.RoomCursor{
			{Room: "quiet-a", Since: 0},
			{Room: "ready-b", Since: 1},
		},
		From:      "alice",
		TimeoutMs: 1500,
	})
	<-postDone
	if err != nil {
		t.Fatalf("Wait 2 (live): %v", err)
	}
	if resp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || len(resp.GetMessages()) != 1 || resp.GetMessages()[0].GetText() != "ready-2-live" {
		t.Fatalf("Wait 2 starved ready-b! resp=%+v", resp)
	}
	if resp.GetCursors()["quiet-a"].GetNextSeq() != 0 || resp.GetCursors()["ready-b"].GetNextSeq() != 2 {
		t.Fatalf("unexpected Wait 2 cursors: %+v", resp.GetCursors())
	}

	// 3. Self-filtered message in room 1 followed by timeout preserves room 1's NextSeq in TIMEOUT Cursors.
	fb.Post("quiet-a", "alice", "self-only")
	resp, err = proxy.Wait(ctx, &agentlivev1.WaitRequest{
		Peer: "peer-b",
		Rooms: []*agentlivev1.RoomCursor{
			{Room: "quiet-a", Since: 0},
			{Room: "ready-b", Since: 2},
		},
		From:        "alice",
		ExcludeFrom: "alice",
		TimeoutMs:   200,
	})
	if err != nil {
		t.Fatalf("Wait 3 (filtered timeout): %v", err)
	}
	if resp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT {
		t.Fatalf("expected TIMEOUT, got %v", resp.GetStatus())
	}
	if resp.GetCursors()["quiet-a"].GetNextSeq() != 1 || resp.GetCursors()["ready-b"].GetNextSeq() != 2 {
		t.Fatalf("expected TIMEOUT cursors quiet-a=1, ready-b=2, got %+v", resp.GetCursors())
	}

	// 4. Multi-room Watch sweeps non-blockingly first, emitting room 2 immediately before blocking.
	fb.Post("watch-b", "bob", "watch-b-prebuffered")
	watchCtx, watchCancel := context.WithTimeout(ctx, 2*time.Second)
	defer watchCancel()
	evCh := make(chan *agentlivev1.WatchEvent, 4)
	watchDone := make(chan error, 1)
	watchStart := time.Now()
	go func() {
		watchDone <- proxy.Watch(watchCtx, &agentlivev1.WatchRequest{
			Peer: "peer-b",
			Rooms: []*agentlivev1.RoomCursor{
				{Room: "watch-a", Since: 0},
				{Room: "watch-b", Since: 0},
			},
			From: "alice",
		}, func(ev *agentlivev1.WatchEvent) error {
			evCh <- ev
			if ev.GetMessage().GetRoom() == "watch-a" {
				watchCancel()
			}
			return nil
		})
	}()

	select {
	case ev1 := <-evCh:
		if ev1.GetMessage().GetText() != "watch-b-prebuffered" {
			t.Fatalf("unexpected Watch ev1: %+v", ev1)
		}
		if time.Since(watchStart) > 500*time.Millisecond {
			t.Fatalf("Watch starved watch-b for %s", time.Since(watchStart))
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for pre-buffered watch-b event")
	}

	fb.Post("watch-a", "bob", "watch-a-live")
	select {
	case ev2 := <-evCh:
		if ev2.GetMessage().GetText() != "watch-a-live" {
			t.Fatalf("unexpected Watch ev2: %+v", ev2)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for live watch-a event")
	}
	select {
	case <-watchDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for proxy.Watch goroutine exit after cancellation")
	}
}

func TestBrokerProxyPostAckValidationF04(t *testing.T) {
	dir, err := os.MkdirTemp("", "grf04-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "b.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	localNDI := brokerclient.FormatDeviceID(brokerclient.ID{0x01})
	remoteID := brokerclient.ID{0x02}
	remoteNDI := brokerclient.FormatDeviceID(remoteID)

	var (
		mu       sync.Mutex
		nextBody []byte
		nonces   = map[string]bool{}
		nonceSeq atomic.Uint64
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/broker/v1/identity", func(w http.ResponseWriter, _ *http.Request) {
		n := fmt.Sprintf("n-%d", nonceSeq.Add(1))
		mu.Lock()
		nonces[n] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(brokerclient.NonceHeader, n)
		_ = json.NewEncoder(w).Encode(brokerclient.Summary{
			DeviceID:   localNDI,
			Address:    netip.MustParseAddr("fd00::1"),
			Generation: 1,
			Peers:      1,
		})
	})
	mux.HandleFunc("/broker/v1/resolve", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(brokerclient.Discovery{
			DeviceID: remoteNDI,
			Services: []brokerclient.ServiceRecord{
				{Node: remoteID, Name: "agent-live-write", Protocol: 1, Port: 2, Actions: []string{"post"}, Class: 2},
			},
		})
	})
	mux.HandleFunc("/broker/v1/verify", func(w http.ResponseWriter, r *http.Request) {
		var req brokerclient.VerifyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(brokerclient.VerifiedService{
			Ref:        req.ServiceRef,
			Peer:       brokerclient.PeerIdentity{Device: remoteID, Address: netip.MustParseAddr("fd00::2")},
			Generation: 1,
		})
	})
	mux.HandleFunc("/broker/v1/call", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body := append([]byte(nil), nextBody...)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(brokerclient.Response{
			Status: http.StatusCreated,
			Body:   body,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	bc, err := brokerclient.New(sock)
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	defer bc.Close()
	proxy, err := NewBrokerProxy(BrokerProxyConfig{
		Client: bc,
		Peers:  map[string]string{"peer-b": remoteNDI},
	})
	if err != nil {
		t.Fatalf("NewBrokerProxy: %v", err)
	}

	badCases := []struct {
		name string
		body string
	}{
		{"empty_object", `{}`},
		{"zero_seq", `{"epoch_id":"e1","message":{"seq":0,"room":"r","from":"bot","text":"hi","op_id":"orig-op"}}`},
		{"empty_epoch", `{"epoch_id":"","message":{"seq":1,"room":"r","from":"bot","text":"hi","op_id":"orig-op"}}`},
		{"mismatched_op_id", `{"epoch_id":"e1","message":{"seq":1,"room":"r","from":"bot","text":"hi","op_id":"another-op"}}`},
		{"mismatched_room", `{"epoch_id":"e1","message":{"seq":1,"room":"wrong","from":"bot","text":"hi","op_id":"orig-op"}}`},
		{"malformed_json", `{truncated`},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			nextBody = []byte(tc.body)
			mu.Unlock()
			resp, err := proxy.Post(context.Background(), &agentlivev1.PostRequest{
				Peer: "peer-b",
				Room: "r",
				From: "bot",
				Text: "hi",
				OpId: "orig-op",
			})
			if err == nil || resp != nil {
				t.Fatalf("%s: expected error, got resp=%+v err=%v", tc.name, resp, err)
			}
			if status.Code(err) != codes.DataLoss {
				t.Fatalf("%s: expected codes.DataLoss, got %v (%v)", tc.name, status.Code(err), err)
			}
		})
	}

	// Positive case: valid ack omitting message.op_id preserves caller's submitted op_id.
	mu.Lock()
	nextBody = []byte(`{"epoch_id":"e1","message":{"seq":7,"room":"r","from":"bot","text":"hi"}}`)
	mu.Unlock()
	resp, err := proxy.Post(context.Background(), &agentlivev1.PostRequest{
		Peer: "peer-b",
		Room: "r",
		From: "bot",
		Text: "hi",
		OpId: "orig-op",
	})
	if err != nil {
		t.Fatalf("valid ack failed: %v", err)
	}
	if resp.GetEpochId() != "e1" || resp.GetMessage().GetSeq() != 7 || resp.GetMessage().GetOpId() != "orig-op" {
		t.Fatalf("unexpected valid ack response: %+v", resp)
	}
}
