//go:build unix

package pnx1

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func makeTestDeviceID(seed byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	if raw[0] == 0 {
		raw[0] = 1
	}
	return "ndi:" + strings.ToLower(enc.EncodeToString(raw[:]))
}

func makeC1Meta(deviceID, path string, remainingMS uint64) RequestMeta {
	m := sampleValidC1Meta()
	m.Peer.DeviceID = deviceID
	m.Service = Service{
		Name:        "agent-live-read",
		Action:      "read",
		Consequence: 1,
		Port:        7443,
		Protocol:    6,
	}
	m.Request = Request{
		Method:  "GET",
		Path:    path,
		Query:   "",
		Headers: Headers{},
	}
	m.RemainingMS = remainingMS
	return m
}

func makeC2Meta(deviceID, path, opID string, remainingMS uint64) RequestMeta {
	m := sampleValidC2Meta()
	m.Peer.DeviceID = deviceID
	m.Service = Service{
		Name:        "agent-live-write",
		Action:      "post",
		Consequence: 2,
		Port:        7444,
		Protocol:    6,
	}
	m.Request = Request{
		Method:      "POST",
		Path:        path,
		Query:       "",
		OperationID: opID,
		Headers: Headers{
			"content-type": {"application/json"},
		},
	}
	m.RemainingMS = remainingMS
	return m
}

type testIngressHarness struct {
	hub      *hub.Hub
	srv      *Server
	ln       *uds.Listener
	sockPath string
	logBuf   *syncBuffer
	serveErr chan error
}

func startTestIngressServer(t *testing.T, hubCfg hub.Config, srvCfg ServerConfig) *testIngressHarness {
	t.Helper()

	h, err := hub.New(hubCfg)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	dir, err := os.MkdirTemp("", "pnx1s-")
	if err != nil {
		h.Shutdown()
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		h.Shutdown()
		t.Fatalf("chmod temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "in.sock")
	if len(sockPath) >= uds.MaxSunPathLen {
		h.Shutdown()
		t.Fatalf("test socket path too long (%d bytes): %q", len(sockPath), sockPath)
	}

	ln, err := uds.Listen(uds.ListenOptions{
		SocketPath: sockPath,
		SocketMode: 0o600,
	})
	if err != nil {
		h.Shutdown()
		t.Fatalf("uds.Listen(%q): %v", sockPath, err)
	}

	logBuf := &syncBuffer{}
	srvCfg.Hub = h
	if len(srvCfg.PeerPolicy.AllowedUIDs) == 0 && len(srvCfg.PeerPolicy.AllowedGIDs) == 0 {
		srvCfg.PeerPolicy = uds.PeerPolicy{
			AllowedUIDs: []uint32{uint32(os.Geteuid())},
		}
	}
	if srvCfg.Logger == nil {
		srvCfg.Logger = slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}

	srv, err := NewServer(srvCfg)
	if err != nil {
		_ = ln.Close()
		h.Shutdown()
		t.Fatalf("NewServer: %v", err)
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ln)
	}()

	harness := &testIngressHarness{
		hub:      h,
		srv:      srv,
		ln:       ln,
		sockPath: sockPath,
		logBuf:   logBuf,
		serveErr: serveErr,
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		if err := <-serveErr; err != nil {
			t.Errorf("srv.Serve returned error: %v", err)
		}
	})

	return harness
}

func dialPNX1(t *testing.T, sockPath string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix(%q): %v", sockPath, err)
	}
	return c
}

func exchangePNX1(t *testing.T, sockPath string, meta RequestMeta, body []byte) (ResponseMeta, []byte) {
	t.Helper()
	c := dialPNX1(t, sockPath)
	defer func() { _ = c.Close() }()

	if err := WriteRequest(c, meta, body); err != nil {
		t.Fatalf("WriteRequest: %v", err)
	}
	// Never CloseWrite after WriteRequest: client EOF is the PNX1 cancel signal.
	respMeta, respBody, err := ReadResponse(c)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	return respMeta, respBody
}

func assertResponseHeadersAllowlisted(t *testing.T, h Headers) {
	t.Helper()
	for k := range h {
		if !ResponseHeader(k) {
			t.Fatalf("disallowed PNX1 response header emitted: %q", k)
		}
	}
	if got := h["content-type"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("content-type = %v, want [application/json]", got)
	}
	if got := h["cache-control"]; len(got) != 1 || got[0] != "no-store" {
		t.Fatalf("cache-control = %v, want [no-store]", got)
	}
}

func TestServerConfigValidation(t *testing.T) {
	h, err := hub.New(hub.Config{DisableBackgroundReaper: true})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	validPeer := makeTestDeviceID(1)
	validPolicy := uds.PeerPolicy{AllowedUIDs: []uint32{uint32(os.Geteuid())}}

	if _, err := NewServer(ServerConfig{PeerPolicy: validPolicy}); err == nil {
		t.Fatal("expected error for nil Hub")
	}
	if _, err := NewServer(ServerConfig{Hub: h}); !errors.Is(err, ErrPeerPolicyRequired) {
		t.Fatalf("expected ErrPeerPolicyRequired for empty PeerPolicy, got %v", err)
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, MaxConnections: -1}); err == nil {
		t.Fatal("expected error for negative MaxConnections")
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, RequestReadTimeout: -time.Second}); err == nil {
		t.Fatal("expected error for negative RequestReadTimeout")
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, ResponseWriteTimeout: -time.Second}); err == nil {
		t.Fatal("expected error for negative ResponseWriteTimeout")
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, ResponseMaxBytes: MaxResponse + 1}); err == nil {
		t.Fatal("expected error for ResponseMaxBytes > MaxResponse")
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, ResponseMaxBytes: -1}); err == nil {
		t.Fatal("expected error for negative ResponseMaxBytes")
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, AllowPeers: []string{"ndi:not-valid"}}); !errors.Is(err, ErrDeviceID) {
		t.Fatalf("expected ErrDeviceID for malformed AllowPeers entry, got %v", err)
	}
	if _, err := NewServer(ServerConfig{Hub: h, PeerPolicy: validPolicy, AllowPeers: []string{strings.ToUpper(validPeer)}}); !errors.Is(err, ErrDeviceID) {
		t.Fatalf("expected ErrDeviceID for uppercase non-canonical AllowPeers entry, got %v", err)
	}

	srv, err := NewServer(ServerConfig{
		Hub:        h,
		PeerPolicy: validPolicy,
		AllowPeers: []string{validPeer},
	})
	if err != nil {
		t.Fatalf("expected valid ServerConfig to succeed, got %v", err)
	}
	if err := srv.Serve(nil); err == nil {
		t.Fatal("expected error for Serve(nil)")
	}
}

func TestClampWaitMS(t *testing.T) {
	tests := []struct {
		name        string
		timeoutMS   uint64
		remainingMS uint64
		want        uint64
	}{
		{"remaining-0", 15000, 0, 0},
		{"remaining-500", 15000, 500, 0},
		{"remaining-exact-2000", 15000, 2000, 0},
		{"remaining-2001", 15000, 2001, 1},
		{"remaining-5000-clamps-below-timeout", 15000, 5000, 3000},
		{"timeout-below-remaining-margin", 4000, 15000, 4000},
		{"timeout-zero", 0, 30000, 0},
		{"hard-cap-20000", 25000, 30000, 20000},
		{"exact-20000", 20000, 22000, 20000},
		{"uint64-max-no-overflow", math.MaxUint64, math.MaxUint64, 20000},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClampWaitMS(tc.timeoutMS, tc.remainingMS); got != tc.want {
				t.Fatalf("ClampWaitMS(%d, %d) = %d, want %d", tc.timeoutMS, tc.remainingMS, got, tc.want)
			}
		})
	}
}

func TestAllSixRoutesEndToEndOverHardenedUDS(t *testing.T) {
	peerA := makeTestDeviceID(10)
	peerB := makeTestDeviceID(42)

	h := startTestIngressServer(t, hub.Config{
		MaxMsgsPerRoom:          4,
		DisableBackgroundReaper: true,
	}, ServerConfig{})

	// 1. GET /v1/rooms on empty Hub.
	meta := makeC1Meta(peerA, "/v1/rooms", 15000)
	meta.Request.Headers["x-request-id"] = []string{"req-rooms-1"}
	rm, rb := exchangePNX1(t, h.sockPath, meta, nil)
	if rm.Status != 200 {
		t.Fatalf("GET /v1/rooms status = %d, want 200 (%s)", rm.Status, rb)
	}
	assertResponseHeadersAllowlisted(t, rm.Headers)
	if got := rm.Headers["x-request-id"]; len(got) != 1 || got[0] != "req-rooms-1" {
		t.Fatalf("x-request-id echo = %v, want [req-rooms-1]", got)
	}
	var roomsResp hub.ListRoomsResponse
	if err := json.Unmarshal(rb, &roomsResp); err != nil {
		t.Fatalf("unmarshal rooms: %v", err)
	}
	if roomsResp.EpochID != h.hub.EpochID() || len(roomsResp.Rooms) != 0 {
		t.Fatalf("unexpected empty rooms response: %+v", roomsResp)
	}

	// 2. POST /v1/rooms/dev/messages (C2) -> 201 + immutable ndx_ip origin + x-ndx-operation-id.
	postMeta := makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-alpha-1", 15000)
	postMeta.Request.Headers["x-request-id"] = []string{"req-post-1"}
	rm, rb = exchangePNX1(t, h.sockPath, postMeta, []byte(`{"from":"alice","to":"bob","kind":"question","text":"hello remote","note":"reviewing PR"}`))
	if rm.Status != 201 {
		t.Fatalf("POST first status = %d, want 201 (%s)", rm.Status, rb)
	}
	assertResponseHeadersAllowlisted(t, rm.Headers)
	if got := rm.Headers["x-ndx-operation-id"]; len(got) != 1 || got[0] != "op-alpha-1" {
		t.Fatalf("x-ndx-operation-id = %v, want [op-alpha-1]", got)
	}
	var post1 postJSONResponse
	if err := json.Unmarshal(rb, &post1); err != nil {
		t.Fatalf("unmarshal post1: %v", err)
	}
	if post1.Deduplicated || post1.Message.Seq != 1 || post1.Message.From != "alice" ||
		post1.Message.To != "bob" || post1.Message.Kind != hub.KindQuestion ||
		post1.Message.Text != "hello remote" || post1.Message.OpID != "op-alpha-1" {
		t.Fatalf("unexpected post1: %+v", post1)
	}
	if post1.Message.Origin.Type != hub.OriginNdxIP || post1.Message.Origin.DeviceID != peerA || post1.Message.Origin.UID != nil {
		t.Fatalf("unexpected origin on post1: %+v", post1.Message.Origin)
	}

	// 3. C2 idempotent replay: same (room, peerA, op-alpha-1) even with changed from & text -> 200 with exact original Message!
	rm, rb = exchangePNX1(t, h.sockPath, postMeta, []byte(`{"from":"alice-renamed","text":"different retry text"}`))
	if rm.Status != 200 {
		t.Fatalf("POST replay status = %d, want 200 (%s)", rm.Status, rb)
	}
	if got := rm.Headers["x-ndx-operation-id"]; len(got) != 1 || got[0] != "op-alpha-1" {
		t.Fatalf("replay x-ndx-operation-id = %v, want [op-alpha-1]", got)
	}
	var postReplay postJSONResponse
	if err := json.Unmarshal(rb, &postReplay); err != nil {
		t.Fatalf("unmarshal replay: %v", err)
	}
	if !postReplay.Deduplicated || postReplay.Message.Seq != post1.Message.Seq ||
		postReplay.Message.TS != post1.Message.TS || postReplay.Message.From != "alice" ||
		postReplay.Message.Text != "hello remote" {
		t.Fatalf("replay did not return exact original message: got=%+v want=%+v", postReplay, post1)
	}

	// Distinct peer (peerB) reusing same operation_id creates a NEW message (201, seq 2).
	postBMeta := makeC2Meta(peerB, "/v1/rooms/dev/messages", "op-alpha-1", 15000)
	rm, rb = exchangePNX1(t, h.sockPath, postBMeta, []byte(`{"from":"bob","reply_to":1,"kind":"decision","text":"ack from peerB"}`))
	if rm.Status != 201 {
		t.Fatalf("peerB POST status = %d, want 201 (%s)", rm.Status, rb)
	}
	var post2 postJSONResponse
	if err := json.Unmarshal(rb, &post2); err != nil {
		t.Fatalf("unmarshal post2: %v", err)
	}
	if post2.Deduplicated || post2.Message.Seq != 2 || post2.Message.ReplyTo != 1 || post2.Message.Origin.DeviceID != peerB {
		t.Fatalf("unexpected post2: %+v", post2)
	}

	// Post 4 more messages so ring (cap=4) holds seq 3..6 and seq 1..2 are evicted.
	for i := 3; i <= 6; i++ {
		pm := makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-seq-"+string(rune('0'+i)), 15000)
		rm, rb = exchangePNX1(t, h.sockPath, pm, []byte(`{"from":"alice","text":"msg"}`))
		if rm.Status != 201 {
			t.Fatalf("post %d status = %d (%s)", i, rm.Status, rb)
		}
	}

	// 4. GET /v1/rooms now lists dev with count=4, oldest=3, latest=6.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("GET /v1/rooms status = %d", rm.Status)
	}
	if err := json.Unmarshal(rb, &roomsResp); err != nil {
		t.Fatalf("unmarshal rooms: %v", err)
	}
	if len(roomsResp.Rooms) != 1 || roomsResp.Rooms[0].Room != "dev" ||
		roomsResp.Rooms[0].Count != 4 || roomsResp.Rooms[0].OldestSeq != 3 || roomsResp.Rooms[0].LatestSeq != 6 {
		t.Fatalf("unexpected rooms summary: %+v", roomsResp.Rooms)
	}

	// 5. GET /v1/rooms/dev/tail/2 -> seq 5, 6 oldest-to-newest.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/tail/2", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("GET tail status = %d (%s)", rm.Status, rb)
	}
	var tailResp readJSONResponse
	if err := json.Unmarshal(rb, &tailResp); err != nil {
		t.Fatalf("unmarshal tail: %v", err)
	}
	if tailResp.Status != hub.StatusOK || len(tailResp.Messages) != 2 ||
		tailResp.Messages[0].Seq != 5 || tailResp.Messages[1].Seq != 6 ||
		tailResp.OldestSeq != 3 || tailResp.LatestSeq != 6 || tailResp.NextSeq != 6 {
		t.Fatalf("unexpected tail response: %+v", tailResp)
	}

	// 6. GET /v1/rooms/dev/messages/1/2 -> evicted=true, seq 3, 4, has_more=true, next_seq=4.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/messages/1/2", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("GET messages status = %d (%s)", rm.Status, rb)
	}
	var readResp readJSONResponse
	if err := json.Unmarshal(rb, &readResp); err != nil {
		t.Fatalf("unmarshal messages: %v", err)
	}
	if readResp.Status != hub.StatusOK || !readResp.Evicted || !readResp.HasMore || readResp.CursorReset ||
		readResp.NextSeq != 4 || len(readResp.Messages) != 2 ||
		readResp.Messages[0].Seq != 3 || readResp.Messages[1].Seq != 4 {
		t.Fatalf("unexpected paginated read response: %+v", readResp)
	}

	// Page 2: since=4, limit=10 -> seq 5, 6, has_more=false, next_seq=6.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/messages/4/10", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("GET messages page 2 status = %d (%s)", rm.Status, rb)
	}
	if err := json.Unmarshal(rb, &readResp); err != nil {
		t.Fatalf("unmarshal messages page 2: %v", err)
	}
	if readResp.Evicted || readResp.HasMore || readResp.NextSeq != 6 || len(readResp.Messages) != 2 ||
		readResp.Messages[0].Seq != 5 || readResp.Messages[1].Seq != 6 {
		t.Fatalf("unexpected page 2 response: %+v", readResp)
	}

	// 7. GET /v1/rooms/dev/wait/99/15000 (since > latest_seq) -> immediate 0ms reset!
	resetStart := time.Now()
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/wait/99/15000", 25000), nil)
	if elapsed := time.Since(resetStart); elapsed > 200*time.Millisecond {
		t.Fatalf("since > latest_seq wait took %v, want immediate 0ms", elapsed)
	}
	if rm.Status != 200 {
		t.Fatalf("wait reset status = %d, want 200", rm.Status)
	}
	var waitResp waitJSONResponse
	if err := json.Unmarshal(rb, &waitResp); err != nil {
		t.Fatalf("unmarshal wait reset: %v", err)
	}
	if waitResp.Status != hub.StatusReset || !waitResp.CursorReset || waitResp.NextSeq != 6 || waitResp.LatestSeq != 6 {
		t.Fatalf("unexpected wait reset response: %+v", waitResp)
	}

	// 8. GET /v1/rooms/dev/wait/6/15000 with remaining_ms <= 2000 -> non-blocking 0ms HTTP 200 timeout!
	for _, rem := range []uint64{2000, 500} {
		start := time.Now()
		rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/wait/6/15000", rem), nil)
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("remaining_ms=%d wait took %v, want immediate 0ms", rem, elapsed)
		}
		if rm.Status != 200 {
			t.Fatalf("remaining_ms=%d wait status = %d, want 200", rem, rm.Status)
		}
		if err := json.Unmarshal(rb, &waitResp); err != nil {
			t.Fatalf("unmarshal 0ms wait: %v", err)
		}
		if waitResp.Status != hub.StatusTimeout || waitResp.CursorReset || len(waitResp.Messages) != 0 {
			t.Fatalf("remaining_ms=%d unexpected wait response: %+v", rem, waitResp)
		}
	}

	// 9. Wait timeout clamp: timeout_ms=15000 with remaining_ms=2150 clamps to 150ms -> HTTP 200 timeout (never 504).
	clampStart := time.Now()
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/wait/6/15000", 2150), nil)
	clampElapsed := time.Since(clampStart)
	if clampElapsed < 100*time.Millisecond || clampElapsed > 1000*time.Millisecond {
		t.Fatalf("clamped wait elapsed = %v, want ~150ms (within 100ms..1000ms)", clampElapsed)
	}
	if rm.Status != 200 {
		t.Fatalf("clamped wait status = %d, want 200 (never 504)", rm.Status)
	}
	if err := json.Unmarshal(rb, &waitResp); err != nil {
		t.Fatalf("unmarshal clamped wait: %v", err)
	}
	if waitResp.Status != hub.StatusTimeout || len(waitResp.Messages) != 0 {
		t.Fatalf("unexpected clamped wait response: %+v", waitResp)
	}

	// 10. Blocking wait + FR-14 presence attribution in GET /v1/rooms/dev/who + wakeup on peerB POST!
	waitConn := dialPNX1(t, h.sockPath)
	defer func() { _ = waitConn.Close() }()
	if err := WriteRequest(waitConn, makeC1Meta(peerA, "/v1/rooms/dev/wait/6/15000", 25000), nil); err != nil {
		t.Fatalf("WriteRequest wait: %v", err)
	}

	// Poll GET /v1/rooms/dev/who over PNX1 until peerA appears as listening with FR-14 handle "alice".
	deadline := time.Now().Add(2 * time.Second)
	var attributed bool
	for time.Now().Before(deadline) {
		rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerB, "/v1/rooms/dev/who", 15000), nil)
		if rm.Status != 200 {
			t.Fatalf("GET who status = %d", rm.Status)
		}
		var who whoJSONResponse
		if err := json.Unmarshal(rb, &who); err != nil {
			t.Fatalf("unmarshal who: %v", err)
		}
		for _, p := range who.Peers {
			if p.Origin.Type == hub.OriginNdxIP && p.Origin.DeviceID == peerA && p.From == "alice" && p.State == hub.PresenceListening {
				attributed = true
				break
			}
		}
		if attributed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !attributed {
		t.Fatal("expected FR-14 attributed remote waiter (peerA + from=\"alice\" + state=\"listening\") in /who")
	}

	// PeerB posts -> delivered_to must be 1, and peerA's blocked wait wakes immediately with seq 7!
	rm, rb = exchangePNX1(t, h.sockPath, makeC2Meta(peerB, "/v1/rooms/dev/messages", "op-wake-7", 15000), []byte(`{"from":"bob","text":"wake alice"}`))
	if rm.Status != 201 {
		t.Fatalf("peerB wake post status = %d (%s)", rm.Status, rb)
	}
	var wakePost postJSONResponse
	if err := json.Unmarshal(rb, &wakePost); err != nil {
		t.Fatalf("unmarshal wakePost: %v", err)
	}
	if wakePost.DeliveredTo != 1 {
		t.Fatalf("wakePost.DeliveredTo = %d, want 1", wakePost.DeliveredTo)
	}

	_ = waitConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rm, rb, err := ReadResponse(waitConn)
	if err != nil {
		t.Fatalf("ReadResponse from woken wait: %v", err)
	}
	if rm.Status != 200 {
		t.Fatalf("woken wait status = %d, want 200", rm.Status)
	}
	if err := json.Unmarshal(rb, &waitResp); err != nil {
		t.Fatalf("unmarshal woken wait: %v", err)
	}
	if waitResp.Status != hub.StatusOK || len(waitResp.Messages) != 1 ||
		waitResp.Messages[0].Seq != 7 || waitResp.Messages[0].Text != "wake alice" ||
		waitResp.NextSeq != 7 {
		t.Fatalf("unexpected woken wait response: %+v", waitResp)
	}
	// Verify oldest_seq/latest_seq/next_seq are always serialized in JSON even on empty room wait.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/empty-room/wait/0/0", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("empty room wait status = %d", rm.Status)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rb, &rawMap); err != nil {
		t.Fatalf("unmarshal empty wait map: %v", err)
	}
	for _, field := range []string{"status", "epoch_id", "room", "oldest_seq", "latest_seq", "next_seq", "evicted", "cursor_reset", "has_more", "messages", "peers"} {
		if _, ok := rawMap[field]; !ok {
			t.Fatalf("empty wait response missing required FR-05 field %q: %s", field, rb)
		}
	}
}

func TestByteBudgetedReadTailWaitResponses(t *testing.T) {
	peerA := makeTestDeviceID(19)
	const budget = 1800

	h := startTestIngressServer(t, hub.Config{
		ResponseMaxBytes:        512 * 1024, // Hub allows larger, PNX1 server enforces smaller JSON budget
		DisableBackgroundReaper: true,
	}, ServerConfig{
		ResponseMaxBytes: budget,
	})

	payloadText := strings.Repeat(`"a\nb"`, 40) // JSON-escaped expansion exercises post-marshal budgeting
	for i := 1; i <= 6; i++ {
		body, _ := json.Marshal(map[string]any{"from": "alice", "text": payloadText})
		rm, rb := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/budget/messages", "op-b-"+string(rune('0'+i)), 15000), body)
		if rm.Status != 201 {
			t.Fatalf("post %d failed: %d %s", i, rm.Status, rb)
		}
	}

	// Read respects byte budget and advances next_seq monotonically with has_more=true.
	rm, rb := exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/budget/messages/0/10", 15000), nil)
	if rm.Status != 200 || len(rb) > budget {
		t.Fatalf("budgeted read: status=%d len=%d (budget=%d)", rm.Status, len(rb), budget)
	}
	var rd readJSONResponse
	if err := json.Unmarshal(rb, &rd); err != nil {
		t.Fatalf("unmarshal budgeted read: %v", err)
	}
	if !rd.HasMore || len(rd.Messages) < 1 || len(rd.Messages) >= 6 || rd.NextSeq != rd.Messages[len(rd.Messages)-1].Seq {
		t.Fatalf("unexpected budgeted read pagination: has_more=%t count=%d next_seq=%d", rd.HasMore, len(rd.Messages), rd.NextSeq)
	}

	// Paginating from next_seq until has_more==false retrieves all 6 messages in order.
	seen := uint64(len(rd.Messages))
	cursor := rd.NextSeq
	for pages := 0; pages < 10 && rd.HasMore; pages++ {
		rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/budget/messages/"+string(rune('0'+cursor))+"/10", 15000), nil)
		if rm.Status != 200 || len(rb) > budget {
			t.Fatalf("budgeted read page %d: status=%d len=%d", pages+2, rm.Status, len(rb))
		}
		if err := json.Unmarshal(rb, &rd); err != nil {
			t.Fatalf("unmarshal page %d: %v", pages+2, err)
		}
		for _, m := range rd.Messages {
			seen++
			if m.Seq != seen {
				t.Fatalf("out-of-order seq %d, want %d", m.Seq, seen)
			}
		}
		cursor = rd.NextSeq
	}
	if rd.HasMore || seen != 6 {
		t.Fatalf("pagination did not complete cleanly: has_more=%t seen=%d", rd.HasMore, seen)
	}

	// Tail respects byte budget, keeping newest messages oldest-to-newest with has_more=true.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/budget/tail/6", 15000), nil)
	if rm.Status != 200 || len(rb) > budget {
		t.Fatalf("budgeted tail: status=%d len=%d (budget=%d)", rm.Status, len(rb), budget)
	}
	var tl readJSONResponse
	if err := json.Unmarshal(rb, &tl); err != nil {
		t.Fatalf("unmarshal budgeted tail: %v", err)
	}
	if !tl.HasMore || len(tl.Messages) < 1 || tl.Messages[len(tl.Messages)-1].Seq != 6 {
		t.Fatalf("unexpected budgeted tail: has_more=%t msgs=%+v", tl.HasMore, tl.Messages)
	}

	// Wait immediate batch respects byte budget and sets has_more=true.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/budget/wait/0/0", 15000), nil)
	if rm.Status != 200 || len(rb) > budget {
		t.Fatalf("budgeted wait: status=%d len=%d (budget=%d)", rm.Status, len(rb), budget)
	}
	var wt waitJSONResponse
	if err := json.Unmarshal(rb, &wt); err != nil {
		t.Fatalf("unmarshal budgeted wait: %v", err)
	}
	if !wt.HasMore || len(wt.Messages) < 1 || wt.NextSeq != wt.Messages[len(wt.Messages)-1].Seq {
		t.Fatalf("unexpected budgeted wait: has_more=%t count=%d next_seq=%d", wt.HasMore, len(wt.Messages), wt.NextSeq)
	}
}

func TestC1C2CapabilityMismatchAndValidationErrors(t *testing.T) {
	peerA := makeTestDeviceID(21)

	h := startTestIngressServer(t, hub.Config{
		MaxRooms:                1,
		MaxMsgBytes:             64,
		DisableBackgroundReaper: true,
	}, ServerConfig{})

	// C2 POST against every C1 route -> 405.
	for _, path := range []string{
		"/v1/rooms",
		"/v1/rooms/dev/who",
		"/v1/rooms/dev/tail/5",
		"/v1/rooms/dev/messages/0/5",
		"/v1/rooms/dev/wait/0/100",
	} {
		rm, rb := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, path, "op-wrong-c2", 15000), []byte(`{"from":"a","text":"x"}`))
		if rm.Status != 405 {
			t.Fatalf("C2 POST %s status = %d, want 405 (%s)", path, rm.Status, rb)
		}
	}

	// C1 GET against C2 route -> 405.
	rm, rb := exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/messages", 15000), nil)
	if rm.Status != 405 {
		t.Fatalf("C1 GET /v1/rooms/dev/messages status = %d, want 405 (%s)", rm.Status, rb)
	}

	// Unknown routes -> 404.
	for _, path := range []string{"/v2/rooms", "/v1/unknown", "/v1/rooms/dev/leave", "/v1/rooms/dev/messages/0"} {
		rm, _ = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, path, 15000), nil)
		if rm.Status != 404 {
			t.Fatalf("GET %s status = %d, want 404", path, rm.Status)
		}
	}

	// Invalid room slug / numeric path params -> 400.
	for _, path := range []string{
		"/v1/rooms/BAD_ROOM/who",
		"/v1/rooms/a..b/who",
		"/v1/rooms/dev/tail/abc",
		"/v1/rooms/dev/tail/01",
		"/v1/rooms/dev/messages/01/5",
		"/v1/rooms/dev/messages/0/abc",
		"/v1/rooms/dev/wait/abc/100",
		"/v1/rooms/dev/wait/0/18446744073709551616",
	} {
		rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, path, 15000), nil)
		if rm.Status != 400 {
			t.Fatalf("GET %s status = %d, want 400 (%s)", path, rm.Status, rb)
		}
	}

	// Strict C2 POST JSON body rejections -> 400.
	badBodies := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"malformed", "{bad"},
		{"trailing-json", `{"from":"a","text":"ok"}{}`},
		{"spoofed-origin", `{"from":"a","text":"ok","origin":{"type":"local","uid":0}}`},
		{"unknown-meta", `{"from":"a","text":"ok","meta":{"k":"v"}}`},
		{"mismatched-op-id", `{"from":"a","text":"ok","op_id":"different-op"}`},
		{"missing-from", `{"text":"ok"}`},
		{"empty-text", `{"from":"a","text":"   "}`},
	}
	for _, tc := range badBodies {
		t.Run("bad-post-"+tc.name, func(t *testing.T) {
			rm, rb := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-bad-"+tc.name, 15000), []byte(tc.body))
			if rm.Status != 400 {
				t.Fatalf("POST %s status = %d, want 400 (%s)", tc.name, rm.Status, rb)
			}
		})
	}

	// Unsupported Content-Type -> 415.
	badCT := makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-bad-ct", 15000)
	badCT.Request.Headers["content-type"] = []string{"text/plain"}
	rm, rb = exchangePNX1(t, h.sockPath, badCT, []byte(`{"from":"a","text":"ok"}`))
	if rm.Status != 415 {
		t.Fatalf("POST text/plain status = %d, want 415 (%s)", rm.Status, rb)
	}

	// Matching optional body op_id succeeds (201) and fills max_rooms=1.
	rm, rb = exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-match-1", 15000), []byte(`{"from":"a","text":"ok","op_id":"op-match-1"}`))
	if rm.Status != 201 {
		t.Fatalf("POST matching op_id status = %d, want 201 (%s)", rm.Status, rb)
	}

	// ErrMessageTooLarge -> 413.
	oversizedBody, _ := json.Marshal(map[string]any{"from": "a", "text": strings.Repeat("z", 65)})
	rm, rb = exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-big", 15000), oversizedBody)
	if rm.Status != 413 {
		t.Fatalf("oversized POST status = %d, want 413 (%s)", rm.Status, rb)
	}

	// ErrResourceExhausted (max_rooms=1) -> 429.
	rm, rb = exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/second/messages", "op-room2", 15000), []byte(`{"from":"a","text":"ok"}`))
	if rm.Status != 429 {
		t.Fatalf("max_rooms POST status = %d, want 429 (%s)", rm.Status, rb)
	}

	// Wire-level query string fails closed (server closes connection without response).
	rawMeta, err := marshalRequestMeta(makeC1Meta(peerA, "/v1/rooms", 15000))
	if err != nil {
		t.Fatalf("marshalRequestMeta: %v", err)
	}
	queryMeta := bytes.Replace(rawMeta, []byte(`"query":""`), []byte(`"query":"a=1"`), 1)
	c := dialPNX1(t, h.sockPath)
	defer func() { _ = c.Close() }()
	if _, err := c.Write(buildRawFrame("PNX1", queryMeta, nil)); err != nil {
		t.Fatalf("write query frame: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, _, err := ReadResponse(c); !errors.Is(err, ErrFrame) {
		t.Fatalf("expected wire-level rejection (ErrFrame/EOF) on query string, got %v", err)
	}

	// Defense-in-depth router query rejection -> 400.
	qMeta := makeC1Meta(peerA, "/v1/rooms", 15000)
	qMeta.Request.Query = "x=1"
	drm, _, _, _ := h.srv.dispatch(context.Background(), qMeta, nil)
	if drm.Status != 400 {
		t.Fatalf("dispatch query defense-in-depth status = %d, want 400", drm.Status)
	}
}

func TestKnownBadControl4b_UnauthorizedPeerCredRejected(t *testing.T) {
	peerA := makeTestDeviceID(31)
	myUID := uint32(os.Geteuid())
	otherUID := myUID + 1
	if otherUID == 0 {
		otherUID = 1
	}

	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{
		PeerPolicy: uds.PeerPolicy{
			AllowedUIDs: []uint32{otherUID},
		},
	})

	c := dialPNX1(t, h.sockPath)
	defer func() { _ = c.Close() }()

	// Server must reject and close BEFORE dispatching any PNX1 frame.
	_ = WriteRequest(c, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-unauth-uid", 15000), []byte(`{"from":"eve","text":"should not land"}`))
	_ = c.SetReadDeadline(time.Now().Add(1 * time.Second))
	var buf [1]byte
	n, err := c.Read(buf[:])
	if n != 0 || err == nil {
		t.Fatalf("expected immediate EOF/reset from unauthorized UID peercred, got n=%d err=%v", n, err)
	}
	if rooms := h.hub.ListRooms(); len(rooms.Rooms) != 0 {
		t.Fatalf("unauthorized peercred connection touched Hub: %+v", rooms)
	}

	// Positive control: AllowedGIDs matching current EGID succeeds.
	hGID := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{
		PeerPolicy: uds.PeerPolicy{
			AllowedGIDs: []uint32{uint32(os.Getegid())},
		},
	})
	rm, _ := exchangePNX1(t, hGID.sockPath, makeC1Meta(peerA, "/v1/rooms", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("AllowedGIDs positive control status = %d, want 200", rm.Status)
	}
}

func TestKnownBadControl4c_AllowPeersDefenseInDepth(t *testing.T) {
	allowedPeer := makeTestDeviceID(51)
	deniedPeer := makeTestDeviceID(52)

	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{
		AllowPeers: []string{allowedPeer},
	})

	// Denied peer C2 POST -> 403 and zero Hub writes.
	rm, rb := exchangePNX1(t, h.sockPath, makeC2Meta(deniedPeer, "/v1/rooms/dev/messages", "op-denied-1", 15000), []byte(`{"from":"mallory","text":"blocked"}`))
	if rm.Status != 403 {
		t.Fatalf("denied peer POST status = %d, want 403 (%s)", rm.Status, rb)
	}
	assertResponseHeadersAllowlisted(t, rm.Headers)
	if rooms := h.hub.ListRooms(); len(rooms.Rooms) != 0 {
		t.Fatalf("denied peer wrote to Hub: %+v", rooms)
	}

	// Denied peer C1 GET -> 403.
	rm, rb = exchangePNX1(t, h.sockPath, makeC1Meta(deniedPeer, "/v1/rooms", 15000), nil)
	if rm.Status != 403 {
		t.Fatalf("denied peer GET status = %d, want 403 (%s)", rm.Status, rb)
	}

	// Allowed peer succeeds (201 + 200).
	rm, _ = exchangePNX1(t, h.sockPath, makeC2Meta(allowedPeer, "/v1/rooms/dev/messages", "op-allow-1", 15000), []byte(`{"from":"alice","text":"welcome"}`))
	if rm.Status != 201 {
		t.Fatalf("allowed peer POST status = %d, want 201", rm.Status)
	}
	rm, _ = exchangePNX1(t, h.sockPath, makeC1Meta(allowedPeer, "/v1/rooms", 15000), nil)
	if rm.Status != 200 {
		t.Fatalf("allowed peer GET status = %d, want 200", rm.Status)
	}
}

func TestKnownBadControl4d_ClearStrictlyRefusedOnIngress(t *testing.T) {
	peerA := makeTestDeviceID(61)
	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{})

	rm, _ := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-keep-1", 15000), []byte(`{"from":"alice","text":"must survive clear"}`))
	if rm.Status != 201 {
		t.Fatalf("seed post status = %d, want 201", rm.Status)
	}

	attempts := []RequestMeta{
		makeC2Meta(peerA, "/v1/rooms/dev/clear", "op-clear-1", 15000),
		makeC1Meta(peerA, "/v1/rooms/dev/clear", 15000),
		makeC2Meta(peerA, "/v1/clear", "op-clear-2", 15000),
		makeC1Meta(peerA, "/v1/clear", 15000),
	}
	for _, meta := range attempts {
		var body []byte
		if meta.Service.Consequence == 2 {
			body = []byte(`{}`)
		}
		rm, rb := exchangePNX1(t, h.sockPath, meta, body)
		if rm.Status != 404 && rm.Status != 405 {
			t.Fatalf("%s %s status = %d, want 404 or 405 (%s)", meta.Request.Method, meta.Request.Path, rm.Status, rb)
		}
	}

	// Verify existing room messages are completely intact.
	rd, err := h.hub.Read(hub.ReadRequest{Room: "dev", Since: 0, Limit: 10})
	if err != nil || len(rd.Messages) != 1 || rd.Messages[0].Text != "must survive clear" {
		t.Fatalf("Hub messages corrupted after refused clear: resp=%+v err=%v", rd, err)
	}
}

func TestKnownBadControl4e_MidWaitCancellationAbortsImmediately(t *testing.T) {
	peerA := makeTestDeviceID(71)
	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{})

	// Seed FR-14 last-from attribution for peerA in room dev, then clear working lease via leave.
	rm, _ := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-seed-4e", 15000), []byte(`{"from":"liaison-a","text":"ready","leave":true}`))
	if rm.Status != 201 {
		t.Fatalf("seed post status = %d, want 201", rm.Status)
	}

	cancelModes := []struct {
		name  string
		abort func(*net.UnixConn)
	}{
		{"eof-closewrite", func(c *net.UnixConn) { _ = c.CloseWrite() }},
		{"abrupt-close", func(c *net.UnixConn) { _ = c.Close() }},
		{"unexpected-trailing-byte", func(c *net.UnixConn) { _, _ = c.Write([]byte{'!'}) }},
	}

	for _, tc := range cancelModes {
		t.Run(tc.name, func(t *testing.T) {
			c := dialPNX1(t, h.sockPath)
			defer func() { _ = c.Close() }()

			if err := WriteRequest(c, makeC1Meta(peerA, "/v1/rooms/dev/wait/1/15000", 25000), nil); err != nil {
				t.Fatalf("WriteRequest wait: %v", err)
			}

			// Confirm peerA is actively registered in listening state with FR-14 handle.
			waitDeadline := time.Now().Add(2 * time.Second)
			for {
				who, err := h.hub.Who("dev")
				if err == nil && len(who.Peers) == 1 &&
					who.Peers[0].From == "liaison-a" &&
					who.Peers[0].Origin.DeviceID == peerA &&
					who.Peers[0].State == hub.PresenceListening &&
					h.hub.Health().ActiveWaiters == 1 {
					break
				}
				if time.Now().After(waitDeadline) {
					t.Fatalf("timed out waiting for remote listening presence (who=%+v health=%+v)", who, h.hub.Health())
				}
				time.Sleep(10 * time.Millisecond)
			}

			start := time.Now()
			tc.abort(c)

			// Waiter and listening presence MUST disappear promptly (< 250ms) with NO working lease.
			abortDeadline := time.Now().Add(250 * time.Millisecond)
			for {
				who, _ := h.hub.Who("dev")
				snap := h.hub.Health()
				if snap.ActiveWaiters == 0 && len(who.Peers) == 0 {
					if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
						t.Fatalf("abort took %v (> 250ms)", elapsed)
					}
					break
				}
				if time.Now().After(abortDeadline) {
					t.Fatalf("mid-wait cancellation did not clear waiter/presence within 250ms (waiters=%d peers=%+v)", snap.ActiveWaiters, who.Peers)
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
}

func TestMaxConnectionsCapAndConcurrencyRace(t *testing.T) {
	peerA := makeTestDeviceID(81)
	peerB := makeTestDeviceID(82)

	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{
		MaxConnections: 2,
	})

	// Hold 2 active blocking waits filling MaxConnections=2.
	c1 := dialPNX1(t, h.sockPath)
	defer func() { _ = c1.Close() }()
	c2 := dialPNX1(t, h.sockPath)
	defer func() { _ = c2.Close() }()

	if err := WriteRequest(c1, makeC1Meta(peerA, "/v1/rooms/cap/wait/0/15000", 25000), nil); err != nil {
		t.Fatalf("WriteRequest c1: %v", err)
	}
	if err := WriteRequest(c2, makeC1Meta(peerB, "/v1/rooms/cap/wait/0/15000", 25000), nil); err != nil {
		t.Fatalf("WriteRequest c2: %v", err)
	}

	waitDeadline := time.Now().Add(2 * time.Second)
	for h.srv.ActiveConnections() < 2 || h.hub.Health().ActiveWaiters < 2 {
		if time.Now().After(waitDeadline) {
			t.Fatalf("timed out waiting for 2 active connections (active=%d waiters=%d)", h.srv.ActiveConnections(), h.hub.Health().ActiveWaiters)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3rd connection must be rejected immediately by max_connections cap.
	c3 := dialPNX1(t, h.sockPath)
	defer func() { _ = c3.Close() }()
	_ = c3.SetReadDeadline(time.Now().Add(1 * time.Second))
	var b [1]byte
	if n, err := c3.Read(b[:]); n != 0 || err == nil {
		t.Fatalf("expected 3rd connection rejected immediately, got n=%d err=%v", n, err)
	}
	if h.srv.RejectedConnections() < 1 {
		t.Fatalf("RejectedConnections = %d, want >= 1", h.srv.RejectedConnections())
	}

	// Release both waiters via direct Hub.Post so connections free up cleanly.
	if _, err := h.hub.Post(hub.PostRequest{
		Room:   "cap",
		From:   "local-orch",
		Text:   "release",
		Origin: hub.Origin{Type: hub.OriginLocal, UID: uint32(os.Geteuid())},
	}); err != nil {
		t.Fatalf("hub.Post: %v", err)
	}
	for _, c := range []*net.UnixConn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		rm, _, err := ReadResponse(c)
		if err != nil || rm.Status != 200 {
			t.Fatalf("woken waiter read: status=%d err=%v", rm.Status, err)
		}
	}

	// Concurrent C1/C2 race exercise after slots free up.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Bounded retries if cap=2 temporarily saturates under parallel load.
			for attempt := 0; attempt < 20; attempt++ {
				c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: h.sockPath, Net: "unix"})
				if err != nil {
					continue
				}
				meta := makeC1Meta(peerA, "/v1/rooms", 15000)
				if idx%2 == 0 {
					meta = makeC2Meta(peerA, "/v1/rooms/cap/messages", "op-race-"+string(rune('a'+idx)), 15000)
				}
				var body []byte
				if meta.Service.Consequence == 2 {
					body = []byte(`{"from":"racer","text":"concurrent"}`)
				}
				if err := WriteRequest(c, meta, body); err != nil {
					_ = c.Close()
					continue
				}
				rm, _, err := ReadResponse(c)
				_ = c.Close()
				if err == nil && (rm.Status == 200 || rm.Status == 201) {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Errorf("concurrent worker %d failed to complete exchange", idx)
		}(i)
	}
	wg.Wait()
}

func TestGracefulShutdownWakesWaitersAndUnlinksSocket(t *testing.T) {
	peerA := makeTestDeviceID(91)
	h := startTestIngressServer(t, hub.Config{DisableBackgroundReaper: true}, ServerConfig{
		RequestReadTimeout: 10 * time.Second,
	})

	// 1. Open an active blocking wait that must receive status="shutting_down".
	waitConn := dialPNX1(t, h.sockPath)
	defer func() { _ = waitConn.Close() }()
	if err := WriteRequest(waitConn, makeC1Meta(peerA, "/v1/rooms/dev/wait/0/15000", 25000), nil); err != nil {
		t.Fatalf("WriteRequest wait: %v", err)
	}

	waitDeadline := time.Now().Add(2 * time.Second)
	for h.hub.Health().ActiveWaiters < 1 {
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for active waiter")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Also open an idle pre-frame connection to verify Shutdown aborts it without waiting 10s.
	idleConn := dialPNX1(t, h.sockPath)
	defer func() { _ = idleConn.Close() }()

	// Wait briefly so idleConn is accepted and parked in ReadRequest.
	time.Sleep(25 * time.Millisecond)

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("Shutdown took %v (want fast drain < 1s)", elapsed)
	}

	// Blocked waiter must have received HTTP 200 status="shutting_down".
	_ = waitConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	rm, rb, err := ReadResponse(waitConn)
	if err != nil {
		t.Fatalf("ReadResponse from drained waiter: %v", err)
	}
	if rm.Status != 200 {
		t.Fatalf("drained waiter status = %d, want 200 (%s)", rm.Status, rb)
	}
	var waitResp waitJSONResponse
	if err := json.Unmarshal(rb, &waitResp); err != nil {
		t.Fatalf("unmarshal drained wait: %v", err)
	}
	if waitResp.Status != hub.StatusShuttingDown {
		t.Fatalf("drained waiter status = %q, want %q", waitResp.Status, hub.StatusShuttingDown)
	}

	// Socket file must be unlinked (inode-verified) by Shutdown.
	if _, statErr := os.Lstat(h.sockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected ingress socket %q unlinked on Shutdown, got err=%v", h.sockPath, statErr)
	}
}

func TestSEC05_ZeroMessageBodyAndNoteInLogs(t *testing.T) {
	peerA := makeTestDeviceID(101)
	const (
		sentinelBody = "SENTINEL_SECRET_BODY_P05S02"
		sentinelNote = "SENTINEL_SECRET_NOTE_P05S02"
	)

	h := startTestIngressServer(t, hub.Config{
		MaxMsgBytes:             128,
		DisableBackgroundReaper: true,
	}, ServerConfig{})

	// Valid C2 post carrying both sentinel body and sentinel note.
	body, _ := json.Marshal(map[string]any{
		"from": "alice",
		"text": sentinelBody,
		"note": sentinelNote,
	})
	rm, _ := exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-sec05-1", 15000), body)
	if rm.Status != 201 {
		t.Fatalf("valid sentinel post status = %d, want 201", rm.Status)
	}

	// Oversized C2 post (413) carrying sentinel body.
	bigBody, _ := json.Marshal(map[string]any{
		"from": "alice",
		"text": sentinelBody + strings.Repeat("X", 200),
	})
	rm, _ = exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-sec05-2", 15000), bigBody)
	if rm.Status != 413 {
		t.Fatalf("oversized sentinel post status = %d, want 413", rm.Status)
	}

	// Malformed JSON (400) carrying sentinel body.
	rm, _ = exchangePNX1(t, h.sockPath, makeC2Meta(peerA, "/v1/rooms/dev/messages", "op-sec05-3", 15000), []byte(`{"from":"alice","text":"`+sentinelBody))
	if rm.Status != 400 {
		t.Fatalf("malformed sentinel post status = %d, want 400", rm.Status)
	}

	// Exercise C1 read, tail, who, wait to generate full lifecycle logs.
	_, _ = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/messages/0/10", 15000), nil)
	_, _ = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/tail/10", 15000), nil)
	_, _ = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/who", 15000), nil)
	_, _ = exchangePNX1(t, h.sockPath, makeC1Meta(peerA, "/v1/rooms/dev/wait/0/0", 15000), nil)

	logs := h.logBuf.String()
	if logs == "" {
		t.Fatal("expected structured logs to be emitted")
	}
	if strings.Contains(logs, sentinelBody) {
		t.Fatalf("SEC-05 violation: sentinel message body leaked into slog output:\n%s", logs)
	}
	if strings.Contains(logs, sentinelNote) {
		t.Fatalf("SEC-05 violation: sentinel peer note leaked into slog output:\n%s", logs)
	}
}

func TestDeployNDXIPIngressJSONSchemaAndHygiene(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "deploy", "ndx-ip", "ingress.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read %q: %v", cfgPath, err)
	}

	routes, err := ParseIngressConfig(raw)
	if err != nil {
		t.Fatalf("ParseIngressConfig(%q) failed: %v", cfgPath, err)
	}
	if len(routes) != 2 {
		t.Fatalf("expected 2 capability-separated services, got %d", len(routes))
	}

	var readRoute, writeRoute *IngressRoute
	for i := range routes {
		r := &routes[i]
		if r.Target == "/run/alchat/live.sock" {
			t.Fatalf("ingress target must be isolated from local socket /run/alchat/live.sock")
		}
		if r.ExpectedTargetUID == nil {
			t.Fatalf("expected example expected_target_uid on route %q", r.Name)
		}
		switch r.Name {
		case "agent-live-read":
			readRoute = r
		case "agent-live-write":
			writeRoute = r
		}
	}
	if readRoute == nil || readRoute.Action != "read" || readRoute.Consequence != 1 || readRoute.Port != 7443 || readRoute.Protocol != 6 || readRoute.Target != "/run/alchat/ndx-ingress.sock" {
		t.Fatalf("unexpected C1 agent-live-read route: %+v", readRoute)
	}
	if writeRoute == nil || writeRoute.Action != "post" || writeRoute.Consequence != 2 || writeRoute.Port != 7444 || writeRoute.Protocol != 6 || writeRoute.Target != "/run/alchat/ndx-ingress.sock" {
		t.Fatalf("unexpected C2 agent-live-write route: %+v", writeRoute)
	}

	// SEC-06 hygiene: zero private hostnames or internal domain tokens.
	lower := strings.ToLower(string(raw))
	for _, forbidden := range []string{"." + "lan", "." + "ts." + "net", "tailscale", "192.168.", "10.50.", "localhost"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("SEC-06 violation: forbidden token %q found in %s", forbidden, cfgPath)
		}
	}

	// Known-bad controls for ParseIngressConfig matching upstream ndx-ip ingress.ParseConfig.
	badConfigs := []struct {
		name string
		raw  string
	}{
		{"null-expected-target-uid", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock","expected_target_uid":null}]}`},
		{"unknown-field", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock","extra":1}]}`},
		{"unknown-top-level", `{"services":[],"comment":"nope"}`},
		{"wrong-case-key", `{"Services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"duplicate-key", `{"services":[{"name":"agent-live-read","name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"empty-services", `{"services":[]}`},
		{"duplicate-port", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"},{"name":"agent-live-write","action":"post","consequence":2,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"relative-target", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"run/alchat/ndx-ingress.sock"}]}`},
		{"unclean-target", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/../alchat/ndx-ingress.sock"}]}`},
		{"overlong-target", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":6,"target":"/` + strings.Repeat("a", 103) + `"}]}`},
		{"c1-wrong-action", `{"services":[{"name":"agent-live-read","action":"post","consequence":1,"port":7443,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"c2-read-action", `{"services":[{"name":"agent-live-write","action":"read","consequence":2,"port":7444,"protocol":6,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"wrong-protocol", `{"services":[{"name":"agent-live-read","action":"read","consequence":1,"port":7443,"protocol":17,"target":"/run/alchat/ndx-ingress.sock"}]}`},
		{"trailing-garbage", string(raw) + `{}`},
	}
	for _, tc := range badConfigs {
		t.Run("bad-ingress-"+tc.name, func(t *testing.T) {
			if _, err := ParseIngressConfig([]byte(tc.raw)); !errors.Is(err, ErrIngressConfig) {
				t.Fatalf("ParseIngressConfig(%s) = %v, want ErrIngressConfig", tc.name, err)
			}
		})
	}
}

// FR-46: Remote PNX1 callers attempting to Post or Wait under an active
// handle held by a different authenticated origin fail closed with HTTP 403
// (handle_in_use) without disturbing the legitimate peer's presence or
// appending a spoofed message.
func TestFR46HandleInUseReturns403(t *testing.T) {
	h := startTestIngressServer(t, hub.Config{
		DisableBackgroundReaper: true,
	}, ServerConfig{})

	localOrigin := hub.Origin{
		Type:  hub.OriginLocal,
		UID:   1000,
		KeyID: "local-owner",
	}

	// Local authenticated key holds active listening presence as "alice" in "ops".
	waitCtx, cancelWait := context.WithCancel(context.Background())
	waitReady := make(chan struct{})
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_, _ = h.hub.Wait(waitCtx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "ops", Since: 0}},
			From:    "alice",
			Timeout: 10 * time.Second,
			Origin:  localOrigin,
		})
	}()
	defer func() {
		cancelWait()
		<-waitDone
	}()

	// Wait until local-owner is actively listening as "alice".
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		who, err := h.hub.Who("ops")
		if err == nil && len(who.Peers) == 1 && who.Peers[0].From == "alice" && who.Peers[0].State == hub.PresenceListening {
			close(waitReady)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-waitReady:
	default:
		t.Fatalf("local-owner did not enter listening presence")
	}

	// Remote peer attempts C2 POST claiming from="alice" -> HTTP 403 handle_in_use.
	remotePeer := makeTestDeviceID(0x55)
	rm, rb := exchangePNX1(t, h.sockPath,
		makeC2Meta(remotePeer, "/v1/rooms/ops/messages", "op-spoof-1", 10000),
		[]byte(`{"from":"alice","text":"spoofed-pnx1-msg"}`),
	)
	if rm.Status != 403 {
		t.Fatalf("PNX1 spoofed Post status = %d, want 403 (body=%s)", rm.Status, rb)
	}
	var errBody errorJSONResponse
	if err := json.Unmarshal(rb, &errBody); err != nil {
		t.Fatalf("unmarshal 403 error body: %v (raw=%s)", err, rb)
	}
	if errBody.Error != "handle_in_use" {
		t.Fatalf("PNX1 403 error code = %q, want handle_in_use (body=%s)", errBody.Error, rb)
	}

	// Verify zero spoofed messages were appended and local-owner's presence is intact.
	rd, err := h.hub.Read(hub.ReadRequest{Room: "ops", Since: 0})
	if err != nil {
		t.Fatalf("hub.Read: %v", err)
	}
	if len(rd.Messages) != 0 {
		t.Fatalf("expected 0 messages after rejected spoofed PNX1 Post, got %+v", rd.Messages)
	}
	who, err := h.hub.Who("ops")
	if err != nil {
		t.Fatalf("hub.Who: %v", err)
	}
	if len(who.Peers) != 1 || who.Peers[0].From != "alice" || who.Peers[0].Origin.KeyID != "local-owner" || who.Peers[0].State != hub.PresenceListening {
		t.Fatalf("local-owner presence disturbed after rejected PNX1 spoof: %+v", who.Peers)
	}

	// Remote peer can still post under a distinct handle "remote-bob", and once
	// local-owner leaves, "alice" is freed for remote posting.
	rm2, rb2 := exchangePNX1(t, h.sockPath,
		makeC2Meta(remotePeer, "/v1/rooms/ops/messages", "op-legit-1", 10000),
		[]byte(`{"from":"remote-bob","text":"hello-from-remote"}`),
	)
	if rm2.Status != 201 {
		t.Fatalf("PNX1 distinct-handle Post status = %d, want 201 (body=%s)", rm2.Status, rb2)
	}
	// Posting woke local-owner (transitioning to working lease); clear local-owner via Leave.
	<-waitDone
	if _, err := h.hub.Leave(hub.LeaveRequest{Room: "ops", From: "alice", Origin: localOrigin}); err != nil {
		t.Fatalf("local-owner Leave: %v", err)
	}

	// Remote peer now records lastFromByDevice["alice"] by posting as "alice",
	// then leaves, then local-owner takes "alice", then remote C1 Wait (which
	// resolves empty From -> "alice" via FR-14) fails closed with HTTP 403!
	rm3, rb3 := exchangePNX1(t, h.sockPath,
		makeC2Meta(remotePeer, "/v1/rooms/ops/messages", "op-take-alice", 10000),
		[]byte(`{"from":"alice","text":"remote-alice","leave":true}`),
	)
	if rm3.Status != 201 {
		t.Fatalf("PNX1 post after local Leave status = %d, want 201 (body=%s)", rm3.Status, rb3)
	}
	// Local owner reclaims "alice" via Post (working lease).
	if _, err := h.hub.Post(hub.PostRequest{
		Room:   "ops",
		From:   "alice",
		Text:   "local-reclaimed",
		Origin: localOrigin,
	}); err != nil {
		t.Fatalf("local reclaim Post: %v", err)
	}
	// Remote peer's C1 wait resolves FR-14 handle "alice" -> 403 handle_in_use.
	rm4, rb4 := exchangePNX1(t, h.sockPath,
		makeC1Meta(remotePeer, "/v1/rooms/ops/wait/3/1000", 10000),
		nil,
	)
	if rm4.Status != 403 {
		t.Fatalf("PNX1 colliding Wait status = %d, want 403 (body=%s)", rm4.Status, rb4)
	}
	var errBody4 errorJSONResponse
	if err := json.Unmarshal(rb4, &errBody4); err != nil || errBody4.Error != "handle_in_use" {
		t.Fatalf("PNX1 colliding Wait error body = %s, want handle_in_use", rb4)
	}
}
