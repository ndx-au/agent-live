package grpcserver

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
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

type testHarness struct {
	t         *testing.T
	dir       string
	configDir string
	sockPath  string
	hub       *hub.Hub
	verifier  *auth.Verifier
	server    *Server
	listener  *uds.Listener
	logBuf    *syncBuffer
	serveDone chan error
}

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "g")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startTestServer(t *testing.T, reg *auth.Registry, cfgMut func(*Config)) *testHarness {
	t.Helper()
	dir := shortDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sockPath := filepath.Join(dir, "s.sock")

	var verifier *auth.Verifier
	if reg != nil {
		if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
			t.Fatalf("SaveRegistry: %v", err)
		}
		var err error
		verifier, err = auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
		if err != nil {
			t.Fatalf("NewVerifierFromDir: %v", err)
		}
	}

	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cfg := Config{
		Hub:       h,
		Verifier:  verifier,
		Version:   "test-1.0",
		Endpoints: []string{"unix://" + sockPath},
		Logger:    logger,
	}
	if cfgMut != nil {
		cfgMut(&cfg)
	}

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("grpcserver.New: %v", err)
	}

	ln, err := uds.Listen(uds.ListenOptions{
		SocketPath:  sockPath,
		WSLDetector: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ln)
	}()

	th := &testHarness{
		t:         t,
		dir:       dir,
		configDir: cfgDir,
		sockPath:  sockPath,
		hub:       h,
		verifier:  verifier,
		server:    srv,
		listener:  ln,
		logBuf:    logBuf,
		serveDone: serveDone,
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-serveDone
	})
	return th
}

func makeKeyPair(t *testing.T, id string) *auth.KeyPair {
	t.Helper()
	kp, err := auth.GenerateKeyPair(id, time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateKeyPair(%q): %v", id, err)
	}
	return kp
}

func TestAllTenChatServiceRPCsAndHealth(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	bob := makeKeyPair(t, "bob")

	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	th := startTestServer(t, reg, nil)

	ccAlice, err := DialUnix(th.sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix alice: %v", err)
	}
	defer ccAlice.Close()

	ccBob, err := DialUnix(th.sockPath, bob)
	if err != nil {
		t.Fatalf("DialUnix bob: %v", err)
	}
	defer ccBob.Close()

	ccUnsigned, err := DialUnix(th.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix unsigned: %v", err)
	}
	defer ccUnsigned.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. grpc.health.v1.Health works unauthenticated over peercred-verified local UDS (FR-21).
	hResp, err := grpc_health_v1.NewHealthClient(ccUnsigned).Check(ctx, &grpc_health_v1.HealthCheckRequest{
		Service: agentlivev1.ChatService_ServiceDesc.ServiceName,
	})
	if err != nil {
		t.Fatalf("Health.Check: %v", err)
	}
	if hResp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("health status = %v, want SERVING", hResp.GetStatus())
	}

	clientA := agentlivev1.NewChatServiceClient(ccAlice)
	clientB := agentlivev1.NewChatServiceClient(ccBob)

	// 2. Status RPC.
	stResp, err := clientA.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if stResp.GetVersion() != "test-1.0" || !stResp.GetAuthRequired() || stResp.GetAuthMode() != "ed25519" {
		t.Fatalf("unexpected Status: %+v", stResp)
	}
	if stResp.GetEpochId() != th.hub.EpochID() || stResp.GetHeapAllocBytes() == 0 {
		t.Fatalf("unexpected epoch/heap in Status: %+v", stResp)
	}

	// 3. Watch (signed server-streaming) + Wait (blocking) concurrently receiving Post.
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	watchStream, err := WatchSigned(watchCtx, clientB, bob, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "proj-alpha", Since: 0}},
		From:  "bob-agent",
		Note:  "watching room",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned: %v", err)
	}

	// Wait for bob's listening presence to register in proj-alpha.
	deadline := time.Now().Add(2 * time.Second)
	for {
		whoResp, err := clientA.Who(ctx, &agentlivev1.WhoRequest{Room: "proj-alpha"})
		if err != nil {
			t.Fatalf("Who: %v", err)
		}
		if len(whoResp.GetPeers()) == 1 && whoResp.GetPeers()[0].GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
			p := whoResp.GetPeers()[0]
			if p.GetOrigin().GetLocal().GetUid() != uint32(os.Geteuid()) || p.GetOrigin().GetLocal().GetKeyId() != "bob" {
				t.Fatalf("unexpected presence origin: %+v", p.GetOrigin())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for bob listening presence")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 4. Post RPC with op_id, kind, to, note + immutable origin stamping + delivered_to.
	p1, err := clientA.Post(ctx, &agentlivev1.PostRequest{
		Room: "proj-alpha",
		From: "alice-agent",
		To:   "bob-agent",
		Text: "hello bob",
		Kind: agentlivev1.MessageKind_MESSAGE_KIND_QUESTION,
		OpId: "op-1",
		Note: "waiting for reply",
	})
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if p1.GetMessage().GetSeq() != 1 || p1.GetDeliveredTo() != 1 || p1.GetDeduplicated() {
		t.Fatalf("unexpected Post response: seq=%d delivered=%d dedup=%v", p1.GetMessage().GetSeq(), p1.GetDeliveredTo(), p1.GetDeduplicated())
	}
	orig := p1.GetMessage().GetOrigin().GetLocal()
	if orig == nil || orig.GetUid() != uint32(os.Geteuid()) || orig.GetKeyId() != "alice" {
		t.Fatalf("unexpected Post origin: %+v", p1.GetMessage().GetOrigin())
	}
	if runtime.GOOS == "linux" && (orig.Pid == nil || orig.GetPid() != uint32(os.Getpid())) {
		t.Fatalf("expected Linux PID %d, got %v", os.Getpid(), orig.Pid)
	}

	// Idempotent retry with same op_id.
	p1Dup, err := clientA.Post(ctx, &agentlivev1.PostRequest{
		Room: "proj-alpha",
		From: "alice-agent",
		Text: "duplicate ignored",
		OpId: "op-1",
	})
	if err != nil {
		t.Fatalf("Post replay: %v", err)
	}
	if !p1Dup.GetDeduplicated() || p1Dup.GetMessage().GetSeq() != 1 {
		t.Fatalf("expected deduplicated seq 1, got dedup=%v seq=%d", p1Dup.GetDeduplicated(), p1Dup.GetMessage().GetSeq())
	}

	// Receive message on Watch stream.
	ev, err := watchStream.Recv()
	if err != nil {
		t.Fatalf("Watch.Recv: %v", err)
	}
	if ev.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || ev.GetMessage().GetSeq() != 1 || ev.GetMessage().GetText() != "hello bob" {
		t.Fatalf("unexpected WatchEvent: %+v", ev)
	}
	watchCancel()

	// Post second message to exercise Read, Tail, Wait, ListRooms, Leave, Clear.
	p2, err := clientB.Post(ctx, &agentlivev1.PostRequest{
		Room:    "proj-alpha",
		From:    "bob-agent",
		To:      "alice-agent",
		Text:    "reply from bob",
		Kind:    agentlivev1.MessageKind_MESSAGE_KIND_DECISION,
		ReplyTo: 1,
	})
	if err != nil {
		t.Fatalf("Post 2: %v", err)
	}
	if p2.GetMessage().GetSeq() != 2 || p2.GetMessage().GetReplyTo() != 1 {
		t.Fatalf("unexpected Post 2: %+v", p2.GetMessage())
	}

	// 5. Read RPC (strictly seq > since) + expected_epoch reset.
	readResp, err := clientA.Read(ctx, &agentlivev1.ReadRequest{
		Room:  "proj-alpha",
		Since: 1,
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if readResp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || len(readResp.GetMessages()) != 1 || readResp.GetMessages()[0].GetSeq() != 2 {
		t.Fatalf("unexpected Read response: %+v", readResp)
	}

	resetRead, err := clientA.Read(ctx, &agentlivev1.ReadRequest{
		Room:          "proj-alpha",
		Since:         0,
		ExpectedEpoch: "wrong-epoch",
	})
	if err != nil {
		t.Fatalf("Read reset: %v", err)
	}
	if resetRead.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET || !resetRead.GetCursorReset() {
		t.Fatalf("expected RESET on wrong epoch, got %+v", resetRead)
	}

	// 6. Tail RPC.
	tailResp, err := clientA.Tail(ctx, &agentlivev1.TailRequest{Room: "proj-alpha", Limit: 1})
	if err != nil {
		t.Fatalf("Tail: %v", err)
	}
	if len(tailResp.GetMessages()) != 1 || tailResp.GetMessages()[0].GetSeq() != 2 {
		t.Fatalf("unexpected Tail response: %+v", tailResp)
	}

	// 7. Wait RPC (multi-room, exclude_from, only_to).
	waitResp, err := clientA.Wait(ctx, &agentlivev1.WaitRequest{
		Rooms: []*agentlivev1.RoomCursor{
			{Room: "proj-alpha", Since: 0},
			{Room: "general", Since: 0},
		},
		From:        "alice-agent",
		TimeoutMs:   500,
		ExcludeFrom: "alice-agent",
		OnlyTo:      "alice-agent",
	})
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if waitResp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || len(waitResp.GetMessages()) != 1 || waitResp.GetMessages()[0].GetSeq() != 2 {
		t.Fatalf("unexpected Wait response: %+v", waitResp)
	}
	if len(waitResp.GetCursors()) != 2 {
		t.Fatalf("expected 2 room cursors, got %d", len(waitResp.GetCursors()))
	}

	// 8. ListRooms RPC.
	lrResp, err := clientA.ListRooms(ctx, &agentlivev1.ListRoomsRequest{})
	if err != nil {
		t.Fatalf("ListRooms: %v", err)
	}
	if len(lrResp.GetRooms()) != 1 || lrResp.GetRooms()[0].GetRoom() != "proj-alpha" || lrResp.GetRooms()[0].GetCount() != 2 {
		t.Fatalf("unexpected ListRooms: %+v", lrResp)
	}

	// 9. Leave RPC.
	lvResp, err := clientA.Leave(ctx, &agentlivev1.LeaveRequest{Room: "proj-alpha", From: "alice-agent"})
	if err != nil {
		t.Fatalf("Leave: %v", err)
	}
	if !lvResp.GetRemoved() {
		t.Fatal("expected Leave.Removed=true")
	}

	// 10. Clear RPC.
	clResp, err := clientA.Clear(ctx, &agentlivev1.ClearRequest{Room: "proj-alpha"})
	if err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if clResp.GetClearedRooms() != 1 || clResp.GetClearedMessages() != 2 {
		t.Fatalf("unexpected Clear: %+v", clResp)
	}

	// Non-empty peer without --ndx-broker-socket returns codes.FailedPrecondition (M3).
	if _, err := clientA.ListRooms(ctx, &agentlivev1.ListRoomsRequest{Peer: "remote-peer"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("non-empty peer: expected FailedPrecondition, got %v", err)
	}
}

func TestDefaultAuthControlsAndInsecureOptOut(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	unknown := makeKeyPair(t, "unknown-key")

	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}

	th := startTestServer(t, reg, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unsigned client -> codes.Unauthenticated on unary and streaming Watch (Gate 4a).
	ccUnsigned, err := DialUnix(th.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix unsigned: %v", err)
	}
	defer ccUnsigned.Close()
	cUnsigned := agentlivev1.NewChatServiceClient(ccUnsigned)

	if _, err := cUnsigned.Post(ctx, &agentlivev1.PostRequest{Room: "general", From: "a", Text: "hi"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Post: expected Unauthenticated, got %v", err)
	}
	if _, err := cUnsigned.Read(ctx, &agentlivev1.ReadRequest{Room: "general"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Read: expected Unauthenticated, got %v", err)
	}
	ws, err := cUnsigned.Watch(ctx, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "general"}},
		From:  "a",
	})
	if err == nil {
		_, err = ws.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Watch: expected Unauthenticated, got %v", err)
	}

	// Unknown key fails closed with Unauthenticated (Gate 4a).
	ccUnknown, err := DialUnix(th.sockPath, unknown)
	if err != nil {
		t.Fatalf("DialUnix unknown: %v", err)
	}
	defer ccUnknown.Close()
	if _, err := agentlivev1.NewChatServiceClient(ccUnknown).Read(ctx, &agentlivev1.ReadRequest{Room: "general"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unknown key Read: expected Unauthenticated, got %v", err)
	}

	// Tampered signature fails closed.
	reqPost := &agentlivev1.PostRequest{Room: "general", From: "alice", Text: "hello"}
	signedCtx, err := SignContext(ctx, alice, agentlivev1.ChatService_Post_FullMethodName, reqPost, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext: %v", err)
	}
	md, _ := metadata.FromOutgoingContext(signedCtx)
	badMD := md.Copy()
	sig := badMD.Get(auth.HeaderSig)[0]
	if sig[0] == 'A' {
		badMD.Set(auth.HeaderSig, "B"+sig[1:])
	} else {
		badMD.Set(auth.HeaderSig, "A"+sig[1:])
	}
	if _, err := cUnsigned.Post(metadata.NewOutgoingContext(ctx, badMD), reqPost); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("tampered sig Post: expected Unauthenticated, got %v", err)
	}

	// Tampered WatchRequest body (signed for room-a, sent room-b) fails closed before stream starts.
	wReqA := &agentlivev1.WatchRequest{Rooms: []*agentlivev1.RoomCursor{{Room: "room-a"}}, From: "alice"}
	wReqB := &agentlivev1.WatchRequest{Rooms: []*agentlivev1.RoomCursor{{Room: "room-b"}}, From: "alice"}
	signedWatchA, err := SignContext(ctx, alice, agentlivev1.ChatService_Watch_FullMethodName, wReqA, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext Watch: %v", err)
	}
	wsTamper, err := cUnsigned.Watch(signedWatchA, wReqB)
	if err == nil {
		_, err = wsTamper.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("tampered Watch body: expected Unauthenticated, got %v", err)
	}

	// Stale timestamp (-60s) fails closed.
	staleCtx, err := SignContext(ctx, alice, agentlivev1.ChatService_Read_FullMethodName, &agentlivev1.ReadRequest{Room: "general"}, time.Now().UTC().Add(-60*time.Second))
	if err != nil {
		t.Fatalf("SignContext stale: %v", err)
	}
	if _, err := cUnsigned.Read(staleCtx, &agentlivev1.ReadRequest{Room: "general"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("stale ts Read: expected Unauthenticated, got %v", err)
	}

	// Replayed signed unary request fails closed on second attempt.
	replayReq := &agentlivev1.ReadRequest{Room: "general"}
	replayCtx, err := SignContext(ctx, alice, agentlivev1.ChatService_Read_FullMethodName, replayReq, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext replay: %v", err)
	}
	if _, err := cUnsigned.Read(replayCtx, replayReq); err != nil {
		t.Fatalf("first signed Read failed: %v", err)
	}
	if _, err := cUnsigned.Read(replayCtx, replayReq); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("replayed Read: expected Unauthenticated, got %v", err)
	}

	// Replayed signed Watch request fails closed on second attempt.
	replayWatchReq := &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "general", Since: 99}}, // triggers immediate RESET so first Watch finishes quickly
		From:  "alice",
	}
	replayWatchCtx, err := SignContext(ctx, alice, agentlivev1.ChatService_Watch_FullMethodName, replayWatchReq, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext replay Watch: %v", err)
	}
	ws1, err := cUnsigned.Watch(replayWatchCtx, replayWatchReq)
	if err != nil {
		t.Fatalf("first Watch open: %v", err)
	}
	ev1, err := ws1.Recv()
	if err != nil || ev1.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET {
		t.Fatalf("first Watch expected RESET, got ev=%v err=%v", ev1, err)
	}
	ws2, err := cUnsigned.Watch(replayWatchCtx, replayWatchReq)
	if err == nil {
		_, err = ws2.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("replayed Watch: expected Unauthenticated, got %v", err)
	}

	// Duplicate x-alchat-key metadata header fails closed (smuggling guard).
	dupReq := &agentlivev1.ReadRequest{Room: "general"}
	dupCtx, err := SignContext(ctx, alice, agentlivev1.ChatService_Read_FullMethodName, dupReq, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext dup: %v", err)
	}
	dupMD, _ := metadata.FromOutgoingContext(dupCtx)
	dupMD = dupMD.Copy()
	dupMD.Append(auth.HeaderKey, "alice")
	if _, err := cUnsigned.Read(metadata.NewOutgoingContext(ctx, dupMD), dupReq); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("duplicate header Read: expected Unauthenticated, got %v", err)
	}

	// Explicit --insecure-no-auth opt-out logs WARN and permits local peercred calls with empty key_id.
	thInsec := startTestServer(t, nil, func(c *Config) {
		c.InsecureNoAuth = true
	})
	if !strings.Contains(thInsec.logBuf.String(), "WARN") || !strings.Contains(thInsec.logBuf.String(), "--insecure-no-auth") {
		t.Fatalf("expected WARN log for --insecure-no-auth, got: %s", thInsec.logBuf.String())
	}
	ccInsec, err := DialUnix(thInsec.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix insecure: %v", err)
	}
	defer ccInsec.Close()
	cInsec := agentlivev1.NewChatServiceClient(ccInsec)
	pr, err := cInsec.Post(ctx, &agentlivev1.PostRequest{Room: "general", From: "anon", Text: "local msg"})
	if err != nil {
		t.Fatalf("insecure Post: %v", err)
	}
	if pr.GetMessage().GetOrigin().GetLocal().GetUid() != uint32(os.Geteuid()) || pr.GetMessage().GetOrigin().GetLocal().GetKeyId() != "" {
		t.Fatalf("unexpected insecure origin: %+v", pr.GetMessage().GetOrigin())
	}
}

func TestAllowedRoomsACLAndLiveReloadRevocation(t *testing.T) {
	admin := makeKeyPair(t, "admin")
	scoped := makeKeyPair(t, "scoped")

	reg := auth.NewRegistry()
	if _, err := reg.Add("admin", "claude-code", admin.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add admin: %v", err)
	}
	if _, err := reg.Add("scoped", "codex", scoped.PublicKey, []string{"proj-*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add scoped: %v", err)
	}

	th := startTestServer(t, reg, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ccAdmin, err := DialUnix(th.sockPath, admin)
	if err != nil {
		t.Fatalf("DialUnix admin: %v", err)
	}
	defer ccAdmin.Close()
	ccScoped, err := DialUnix(th.sockPath, scoped)
	if err != nil {
		t.Fatalf("DialUnix scoped: %v", err)
	}
	defer ccScoped.Close()

	cAdmin := agentlivev1.NewChatServiceClient(ccAdmin)
	cScoped := agentlivev1.NewChatServiceClient(ccScoped)

	// Scoped key succeeds on proj-a.
	if _, err := cScoped.Post(ctx, &agentlivev1.PostRequest{Room: "proj-a", From: "s", Text: "allowed"}); err != nil {
		t.Fatalf("scoped Post proj-a: %v", err)
	}
	// Scoped key fails with PermissionDenied on other-room (Post, Read, Wait multi-room, Watch multi-room, Clear all).
	if _, err := cScoped.Post(ctx, &agentlivev1.PostRequest{Room: "other-room", From: "s", Text: "denied"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped Post other-room: expected PermissionDenied, got %v", err)
	}
	if _, err := cScoped.Read(ctx, &agentlivev1.ReadRequest{Room: "other-room"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped Read other-room: expected PermissionDenied, got %v", err)
	}
	if _, err := cScoped.Wait(ctx, &agentlivev1.WaitRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "proj-a"}, {Room: "other-room"}},
		From:  "s",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped multi-room Wait: expected PermissionDenied, got %v", err)
	}
	ws, err := WatchSigned(ctx, cScoped, scoped, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "proj-a"}, {Room: "other-room"}},
		From:  "s",
	}, nil)
	if err == nil {
		_, err = ws.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped multi-room Watch: expected PermissionDenied, got %v", err)
	}
	if _, err := cScoped.Clear(ctx, &agentlivev1.ClearRequest{All: true}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped Clear(all=true): expected PermissionDenied, got %v", err)
	}

	// Revoke scoped key on disk and live-reload Verifier.
	if err := reg.Revoke("scoped"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := auth.SaveRegistry(th.configDir, reg); err != nil {
		t.Fatalf("SaveRegistry revoked: %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("Verifier.Reload: %v", err)
	}

	// Revoked key immediately fails unary and Watch with Unauthenticated.
	if _, err := cScoped.Read(ctx, &agentlivev1.ReadRequest{Room: "proj-a"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked Read: expected Unauthenticated, got %v", err)
	}
	wsRev, err := WatchSigned(ctx, cScoped, scoped, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "proj-a"}},
		From:  "s",
	}, nil)
	if err == nil {
		_, err = wsRev.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked Watch: expected Unauthenticated, got %v", err)
	}

	// Admin key continues reading pre-existing room history uninterrupted.
	rr, err := cAdmin.Read(ctx, &agentlivev1.ReadRequest{Room: "proj-a", Since: 0})
	if err != nil {
		t.Fatalf("admin Read after reload: %v", err)
	}
	if len(rr.GetMessages()) != 1 || rr.GetMessages()[0].GetText() != "allowed" {
		t.Fatalf("expected existing message preserved across reload, got %+v", rr.GetMessages())
	}
}

func TestMaxConnectionsLimit(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}

	th := startTestServer(t, reg, func(c *Config) {
		c.MaxConnections = 2
	})

	openConn := func() *grpc.ClientConn {
		t.Helper()
		cc, err := DialUnix(th.sockPath, alice)
		if err != nil {
			t.Fatalf("DialUnix: %v", err)
		}
		return cc
	}

	// Establish 2 active connections holding blocked Wait RPCs.
	cc1 := openConn()
	defer cc1.Close()
	cc2 := openConn()
	defer cc2.Close()

	waitCtx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	waitCtx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	go func() {
		_, _ = agentlivev1.NewChatServiceClient(cc1).Wait(waitCtx1, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "cap-room"}},
			From:      "w1",
			TimeoutMs: 5000,
		})
	}()
	go func() {
		_, _ = agentlivev1.NewChatServiceClient(cc2).Wait(waitCtx2, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "cap-room"}},
			From:      "w2",
			TimeoutMs: 5000,
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for th.server.ActiveConnections() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected 2 active connections, got %d", th.server.ActiveConnections())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 3rd connection must fail closed when max_connections=2 is saturated.
	cc3 := openConn()
	defer cc3.Close()
	ctx3, cancel3 := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel3()
	if _, err := agentlivev1.NewChatServiceClient(cc3).Status(ctx3, &agentlivev1.StatusRequest{}); err == nil {
		t.Fatal("expected 3rd connection RPC to fail while max_connections=2 is saturated")
	}
	if th.server.RejectedConnections() == 0 {
		t.Fatal("expected server RejectedConnections > 0")
	}
	_ = cc3.Close()

	// Closing 1st connection frees a slot so a 4th connection succeeds cleanly.
	cancel1()
	_ = cc1.Close()

	deadline = time.Now().Add(2 * time.Second)
	for th.server.ActiveConnections() >= 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected active connections < 2 after closing cc1, got %d", th.server.ActiveConnections())
		}
		time.Sleep(10 * time.Millisecond)
	}

	cc4 := openConn()
	defer cc4.Close()
	ctx4, cancel4 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel4()
	if _, err := agentlivev1.NewChatServiceClient(cc4).Status(ctx4, &agentlivev1.StatusRequest{}); err != nil {
		t.Fatalf("4th connection after slot freed should succeed: %v", err)
	}
}

func TestAbruptClientDisconnectDropsPresenceImmediately(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	bob := makeKeyPair(t, "bob")

	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	th := startTestServer(t, reg, nil)

	ccObs, err := DialUnix(th.sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix observer: %v", err)
	}
	defer ccObs.Close()
	obs := agentlivev1.NewChatServiceClient(ccObs)

	// Open a separate connection for bob and hold a Wait open.
	ccBob, err := DialUnix(th.sockPath, bob)
	if err != nil {
		t.Fatalf("DialUnix bob: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		_, wErr := agentlivev1.NewChatServiceClient(ccBob).Wait(context.Background(), &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "presence-room"}},
			From:      "bob-ephemeral",
			TimeoutMs: 30000,
		})
		waitDone <- wErr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Confirm bob is LISTENING.
	deadline := time.Now().Add(2 * time.Second)
	for {
		who, err := obs.Who(ctx, &agentlivev1.WhoRequest{Room: "presence-room"})
		if err != nil {
			t.Fatalf("Who: %v", err)
		}
		if len(who.GetPeers()) == 1 && who.GetPeers()[0].GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for bob listening presence")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Abruptly sever bob's underlying connection (Gate 4e).
	_ = ccBob.Close()
	<-waitDone

	// Presence MUST drop immediately with NO working lease.
	deadline = time.Now().Add(1 * time.Second)
	for {
		who, err := obs.Who(ctx, &agentlivev1.WhoRequest{Room: "presence-room"})
		if err != nil {
			t.Fatalf("Who after disconnect: %v", err)
		}
		if len(who.GetPeers()) == 0 {
			break
		}
		if who.GetPeers()[0].GetState() == agentlivev1.PresenceState_PRESENCE_STATE_WORKING {
			t.Fatalf("abrupt disconnect erroneously granted working lease: %+v", who.GetPeers())
		}
		if time.Now().After(deadline) {
			t.Fatalf("presence did not drop promptly after abrupt disconnect: %+v", who.GetPeers())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Also verify abrupt client disconnect mid-Watch drops listening presence immediately.
	ccWatch, err := DialUnix(th.sockPath, bob)
	if err != nil {
		t.Fatalf("DialUnix bob watch: %v", err)
	}
	ws, err := WatchSigned(context.Background(), agentlivev1.NewChatServiceClient(ccWatch), bob, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "presence-room"}},
		From:  "bob-watcher",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned bob: %v", err)
	}
	watchDone := make(chan error, 1)
	go func() {
		_, err := ws.Recv()
		watchDone <- err
	}()

	deadline = time.Now().Add(2 * time.Second)
	for {
		who, err := obs.Who(ctx, &agentlivev1.WhoRequest{Room: "presence-room"})
		if err != nil {
			t.Fatalf("Who watch: %v", err)
		}
		if len(who.GetPeers()) == 1 && who.GetPeers()[0].GetFrom() == "bob-watcher" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for bob-watcher listening presence")
		}
		time.Sleep(10 * time.Millisecond)
	}

	_ = ccWatch.Close()
	select {
	case <-watchDone:
	case <-time.After(2 * time.Second):
		t.Fatal("watch Recv goroutine did not exit after abrupt disconnect")
	}
	deadline = time.Now().Add(1 * time.Second)
	for {
		who, err := obs.Who(ctx, &agentlivev1.WhoRequest{Room: "presence-room"})
		if err != nil {
			t.Fatalf("Who after watch disconnect: %v", err)
		}
		if len(who.GetPeers()) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("watch presence did not drop promptly after abrupt disconnect: %+v", who.GetPeers())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShutdownWakesWaitAndWatchAndUpdatesHealth(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}

	th := startTestServer(t, reg, nil)

	cc, err := DialUnix(th.sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer cc.Close()

	ccHealth, err := grpc.NewClient(
		"passthrough:///"+th.sockPath,
		grpc.WithContextDialer(uds.DialContext),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("DialUnix health: %v", err)
	}
	defer ccHealth.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Start Health.Watch stream and confirm initial SERVING.
	hWatchCtx, hWatchCancel := context.WithCancel(ctx)
	defer hWatchCancel()
	hWatch, err := grpc_health_v1.NewHealthClient(ccHealth).Watch(hWatchCtx, &grpc_health_v1.HealthCheckRequest{
		Service: agentlivev1.ChatService_ServiceDesc.ServiceName,
	})
	if err != nil {
		t.Fatalf("Health.Watch: %v", err)
	}
	hEv1, err := hWatch.Recv()
	if err != nil || hEv1.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("initial Health.Watch expected SERVING, got ev=%v err=%v", hEv1, err)
	}
	healthNotServing := make(chan bool, 1)
	go func() {
		for {
			ev, err := hWatch.Recv()
			if err != nil {
				healthNotServing <- false
				return
			}
			if ev.GetStatus() == grpc_health_v1.HealthCheckResponse_NOT_SERVING {
				hWatchCancel()
				healthNotServing <- true
				return
			}
		}
	}()

	client := agentlivev1.NewChatServiceClient(cc)

	// Start blocked Wait and blocked Watch.
	waitResCh := make(chan *agentlivev1.WaitResponse, 1)
	waitErrCh := make(chan error, 1)
	go func() {
		r, err := client.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "drain-room"}},
			From:      "waiter-1",
			TimeoutMs: 30000,
		})
		waitResCh <- r
		waitErrCh <- err
	}()

	watchStream, err := WatchSigned(ctx, client, alice, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "drain-room"}},
		From:  "watcher-1",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned: %v", err)
	}
	watchEvCh := make(chan *agentlivev1.WatchEvent, 1)
	watchErrCh := make(chan error, 1)
	go func() {
		ev, err := watchStream.Recv()
		watchEvCh <- ev
		watchErrCh <- err
	}()

	// Confirm both waiter and watcher are registered in Hub.
	deadline := time.Now().Add(2 * time.Second)
	for th.hub.Health().ActiveWaiters < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("expected 2 active waiters, got %d", th.hub.Health().ActiveWaiters)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Trigger graceful Shutdown() and confirm clean non-forced drain.
	shutStart := time.Now()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer drainCancel()
	if err := th.server.Shutdown(drainCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if elapsed := time.Since(shutStart); elapsed > 1*time.Second {
		t.Fatalf("expected prompt graceful drain (< 1s), took %s", elapsed)
	}

	if wErr := <-waitErrCh; wErr != nil {
		t.Fatalf("Wait error on shutdown: %v", wErr)
	}
	if wResp := <-waitResCh; wResp.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("Wait status = %v, want RESPONSE_STATUS_SHUTTING_DOWN", wResp.GetStatus())
	}

	if sErr := <-watchErrCh; sErr != nil && sErr != io.EOF {
		t.Fatalf("Watch error on shutdown: %v", sErr)
	}
	if sEv := <-watchEvCh; sEv == nil || sEv.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("Watch event = %+v, want RESPONSE_STATUS_SHUTTING_DOWN", sEv)
	}

	select {
	case gotNotServing := <-healthNotServing:
		if !gotNotServing {
			t.Fatal("Health.Watch closed without delivering NOT_SERVING")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Health.Watch NOT_SERVING")
	}

	if _, err := os.Lstat(th.sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket path unlinked after Shutdown, stat err=%v", err)
	}
}

func TestZeroSecretAndBodyLogAudit(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}

	th := startTestServer(t, reg, nil)
	cc, err := DialUnix(th.sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer cc.Close()

	client := agentlivev1.NewChatServiceClient(cc)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Distinct synthetic sentinels representing message text, note, and passphrase.
	textSentinel := "SYNTH_MSG_BODY_SENTINEL_7f9a2c4e"
	noteSentinel := "SYNTH_NOTE_SENTINEL_3b8d1e6f"
	oversizeSentinel := "SYNTH_OVERSIZE_BODY_SENTINEL_9c1a5d2b" + strings.Repeat("x", 40000)
	passSentinel := "SYNTH_PASSPHRASE_SENTINEL_8e4f2a1c"

	// Exercise encrypted keystore roundtrip with passSentinel in test (never logged by server).
	if _, err := auth.SaveEncryptedKey(th.configDir, alice, []byte(passSentinel)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	if _, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "audit-room",
		From: "alice-bot",
		Text: textSentinel,
		Note: noteSentinel,
	}); err != nil {
		t.Fatalf("Post sentinel: %v", err)
	}
	// Trigger an error path with oversized text.
	if _, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "audit-room",
		From: "alice-bot",
		Text: oversizeSentinel,
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized Post: expected InvalidArgument, got %v", err)
	}
	if _, err := client.Read(ctx, &agentlivev1.ReadRequest{Room: "audit-room", Since: 0}); err != nil {
		t.Fatalf("Read: %v", err)
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer drainCancel()
	_ = th.server.Shutdown(drainCtx)

	logs := th.logBuf.String()
	// Confirm structured RPC metadata WAS logged.
	for _, want := range []string{"/agentlive.v1.ChatService/Post", "audit-room", `"key_id":"alice"`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected structured metadata %q in logs, got:\n%s", want, logs)
		}
	}
	// Gate 4g / SEC-05: Confirm ZERO body, note, or passphrase substrings leaked.
	for _, forbidden := range []string{textSentinel, noteSentinel, "SYNTH_OVERSIZE_BODY_SENTINEL_9c1a5d2b", passSentinel} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: forbidden sentinel %q leaked into slog output:\n%s", forbidden, logs)
		}
	}
}

func TestClearAllRequiresExplicitWildcardNotProbeBypass(t *testing.T) {
	admin := makeKeyPair(t, "admin")
	charClass := makeKeyPair(t, "scoped-charclass")
	multiGlob := makeKeyPair(t, "scoped-multiglob")

	reg := auth.NewRegistry()
	if _, err := reg.Add("admin", "claude-code", admin.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add admin: %v", err)
	}
	// F01 regression patterns that previously bypassed the 5-string probe heuristic.
	if _, err := reg.Add("scoped-charclass", "codex", charClass.PublicKey, []string{"[0az_*]*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add scoped-charclass: %v", err)
	}
	if _, err := reg.Add("scoped-multiglob", "pi", multiGlob.PublicKey, []string{"0*", "a*", "z*", "_*", `\*`}, time.Now().UTC()); err != nil {
		t.Fatalf("add scoped-multiglob: %v", err)
	}

	th := startTestServer(t, reg, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ccAdmin, err := DialUnix(th.sockPath, admin)
	if err != nil {
		t.Fatalf("DialUnix admin: %v", err)
	}
	defer ccAdmin.Close()
	ccCharClass, err := DialUnix(th.sockPath, charClass)
	if err != nil {
		t.Fatalf("DialUnix scoped-charclass: %v", err)
	}
	defer ccCharClass.Close()
	ccMultiGlob, err := DialUnix(th.sockPath, multiGlob)
	if err != nil {
		t.Fatalf("DialUnix scoped-multiglob: %v", err)
	}
	defer ccMultiGlob.Close()

	cAdmin := agentlivev1.NewChatServiceClient(ccAdmin)
	cCharClass := agentlivev1.NewChatServiceClient(ccCharClass)
	cMultiGlob := agentlivev1.NewChatServiceClient(ccMultiGlob)

	if _, err := cAdmin.Post(ctx, &agentlivev1.PostRequest{
		Room: "secret-room",
		From: "admin-agent",
		Text: "protected room content",
	}); err != nil {
		t.Fatalf("admin Post secret-room: %v", err)
	}

	// Both restricted keys must fail Read("secret-room") AND Clear(all=true) with PermissionDenied.
	for _, tc := range []struct {
		name   string
		client agentlivev1.ChatServiceClient
	}{
		{name: "charclass_[0az_*]*", client: cCharClass},
		{name: "multiglob_probe_match", client: cMultiGlob},
	} {
		if _, err := tc.client.Read(ctx, &agentlivev1.ReadRequest{Room: "secret-room"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s Read(secret-room): expected PermissionDenied, got %v", tc.name, err)
		}
		if _, err := tc.client.Clear(ctx, &agentlivev1.ClearRequest{All: true}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s Clear(all=true): expected PermissionDenied, got %v", tc.name, err)
		}
	}

	// Confirm secret-room remained completely intact after blocked Clear(all=true) attempts.
	rr, err := cAdmin.Read(ctx, &agentlivev1.ReadRequest{Room: "secret-room", Since: 0})
	if err != nil {
		t.Fatalf("admin Read secret-room: %v", err)
	}
	if len(rr.GetMessages()) != 1 || rr.GetMessages()[0].GetText() != "protected room content" {
		t.Fatalf("secret-room was unexpectedly altered: %+v", rr.GetMessages())
	}

	// Explicit wildcard key ("*") succeeds on Clear(all=true).
	cl, err := cAdmin.Clear(ctx, &agentlivev1.ClearRequest{All: true})
	if err != nil {
		t.Fatalf("admin Clear(all=true): %v", err)
	}
	if cl.GetClearedRooms() != 1 || cl.GetClearedMessages() != 1 {
		t.Fatalf("admin Clear(all=true) got rooms=%d msgs=%d, want 1/1", cl.GetClearedRooms(), cl.GetClearedMessages())
	}
}

type fakeHealthStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeHealthStream) Context() context.Context {
	return f.ctx
}

func TestHealthInterceptorRequiresPeerCred(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	verifier, err := auth.NewVerifier(reg, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srvAuth, err := New(Config{Hub: h, Verifier: verifier, Logger: logger})
	if err != nil {
		t.Fatalf("New auth server: %v", err)
	}
	srvInsec, err := New(Config{Hub: h, InsecureNoAuth: true, Logger: logger})
	if err != nil {
		t.Fatalf("New insecure server: %v", err)
	}

	for _, tc := range []struct {
		name string
		srv  *Server
	}{
		{name: "auth_required", srv: srvAuth},
		{name: "insecure_no_auth", srv: srvInsec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Unary Health.Check without PeerCred in context MUST fail closed with Unauthenticated.
			unaryCalled := false
			_, err := tc.srv.unaryAuthAndLogInterceptor(
				context.Background(),
				&grpc_health_v1.HealthCheckRequest{},
				&grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"},
				func(ctx context.Context, req any) (any, error) {
					unaryCalled = true
					return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
				},
			)
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("Health.Check without PeerCred: expected Unauthenticated, got %v", err)
			}
			if unaryCalled {
				t.Fatal("Health.Check handler invoked despite missing PeerCred")
			}

			// Stream Health.Watch without PeerCred in context MUST fail closed with Unauthenticated.
			streamCalled := false
			err = tc.srv.streamAuthAndLogInterceptor(
				nil,
				&fakeHealthStream{ctx: context.Background()},
				&grpc.StreamServerInfo{FullMethod: "/grpc.health.v1.Health/Watch"},
				func(srv any, stream grpc.ServerStream) error {
					streamCalled = true
					return nil
				},
			)
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("Health.Watch without PeerCred: expected Unauthenticated, got %v", err)
			}
			if streamCalled {
				t.Fatal("Health.Watch handler invoked despite missing PeerCred")
			}

			// With PeerCred present in context, Health.Check and Health.Watch succeed without Ed25519 metadata (FR-21).
			credCtx := peer.NewContext(context.Background(), &peer.Peer{
				AuthInfo: uds.AuthInfo{Cred: uds.PeerCred{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}},
			})
			unaryCalled = false
			if _, err := tc.srv.unaryAuthAndLogInterceptor(
				credCtx,
				&grpc_health_v1.HealthCheckRequest{},
				&grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"},
				func(ctx context.Context, req any) (any, error) {
					unaryCalled = true
					return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
				},
			); err != nil || !unaryCalled {
				t.Fatalf("Health.Check with PeerCred failed: err=%v called=%v", err, unaryCalled)
			}

			streamCalled = false
			if err := tc.srv.streamAuthAndLogInterceptor(
				nil,
				&fakeHealthStream{ctx: credCtx},
				&grpc.StreamServerInfo{FullMethod: "/grpc.health.v1.Health/Watch"},
				func(srv any, stream grpc.ServerStream) error {
					streamCalled = true
					return nil
				},
			); err != nil || !streamCalled {
				t.Fatalf("Health.Watch with PeerCred failed: err=%v called=%v", err, streamCalled)
			}
		})
	}
}

func TestStatusResponseRegistryMetadataAndAlphaWireCompat(t *testing.T) {
	// 1. Alpha wire-compatibility control: encode a raw protobuf StatusResponse
	// containing ONLY Alpha fields 1..14 (zero fields >= 15) and verify lossless
	// unmarshaling with zero/empty defaults on additive fields 15..17.
	var alphaWire []byte
	alphaWire = protowire.AppendTag(alphaWire, 1, protowire.BytesType)
	alphaWire = protowire.AppendString(alphaWire, "0.1.0-alpha.1")
	alphaWire = protowire.AppendTag(alphaWire, 2, protowire.BytesType)
	alphaWire = protowire.AppendString(alphaWire, "0123456789abcdef0123456789abcdef")
	alphaWire = protowire.AppendTag(alphaWire, 3, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 1) // auth_required = true
	alphaWire = protowire.AppendTag(alphaWire, 4, protowire.BytesType)
	alphaWire = protowire.AppendString(alphaWire, "ed25519")
	alphaWire = protowire.AppendTag(alphaWire, 5, protowire.BytesType)
	alphaWire = protowire.AppendString(alphaWire, "unix:///tmp/alchat/live.sock")
	alphaWire = protowire.AppendTag(alphaWire, 6, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 3) // active_rooms
	alphaWire = protowire.AppendTag(alphaWire, 7, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 42) // buffered_messages
	alphaWire = protowire.AppendTag(alphaWire, 8, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 4096) // buffered_bytes
	alphaWire = protowire.AppendTag(alphaWire, 9, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 2) // active_waiters
	alphaWire = protowire.AppendTag(alphaWire, 10, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 4) // active_peers
	alphaWire = protowire.AppendTag(alphaWire, 11, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 5) // evictions_total
	alphaWire = protowire.AppendTag(alphaWire, 12, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 7) // dedup_hits_total
	alphaWire = protowire.AppendTag(alphaWire, 13, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 12345) // uptime_ms
	alphaWire = protowire.AppendTag(alphaWire, 14, protowire.VarintType)
	alphaWire = protowire.AppendVarint(alphaWire, 65536) // heap_alloc_bytes

	var decoded agentlivev1.StatusResponse
	if err := proto.Unmarshal(alphaWire, &decoded); err != nil {
		t.Fatalf("unmarshal Alpha StatusResponse wire bytes: %v", err)
	}
	if decoded.GetVersion() != "0.1.0-alpha.1" ||
		decoded.GetEpochId() != "0123456789abcdef0123456789abcdef" ||
		!decoded.GetAuthRequired() ||
		decoded.GetAuthMode() != "ed25519" ||
		len(decoded.GetEndpoints()) != 1 ||
		decoded.GetActiveRooms() != 3 ||
		decoded.GetBufferedMessages() != 42 ||
		decoded.GetBufferedBytes() != 4096 ||
		decoded.GetActiveWaiters() != 2 ||
		decoded.GetActivePeers() != 4 ||
		decoded.GetEvictionsTotal() != 5 ||
		decoded.GetDedupHitsTotal() != 7 ||
		decoded.GetUptimeMs() != 12345 ||
		decoded.GetHeapAllocBytes() != 65536 {
		t.Fatalf("Alpha StatusResponse fields 1..14 did not decode losslessly: %+v", &decoded)
	}
	if decoded.GetRegistryGeneration() != 0 || decoded.GetRegistryHash() != "" || decoded.GetRegistryLoadedAt() != "" {
		t.Fatalf("Alpha StatusResponse expected zero/empty defaults on fields 15..17, got gen=%d hash=%q loaded_at=%q",
			decoded.GetRegistryGeneration(), decoded.GetRegistryHash(), decoded.GetRegistryLoadedAt())
	}

	// Verify Beta StatusResponse preserves wire fields 1..14 when fields 15..17 are present.
	betaMsg := proto.Clone(&decoded).(*agentlivev1.StatusResponse)
	betaMsg.RegistryGeneration = 9
	betaMsg.RegistryHash = "sha256:" + strings.Repeat("a", 64)
	betaMsg.RegistryLoadedAt = "2026-12-30T10:00:00.000Z"
	betaWire, err := proto.Marshal(betaMsg)
	if err != nil {
		t.Fatalf("marshal Beta StatusResponse: %v", err)
	}
	// Strip unknown fields >= 15 to simulate an Alpha reader ignoring additive fields.
	var alphaView []byte
	for len(betaWire) > 0 {
		num, typ, n := protowire.ConsumeTag(betaWire)
		if n < 0 {
			t.Fatalf("ConsumeTag error: %v", protowire.ParseError(n))
		}
		m := protowire.ConsumeFieldValue(num, typ, betaWire[n:])
		if m < 0 {
			t.Fatalf("ConsumeFieldValue error: %v", protowire.ParseError(m))
		}
		if num <= 14 {
			alphaView = append(alphaView, betaWire[:n+m]...)
		}
		betaWire = betaWire[n+m:]
	}
	var roundTripAlpha agentlivev1.StatusResponse
	if err := proto.Unmarshal(alphaView, &roundTripAlpha); err != nil {
		t.Fatalf("unmarshal stripped Beta->Alpha view: %v", err)
	}
	if !proto.Equal(&decoded, &roundTripAlpha) {
		t.Fatalf("Beta->Alpha wire compatibility broke fields 1..14:\ngot:  %v\nwant: %v", &roundTripAlpha, &decoded)
	}

	// 2. Live authenticated UDS server StatusResponse populates fields 15..17,
	// updates monotonically on Reload(), and retains prior state on malformed Reload().
	cfgDir := filepath.Join(t.TempDir(), "alchat")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	alice := makeKeyPair(t, "alice")
	bob := makeKeyPair(t, "bob")
	reg := auth.NewRegistry()
	_, _ = reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC())
	_, _ = reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC())
	regPath, err := auth.SaveRegistry(cfgDir, reg)
	if err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	v, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	h, err := hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	sockPath := filepath.Join(shortDir(t), "sreg.sock")
	ln, err := uds.Listen(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv, err := New(Config{
		Hub:       h,
		Verifier:  v,
		Version:   "0.1.0-beta.1",
		Endpoints: []string{"unix://" + sockPath},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("New: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-serveDone
	})

	cc, err := DialUnix(sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix alice: %v", err)
	}
	defer cc.Close()
	client := agentlivev1.NewChatServiceClient(cc)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st1, err := client.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status initial: %v", err)
	}
	if st1.GetRegistryGeneration() != 1 || st1.GetRegistryHash() != reg.PolicyHash() || st1.GetRegistryLoadedAt() == "" {
		t.Fatalf("initial Status registry fields unexpected: gen=%d hash=%q loaded_at=%q want hash=%q",
			st1.GetRegistryGeneration(), st1.GetRegistryHash(), st1.GetRegistryLoadedAt(), reg.PolicyHash())
	}

	// Revoke bob, save, reload -> generation increments to 2 and hash updates.
	if err := reg.Revoke("bob"); err != nil {
		t.Fatalf("Revoke bob: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry revoked: %v", err)
	}
	if err := v.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	st2, err := client.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status after reload: %v", err)
	}
	if st2.GetRegistryGeneration() != 2 || st2.GetRegistryHash() != reg.PolicyHash() || st2.GetRegistryHash() == st1.GetRegistryHash() {
		t.Fatalf("post-reload Status unexpected: gen=%d hash=%q (prev=%q want=%q)",
			st2.GetRegistryGeneration(), st2.GetRegistryHash(), st1.GetRegistryHash(), reg.PolicyHash())
	}

	// Known-Bad Control 6b: Malformed replacement retains generation=2 and hash unchanged.
	if err := os.WriteFile(regPath, []byte("{malformed"), 0o600); err != nil {
		t.Fatalf("corrupt authorized_keys.json: %v", err)
	}
	if err := v.Reload(); err == nil {
		t.Fatal("expected Reload on malformed authorized_keys.json to fail")
	}
	st3, err := client.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status after failed reload: %v", err)
	}
	if st3.GetRegistryGeneration() != st2.GetRegistryGeneration() ||
		st3.GetRegistryHash() != st2.GetRegistryHash() ||
		st3.GetRegistryLoadedAt() != st2.GetRegistryLoadedAt() {
		t.Fatalf("failed reload altered Status registry fields:\ngot:  gen=%d hash=%q loaded_at=%q\nwant: gen=%d hash=%q loaded_at=%q",
			st3.GetRegistryGeneration(), st3.GetRegistryHash(), st3.GetRegistryLoadedAt(),
			st2.GetRegistryGeneration(), st2.GetRegistryHash(), st2.GetRegistryLoadedAt())
	}

	// 3. --insecure-no-auth returns zero/empty fields 15..17.
	insecH := startTestServer(t, nil, func(cfg *Config) {
		cfg.InsecureNoAuth = true
		cfg.Verifier = nil
	})
	ccInsec, err := DialUnix(insecH.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix insecure: %v", err)
	}
	defer ccInsec.Close()
	stInsec, err := agentlivev1.NewChatServiceClient(ccInsec).Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status insecure: %v", err)
	}
	if stInsec.GetAuthRequired() || stInsec.GetRegistryGeneration() != 0 || stInsec.GetRegistryHash() != "" || stInsec.GetRegistryLoadedAt() != "" {
		t.Fatalf("insecure Status expected zero/empty registry fields, got auth=%v gen=%d hash=%q loaded_at=%q",
			stInsec.GetAuthRequired(), stInsec.GetRegistryGeneration(), stInsec.GetRegistryHash(), stInsec.GetRegistryLoadedAt())
	}
}

func TestP12S02_SharedGroupSupplementaryGIDAndDenialLog(t *testing.T) {
	euid := uint32(os.Geteuid())
	egid := uint32(os.Getegid())
	serviceGID := egid + 900

	// 1. Passing shared-group server: client primary GID (egid) differs from
	// serviceGID, but SupplementaryGIDs resolves serviceGID cleanly.
	allowH := startTestServer(t, nil, func(cfg *Config) {
		cfg.InsecureNoAuth = true
		cfg.Verifier = nil
		cfg.PeerPolicy = uds.PeerPolicy{
			AllowedGIDs: []uint32{serviceGID},
			SupplementaryGIDs: func(uid uint32) ([]uint32, error) {
				if uid == euid {
					return []uint32{serviceGID}, nil
				}
				return nil, nil
			},
		}
	})
	ccAllow, err := DialUnix(allowH.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix shared-group allow: %v", err)
	}
	defer ccAllow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := agentlivev1.NewChatServiceClient(ccAllow).Status(ctx, &agentlivev1.StatusRequest{}); err != nil {
		t.Fatalf("Status over shared-group supplementary GID failed: %v", err)
	}

	// 2. Known-Bad Control 6c: non-group peer fails closed and emits structured
	// PeerPolicy denial log without leaking any secret strings.
	var logBuf syncBuffer
	denyH := startTestServer(t, nil, func(cfg *Config) {
		cfg.InsecureNoAuth = true
		cfg.Verifier = nil
		cfg.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
		cfg.PeerPolicy = uds.PeerPolicy{
			AllowedUIDs: []uint32{euid + 55},
			AllowedGIDs: []uint32{serviceGID},
			SupplementaryGIDs: func(uint32) ([]uint32, error) {
				return []uint32{egid + 2}, nil
			},
		}
	})
	ccDeny, err := DialUnix(denyH.sockPath, nil)
	if err != nil {
		t.Fatalf("DialUnix shared-group deny setup: %v", err)
	}
	defer ccDeny.Close()
	denyCtx, denyCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer denyCancel()
	if _, err := agentlivev1.NewChatServiceClient(ccDeny).Status(denyCtx, &agentlivev1.StatusRequest{}); err == nil {
		t.Fatal("Control 6c: non-group peer MUST fail closed")
	}

	logged := logBuf.String()
	for _, want := range []string{
		"af_unix peer rejected by peer_policy",
		`"supplementary_checked":true`,
		`"reason":"uid_and_gid_not_in_allow_policy"`,
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected %s in structured denial log, got:\n%s", want, logged)
		}
	}
}
