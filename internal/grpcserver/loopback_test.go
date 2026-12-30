package grpcserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/metrics"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type loopbackTestHarness struct {
	t         *testing.T
	dir       string
	configDir string
	addr      string
	hub       *hub.Hub
	verifier  *auth.Verifier
	server    *Server
	listener  *net.TCPListener
	logBuf    *syncBuffer
	serveDone chan error
}

func startLoopbackTestServer(t *testing.T, bindAddr string, reg *auth.Registry, cfgMut func(*Config)) *loopbackTestHarness {
	t.Helper()
	dir := shortDir(t)
	cfgDir := dir + "/cfg"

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

	ln, err := ListenLoopbackTCP(bindAddr)
	if err != nil {
		h.Shutdown()
		t.Fatalf("ListenLoopbackTCP(%q): %v", bindAddr, err)
	}

	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cfg := Config{
		Hub:       h,
		Verifier:  verifier,
		Transport: TransportLoopbackTCP,
		Version:   "test-m2",
		Endpoints: []string{"grpc://" + ln.Addr().String()},
		Logger:    logger,
	}
	if cfgMut != nil {
		cfgMut(&cfg)
	}

	srv, err := New(cfg)
	if err != nil {
		_ = ln.Close()
		h.Shutdown()
		t.Fatalf("grpcserver.New: %v", err)
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ln)
	}()

	th := &loopbackTestHarness{
		t:         t,
		dir:       dir,
		configDir: cfgDir,
		addr:      ln.Addr().String(),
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

func TestValidateAndListenLoopbackTCPKnownBadControls(t *testing.T) {
	// Valid IPv4 and IPv6 loopback addresses.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{in: "127.0.0.1:18788", want: "127.0.0.1:18788"},
		{in: "127.0.0.1:0", want: "127.0.0.1:0"},
		{in: "127.0.0.2:18788", want: "127.0.0.2:18788"},
		{in: "[::1]:18788", want: "[::1]:18788"},
		{in: "[::1]:0", want: "[::1]:0"},
	} {
		got, err := ValidateLoopbackAddr(tc.in)
		if err != nil {
			t.Fatalf("ValidateLoopbackAddr(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateLoopbackAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Known-bad controls (SEC-01): MUST fail closed BEFORE calling net.Listen.
	badAddrs := []string{
		"",
		"   ",
		" 127.0.0.1:18788",
		"127.0.0.1:18788 ",
		":18788",
		"0.0.0.0:18788",
		"0.0.0.0:0",
		"[::]:18788",
		"[::]:0",
		"192.0.2.1:18788",
		"10.0.0.1:18788",
		"[2001:db8::1]:18788",
		"[::ffff:127.0.0.1]:18788",
		"[::1%lo]:18788",
		"example.com:18788",
		"localhost.localdomain:18788",
		"127.0.0.1",
		"127.0.0.1:",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:+18788",
		"127.0.0.1:0080",
		"127.0.0.1:http",
	}
	for _, bad := range badAddrs {
		if resolved, err := ValidateLoopbackAddr(bad); err == nil {
			t.Fatalf("ValidateLoopbackAddr(%q) unexpectedly succeeded with %q", bad, resolved)
		} else if !errors.Is(err, ErrNonLoopbackAddr) {
			t.Fatalf("ValidateLoopbackAddr(%q) error = %v, want ErrNonLoopbackAddr", bad, err)
		}
		if ln, err := ListenLoopbackTCP(bad); err == nil {
			_ = ln.Close()
			t.Fatalf("ListenLoopbackTCP(%q) unexpectedly bound %v", bad, ln.Addr())
		} else if !errors.Is(err, ErrNonLoopbackAddr) {
			t.Fatalf("ListenLoopbackTCP(%q) error = %v, want ErrNonLoopbackAddr", bad, err)
		}
		if cc, err := DialLoopbackTCP(bad, nil); err == nil {
			_ = cc.Close()
			t.Fatalf("DialLoopbackTCP(%q) unexpectedly succeeded", bad)
		} else if !errors.Is(err, ErrNonLoopbackAddr) {
			t.Fatalf("DialLoopbackTCP(%q) error = %v, want ErrNonLoopbackAddr", bad, err)
		}
	}

	// Test "localhost" resolution with deterministic injectable lookup:
	// (a) strictly loopback results -> resolves directly to concrete IP (no TOCTOU),
	// (b) poisoned DNS containing any non-loopback IP -> fails closed!
	origLookup := lookupNetIPFn
	t.Cleanup(func() { lookupNetIPFn = origLookup })

	lookupNetIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	gotLocalhost, err := ValidateLoopbackAddr("localhost:18788")
	if err != nil {
		t.Fatalf("ValidateLoopbackAddr(localhost) failed: %v", err)
	}
	if gotLocalhost != "127.0.0.1:18788" {
		t.Fatalf("ValidateLoopbackAddr(localhost) = %q, want 127.0.0.1:18788", gotLocalhost)
	}

	// Poisoned localhost DNS returning a mix of loopback + non-loopback MUST fail closed.
	lookupNetIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}, nil
	}
	if resolved, err := ValidateLoopbackAddr("localhost:18788"); err == nil {
		t.Fatalf("poisoned localhost unexpectedly succeeded with %q", resolved)
	} else if !errors.Is(err, ErrNonLoopbackAddr) {
		t.Fatalf("poisoned localhost error = %v, want ErrNonLoopbackAddr", err)
	}

	// Empty resolution MUST fail closed.
	lookupNetIPFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, nil
	}
	if _, err := ValidateLoopbackAddr("localhost:18788"); !errors.Is(err, ErrNonLoopbackAddr) {
		t.Fatalf("empty localhost resolution error = %v, want ErrNonLoopbackAddr", err)
	}
}

func TestLoopbackTCPAllRPCsHealthAndIPv6(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	bob := makeKeyPair(t, "bob")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	t.Run("ipv4_127_0_0_1", func(t *testing.T) {
		runLoopbackFullFlow(t, "127.0.0.1:0", reg, alice, bob)
	})

	t.Run("ipv6_loopback", func(t *testing.T) {
		probe, err := ListenLoopbackTCP("[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback [::1] unavailable on test host: %v", err)
		}
		_ = probe.Close()
		runLoopbackFullFlow(t, "[::1]:0", reg, alice, bob)
	})
}

func runLoopbackFullFlow(t *testing.T, bindAddr string, reg *auth.Registry, alice, bob *auth.KeyPair) {
	t.Helper()
	th := startLoopbackTestServer(t, bindAddr, reg, nil)
	if th.server.Transport() != TransportLoopbackTCP {
		t.Fatalf("Transport() = %q, want %q", th.server.Transport(), TransportLoopbackTCP)
	}

	ccAlice, err := DialLoopbackTCP(th.addr, alice)
	if err != nil {
		t.Fatalf("DialLoopbackTCP alice: %v", err)
	}
	defer ccAlice.Close()

	ccBob, err := DialLoopbackTCP(th.addr, bob)
	if err != nil {
		t.Fatalf("DialLoopbackTCP bob: %v", err)
	}
	defer ccBob.Close()

	ccUnsigned, err := DialLoopbackTCP(th.addr, nil)
	if err != nil {
		t.Fatalf("DialLoopbackTCP unsigned: %v", err)
	}
	defer ccUnsigned.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// grpc.health.v1.Health works over verified loopback TCP without exposing chat data.
	hResp, err := grpc_health_v1.NewHealthClient(ccUnsigned).Check(ctx, &grpc_health_v1.HealthCheckRequest{
		Service: agentlivev1.ChatService_ServiceDesc.ServiceName,
	})
	if err != nil || hResp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("Health.Check over loopback TCP: resp=%v err=%v", hResp, err)
	}

	clientA := agentlivev1.NewChatServiceClient(ccAlice)
	clientB := agentlivev1.NewChatServiceClient(ccBob)

	// Start signed Watch stream over loopback TCP.
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	ws, err := WatchSigned(watchCtx, clientB, bob, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "loop-room", Since: 0}},
		From:  "bob-tcp",
		Note:  "watching over loopback",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned: %v", err)
	}

	// Wait for bob's loopback listening presence.
	deadline := time.Now().Add(2 * time.Second)
	for {
		who, err := clientA.Who(ctx, &agentlivev1.WhoRequest{Room: "loop-room"})
		if err != nil {
			t.Fatalf("Who: %v", err)
		}
		if len(who.GetPeers()) == 1 && who.GetPeers()[0].GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
			lb := who.GetPeers()[0].GetOrigin().GetLoopback()
			if lb == nil || lb.GetKeyId() != "bob" {
				t.Fatalf("expected loopback origin with key_id=bob, got %+v", who.GetPeers()[0].GetOrigin())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for bob loopback listening presence")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Post authenticated message over loopback TCP.
	p1, err := clientA.Post(ctx, &agentlivev1.PostRequest{
		Room: "loop-room",
		From: "alice-tcp",
		To:   "bob-tcp",
		Text: "hello over loopback",
		Kind: agentlivev1.MessageKind_MESSAGE_KIND_QUESTION,
		OpId: "auth-op-1",
	})
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if p1.GetMessage().GetSeq() != 1 || p1.GetDeliveredTo() != 1 || p1.GetDeduplicated() {
		t.Fatalf("unexpected Post response: %+v", p1)
	}
	lbOrig := p1.GetMessage().GetOrigin().GetLoopback()
	if lbOrig == nil || lbOrig.GetKeyId() != "alice" {
		t.Fatalf("expected Origin_Loopback{KeyId: alice}, got %+v", p1.GetMessage().GetOrigin())
	}

	// FR-08 authenticated loopback dedup: same key_id + same op_id deduplicates
	// even if `from` handle changes!
	p1Dup, err := clientA.Post(ctx, &agentlivev1.PostRequest{
		Room: "loop-room",
		From: "alice-alias-different-from",
		Text: "should deduplicate by (loopback:alice, auth-op-1)",
		OpId: "auth-op-1",
	})
	if err != nil {
		t.Fatalf("Post auth replay: %v", err)
	}
	if !p1Dup.GetDeduplicated() || p1Dup.GetMessage().GetSeq() != 1 {
		t.Fatalf("expected authenticated loopback dedup seq=1, got dedup=%v seq=%d", p1Dup.GetDeduplicated(), p1Dup.GetMessage().GetSeq())
	}

	// Different authenticated key using same op_id does NOT collide.
	p2, err := clientB.Post(ctx, &agentlivev1.PostRequest{
		Room: "loop-room",
		From: "bob-tcp",
		Text: "distinct key same op_id",
		OpId: "auth-op-1",
	})
	if err != nil {
		t.Fatalf("Post bob same op_id: %v", err)
	}
	if p2.GetDeduplicated() || p2.GetMessage().GetSeq() != 2 {
		t.Fatalf("distinct authenticated key should not collide: dedup=%v seq=%d", p2.GetDeduplicated(), p2.GetMessage().GetSeq())
	}

	// Confirm Watch delivered seq 1.
	ev, err := ws.Recv()
	if err != nil {
		t.Fatalf("Watch.Recv: %v", err)
	}
	if ev.GetMessage().GetSeq() != 1 || ev.GetMessage().GetText() != "hello over loopback" {
		t.Fatalf("unexpected WatchEvent: %+v", ev)
	}
	watchCancel()

	// Exercise Read, Tail, Wait, ListRooms, Leave, Status, Clear.
	rr, err := clientA.Read(ctx, &agentlivev1.ReadRequest{Room: "loop-room", Since: 0})
	if err != nil || len(rr.GetMessages()) != 2 {
		t.Fatalf("Read: len=%d err=%v", len(rr.GetMessages()), err)
	}
	tr, err := clientA.Tail(ctx, &agentlivev1.TailRequest{Room: "loop-room", Limit: 1})
	if err != nil || len(tr.GetMessages()) != 1 || tr.GetMessages()[0].GetSeq() != 2 {
		t.Fatalf("Tail: %+v err=%v", tr, err)
	}
	wr, err := clientA.Wait(ctx, &agentlivev1.WaitRequest{
		Rooms:     []*agentlivev1.RoomCursor{{Room: "loop-room", Since: 1}},
		From:      "alice-tcp",
		TimeoutMs: 500,
	})
	if err != nil || wr.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_OK || len(wr.GetMessages()) != 1 {
		t.Fatalf("Wait: %+v err=%v", wr, err)
	}
	lr, err := clientA.ListRooms(ctx, &agentlivev1.ListRoomsRequest{})
	if err != nil || len(lr.GetRooms()) != 1 {
		t.Fatalf("ListRooms: %+v err=%v", lr, err)
	}
	st, err := clientA.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil || !st.GetAuthRequired() || st.GetEpochId() != th.hub.EpochID() {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	lv, err := clientA.Leave(ctx, &agentlivev1.LeaveRequest{Room: "loop-room", From: "alice-tcp"})
	if err != nil || !lv.GetRemoved() {
		t.Fatalf("Leave: %+v err=%v", lv, err)
	}
	cl, err := clientA.Clear(ctx, &agentlivev1.ClearRequest{Room: "loop-room"})
	if err != nil || cl.GetClearedRooms() != 1 || cl.GetClearedMessages() != 2 {
		t.Fatalf("Clear: %+v err=%v", cl, err)
	}
}

func TestLoopbackTCPDefaultOnAuthRejectionAndLiveRevocation(t *testing.T) {
	admin := makeKeyPair(t, "admin")
	scoped := makeKeyPair(t, "scoped")
	unknown := makeKeyPair(t, "unknown")

	reg := auth.NewRegistry()
	if _, err := reg.Add("admin", "claude-code", admin.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add admin: %v", err)
	}
	if _, err := reg.Add("scoped", "codex", scoped.PublicKey, []string{"proj-*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add scoped: %v", err)
	}

	th := startLoopbackTestServer(t, "127.0.0.1:0", reg, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ccUnsigned, err := DialLoopbackTCP(th.addr, nil)
	if err != nil {
		t.Fatalf("DialLoopbackTCP unsigned: %v", err)
	}
	defer ccUnsigned.Close()
	cUnsigned := agentlivev1.NewChatServiceClient(ccUnsigned)

	// Known-bad control: unsigned unary RPCs (Post, Read, Wait, Status) and Watch
	// MUST fail with codes.Unauthenticated AND increment Verifier failure count.
	if _, err := cUnsigned.Post(ctx, &agentlivev1.PostRequest{Room: "dev", From: "u", Text: "hi"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Post: want Unauthenticated, got %v", err)
	}
	if _, err := cUnsigned.Read(ctx, &agentlivev1.ReadRequest{Room: "dev"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Read: want Unauthenticated, got %v", err)
	}
	if _, err := cUnsigned.Wait(ctx, &agentlivev1.WaitRequest{Rooms: []*agentlivev1.RoomCursor{{Room: "dev"}}, From: "u", TimeoutMs: 100}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Wait: want Unauthenticated, got %v", err)
	}
	if _, err := cUnsigned.Status(ctx, &agentlivev1.StatusRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Status: want Unauthenticated, got %v", err)
	}
	ws, err := cUnsigned.Watch(ctx, &agentlivev1.WatchRequest{Rooms: []*agentlivev1.RoomCursor{{Room: "dev"}}, From: "u"})
	if err == nil {
		_, err = ws.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unsigned Watch: want Unauthenticated, got %v", err)
	}
	if got := th.verifier.Stats().FailureTotal; got < 5 {
		t.Fatalf("expected >= 5 auth failures counted (including unsigned Watch), got %d", got)
	}

	// Unknown key fails closed.
	ccUnknown, err := DialLoopbackTCP(th.addr, unknown)
	if err != nil {
		t.Fatalf("DialLoopbackTCP unknown: %v", err)
	}
	defer ccUnknown.Close()
	if _, err := agentlivev1.NewChatServiceClient(ccUnknown).Status(ctx, &agentlivev1.StatusRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unknown key Status: want Unauthenticated, got %v", err)
	}

	// Room-restricted key fails with PermissionDenied on disallowed room & Clear(all=true).
	ccScoped, err := DialLoopbackTCP(th.addr, scoped)
	if err != nil {
		t.Fatalf("DialLoopbackTCP scoped: %v", err)
	}
	defer ccScoped.Close()
	cScoped := agentlivev1.NewChatServiceClient(ccScoped)

	if _, err := cScoped.Post(ctx, &agentlivev1.PostRequest{Room: "proj-x", From: "s", Text: "ok"}); err != nil {
		t.Fatalf("scoped Post proj-x: %v", err)
	}
	if _, err := cScoped.Post(ctx, &agentlivev1.PostRequest{Room: "private-room", From: "s", Text: "denied"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped Post private-room: want PermissionDenied, got %v", err)
	}
	if _, err := cScoped.Clear(ctx, &agentlivev1.ClearRequest{All: true}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped Clear(all=true): want PermissionDenied, got %v", err)
	}

	// Live SIGHUP / Reload revocation immediately blocks revoked key on loopback TCP.
	if err := reg.Revoke("scoped"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := auth.SaveRegistry(th.configDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	if err := th.verifier.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, err := cScoped.Read(ctx, &agentlivev1.ReadRequest{Room: "proj-x"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked Read: want Unauthenticated, got %v", err)
	}
	wsRev, err := WatchSigned(ctx, cScoped, scoped, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "proj-x"}},
		From:  "s",
	}, nil)
	if err == nil {
		_, err = wsRev.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked Watch: want Unauthenticated, got %v", err)
	}

	// Replayed nonce fails closed on loopback TCP.
	ccAdmin, err := DialLoopbackTCP(th.addr, admin)
	if err != nil {
		t.Fatalf("DialLoopbackTCP admin: %v", err)
	}
	defer ccAdmin.Close()
	reqRead := &agentlivev1.ReadRequest{Room: "proj-x"}
	replayCtx, err := SignContext(ctx, admin, agentlivev1.ChatService_Read_FullMethodName, reqRead, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignContext: %v", err)
	}
	if _, err := cUnsigned.Read(replayCtx, reqRead); err != nil {
		t.Fatalf("first signed Read failed: %v", err)
	}
	if _, err := cUnsigned.Read(replayCtx, reqRead); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("replayed Read: want Unauthenticated, got %v", err)
	}
	if th.verifier.Stats().ReplayRejectedTotal < 1 {
		t.Fatal("expected ReplayRejectedTotal >= 1")
	}

	// Duplicate auth header smuggling fails closed AND increments FailureTotal.
	beforeFail := th.verifier.Stats().FailureTotal
	dupCtx, _ := SignContext(ctx, admin, agentlivev1.ChatService_Read_FullMethodName, reqRead, time.Now().UTC())
	md, _ := metadata.FromOutgoingContext(dupCtx)
	md = md.Copy()
	md.Append(auth.HeaderKey, "admin")
	if _, err := cUnsigned.Read(metadata.NewOutgoingContext(ctx, md), reqRead); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("duplicate header Read: want Unauthenticated, got %v", err)
	}
	if th.verifier.Stats().FailureTotal <= beforeFail {
		t.Fatal("expected duplicate-header rejection to increment FailureTotal")
	}
}

func TestLoopbackTCPInsecureNoAuthDedupScopingAndMetrics(t *testing.T) {
	th := startLoopbackTestServer(t, "127.0.0.1:0", nil, func(c *Config) {
		c.InsecureNoAuth = true
	})

	if !strings.Contains(th.logBuf.String(), "WARN") || !strings.Contains(th.logBuf.String(), "--insecure-no-auth") {
		t.Fatalf("expected WARN log on insecure loopback TCP startup, got:\n%s", th.logBuf.String())
	}

	mReg, err := metrics.New(metrics.Config{
		Hub: th.hub,
		Transports: map[string]metrics.ConnectionStatsProvider{
			metrics.TransportLoopbackGRPC: th.server,
		},
	})
	if err != nil {
		t.Fatalf("metrics.New: %v", err)
	}

	cc, err := DialLoopbackTCP(th.addr, nil)
	if err != nil {
		t.Fatalf("DialLoopbackTCP: %v", err)
	}
	defer cc.Close()
	client := agentlivev1.NewChatServiceClient(cc)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// FR-08 known-bad control: under --insecure-no-auth over loopback TCP, two
	// distinct `from` handles sharing op_id="op-1" MUST NOT collide.
	rA, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "dedup-room",
		From: "agent-a",
		Text: "message from A",
		OpId: "op-1",
	})
	if err != nil {
		t.Fatalf("Post agent-a: %v", err)
	}
	if rA.GetDeduplicated() || rA.GetMessage().GetSeq() != 1 {
		t.Fatalf("agent-a unexpected: dedup=%v seq=%d", rA.GetDeduplicated(), rA.GetMessage().GetSeq())
	}
	if lb := rA.GetMessage().GetOrigin().GetLoopback(); lb == nil || lb.GetKeyId() != "" {
		t.Fatalf("expected unauthenticated loopback origin {KeyId:\"\"}, got %+v", rA.GetMessage().GetOrigin())
	}

	rB, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "dedup-room",
		From: "agent-b",
		Text: "message from B",
		OpId: "op-1",
	})
	if err != nil {
		t.Fatalf("Post agent-b: %v", err)
	}
	if rB.GetDeduplicated() || rB.GetMessage().GetSeq() != 2 {
		t.Fatalf("agent-b collided with agent-a: dedup=%v seq=%d", rB.GetDeduplicated(), rB.GetMessage().GetSeq())
	}

	// Repeat (loopback, agent-a, op-1) -> MUST deduplicate and return seq=1.
	rAReplay, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "dedup-room",
		From: "agent-a",
		Text: "retry from A",
		OpId: "op-1",
	})
	if err != nil {
		t.Fatalf("Post agent-a replay: %v", err)
	}
	if !rAReplay.GetDeduplicated() || rAReplay.GetMessage().GetSeq() != 1 || rAReplay.GetMessage().GetText() != "message from A" {
		t.Fatalf("agent-a replay failed to deduplicate: %+v", rAReplay)
	}

	// Verify Prometheus metrics reflect dedup_hits_total == 1 and active loopback connection.
	var prom bytes.Buffer
	if err := mReg.WritePrometheus(&prom); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := prom.String()
	if !strings.Contains(out, "alchat_dedup_hits_total 1\n") {
		t.Fatalf("expected alchat_dedup_hits_total 1 in metrics:\n%s", out)
	}
	if !strings.Contains(out, `alchat_connections_active{transport="loopback_grpc"} 1`+"\n") {
		t.Fatalf("expected active loopback_grpc connection in metrics:\n%s", out)
	}
}

func TestLoopbackTCPMaxConnectionsAbruptDisconnectAndMultiListenerDrain(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	bob := makeKeyPair(t, "bob")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := reg.Add("bob", "codex", bob.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	// Shared Hub + Verifier across UDS gRPC AND Loopback TCP gRPC (M2 parity + multi-listener drain).
	dir := shortDir(t)
	cfgDir := dir + "/cfg"
	sockPath := dir + "/live.sock"
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	udsLn, err := uds.Listen(uds.ListenOptions{
		SocketPath:  sockPath,
		WSLDetector: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	tcpLn, err := ListenLoopbackTCP("127.0.0.1:0")
	if err != nil {
		_ = udsLn.Close()
		t.Fatalf("ListenLoopbackTCP: %v", err)
	}

	udsSrv, err := New(Config{
		Hub:             h,
		Verifier:        verifier,
		Transport:       TransportUnix,
		SkipHubShutdown: true,
		MaxConnections:  8,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("New UDS: %v", err)
	}
	tcpSrv, err := New(Config{
		Hub:             h,
		Verifier:        verifier,
		Transport:       TransportLoopbackTCP,
		SkipHubShutdown: true,
		MaxConnections:  2,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("New TCP: %v", err)
	}

	udsDone := make(chan error, 1)
	tcpDone := make(chan error, 1)
	go func() { udsDone <- udsSrv.Serve(udsLn) }()
	go func() { tcpDone <- tcpSrv.Serve(tcpLn) }()

	ccUDS, err := DialUnix(sockPath, alice)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer ccUDS.Close()
	cUDS := agentlivev1.NewChatServiceClient(ccUDS)

	ccTCP1, err := DialLoopbackTCP(tcpLn.Addr().String(), bob)
	if err != nil {
		t.Fatalf("DialLoopbackTCP 1: %v", err)
	}
	defer ccTCP1.Close()
	cTCP1 := agentlivev1.NewChatServiceClient(ccTCP1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Cross-transport parity: Post over UDS gRPC -> received identically over Loopback TCP gRPC.
	postUDS, err := cUDS.Post(ctx, &agentlivev1.PostRequest{
		Room: "parity-room",
		From: "alice-uds",
		Text: "cross transport hello",
		Kind: agentlivev1.MessageKind_MESSAGE_KIND_DECISION,
	})
	if err != nil {
		t.Fatalf("UDS Post: %v", err)
	}
	readTCP, err := cTCP1.Read(ctx, &agentlivev1.ReadRequest{Room: "parity-room", Since: 0})
	if err != nil || len(readTCP.GetMessages()) != 1 {
		t.Fatalf("TCP Read: %+v err=%v", readTCP, err)
	}
	if readTCP.GetMessages()[0].GetSeq() != postUDS.GetMessage().GetSeq() ||
		readTCP.GetMessages()[0].GetText() != "cross transport hello" ||
		readTCP.GetMessages()[0].GetOrigin().GetLocal().GetKeyId() != "alice" {
		t.Fatalf("parity mismatch: %+v", readTCP.GetMessages()[0])
	}

	// Abrupt TCP disconnect mid-Wait immediately drops listening presence without working lease.
	ccAbrupt, err := DialLoopbackTCP(tcpLn.Addr().String(), bob)
	if err != nil {
		t.Fatalf("DialLoopbackTCP abrupt: %v", err)
	}
	abruptDone := make(chan error, 1)
	go func() {
		_, wErr := agentlivev1.NewChatServiceClient(ccAbrupt).Wait(context.Background(), &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "parity-room", Since: 1}},
			From:      "bob-ephemeral",
			TimeoutMs: 30000,
		})
		abruptDone <- wErr
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		who, err := cUDS.Who(ctx, &agentlivev1.WhoRequest{Room: "parity-room"})
		if err != nil {
			t.Fatalf("Who: %v", err)
		}
		found := false
		for _, p := range who.GetPeers() {
			if p.GetFrom() == "bob-ephemeral" && p.GetState() == agentlivev1.PresenceState_PRESENCE_STATE_LISTENING {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for bob-ephemeral listening presence")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Verify max_connections=2 on tcpSrv rejects 3rd concurrent TCP connection.
	ccTCP3, err := DialLoopbackTCP(tcpLn.Addr().String(), alice)
	if err != nil {
		t.Fatalf("DialLoopbackTCP 3: %v", err)
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 350*time.Millisecond)
	_, err3 := agentlivev1.NewChatServiceClient(ccTCP3).Status(ctx3, &agentlivev1.StatusRequest{})
	cancel3()
	_ = ccTCP3.Close()
	if err3 == nil {
		t.Fatal("expected 3rd loopback TCP connection to fail under max_connections=2")
	}
	if tcpSrv.RejectedConnections() == 0 {
		t.Fatal("expected tcpSrv.RejectedConnections() > 0")
	}

	// Close ccAbrupt abruptly -> presence must disappear immediately without working lease.
	_ = ccAbrupt.Close()
	<-abruptDone
	deadline = time.Now().Add(1 * time.Second)
	for {
		who, err := cUDS.Who(ctx, &agentlivev1.WhoRequest{Room: "parity-room"})
		if err != nil {
			t.Fatalf("Who after close: %v", err)
		}
		stillPresent := false
		for _, p := range who.GetPeers() {
			if p.GetFrom() == "bob-ephemeral" {
				if p.GetState() == agentlivev1.PresenceState_PRESENCE_STATE_WORKING {
					t.Fatalf("abrupt TCP disconnect erroneously granted working lease: %+v", p)
				}
				stillPresent = true
			}
		}
		if !stillPresent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bob-ephemeral presence did not drop after abrupt TCP disconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Multi-listener graceful drain: hold blocked Wait on BOTH UDS and Loopback TCP,
	// plus blocked Watch on Loopback TCP, call h.Shutdown() once + drain both servers
	// with SkipHubShutdown: true.
	udsWaitCh := make(chan *agentlivev1.WaitResponse, 1)
	tcpWaitCh := make(chan *agentlivev1.WaitResponse, 1)
	tcpWatchCh := make(chan *agentlivev1.WatchEvent, 1)
	go func() {
		r, _ := cUDS.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "parity-room", Since: 1}},
			From:      "wait-uds",
			TimeoutMs: 30000,
		})
		udsWaitCh <- r
	}()
	go func() {
		r, _ := cTCP1.Wait(ctx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "parity-room", Since: 1}},
			From:      "wait-tcp",
			TimeoutMs: 30000,
		})
		tcpWaitCh <- r
	}()
	ccTCPWatch, err := DialTCP(ctx, tcpLn.Addr().String(), alice)
	if err != nil {
		t.Fatalf("DialTCP watch: %v", err)
	}
	defer ccTCPWatch.Close()
	tcpWS, err := WatchSigned(ctx, agentlivev1.NewChatServiceClient(ccTCPWatch), alice, &agentlivev1.WatchRequest{
		Rooms: []*agentlivev1.RoomCursor{{Room: "parity-room", Since: 1}},
		From:  "watch-tcp",
	}, nil)
	if err != nil {
		t.Fatalf("WatchSigned tcp: %v", err)
	}
	go func() {
		ev, _ := tcpWS.Recv()
		tcpWatchCh <- ev
	}()

	deadline = time.Now().Add(2 * time.Second)
	for h.Health().ActiveWaiters < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("expected 3 active waiters across transports, got %d", h.Health().ActiveWaiters)
		}
		time.Sleep(10 * time.Millisecond)
	}

	h.Shutdown()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer drainCancel()
	_ = udsSrv.Shutdown(drainCtx)
	_ = tcpSrv.Shutdown(drainCtx)
	<-udsDone
	<-tcpDone

	if r := <-udsWaitCh; r == nil || r.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("UDS waiter did not receive SHUTTING_DOWN: %+v", r)
	}
	if r := <-tcpWaitCh; r == nil || r.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("TCP waiter did not receive SHUTTING_DOWN: %+v", r)
	}
	if ev := <-tcpWatchCh; ev == nil || ev.GetStatus() != agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN {
		t.Fatalf("TCP watcher did not receive SHUTTING_DOWN: %+v", ev)
	}
}

type fakeTCPConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (f *fakeTCPConn) LocalAddr() net.Addr  { return f.local }
func (f *fakeTCPConn) RemoteAddr() net.Addr { return f.remote }

func TestLoopbackTransportCredentialsAndHealthFailClosed(t *testing.T) {
	// Unsupported TransportMode fails closed in New().
	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	if _, err := New(Config{Hub: h, InsecureNoAuth: true, Transport: TransportMode("bogus")}); err == nil {
		t.Fatal("expected unsupported TransportMode to fail closed")
	}

	// loopbackServerCredentials rejects non-loopback remote peer fail-closed.
	creds := newLoopbackServerCredentials()
	badConn := &fakeTCPConn{
		local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18788},
		remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 54321},
	}
	if _, _, err := creds.ServerHandshake(badConn); !errors.Is(err, ErrNonLoopbackAddr) {
		t.Fatalf("expected ErrNonLoopbackAddr for remote 192.0.2.1, got %v", err)
	}

	// Server.Serve in TransportLoopbackTCP mode rejects non-TCP/non-loopback listeners.
	srv, err := New(Config{
		Hub:            h,
		InsecureNoAuth: true,
		Transport:      TransportLoopbackTCP,
		Logger:         slog.New(slog.NewJSONHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	udsLn, err := uds.Listen(uds.ListenOptions{
		SocketPath:  shortDir(t) + "/wrong.sock",
		WSLDetector: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	defer udsLn.Close()
	if err := srv.Serve(udsLn); !errors.Is(err, ErrNonLoopbackAddr) {
		t.Fatalf("expected ErrNonLoopbackAddr when passing UDS listener to TransportLoopbackTCP, got %v", err)
	}

	// Health.Check & Health.Watch without LoopbackAuthInfo in context MUST fail closed.
	if _, err := srv.unaryAuthAndLogInterceptor(
		context.Background(),
		&grpc_health_v1.HealthCheckRequest{},
		&grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"},
		func(ctx context.Context, req any) (any, error) {
			return &grpc_health_v1.HealthCheckResponse{}, nil
		},
	); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Health.Check without LoopbackAuthInfo: want Unauthenticated, got %v", err)
	}
	if err := srv.streamAuthAndLogInterceptor(
		nil,
		&fakeHealthStream{ctx: context.Background()},
		&grpc.StreamServerInfo{FullMethod: "/grpc.health.v1.Health/Watch"},
		func(srv any, stream grpc.ServerStream) error { return nil },
	); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Health.Watch without LoopbackAuthInfo: want Unauthenticated, got %v", err)
	}

	// With verified LoopbackAuthInfo in context, Health.Check succeeds.
	lbCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: LoopbackAuthInfo{RemoteAddr: "127.0.0.1:50000", LocalAddr: "127.0.0.1:18788"},
	})
	if _, err := srv.unaryAuthAndLogInterceptor(
		lbCtx,
		&grpc_health_v1.HealthCheckRequest{},
		&grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"},
		func(ctx context.Context, req any) (any, error) {
			return &grpc_health_v1.HealthCheckResponse{Status: grpc_health_v1.HealthCheckResponse_SERVING}, nil
		},
	); err != nil {
		t.Fatalf("Health.Check with LoopbackAuthInfo failed: %v", err)
	}
}

func TestLoopbackTCPMetricsAndLogZeroLeakageControl(t *testing.T) {
	alice := makeKeyPair(t, "alice")
	reg := auth.NewRegistry()
	if _, err := reg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add alice: %v", err)
	}

	th := startLoopbackTestServer(t, "127.0.0.1:0", reg, nil)
	mReg, err := metrics.New(metrics.Config{
		Hub:      th.hub,
		Verifier: th.verifier,
		Transports: map[string]metrics.ConnectionStatsProvider{
			metrics.TransportLoopbackGRPC: th.server,
		},
	})
	if err != nil {
		t.Fatalf("metrics.New: %v", err)
	}

	cc, err := DialLoopbackTCP(th.addr, alice)
	if err != nil {
		t.Fatalf("DialLoopbackTCP: %v", err)
	}
	defer cc.Close()
	ccUnsigned, err := DialLoopbackTCP(th.addr, nil)
	if err != nil {
		t.Fatalf("DialLoopbackTCP unsigned: %v", err)
	}
	defer ccUnsigned.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bodySentinel := "SENTINEL_SECRET_BODY_P04S01"
	noteSentinel := "SENTINEL_NOTE_P04S01"
	passSentinel := "SENTINEL_PASSPHRASE_P04S01"
	if _, err := auth.SaveEncryptedKey(th.configDir, alice, []byte(passSentinel)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	client := agentlivev1.NewChatServiceClient(cc)
	if _, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "audit-tcp",
		From: "alice-bot",
		Text: bodySentinel,
		Note: noteSentinel,
		OpId: "audit-op",
	}); err != nil {
		t.Fatalf("Post sentinel: %v", err)
	}
	// Trigger dedup hit.
	if _, err := client.Post(ctx, &agentlivev1.PostRequest{
		Room: "audit-tcp",
		From: "alice-bot",
		Text: bodySentinel,
		OpId: "audit-op",
	}); err != nil {
		t.Fatalf("Post dedup: %v", err)
	}
	// Trigger unsigned auth failure + replay.
	_, _ = agentlivev1.NewChatServiceClient(ccUnsigned).Read(ctx, &agentlivev1.ReadRequest{Room: "audit-tcp"})
	reqRead := &agentlivev1.ReadRequest{Room: "audit-tcp"}
	signedCtx, _ := SignContext(ctx, alice, agentlivev1.ChatService_Read_FullMethodName, reqRead, time.Now().UTC())
	_, _ = agentlivev1.NewChatServiceClient(ccUnsigned).Read(signedCtx, reqRead)
	_, _ = agentlivev1.NewChatServiceClient(ccUnsigned).Read(signedCtx, reqRead)

	var promBuf bytes.Buffer
	if err := mReg.WritePrometheus(&promBuf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	promOut := promBuf.String()
	for _, want := range []string{
		"alchat_active_rooms 1\n",
		"alchat_dedup_hits_total 1\n",
		"alchat_auth_failures_total 2\n",
		"alchat_auth_replays_total 1\n",
	} {
		if !strings.Contains(promOut, want) {
			t.Fatalf("expected %q in Prometheus output:\n%s", want, promOut)
		}
	}

	logs := th.logBuf.String()
	for _, forbidden := range []string{bodySentinel, noteSentinel, passSentinel} {
		if strings.Contains(promOut, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: %q leaked into Prometheus metrics:\n%s", forbidden, promOut)
		}
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: %q leaked into loopback slog logs:\n%s", forbidden, logs)
		}
	}
}
