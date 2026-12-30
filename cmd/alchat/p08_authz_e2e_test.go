//go:build unix

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/httpcompat"
	"github.com/ndx-au/agent-live/internal/hub"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func waitGRPCWhoState(t *testing.T, client agentlivev1.ChatServiceClient, room, from string, wantPresent bool, wantState agentlivev1.PresenceState, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		who, err := client.Who(ctx, &agentlivev1.WhoRequest{Room: room})
		cancel()
		if err == nil {
			found := false
			var got agentlivev1.PresenceState
			for _, p := range who.GetPeers() {
				if p.GetFrom() == from {
					found = true
					got = p.GetState()
					break
				}
			}
			if wantPresent && found && (wantState == agentlivev1.PresenceState_PRESENCE_STATE_UNSPECIFIED || got == wantState) {
				return
			}
			if !wantPresent && !found {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	who, _ := client.Who(ctx, &agentlivev1.WhoRequest{Room: room})
	cancel()
	t.Fatalf("Who(room=%s, from=%s) wantPresent=%v wantState=%v failed; peers=%+v", room, from, wantPresent, wantState, who.GetPeers())
}

// TestP08S03RealBinarySIGHUPRevocationACLListRoomsFR46AndLoopbackGuard verifies
// P08 Gates 4-5, Known-Bad Controls 6c-6e, FR-40, FR-41, FR-46, SEC-05, SEC-07,
// and the loopback HTTP browser / DNS-rebinding guard against real compiled
// alchat serve binaries across all transports.
func TestP08S03RealBinarySIGHUPRevocationACLListRoomsFR46AndLoopbackGuard(t *testing.T) {
	bin := buildAlchatBinary(t)

	dir, err := os.MkdirTemp("", "p08s03-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDirA := filepath.Join(dir, "cfgA")
	cfgDirB := filepath.Join(dir, "cfgB")
	sockA := filepath.Join(dir, "a.sock")
	httpSockA := filepath.Join(dir, "a-http.sock")
	sockB := filepath.Join(dir, "b.sock")
	ingressB := filepath.Join(dir, "b-in.sock")
	brokerSock := filepath.Join(dir, "brk.sock")

	grpcTCPAddr := freeLoopbackAddr(t)
	httpTCPAddr := freeLoopbackAddr(t)
	httpTCPBase := "http://" + httpTCPAddr

	const testPass = "p08s03-secret-passphrase-never-log-9911"
	const secretBody = "P08S03_SECRET_MESSAGE_BODY_NEVER_LOG_7744"
	const secretNote = "P08S03_SECRET_PRESENCE_NOTE_NEVER_LOG_6633"
	baseEnv := append(os.Environ(), "ALCHAT_PASSPHRASE="+testPass)

	// Provision keys for Daemon A:
	// - admin: wildcard (*)
	// - revoke-me: wildcard (*) -> revoked via SIGHUP
	// - remove-me: wildcard (*) -> removed from authorized_keys.json via SIGHUP
	// - narrow-me: sandbox-a,sandbox-b -> narrowed to sandbox-a via SIGHUP
	// - sandbox-bot: sandbox-* -> Control 6d & 6e restricted key
	genKey := func(cfgDir, name, rooms string) *auth.KeyPair {
		t.Helper()
		if code, _, errOut := runAlchatCmd(t, bin, baseEnv, "",
			"key", "gen", "--config-dir", cfgDir, "--name", name, "--harness", "codex", "--rooms", rooms,
		); code != 0 {
			t.Fatalf("key gen %s failed (%d): %s", name, code, errOut)
		}
		kp, err := auth.LoadEncryptedKey(cfgDir, name, []byte(testPass))
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s): %v", name, err)
		}
		return kp
	}

	kpAdmin := genKey(cfgDirA, "admin", "*")
	kpRevoke := genKey(cfgDirA, "revoke-me", "*")
	kpRemove := genKey(cfgDirA, "remove-me", "*")
	kpNarrow := genKey(cfgDirA, "narrow-me", "sandbox-a,sandbox-b")
	kpSandbox := genKey(cfgDirA, "sandbox-bot", "sandbox-*")
	kpRemoteB := genKey(cfgDirB, "remote-admin", "*")

	// Start Daemon B (remote peer hosting PNX1 ingress).
	daemonB := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDirB,
		"--socket", sockB,
		"--ndx-ingress-socket", ingressB,
		"--ndx-ingress-uid", strconv.Itoa(os.Geteuid()),
		"--allow-peer", p06LocalNDIStr,
		"--log-format", "json",
		"--log-level", "info",
	)
	waitSocketReady(t, sockB)
	waitSocketReady(t, ingressB)
	var stopBOnce sync.Once
	t.Cleanup(func() { stopBOnce.Do(func() { daemonB.stop(t) }) })

	// Start mock ndx-netd broker forwarding Daemon A -> Daemon B PNX1 ingress.
	mockNetd := startMockNDXNetd(t, brokerSock, ingressB)

	// Start Daemon A hosting all 4 authenticated transports + broker proxy.
	daemonA := startP04Daemon(t, bin, nil,
		"--config-dir", cfgDirA,
		"--socket", sockA,
		"--grpc-listen", grpcTCPAddr,
		"--http-listen", httpTCPAddr,
		"--http-socket", httpSockA,
		"--ndx-broker-socket", brokerSock,
		"--peer-alias", "remote="+p06RemoteNDIStr,
		"--log-format", "json",
		"--log-level", "info",
	)
	waitSocketReady(t, sockA)
	waitSocketReady(t, httpSockA)
	tcpHTTP := newTCPHTTPClient()
	udsHTTP := httpcompat.NewUnixHTTPClient(httpSockA)
	waitHTTPHealthy(t, tcpHTTP, httpTCPBase, 5*time.Second)
	waitHTTPHealthy(t, udsHTTP, p04UnixBase, 5*time.Second)
	var stopAOnce sync.Once
	t.Cleanup(func() { stopAOnce.Do(func() { daemonA.stop(t) }) })

	dialUDS := func(sock string, kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := grpcserver.DialUnix(sock, kp)
		if err != nil {
			t.Fatalf("DialUnix(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}
	dialTCP := func(kp *auth.KeyPair) agentlivev1.ChatServiceClient {
		cc, err := grpcserver.DialLoopbackTCP(grpcTCPAddr, kp)
		if err != nil {
			t.Fatalf("DialLoopbackTCP(%s): %v", kp.KeyID, err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return agentlivev1.NewChatServiceClient(cc)
	}

	adminUDS := dialUDS(sockA, kpAdmin)
	adminTCP := dialTCP(kpAdmin)
	revokeUDS := dialUDS(sockA, kpRevoke)
	revokeTCP := dialTCP(kpRevoke)
	removeUDS := dialUDS(sockA, kpRemove)
	narrowUDS := dialUDS(sockA, kpNarrow)
	narrowTCP := dialTCP(kpNarrow)
	sandboxUDS := dialUDS(sockA, kpSandbox)
	sandboxTCP := dialTCP(kpSandbox)
	remoteBClient := dialUDS(sockB, kpRemoteB)

	// =========================================================================
	// Part 1: Gate 5 / Control 6d — ACL-Filtered ListRooms Across All Transports
	// =========================================================================
	for _, rm := range []string{"prod-secrets", "ops-internal", "sandbox-a"} {
		if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
			Room:  rm,
			From:  "seeder",
			Text:  "local-" + rm,
			Leave: true,
		}); err != nil {
			t.Fatalf("seed local room %s: %v", rm, err)
		}
		if _, err := remoteBClient.Post(context.Background(), &agentlivev1.PostRequest{
			Room:  rm,
			From:  "remote-seeder",
			Text:  "remote-" + rm,
			Leave: true,
		}); err != nil {
			t.Fatalf("seed remote room %s: %v", rm, err)
		}
	}

	// 1a. Real CLI `alchat rooms` (UDS gRPC) for sandbox-bot vs admin.
	code, outSB, errSB := runAlchatCmd(t, bin, baseEnv, "",
		"rooms", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "sandbox-bot",
	)
	if code != 0 {
		t.Fatalf("CLI rooms (sandbox-bot) failed (%d): %s", code, errSB)
	}
	if strings.Contains(outSB, "prod-secrets") || strings.Contains(outSB, "ops-internal") {
		t.Fatalf("Control 6d FAIL: CLI UDS rooms leaked forbidden rooms to sandbox-bot: %s", outSB)
	}
	var cliRoomsSB struct {
		Rooms []struct {
			Room string `json:"room"`
		} `json:"rooms"`
	}
	if err := json.Unmarshal([]byte(outSB), &cliRoomsSB); err != nil || len(cliRoomsSB.Rooms) != 1 || cliRoomsSB.Rooms[0].Room != "sandbox-a" {
		t.Fatalf("Control 6d FAIL: CLI UDS rooms for sandbox-bot = %s", outSB)
	}

	code, outAdmin, errAdmin := runAlchatCmd(t, bin, baseEnv, "",
		"rooms", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "admin",
	)
	if code != 0 {
		t.Fatalf("CLI rooms (admin) failed (%d): %s", code, errAdmin)
	}
	var cliRoomsAdmin struct {
		Rooms []struct {
			Room string `json:"room"`
		} `json:"rooms"`
	}
	if err := json.Unmarshal([]byte(outAdmin), &cliRoomsAdmin); err != nil || len(cliRoomsAdmin.Rooms) != 3 {
		t.Fatalf("CLI UDS rooms for admin = %s, want 3 rooms", outAdmin)
	}

	// 1b. Loopback TCP gRPC ListRooms for sandbox-bot vs admin.
	lrTCP, err := sandboxTCP.ListRooms(context.Background(), &agentlivev1.ListRoomsRequest{})
	if err != nil || len(lrTCP.GetRooms()) != 1 || lrTCP.GetRooms()[0].GetRoom() != "sandbox-a" {
		t.Fatalf("Control 6d FAIL: loopback TCP gRPC ListRooms for sandbox-bot = %+v err=%v", lrTCP, err)
	}
	lrTCPAdmin, err := adminTCP.ListRooms(context.Background(), &agentlivev1.ListRoomsRequest{})
	if err != nil || len(lrTCPAdmin.GetRooms()) != 3 {
		t.Fatalf("loopback TCP gRPC ListRooms for admin = %+v err=%v", lrTCPAdmin, err)
	}

	// 1c. HTTP TCP and HTTP UDS GET /v1/rooms for sandbox-bot vs admin.
	for _, tr := range []struct {
		name   string
		client *http.Client
		base   string
	}{
		{"HTTP-TCP", tcpHTTP, httpTCPBase},
		{"HTTP-UDS", udsHTTP, p04UnixBase},
	} {
		stCode, raw := httpCall(t, tr.client, tr.base, http.MethodGet, "/v1/rooms", nil, kpSandbox)
		if stCode != http.StatusOK {
			t.Fatalf("%s sandbox /v1/rooms status=%d body=%s", tr.name, stCode, raw)
		}
		if strings.Contains(string(raw), "prod-secrets") || strings.Contains(string(raw), "ops-internal") {
			t.Fatalf("Control 6d FAIL: %s leaked forbidden rooms: %s", tr.name, raw)
		}
		lr := mustJSON[hub.ListRoomsResponse](t, raw)
		if len(lr.Rooms) != 1 || lr.Rooms[0].Room != "sandbox-a" {
			t.Fatalf("Control 6d FAIL: %s sandbox rooms = %+v", tr.name, lr.Rooms)
		}
	}

	// 1d. Daemon-proxied --peer `alchat rooms --peer remote` for sandbox-bot vs admin.
	code, outPeerSB, errPeerSB := runAlchatCmd(t, bin, baseEnv, "",
		"rooms", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "sandbox-bot", "--peer", "remote",
	)
	if code != 0 {
		t.Fatalf("CLI rooms --peer remote (sandbox-bot) failed (%d): %s", code, errPeerSB)
	}
	if strings.Contains(outPeerSB, "prod-secrets") || strings.Contains(outPeerSB, "ops-internal") {
		t.Fatalf("Control 6d FAIL: --peer rooms leaked forbidden rooms: %s", outPeerSB)
	}
	var peerRoomsSB struct {
		Rooms []struct {
			Room string `json:"room"`
		} `json:"rooms"`
	}
	if err := json.Unmarshal([]byte(outPeerSB), &peerRoomsSB); err != nil || len(peerRoomsSB.Rooms) != 1 || peerRoomsSB.Rooms[0].Room != "sandbox-a" {
		t.Fatalf("Control 6d FAIL: --peer rooms for sandbox-bot = %s", outPeerSB)
	}

	code, outPeerAdmin, errPeerAdmin := runAlchatCmd(t, bin, baseEnv, "",
		"rooms", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "admin", "--peer", "remote",
	)
	if code != 0 {
		t.Fatalf("CLI rooms --peer remote (admin) failed (%d): %s", code, errPeerAdmin)
	}
	var peerRoomsAdmin struct {
		Rooms []struct {
			Room string `json:"room"`
		} `json:"rooms"`
	}
	if err := json.Unmarshal([]byte(outPeerAdmin), &peerRoomsAdmin); err != nil || len(peerRoomsAdmin.Rooms) != 3 {
		t.Fatalf("CLI rooms --peer remote (admin) = %s, want 3 rooms", outPeerAdmin)
	}

	// =========================================================================
	// Part 2: Loopback HTTP Browser / DNS-Rebinding Guard E2E
	// =========================================================================
	_, httpPort, err := net.SplitHostPort(httpTCPAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", httpTCPAddr, err)
	}
	reqBadHost, _ := http.NewRequest(http.MethodGet, httpTCPBase+"/v1/health", nil)
	reqBadHost.Host = "attacker.example:" + httpPort
	respBadHost, err := tcpHTTP.Do(reqBadHost)
	if err != nil {
		t.Fatalf("TCP bad Host request: %v", err)
	}
	_ = respBadHost.Body.Close()
	if respBadHost.StatusCode != http.StatusForbidden {
		t.Fatalf("loopback HTTP bad Host status = %d, want 403", respBadHost.StatusCode)
	}

	reqBadOrigin, _ := http.NewRequest(http.MethodGet, httpTCPBase+"/v1/rooms", nil)
	reqBadOrigin.Header.Set("Origin", "https://evil.example")
	_ = httpcompat.SignHTTPRequest(reqBadOrigin, nil, kpAdmin, time.Now())
	respBadOrigin, err := tcpHTTP.Do(reqBadOrigin)
	if err != nil {
		t.Fatalf("TCP browser Origin request: %v", err)
	}
	_ = respBadOrigin.Body.Close()
	if respBadOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("loopback HTTP Origin status = %d, want 403", respBadOrigin.StatusCode)
	}
	for k := range respBadOrigin.Header {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("unexpected CORS header on loopback HTTP response: %s", k)
		}
	}

	// UDS --http-socket preserves normal UDS clients (http://alchat.unix).
	if stCode, raw := httpCall(t, udsHTTP, p04UnixBase, http.MethodGet, "/v1/health", nil, nil); stCode != http.StatusOK {
		t.Fatalf("AF_UNIX --http-socket /v1/health status = %d, want 200 (%s)", stCode, raw)
	}

	// =========================================================================
	// Part 3: Gate 5 & Control 6e — Cross-Transport FR-46 Anti-Spoofing +
	//         Declared-Handle Independence
	// =========================================================================
	holdCtx, cancelHold := context.WithCancel(context.Background())
	holdDone := make(chan error, 1)
	go func() {
		_, err := adminUDS.Wait(holdCtx, &agentlivev1.WaitRequest{
			Rooms:     []*agentlivev1.RoomCursor{{Room: "sandbox-a", FromLatest: true}},
			From:      "lead",
			TimeoutMs: 15000,
		})
		holdDone <- err
	}()
	waitGRPCWhoState(t, adminUDS, "sandbox-a", "lead", true, agentlivev1.PresenceState_PRESENCE_STATE_LISTENING, 3*time.Second)

	// Cross-transport spoof attempts by sandbox-bot claiming from="lead":
	// UDS gRPC, loopback TCP gRPC, HTTP TCP (/messages, /wait, /stream), HTTP UDS.
	for _, tc := range []struct {
		name   string
		client agentlivev1.ChatServiceClient
	}{
		{"UDS-gRPC", sandboxUDS},
		{"TCP-gRPC", sandboxTCP},
	} {
		if _, err := tc.client.Post(context.Background(), &agentlivev1.PostRequest{
			Room: "sandbox-a", From: "lead", Text: "spoof-post-" + tc.name,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s FR-46 spoofed Post code = %s, want PermissionDenied", tc.name, status.Code(err))
		}
		if _, err := tc.client.Wait(context.Background(), &agentlivev1.WaitRequest{
			Rooms: []*agentlivev1.RoomCursor{{Room: "sandbox-a", FromLatest: true}}, From: "lead", TimeoutMs: 500,
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s FR-46 spoofed Wait code = %s, want PermissionDenied", tc.name, status.Code(err))
		}
		wCtx, wCancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := grpcserver.WatchSigned(wCtx, tc.client, kpSandbox, &agentlivev1.WatchRequest{
			Rooms: []*agentlivev1.RoomCursor{{Room: "sandbox-a", FromLatest: true}}, From: "lead",
		}, nil)
		if err == nil {
			_, err = st.Recv()
		}
		wCancel()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s FR-46 spoofed Watch code = %s, want PermissionDenied", tc.name, status.Code(err))
		}
		if _, err := tc.client.Leave(context.Background(), &agentlivev1.LeaveRequest{
			Room: "sandbox-a", From: "lead",
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s FR-46 spoofed Leave code = %s, want PermissionDenied", tc.name, status.Code(err))
		}
	}

	if stCode, raw := httpCall(t, tcpHTTP, httpTCPBase, http.MethodPost, "/v1/rooms/sandbox-a/messages",
		[]byte(`{"from":"lead","text":"spoof-http"}`), kpSandbox); stCode != http.StatusForbidden {
		t.Fatalf("HTTP TCP FR-46 spoofed POST status = %d, want 403 (%s)", stCode, raw)
	}
	if stCode, raw := httpCall(t, tcpHTTP, httpTCPBase, http.MethodGet, "/v1/rooms/sandbox-a/wait?from=lead&since=latest&timeout_ms=500",
		nil, kpSandbox); stCode != http.StatusForbidden {
		t.Fatalf("HTTP TCP FR-46 spoofed /wait status = %d, want 403 (%s)", stCode, raw)
	}
	if stCode, raw := httpCall(t, tcpHTTP, httpTCPBase, http.MethodGet, "/v1/rooms/sandbox-a/stream?from=lead&since=latest",
		nil, kpSandbox); stCode != http.StatusForbidden {
		t.Fatalf("HTTP TCP FR-46 spoofed /stream status = %d, want 403 (%s)", stCode, raw)
	}

	// Admin's presence is untouched; cancel hold, Leave, and rename cleanly.
	waitGRPCWhoState(t, adminUDS, "sandbox-a", "lead", true, agentlivev1.PresenceState_PRESENCE_STATE_LISTENING, 1*time.Second)
	cancelHold()
	<-holdDone
	if _, err := adminUDS.Leave(context.Background(), &agentlivev1.LeaveRequest{Room: "sandbox-a", From: "lead"}); err != nil {
		t.Fatalf("admin Leave: %v", err)
	}
	if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "sandbox-a", From: "lead-renamed", Text: "renamed after leave", Leave: true,
	}); err != nil {
		t.Fatalf("admin rename Post: %v", err)
	}

	// Control 6e (SEC-07): restricted sandbox-bot declaring --from admin
	// cannot alter origin.key_id or widen privileges on local or --peer!
	code, sayOut, sayErr := runAlchatCmd(t, bin, baseEnv, "",
		"say", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "sandbox-bot",
		"--room", "sandbox-a", "--from", "admin", "--leave", "claimed admin handle",
	)
	if code != 0 {
		t.Fatalf("sandbox-bot say(from=admin) failed (%d): %s", code, sayErr)
	}
	var sayEnv struct {
		Message struct {
			From   string `json:"from"`
			Origin struct {
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(sayOut), &sayEnv); err != nil {
		t.Fatalf("decode say output: %v (%s)", err, sayOut)
	}
	if sayEnv.Message.From != "admin" || sayEnv.Message.Origin.KeyID != "sandbox-bot" {
		t.Fatalf("Control 6e FAIL: expected from=admin origin.key_id=sandbox-bot, got %+v", sayEnv.Message)
	}
	if code, _, _ := runAlchatCmd(t, bin, baseEnv, "",
		"say", "--json", "--config-dir", cfgDirA, "--socket", sockA, "--key", "sandbox-bot",
		"--room", "prod-secrets", "--from", "admin", "forbidden",
	); code == 0 {
		t.Fatalf("Control 6e FAIL: sandbox-bot with --from admin unexpectedly posted to prod-secrets")
	}

	// Cross-host FR-46 check: remoteBClient holds active presence as "remote-lead"
	// on Daemon B; Daemon A --peer Post claiming from="remote-lead" fails closed
	// with PNX1 403 -> gRPC PermissionDenied!
	if _, err := remoteBClient.Post(context.Background(), &agentlivev1.PostRequest{
		Room: "sandbox-a", From: "remote-lead", Text: "holding remote handle",
	}); err != nil {
		t.Fatalf("Daemon B remote-lead Post: %v", err)
	}
	if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Peer: "remote", Room: "sandbox-a", From: "remote-lead", Text: "spoofed over peer",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("--peer FR-46 spoofed Post code = %s (%v), want PermissionDenied", status.Code(err), err)
	}
	if _, err := remoteBClient.Leave(context.Background(), &agentlivev1.LeaveRequest{
		Room: "sandbox-a", From: "remote-lead",
	}); err != nil {
		t.Fatalf("Daemon B remote-lead Leave: %v", err)
	}

	// =========================================================================
	// Part 4: Gate 4 & Control 6c — Real SIGHUP Live Subscription Termination
	//         Across UDS gRPC, Loopback TCP gRPC, HTTP /wait + SSE, and --peer
	// =========================================================================
	// Seed historical message from kpRevoke before SIGHUP revocation.
	histResp, err := revokeUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room:  "sandbox-a",
		From:  "rev-author",
		Text:  secretBody,
		Note:  secretNote,
		Leave: true,
	})
	if err != nil {
		t.Fatalf("seed historical Post from revoke-me: %v", err)
	}
	histSeq := histResp.GetMessage().GetSeq()

	type grpcWaitRes struct {
		resp *agentlivev1.WaitResponse
		err  error
		at   time.Time
	}
	type grpcWatchRes struct {
		msgs []*agentlivev1.Message
		err  error
		at   time.Time
	}

	startGRPCWait := func(c agentlivev1.ChatServiceClient, peer, from string, rooms ...string) chan grpcWaitRes {
		ch := make(chan grpcWaitRes, 1)
		cursors := make([]*agentlivev1.RoomCursor, len(rooms))
		for i, r := range rooms {
			cursors[i] = &agentlivev1.RoomCursor{Room: r, FromLatest: true}
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			resp, err := c.Wait(ctx, &agentlivev1.WaitRequest{
				Peer:      peer,
				Rooms:     cursors,
				From:      from,
				TimeoutMs: 18000,
				Note:      secretNote,
			})
			ch <- grpcWaitRes{resp: resp, err: err, at: time.Now()}
		}()
		return ch
	}

	startGRPCWatch := func(c agentlivev1.ChatServiceClient, kp *auth.KeyPair, peer, from string, rooms ...string) (chan grpcWatchRes, context.CancelFunc) {
		ch := make(chan grpcWatchRes, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cursors := make([]*agentlivev1.RoomCursor, len(rooms))
		for i, r := range rooms {
			cursors[i] = &agentlivev1.RoomCursor{Room: r, FromLatest: true}
		}
		go func() {
			defer cancel()
			st, err := grpcserver.WatchSigned(ctx, c, kp, &agentlivev1.WatchRequest{
				Peer:  peer,
				Rooms: cursors,
				From:  from,
				Note:  secretNote,
			}, nil)
			if err != nil {
				ch <- grpcWatchRes{err: err, at: time.Now()}
				return
			}
			var msgs []*agentlivev1.Message
			for {
				ev, err := st.Recv()
				if err != nil {
					ch <- grpcWatchRes{msgs: msgs, err: err, at: time.Now()}
					return
				}
				if ev.GetMessage() != nil {
					msgs = append(msgs, ev.GetMessage())
				}
			}
		}()
		return ch, cancel
	}

	type httpWaitRes struct {
		status int
		body   []byte
		err    error
		at     time.Time
	}
	startHTTPWait := func(client *http.Client, base, room, from string, kp *auth.KeyPair) chan httpWaitRes {
		ch := make(chan httpWaitRes, 1)
		go func() {
			code, raw, err := httpCallE(client, base, http.MethodGet,
				"/v1/rooms/"+room+"/wait?from="+from+"&since=latest&timeout_ms=18000&note="+secretNote,
				nil, kp, "")
			ch <- httpWaitRes{status: code, body: raw, err: err, at: time.Now()}
		}()
		return ch
	}

	// Launch active subscribers across ALL 4 transport paths + unaffected control.
	udsWaitRev := startGRPCWait(revokeUDS, "", "e2e-uds-wait-rev", "sandbox-a")
	tcpWaitRev := startGRPCWait(revokeTCP, "", "e2e-tcp-wait-rev", "sandbox-a")
	udsWatchRev, _ := startGRPCWatch(revokeUDS, kpRevoke, "", "e2e-uds-watch-rev", "sandbox-a")
	tcpWatchRev, _ := startGRPCWatch(revokeTCP, kpRevoke, "", "e2e-tcp-watch-rev", "sandbox-a")
	udsWaitRem := startGRPCWait(removeUDS, "", "e2e-uds-wait-rem", "sandbox-a")
	// Multi-room narrowed subscription (sandbox-a + sandbox-b; sandbox-b dropped).
	udsWaitNar := startGRPCWait(narrowUDS, "", "e2e-uds-wait-nar", "sandbox-a", "sandbox-b")
	tcpWatchNar, _ := startGRPCWatch(narrowTCP, kpNarrow, "", "e2e-tcp-watch-nar", "sandbox-a", "sandbox-b")
	// Control 6e: sandbox-bot subscribing with declared from="admin" (revoked while admin stays active).
	sbWaitSpoofFrom := startGRPCWait(sandboxUDS, "", "admin", "sandbox-a")
	// HTTP /wait + SSE /stream (TCP and UDS).
	httpWaitRev := startHTTPWait(tcpHTTP, httpTCPBase, "sandbox-a", "e2e-http-wait-rev", kpRevoke)
	httpWaitNar := startHTTPWait(udsHTTP, p04UnixBase, "sandbox-b", "e2e-http-wait-nar", kpNarrow)
	sseRev := openP04SSE(t, tcpHTTP, httpTCPBase, "/v1/rooms/sandbox-a/stream?from=e2e-sse-rev&since=latest&note="+secretNote, kpRevoke, "")
	defer sseRev.close()
	sseNar := openP04SSE(t, udsHTTP, p04UnixBase, "/v1/rooms/sandbox-b/stream?from=e2e-sse-nar&since=latest", kpNarrow, "")
	defer sseNar.close()
	// Daemon-proxied --peer Wait & Watch.
	peerWaitsBefore := mockNetd.waitCount.Load()
	peerWaitRev := startGRPCWait(revokeUDS, "remote", "e2e-peer-wait-rev", "sandbox-a")
	peerWatchNar, _ := startGRPCWatch(narrowUDS, kpNarrow, "remote", "e2e-peer-watch-nar", "sandbox-a", "sandbox-b")
	// Unaffected control subscribers (admin).
	ctrlWait := startGRPCWait(adminUDS, "", "e2e-ctrl-wait", "sandbox-a")
	ctrlSSE := openP04SSE(t, tcpHTTP, httpTCPBase, "/v1/rooms/sandbox-a/stream?from=e2e-ctrl-sse&since=latest", kpAdmin, "")
	defer ctrlSSE.close()

	// Wait for explicit readiness across EVERY local subscriber and remote broker polls.
	for _, p := range []struct{ room, from string }{
		{"sandbox-a", "e2e-uds-wait-rev"},
		{"sandbox-a", "e2e-tcp-wait-rev"},
		{"sandbox-a", "e2e-uds-watch-rev"},
		{"sandbox-a", "e2e-tcp-watch-rev"},
		{"sandbox-a", "e2e-uds-wait-rem"},
		{"sandbox-a", "e2e-uds-wait-nar"},
		{"sandbox-b", "e2e-uds-wait-nar"},
		{"sandbox-a", "e2e-tcp-watch-nar"},
		{"sandbox-b", "e2e-tcp-watch-nar"},
		{"sandbox-a", "admin"},
		{"sandbox-a", "e2e-http-wait-rev"},
		{"sandbox-b", "e2e-http-wait-nar"},
		{"sandbox-a", "e2e-sse-rev"},
		{"sandbox-b", "e2e-sse-nar"},
		{"sandbox-a", "e2e-ctrl-wait"},
		{"sandbox-a", "e2e-ctrl-sse"},
	} {
		waitGRPCWhoState(t, adminUDS, p.room, p.from, true, agentlivev1.PresenceState_PRESENCE_STATE_LISTENING, 3*time.Second)
	}
	pollReadyDeadline := time.Now().Add(3 * time.Second)
	for mockNetd.waitCount.Load() < peerWaitsBefore+2 {
		if time.Now().After(pollReadyDeadline) {
			t.Fatalf("expected >= 2 remote broker wait polls started before SIGHUP, got delta=%d", mockNetd.waitCount.Load()-peerWaitsBefore)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Update authorized_keys.json on disk:
	// - revoke revoke-me and sandbox-bot
	// - remove remove-me completely
	// - narrow narrow-me from [sandbox-a, sandbox-b] to [sandbox-a]
	// - keep admin (*) untouched
	curReg, err := auth.LoadRegistry(cfgDirA)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	nextReg := auth.NewRegistry()
	for _, k := range curReg.List() {
		switch k.KeyID {
		case "remove-me":
			continue
		case "revoke-me", "sandbox-bot":
			k.Revoked = true
		case "narrow-me":
			k.AllowedRooms = []string{"sandbox-a"}
		}
		nextReg.Keys = append(nextReg.Keys, k)
	}
	if _, err := auth.SaveRegistry(cfgDirA, nextReg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	// Dispatch REAL SIGHUP to Daemon A and measure elapsed wall-clock latency!
	sighupAt := time.Now()
	if err := daemonA.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP to daemon A: %v", err)
	}

	var maxLatency time.Duration
	recordLatency := func(label string, at time.Time) {
		d := at.Sub(sighupAt)
		if d > maxLatency {
			maxLatency = d
		}
		if d > 2*time.Second {
			t.Fatalf("%s: latency %s exceeded 2s local bound", label, d)
		}
	}

	checkGRPCWait := func(label string, ch chan grpcWaitRes, want codes.Code) {
		t.Helper()
		select {
		case res := <-ch:
			if status.Code(res.err) != want {
				t.Fatalf("%s: code=%s (%v), want %s", label, status.Code(res.err), res.err, want)
			}
			if res.resp != nil && len(res.resp.GetMessages()) > 0 {
				t.Fatalf("%s: received post-revocation messages: %+v", label, res.resp.GetMessages())
			}
			recordLatency(label, res.at)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s after SIGHUP", label)
		}
	}
	checkGRPCWatch := func(label string, ch chan grpcWatchRes, want codes.Code) {
		t.Helper()
		select {
		case res := <-ch:
			if status.Code(res.err) != want {
				t.Fatalf("%s: code=%s (%v), want %s", label, status.Code(res.err), res.err, want)
			}
			if len(res.msgs) > 0 {
				t.Fatalf("%s: received post-revocation messages: %+v", label, res.msgs)
			}
			recordLatency(label, res.at)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s after SIGHUP", label)
		}
	}
	checkHTTPWait := func(label string, ch chan httpWaitRes, wantStatus int) {
		t.Helper()
		select {
		case res := <-ch:
			if res.err != nil {
				t.Fatalf("%s: transport error: %v", label, res.err)
			}
			if res.status != wantStatus {
				t.Fatalf("%s: status=%d, want %d (body=%s)", label, res.status, wantStatus, res.body)
			}
			recordLatency(label, res.at)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: did not terminate within 2s after SIGHUP", label)
		}
	}
	checkSSEClose := func(label string, s *p04SSE, wantErrCode string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		var f p04SSEFrame
		var eofErr error
		haveEOF := false
		gotFrame := false
		for !gotFrame {
			select {
			case cand := <-s.frames:
				if cand.Event == "" && cand.Data == "" && cand.Comment != "" {
					continue
				}
				f = cand
				gotFrame = true
			default:
				select {
				case cand := <-s.frames:
					if cand.Event == "" && cand.Data == "" && cand.Comment != "" {
						continue
					}
					f = cand
					gotFrame = true
				case err := <-s.errs:
					eofErr = err
					haveEOF = true
					// Drain any non-comment frames already buffered before EOF.
					for !gotFrame {
						select {
						case cand := <-s.frames:
							if cand.Event == "" && cand.Data == "" && cand.Comment != "" {
								continue
							}
							f = cand
							gotFrame = true
						default:
							t.Fatalf("%s: SSE stream ended without error frame: %v", label, err)
						}
					}
				case <-deadline:
					t.Fatalf("%s: timed out waiting for SSE error frame", label)
				}
			}
		}
		if f.Event != httpcompat.SSEEventError {
			t.Fatalf("%s: got SSE event %q (%s), want error", label, f.Event, f.Data)
		}
		env := mustJSON[httpcompat.ErrorResponse](t, []byte(f.Data))
		if env.Error.Code != wantErrCode {
			t.Fatalf("%s: SSE error code = %q, want %q", label, env.Error.Code, wantErrCode)
		}
		if !haveEOF {
			select {
			case err := <-s.errs:
				eofErr = err
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: SSE stream did not close within 2s after error event", label)
			}
		}
		if eofErr != io.EOF {
			t.Fatalf("%s: expected clean EOF after SSE error event, got %v", label, eofErr)
		}
		recordLatency(label, time.Now())
	}

	checkGRPCWait("UDS gRPC Wait (revoked)", udsWaitRev, codes.Unauthenticated)
	checkGRPCWait("TCP gRPC Wait (revoked)", tcpWaitRev, codes.Unauthenticated)
	checkGRPCWatch("UDS gRPC Watch (revoked)", udsWatchRev, codes.Unauthenticated)
	checkGRPCWatch("TCP gRPC Watch (revoked)", tcpWatchRev, codes.Unauthenticated)
	checkGRPCWait("UDS gRPC Wait (removed)", udsWaitRem, codes.Unauthenticated)
	checkGRPCWait("UDS gRPC Wait multi-room (narrowed)", udsWaitNar, codes.PermissionDenied)
	checkGRPCWatch("TCP gRPC Watch multi-room (narrowed)", tcpWatchNar, codes.PermissionDenied)
	checkGRPCWait("Control 6e sandbox-bot Wait(from=admin) (revoked)", sbWaitSpoofFrom, codes.Unauthenticated)
	checkHTTPWait("HTTP TCP /wait (revoked)", httpWaitRev, http.StatusUnauthorized)
	checkHTTPWait("HTTP UDS /wait (narrowed)", httpWaitNar, http.StatusForbidden)
	checkSSEClose("HTTP TCP SSE /stream (revoked)", sseRev, "key_revoked")
	checkSSEClose("HTTP UDS SSE /stream (narrowed)", sseNar, "permission_denied")
	checkGRPCWait("--peer Wait (revoked)", peerWaitRev, codes.Unauthenticated)
	checkGRPCWatch("--peer Watch (narrowed)", peerWatchNar, codes.PermissionDenied)

	// Confirm listening presence cleared immediately for EVERY terminated peer
	// (no working lease left behind!).
	for _, gone := range []struct{ room, from string }{
		{"sandbox-a", "e2e-uds-wait-rev"},
		{"sandbox-a", "e2e-tcp-wait-rev"},
		{"sandbox-a", "e2e-uds-watch-rev"},
		{"sandbox-a", "e2e-tcp-watch-rev"},
		{"sandbox-a", "e2e-uds-wait-rem"},
		{"sandbox-a", "e2e-uds-wait-nar"},
		{"sandbox-b", "e2e-uds-wait-nar"},
		{"sandbox-a", "e2e-tcp-watch-nar"},
		{"sandbox-b", "e2e-tcp-watch-nar"},
		{"sandbox-a", "admin"},
		{"sandbox-a", "e2e-http-wait-rev"},
		{"sandbox-b", "e2e-http-wait-nar"},
		{"sandbox-a", "e2e-sse-rev"},
		{"sandbox-b", "e2e-sse-nar"},
	} {
		waitGRPCWhoState(t, adminUDS, gone.room, gone.from, false, agentlivev1.PresenceState_PRESENCE_STATE_UNSPECIFIED, 500*time.Millisecond)
	}

	// Confirm remote broker polling halted immediately after SIGHUP termination.
	peerWaitsAfter := mockNetd.waitCount.Load()
	time.Sleep(150 * time.Millisecond)
	if mockNetd.waitCount.Load() != peerWaitsAfter {
		t.Fatalf("remote broker polls continued after SIGHUP termination: before=%d after=%d", peerWaitsAfter, mockNetd.waitCount.Load())
	}

	// Post a new message: unaffected admin control subscribers receive it!
	if _, err := adminUDS.Post(context.Background(), &agentlivev1.PostRequest{
		Room:  "sandbox-a",
		From:  "admin-post",
		Text:  "alive-after-sighup",
		Leave: true,
	}); err != nil {
		t.Fatalf("post after SIGHUP: %v", err)
	}
	select {
	case res := <-ctrlWait:
		if res.err != nil || len(res.resp.GetMessages()) != 1 || res.resp.GetMessages()[0].GetText() != "alive-after-sighup" {
			t.Fatalf("unaffected control Wait failed: resp=%+v err=%v", res.resp, res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("unaffected control Wait did not receive post-SIGHUP message")
	}
	ctrlFrame := ctrlSSE.next(t, 2*time.Second)
	if ctrlFrame.Event != httpcompat.SSEEventMessage || !strings.Contains(ctrlFrame.Data, "alive-after-sighup") {
		t.Fatalf("unaffected control SSE frame = %+v, want alive-after-sighup", ctrlFrame)
	}

	// Historical message from revoke-me remains intact with immutable origin.key_id.
	rd, err := adminUDS.Read(context.Background(), &agentlivev1.ReadRequest{Room: "sandbox-a", Since: 0})
	if err != nil {
		t.Fatalf("Read sandbox-a: %v", err)
	}
	foundHist := false
	for _, m := range rd.GetMessages() {
		if m.GetSeq() == histSeq {
			foundHist = true
			if m.GetOrigin().GetLocal().GetKeyId() != "revoke-me" {
				t.Fatalf("historical origin.key_id = %+v, want revoke-me", m.GetOrigin())
			}
		}
	}
	if !foundHist {
		t.Fatalf("historical message seq=%d missing after SIGHUP revocation", histSeq)
	}

	// SEC-05 log audit: stop Daemon A cleanly and check zero sensitive strings in logs.
	stopAOnce.Do(func() { daemonA.stop(t) })
	logs := daemonA.stderr.String()
	for _, forbidden := range []string{secretBody, secretNote, testPass} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("SEC-05 violation: forbidden substring %q appeared in daemon A stderr logs", forbidden)
		}
	}
	if !strings.Contains(logs, "reloaded authorized_keys.json") || !strings.Contains(logs, "registry_generation") {
		t.Fatalf("expected structured SIGHUP reload telemetry in daemon logs, got:\n%s", logs)
	}
	t.Logf("P08-S03 real-binary SIGHUP max termination latency across all 4 transports (14 active subscriptions): %s (bound <= 2s)", maxLatency)
}
