package metrics

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
)

type parsedSample struct {
	name   string
	labels map[string]string
	value  float64
	rawVal string
}

type parsedFamily struct {
	name    string
	help    string
	mtype   string
	samples []parsedSample
}

var (
	reMetricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	reLabelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// parseAndValidatePrometheus004 strictly validates Prometheus text exposition
// format 0.0.4: HELP/TYPE declarations, alphabetical family sorting, valid
// names/labels/numbers, cumulative histogram monotonicity, +Inf == _count,
// and final trailing newline.
func parseAndValidatePrometheus004(t *testing.T, body string) map[string]*parsedFamily {
	t.Helper()
	if body == "" {
		t.Fatal("empty prometheus exposition output")
	}
	if !strings.HasSuffix(body, "\n") {
		t.Fatal("prometheus exposition must end with newline")
	}
	if strings.Contains(body, "\r") {
		t.Fatal("prometheus exposition must use LF line endings only")
	}

	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	families := make(map[string]*parsedFamily)
	var familyOrder []string
	var cur *parsedFamily

	for idx, line := range lines {
		lineNo := idx + 1
		if line == "" {
			t.Fatalf("line %d: unexpected blank line", lineNo)
		}
		if strings.HasPrefix(line, "# HELP ") {
			rest := strings.TrimPrefix(line, "# HELP ")
			sp := strings.IndexByte(rest, ' ')
			if sp <= 0 {
				t.Fatalf("line %d: malformed HELP line: %q", lineNo, line)
			}
			name := rest[:sp]
			help := rest[sp+1:]
			if !reMetricName.MatchString(name) {
				t.Fatalf("line %d: invalid metric name %q", lineNo, name)
			}
			if _, dup := families[name]; dup {
				t.Fatalf("line %d: duplicate HELP for family %q", lineNo, name)
			}
			cur = &parsedFamily{name: name, help: help}
			families[name] = cur
			familyOrder = append(familyOrder, name)
			continue
		}
		if strings.HasPrefix(line, "# TYPE ") {
			if cur == nil {
				t.Fatalf("line %d: TYPE before HELP: %q", lineNo, line)
			}
			parts := strings.Fields(strings.TrimPrefix(line, "# TYPE "))
			if len(parts) != 2 || parts[0] != cur.name {
				t.Fatalf("line %d: TYPE mismatch: %q (cur=%q)", lineNo, line, cur.name)
			}
			switch parts[1] {
			case "counter", "gauge", "histogram", "summary", "untyped":
			default:
				t.Fatalf("line %d: unsupported metric type %q", lineNo, parts[1])
			}
			cur.mtype = parts[1]
			continue
		}
		if strings.HasPrefix(line, "#") {
			t.Fatalf("line %d: unexpected comment line %q", lineNo, line)
		}
		if cur == nil || cur.mtype == "" {
			t.Fatalf("line %d: sample before HELP/TYPE: %q", lineNo, line)
		}

		sample := parseSampleLine(t, lineNo, line)
		validName := sample.name == cur.name
		if cur.mtype == "histogram" {
			validName = sample.name == cur.name+"_bucket" || sample.name == cur.name+"_sum" || sample.name == cur.name+"_count"
		}
		if !validName {
			t.Fatalf("line %d: sample %q does not belong to family %q (%s)", lineNo, sample.name, cur.name, cur.mtype)
		}
		cur.samples = append(cur.samples, sample)
	}

	// Verify strict deterministic alphabetical sorting of metric families.
	for i := 1; i < len(familyOrder); i++ {
		if familyOrder[i-1] >= familyOrder[i] {
			t.Fatalf("metric families not strictly sorted alphabetically: %q before %q", familyOrder[i-1], familyOrder[i])
		}
	}

	// Validate histogram invariants (monotonic cumulative buckets, +Inf == _count).
	for _, fam := range families {
		if fam.mtype == "" {
			t.Fatalf("family %q missing TYPE line", fam.name)
		}
		if fam.mtype != "histogram" {
			continue
		}
		type histCheck struct {
			buckets  []float64
			leVals   []float64
			hasInf   bool
			infVal   float64
			hasCount bool
			countVal float64
			hasSum   bool
		}
		byOp := make(map[string]*histCheck)
		for _, s := range fam.samples {
			op := s.labels["operation"]
			hc, ok := byOp[op]
			if !ok {
				hc = &histCheck{}
				byOp[op] = hc
			}
			switch s.name {
			case fam.name + "_bucket":
				le, ok := s.labels["le"]
				if !ok {
					t.Fatalf("histogram bucket missing le label: %+v", s)
				}
				if le == "+Inf" {
					hc.hasInf = true
					hc.infVal = s.value
				} else {
					f, err := strconv.ParseFloat(le, 64)
					if err != nil {
						t.Fatalf("invalid bucket le %q: %v", le, err)
					}
					if len(hc.leVals) > 0 && f <= hc.leVals[len(hc.leVals)-1] {
						t.Fatalf("histogram bucket le not strictly ascending: %v after %v", f, hc.leVals[len(hc.leVals)-1])
					}
					if len(hc.buckets) > 0 && s.value < hc.buckets[len(hc.buckets)-1] {
						t.Fatalf("histogram buckets not cumulative: %v < %v", s.value, hc.buckets[len(hc.buckets)-1])
					}
					hc.leVals = append(hc.leVals, f)
					hc.buckets = append(hc.buckets, s.value)
				}
			case fam.name + "_count":
				hc.hasCount = true
				hc.countVal = s.value
			case fam.name + "_sum":
				hc.hasSum = true
			}
		}
		for op, hc := range byOp {
			if !hc.hasInf || !hc.hasCount || !hc.hasSum {
				t.Fatalf("histogram %s{operation=%q} incomplete: inf=%v count=%v sum=%v", fam.name, op, hc.hasInf, hc.hasCount, hc.hasSum)
			}
			if hc.infVal != hc.countVal {
				t.Fatalf("histogram %s{operation=%q}: +Inf (%v) != _count (%v)", fam.name, op, hc.infVal, hc.countVal)
			}
			if len(hc.buckets) > 0 && hc.infVal < hc.buckets[len(hc.buckets)-1] {
				t.Fatalf("histogram %s{operation=%q}: +Inf (%v) < last bucket (%v)", fam.name, op, hc.infVal, hc.buckets[len(hc.buckets)-1])
			}
		}
	}
	return families
}

func parseSampleLine(t *testing.T, lineNo int, line string) parsedSample {
	t.Helper()
	labels := make(map[string]string)

	var namePart, valPart string
	if braceIdx := strings.IndexByte(line, '{'); braceIdx >= 0 {
		namePart = line[:braceIdx]
		closeIdx := strings.LastIndexByte(line, '}')
		if closeIdx < braceIdx {
			t.Fatalf("line %d: unclosed label set: %q", lineNo, line)
		}
		labelBody := line[braceIdx+1 : closeIdx]
		rest := strings.TrimSpace(line[closeIdx+1:])
		valPart = rest
		if labelBody != "" {
			for _, pair := range splitLabels(t, lineNo, labelBody) {
				eq := strings.IndexByte(pair, '=')
				if eq <= 0 {
					t.Fatalf("line %d: malformed label pair %q", lineNo, pair)
				}
				k := pair[:eq]
				v := pair[eq+1:]
				if !reLabelName.MatchString(k) {
					t.Fatalf("line %d: invalid label name %q", lineNo, k)
				}
				if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
					t.Fatalf("line %d: unquoted label value %q", lineNo, v)
				}
				labels[k] = v[1 : len(v)-1]
			}
		}
	} else {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("line %d: expected '<metric> <value>', got %q", lineNo, line)
		}
		namePart = fields[0]
		valPart = fields[1]
	}

	if !reMetricName.MatchString(namePart) {
		t.Fatalf("line %d: invalid sample metric name %q", lineNo, namePart)
	}
	fval, err := strconv.ParseFloat(valPart, 64)
	if err != nil || math.IsNaN(fval) || math.IsInf(fval, 0) {
		t.Fatalf("line %d: invalid finite numeric value %q: %v", lineNo, valPart, err)
	}
	return parsedSample{
		name:   namePart,
		labels: labels,
		value:  fval,
		rawVal: valPart,
	}
}

func splitLabels(t *testing.T, lineNo int, body string) []string {
	t.Helper()
	var parts []string
	inQuotes := false
	escaped := false
	start := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if c == ',' && !inQuotes {
			parts = append(parts, body[start:i])
			start = i + 1
		}
	}
	if inQuotes {
		t.Fatalf("line %d: unterminated label quote in %q", lineNo, body)
	}
	parts = append(parts, body[start:])
	return parts
}

func requireSingleValue(t *testing.T, fams map[string]*parsedFamily, name string, want float64) {
	t.Helper()
	fam, ok := fams[name]
	if !ok {
		t.Fatalf("missing metric family %q", name)
	}
	if len(fam.samples) != 1 {
		t.Fatalf("metric %q: got %d samples, want 1", name, len(fam.samples))
	}
	if fam.samples[0].value != want {
		t.Fatalf("metric %q = %v, want %v", name, fam.samples[0].value, want)
	}
}

func requireLabeledValue(t *testing.T, fams map[string]*parsedFamily, family, sampleName string, wantLabels map[string]string, want float64) {
	t.Helper()
	fam, ok := fams[family]
	if !ok {
		t.Fatalf("missing metric family %q", family)
	}
	for _, s := range fam.samples {
		if s.name != sampleName || len(s.labels) != len(wantLabels) {
			continue
		}
		matched := true
		for k, v := range wantLabels {
			if s.labels[k] != v {
				matched = false
				break
			}
		}
		if matched {
			if s.value != want {
				t.Fatalf("metric %s%v = %v, want %v", sampleName, wantLabels, s.value, want)
			}
			return
		}
	}
	t.Fatalf("metric %s%v not found in family %q (samples=%+v)", sampleName, wantLabels, family, fam.samples)
}

func TestLiveHubAuthTransportAndBrokerMetrics(t *testing.T) {
	hCfg := hub.DefaultConfig()
	hCfg.MaxMsgsPerRoom = 2
	hCfg.DisableBackgroundReaper = true
	h, err := hub.New(hCfg)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	now := time.Now().UTC()
	alice, err := auth.GenerateKeyPair("alice", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair alice: %v", err)
	}
	scoped, err := auth.GenerateKeyPair("scoped", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair scoped: %v", err)
	}
	revoked, err := auth.GenerateKeyPair("revoked-key", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair revoked: %v", err)
	}

	authReg := auth.NewRegistry()
	if _, err := authReg.Add("alice", "claude-code", alice.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("add alice: %v", err)
	}
	if _, err := authReg.Add("scoped", "codex", scoped.PublicKey, []string{"proj-*"}, now); err != nil {
		t.Fatalf("add scoped: %v", err)
	}
	if _, err := authReg.Add("revoked-key", "pi", revoked.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("add revoked: %v", err)
	}
	if err := authReg.Revoke("revoked-key"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	verifier, err := auth.NewVerifier(authReg, auth.VerifierConfig{
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	reg, err := New(Config{
		Hub:      h,
		Verifier: verifier,
		Transports: map[string]ConnectionStatsProvider{
			TransportUDSGRPC: ConnectionStatsFunc{
				ActiveFn:   func() int { return 3 },
				RejectedFn: func() uint64 { return 2 },
			},
			TransportLoopbackGRPC: ConnectionStatsFunc{
				ActiveFn:   func() int { return 1 },
				RejectedFn: func() uint64 { return 4 },
			},
		},
	})
	if err != nil {
		t.Fatalf("metrics.New: %v", err)
	}

	// Drive Hub state: 2 rooms, 1 ring eviction in room-a, 1 dedup hit, 1 active waiter.
	origin := hub.Origin{Type: hub.OriginLoopback, KeyID: "alice"}
	for i := 1; i <= 3; i++ {
		if _, err := h.Post(hub.PostRequest{
			Room:   "room-a",
			From:   "alice",
			Text:   fmt.Sprintf("msg-%d", i),
			OpID:   fmt.Sprintf("op-%d", i),
			Origin: origin,
		}); err != nil {
			t.Fatalf("Post room-a #%d: %v", i, err)
		}
	}
	// Duplicate op-3 -> increments dedup_hits_total.
	dupResp, err := h.Post(hub.PostRequest{
		Room:   "room-a",
		From:   "alice",
		Text:   "msg-3-retry",
		OpID:   "op-3",
		Origin: origin,
	})
	if err != nil || !dupResp.Deduplicated {
		t.Fatalf("expected deduplicated replay, got resp=%+v err=%v", dupResp, err)
	}
	if _, err := h.Post(hub.PostRequest{
		Room:   "room-b",
		From:   "bob",
		Text:   "hello room b",
		Origin: origin,
	}); err != nil {
		t.Fatalf("Post room-b: %v", err)
	}

	// Hold an active Wait goroutine so active_waiters == 1.
	waitCtx, waitCancel := context.WithCancel(context.Background())
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		_, _ = h.Wait(waitCtx, hub.WaitRequest{
			Rooms:   []hub.RoomCursor{{Room: "room-b", Since: 1}},
			From:    "watcher-1",
			Timeout: 5 * time.Second,
			Origin:  origin,
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for h.Health().ActiveWaiters < 1 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for active waiter")
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer func() {
		waitCancel()
		<-waitDone
	}()

	// Drive Verifier counters: success, replay, skew, revoked, room-denied, bad-sig.
	hdrOK, err := auth.SignRequest(alice, "GRPC", "/agentlive.v1.ChatService/Read", []byte("body"), now)
	if err != nil {
		t.Fatalf("SignRequest ok: %v", err)
	}
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrOK, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read", Body: []byte("body"), Rooms: []string{"room-a"}}); err != nil {
		t.Fatalf("VerifyRequest ok: %v", err)
	}
	// Replay same headers.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrOK, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read", Body: []byte("body"), Rooms: []string{"room-a"}}); err == nil {
		t.Fatal("expected replay error")
	}
	// Clock skew (> 30s).
	hdrSkew, _ := auth.SignRequest(alice, "GRPC", "/agentlive.v1.ChatService/Read", nil, now.Add(-60*time.Second))
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrSkew, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read"}); err == nil {
		t.Fatal("expected skew error")
	}
	// Revoked key.
	hdrRev, _ := auth.SignRequest(revoked, "GRPC", "/agentlive.v1.ChatService/Read", nil, now)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrRev, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read"}); err == nil {
		t.Fatal("expected revoked error")
	}
	// Room ACL denied.
	hdrDenied, _ := auth.SignRequest(scoped, "GRPC", "/agentlive.v1.ChatService/Read", nil, now)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrDenied, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read", Rooms: []string{"secret-room"}}); err == nil {
		t.Fatal("expected room denied error")
	}
	// Missing headers failure.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Method: "GRPC", Target: "/agentlive.v1.ChatService/Read"}); err == nil {
		t.Fatal("expected missing headers error")
	}

	// Drive M3 broker call hooks.
	reg.RecordBrokerCall(BrokerOpWait, BrokerOutcomeOK, 120*time.Millisecond)
	reg.RecordBrokerCall(BrokerOpWait, BrokerOutcomeStaleView, 450*time.Millisecond)
	reg.RecordBrokerCall(BrokerOpPost, BrokerOutcomeForbidden, 15*time.Millisecond)

	// Scrape via HTTP handler.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	reg.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/metrics status = %d, want 200", rec.Code)
	}
	if gotCT := rec.Header().Get("Content-Type"); gotCT != ContentType {
		t.Fatalf("Content-Type = %q, want %q", gotCT, ContentType)
	}

	body := rec.Body.String()
	fams := parseAndValidatePrometheus004(t, body)

	snap := h.Health()
	vStats := verifier.Stats()

	// Assert live Hub metrics match Hub.Health() exactly.
	requireSingleValue(t, fams, "alchat_active_rooms", float64(snap.ActiveRooms))
	requireSingleValue(t, fams, "alchat_active_waiters", float64(snap.ActiveWaiters))
	requireSingleValue(t, fams, "alchat_active_peers", float64(snap.ActivePeers))
	requireSingleValue(t, fams, "alchat_buffered_messages", float64(snap.BufferedMessages))
	requireSingleValue(t, fams, "alchat_buffered_bytes", float64(snap.BufferedBytes))
	requireSingleValue(t, fams, "alchat_evictions_total", 1)
	requireSingleValue(t, fams, "alchat_dedup_hits_total", 1)
	if fams["alchat_uptime_seconds"].samples[0].value < 0 {
		t.Fatalf("uptime_seconds must be >= 0")
	}

	// Assert live Verifier metrics match Verifier.Stats() exactly.
	requireSingleValue(t, fams, "alchat_auth_success_total", float64(vStats.SuccessTotal))
	requireSingleValue(t, fams, "alchat_auth_failures_total", float64(vStats.FailureTotal))
	requireSingleValue(t, fams, "alchat_auth_replays_total", float64(vStats.ReplayRejectedTotal))
	requireSingleValue(t, fams, "alchat_auth_skew_rejected_total", float64(vStats.SkewRejectedTotal))
	requireSingleValue(t, fams, "alchat_auth_revoked_rejected_total", float64(vStats.RevokedRejected))
	requireSingleValue(t, fams, "alchat_auth_room_denied_total", float64(vStats.RoomDeniedTotal))
	requireSingleValue(t, fams, "alchat_auth_nonce_cache_entries", float64(vStats.NonceCacheSize))

	// Assert transport connection metrics.
	requireLabeledValue(t, fams, "alchat_connections_active", "alchat_connections_active", map[string]string{"transport": TransportUDSGRPC}, 3)
	requireLabeledValue(t, fams, "alchat_connections_rejected_total", "alchat_connections_rejected_total", map[string]string{"transport": TransportUDSGRPC}, 2)
	requireLabeledValue(t, fams, "alchat_connections_active", "alchat_connections_active", map[string]string{"transport": TransportLoopbackGRPC}, 1)
	requireLabeledValue(t, fams, "alchat_connections_rejected_total", "alchat_connections_rejected_total", map[string]string{"transport": TransportLoopbackGRPC}, 4)
	requireLabeledValue(t, fams, "alchat_connections_active", "alchat_connections_active", map[string]string{"transport": TransportHTTPTCP}, 0)
	requireLabeledValue(t, fams, "alchat_connections_active", "alchat_connections_active", map[string]string{"transport": TransportHTTPUnix}, 0)

	// Assert M3 broker metrics.
	requireLabeledValue(t, fams, "alchat_broker_calls_total", "alchat_broker_calls_total", map[string]string{"operation": "wait", "outcome": "ok"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_calls_total", "alchat_broker_calls_total", map[string]string{"operation": "wait", "outcome": "stale_view"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_calls_total", "alchat_broker_calls_total", map[string]string{"operation": "post", "outcome": "forbidden"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_errors_total", "alchat_broker_errors_total", map[string]string{"operation": "wait", "outcome": "stale_view"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_errors_total", "alchat_broker_errors_total", map[string]string{"operation": "post", "outcome": "forbidden"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_call_duration_seconds", "alchat_broker_call_duration_seconds_count", map[string]string{"operation": "wait"}, 2)
	requireLabeledValue(t, fams, "alchat_broker_call_duration_seconds", "alchat_broker_call_duration_seconds_bucket", map[string]string{"operation": "wait", "le": "0.25"}, 1)
	requireLabeledValue(t, fams, "alchat_broker_call_duration_seconds", "alchat_broker_call_duration_seconds_bucket", map[string]string{"operation": "wait", "le": "0.5"}, 2)
	requireLabeledValue(t, fams, "alchat_broker_call_duration_seconds", "alchat_broker_call_duration_seconds_bucket", map[string]string{"operation": "wait", "le": "+Inf"}, 2)
}

func TestNilVerifierInsecureNoAuthCleanZerosAndHandlerMethods(t *testing.T) {
	reg, err := New(Config{})
	if err != nil {
		t.Fatalf("New empty: %v", err)
	}

	// GET returns 200 with clean zeros and valid 0.0.4 exposition.
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/metrics", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ContentType {
		t.Fatalf("GET unexpected: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	fams := parseAndValidatePrometheus004(t, rec.Body.String())
	for _, zeroMetric := range []string{
		"alchat_active_rooms",
		"alchat_active_waiters",
		"alchat_active_peers",
		"alchat_buffered_messages",
		"alchat_buffered_bytes",
		"alchat_evictions_total",
		"alchat_dedup_hits_total",
		"alchat_uptime_seconds",
		"alchat_auth_success_total",
		"alchat_auth_failures_total",
		"alchat_auth_replays_total",
		"alchat_auth_skew_rejected_total",
		"alchat_auth_revoked_rejected_total",
		"alchat_auth_room_denied_total",
		"alchat_auth_nonce_cache_entries",
	} {
		requireSingleValue(t, fams, zeroMetric, 0)
	}

	// HEAD returns 200 with Content-Type and empty body.
	headRec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/v1/metrics", nil))
	if headRec.Code != http.StatusOK || headRec.Header().Get("Content-Type") != ContentType || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD unexpected: code=%d ct=%q bodyLen=%d", headRec.Code, headRec.Header().Get("Content-Type"), headRec.Body.Len())
	}

	// POST fails closed with 405 Method Not Allowed.
	postRec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/v1/metrics", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", postRec.Code)
	}
	if allow := postRec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("Allow header = %q, want %q", allow, "GET, HEAD")
	}

	// Nil writer fails closed.
	if err := reg.WritePrometheus(nil); err == nil {
		t.Fatal("expected WritePrometheus(nil) error")
	}
}

func TestKnownBadControlsTransportValidationAndSEC05ZeroLeakage(t *testing.T) {
	// Invalid/unbounded transport labels must fail closed.
	if _, err := New(Config{
		Transports: map[string]ConnectionStatsProvider{
			"rogue-transport": ConnectionStatsFunc{},
		},
	}); err == nil {
		t.Fatal("expected unsupported transport label to fail closed")
	}
	if _, err := New(Config{
		Transports: map[string]ConnectionStatsProvider{
			TransportUDSGRPC: nil,
		},
	}); err == nil {
		t.Fatal("expected nil transport provider to fail closed")
	}

	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	now := time.Now().UTC()
	kp, err := auth.GenerateKeyPair("audit-harness", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	authReg := auth.NewRegistry()
	if _, err := authReg.Add("audit-harness", "codex", kp.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("add key: %v", err)
	}
	verifier, err := auth.NewVerifier(authReg, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	reg, err := New(Config{Hub: h, Verifier: verifier})
	if err != nil {
		t.Fatalf("metrics.New: %v", err)
	}

	bodySentinel := "SENTINEL_SECRET_BODY_P04S01"
	noteSentinel := "SENTINEL_PEER_NOTE_P04S01"
	roomSentinel := "sentinel-room-p04s01"
	passSentinel := "SENTINEL_PASSPHRASE_P04S01"
	errSentinel := "SENTINEL_RAW_BROKER_ERROR_P04S01"

	keyDir := filepath.Join(t.TempDir(), "keystore")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("MkdirAll keystore: %v", err)
	}
	if _, err := auth.SaveEncryptedKey(keyDir, kp, []byte(passSentinel)); err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}
	if _, err := h.Post(hub.PostRequest{
		Room:   roomSentinel,
		From:   "agent-audit",
		Text:   bodySentinel,
		Note:   noteSentinel,
		Origin: hub.Origin{Type: hub.OriginLoopback, KeyID: "audit-harness"},
	}); err != nil {
		t.Fatalf("Post sentinel: %v", err)
	}
	// Trigger auth failure & replay.
	hdr, _ := auth.SignRequest(kp, "GRPC", "/agentlive.v1.ChatService/Read", []byte(bodySentinel), time.Now().UTC())
	_, _ = verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read", Body: []byte(bodySentinel)})
	_, _ = verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: "GRPC", Target: "/agentlive.v1.ChatService/Read", Body: []byte(bodySentinel)})

	// Known-bad control: untrusted strings passed to RecordBrokerCall MUST be
	// normalized to bounded fixed labels ("other"/"error") and negative durations
	// clamped to 0.
	reg.RecordBrokerCall(roomSentinel, errSentinel, -5*time.Second)

	var buf bytes.Buffer
	if err := reg.WritePrometheus(&buf); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := buf.String()
	fams := parseAndValidatePrometheus004(t, out)

	requireLabeledValue(t, fams, "alchat_broker_calls_total", "alchat_broker_calls_total", map[string]string{"operation": BrokerOpOther, "outcome": BrokerOutcomeError}, 1)
	requireLabeledValue(t, fams, "alchat_broker_errors_total", "alchat_broker_errors_total", map[string]string{"operation": BrokerOpOther, "outcome": BrokerOutcomeError}, 1)
	requireLabeledValue(t, fams, "alchat_broker_call_duration_seconds", "alchat_broker_call_duration_seconds_sum", map[string]string{"operation": BrokerOpOther}, 0)

	// SEC-05: Confirm ZERO sentinel leakage anywhere in Prometheus output.
	for _, forbidden := range []string{
		bodySentinel,
		noteSentinel,
		roomSentinel,
		passSentinel,
		errSentinel,
		"audit-harness",
		"agent-audit",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("SEC-05 VIOLATION: forbidden string %q appeared in /v1/metrics output:\n%s", forbidden, out)
		}
	}
}

func TestConcurrentScrapeAndMutationRaceFree(t *testing.T) {
	h, err := hub.New(hub.DefaultConfig())
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	defer h.Shutdown()

	kp, err := auth.GenerateKeyPair("race-key", time.Now().UTC())
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	authReg := auth.NewRegistry()
	if _, err := authReg.Add("race-key", "claude-code", kp.PublicKey, []string{"*"}, time.Now().UTC()); err != nil {
		t.Fatalf("add key: %v", err)
	}
	verifier, err := auth.NewVerifier(authReg, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	reg, err := New(Config{Hub: h, Verifier: verifier})
	if err != nil {
		t.Fatalf("metrics.New: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_, _ = h.Post(hub.PostRequest{
					Room:   fmt.Sprintf("race-room-%d", id%3),
					From:   "worker",
					Text:   "ping",
					OpID:   fmt.Sprintf("op-%d-%d", id, i%5),
					Origin: hub.Origin{Type: hub.OriginLoopback, KeyID: "race-key"},
				})
				reg.RecordBrokerCall(BrokerOpCall, BrokerOutcomeOK, time.Duration(i)*time.Millisecond)
				reg.RecordBrokerCall(BrokerOpWait, BrokerOutcomeTimeout, time.Duration(i)*time.Millisecond)
				_ = reg.RegisterTransport(TransportLoopbackGRPC, ConnectionStatsFunc{
					ActiveFn:   func() int { return id },
					RejectedFn: func() uint64 { return uint64(i) },
				})
				hdr, err := auth.SignRequest(kp, "GRPC", "/agentlive.v1.ChatService/Status", nil, time.Now().UTC())
				if err == nil {
					_, _ = verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: "GRPC", Target: "/agentlive.v1.ChatService/Status"})
				}
				_ = reg.WritePrometheus(io.Discard)
			}
		}(g)
	}
	wg.Wait()

	var final bytes.Buffer
	if err := reg.WritePrometheus(&final); err != nil {
		t.Fatalf("final WritePrometheus: %v", err)
	}
	parseAndValidatePrometheus004(t, final.String())
}
