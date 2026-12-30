// Package metrics implements a zero-dependency, concurrency-safe Prometheus
// 0.0.4 exposition registry for agent-live (alchat) (PRD OPS-03, SEC-05).
//
// Live Hub and auth.Verifier gauges/counters are pulled on scrape so exported
// values never drift from daemon state. All label sets are strictly bounded and
// allowlisted so message text, room names, peer notes, passphrases, and key
// material can never appear in metrics output.
package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
)

// ContentType is the canonical Prometheus 0.0.4 exposition media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Bounded, fixed transport label values for connection metrics.
const (
	TransportUDSGRPC      = "uds_grpc"
	TransportLoopbackGRPC = "loopback_grpc"
	TransportHTTPTCP      = "http_tcp"
	TransportHTTPUnix     = "http_uds"
	TransportPNX1         = "pnx1"
)

var fixedTransports = []string{
	TransportHTTPTCP,
	TransportHTTPUnix,
	TransportLoopbackGRPC,
	TransportPNX1,
	TransportUDSGRPC,
}

var allowedTransports = map[string]struct{}{
	TransportHTTPTCP:      {},
	TransportHTTPUnix:     {},
	TransportLoopbackGRPC: {},
	TransportPNX1:         {},
	TransportUDSGRPC:      {},
}

// Bounded, fixed remote broker operation labels (M3-ready, FR-29/FR-30).
const (
	BrokerOpIdentity = "identity"
	BrokerOpResolve  = "resolve"
	BrokerOpVerify   = "verify"
	BrokerOpCall     = "call"
	BrokerOpRooms    = "rooms"
	BrokerOpWho      = "who"
	BrokerOpRead     = "read"
	BrokerOpTail     = "tail"
	BrokerOpWait     = "wait"
	BrokerOpPost     = "post"
	BrokerOpOther    = "other"
)

var allowedBrokerOperations = map[string]struct{}{
	BrokerOpIdentity: {},
	BrokerOpResolve:  {},
	BrokerOpVerify:   {},
	BrokerOpCall:     {},
	BrokerOpRooms:    {},
	BrokerOpWho:      {},
	BrokerOpRead:     {},
	BrokerOpTail:     {},
	BrokerOpWait:     {},
	BrokerOpPost:     {},
	BrokerOpOther:    {},
}

// Bounded, fixed remote broker outcome labels (M3-ready, FR-30).
const (
	BrokerOutcomeOK                  = "ok"
	BrokerOutcomeForbidden           = "forbidden"
	BrokerOutcomeTooLarge            = "too_large"
	BrokerOutcomeRateLimited         = "rate_limited"
	BrokerOutcomeUpstreamUnavailable = "upstream_unavailable"
	BrokerOutcomeStaleView           = "stale_view"
	BrokerOutcomeTimeout             = "timeout"
	BrokerOutcomeCanceled            = "canceled"
	BrokerOutcomeError               = "error"
)

var allowedBrokerOutcomes = map[string]struct{}{
	BrokerOutcomeOK:                  {},
	BrokerOutcomeForbidden:           {},
	BrokerOutcomeTooLarge:            {},
	BrokerOutcomeRateLimited:         {},
	BrokerOutcomeUpstreamUnavailable: {},
	BrokerOutcomeStaleView:           {},
	BrokerOutcomeTimeout:             {},
	BrokerOutcomeCanceled:            {},
	BrokerOutcomeError:               {},
}

// Default histogram bucket upper bounds (seconds) for remote broker calls,
// covering sub-10ms local broker hops up to 20s/30s PNX1 wait budgets.
var defaultBrokerDurationBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30,
}

// ConnectionStatsProvider reports live point-in-time active and rejected
// connection counts for a single transport listener (satisfied directly by
// *grpcserver.Server and HTTP compatibility listeners).
type ConnectionStatsProvider interface {
	ActiveConnections() int
	RejectedConnections() uint64
}

// ConnectionStatsFunc adapts pair of functions into a ConnectionStatsProvider.
type ConnectionStatsFunc struct {
	ActiveFn   func() int
	RejectedFn func() uint64
}

// ActiveConnections implements ConnectionStatsProvider.
func (f ConnectionStatsFunc) ActiveConnections() int {
	if f.ActiveFn == nil {
		return 0
	}
	return f.ActiveFn()
}

// RejectedConnections implements ConnectionStatsProvider.
func (f ConnectionStatsFunc) RejectedConnections() uint64 {
	if f.RejectedFn == nil {
		return 0
	}
	return f.RejectedFn()
}

// Config configures a Prometheus 0.0.4 Registry.
// Hub and Verifier may be nil (yielding clean zeros when omitted, such as
// Verifier == nil under --insecure-no-auth).
type Config struct {
	Hub        *hub.Hub
	Verifier   *auth.Verifier
	Transports map[string]ConnectionStatsProvider
}

type brokerKey struct {
	operation string
	outcome   string
}

type brokerHistogram struct {
	buckets []uint64
	count   uint64
	sum     float64
}

// Registry pulls live Hub, Verifier, and transport telemetry on scrape and
// maintains concurrency-safe M3 remote broker counters/histograms.
type Registry struct {
	hub      *hub.Hub
	verifier *auth.Verifier

	transportMu sync.RWMutex
	transports  map[string]ConnectionStatsProvider

	brokerMu       sync.Mutex
	brokerCalls    map[brokerKey]uint64
	brokerErrors   map[brokerKey]uint64
	brokerDuration map[string]*brokerHistogram
}

// New constructs a Registry. It fails closed if cfg.Transports contains an
// unrecognized transport label or a nil provider.
func New(cfg Config) (*Registry, error) {
	r := &Registry{
		hub:            cfg.Hub,
		verifier:       cfg.Verifier,
		transports:     make(map[string]ConnectionStatsProvider, len(fixedTransports)),
		brokerCalls:    make(map[brokerKey]uint64),
		brokerErrors:   make(map[brokerKey]uint64),
		brokerDuration: make(map[string]*brokerHistogram),
	}
	for name, provider := range cfg.Transports {
		if err := r.RegisterTransport(name, provider); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// RegisterTransport attaches or replaces a ConnectionStatsProvider for one of
// the fixed bounded transport labels (uds_grpc, loopback_grpc, http_tcp, http_uds).
func (r *Registry) RegisterTransport(name string, provider ConnectionStatsProvider) error {
	if _, ok := allowedTransports[name]; !ok {
		return fmt.Errorf("metrics: unsupported transport label %q", name)
	}
	if provider == nil {
		return fmt.Errorf("metrics: connection stats provider for %q is nil", name)
	}
	r.transportMu.Lock()
	r.transports[name] = provider
	r.transportMu.Unlock()
	return nil
}

// NormalizeBrokerOperation maps operation onto the bounded fixed allowlist.
// Any unknown value is mapped to BrokerOpOther so untrusted strings never enter
// Prometheus labels (SEC-05).
func NormalizeBrokerOperation(operation string) string {
	norm := strings.ToLower(strings.TrimSpace(operation))
	if _, ok := allowedBrokerOperations[norm]; ok {
		return norm
	}
	return BrokerOpOther
}

// NormalizeBrokerOutcome maps outcome onto the bounded fixed allowlist.
// Any unknown value is mapped to BrokerOutcomeError so raw error messages never
// enter Prometheus labels (SEC-05).
func NormalizeBrokerOutcome(outcome string) string {
	norm := strings.ToLower(strings.TrimSpace(outcome))
	if _, ok := allowedBrokerOutcomes[norm]; ok {
		return norm
	}
	return BrokerOutcomeError
}

// RecordBrokerCall records one outbound ndx-netd broker call in concurrency-safe
// counters and duration histogram buckets using strictly bounded fixed labels.
func (r *Registry) RecordBrokerCall(operation, outcome string, duration time.Duration) {
	op := NormalizeBrokerOperation(operation)
	out := NormalizeBrokerOutcome(outcome)
	secs := duration.Seconds()
	if secs < 0 || math.IsNaN(secs) || math.IsInf(secs, 0) {
		secs = 0
	}

	key := brokerKey{operation: op, outcome: out}

	r.brokerMu.Lock()
	defer r.brokerMu.Unlock()

	r.brokerCalls[key]++
	if out != BrokerOutcomeOK {
		r.brokerErrors[key]++
	}
	hist, ok := r.brokerDuration[op]
	if !ok {
		hist = &brokerHistogram{
			buckets: make([]uint64, len(defaultBrokerDurationBuckets)),
		}
		r.brokerDuration[op] = hist
	}
	for i, bound := range defaultBrokerDurationBuckets {
		if secs <= bound {
			hist.buckets[i]++
		}
	}
	hist.count++
	hist.sum += secs
}

type brokerSnapshot struct {
	calls    []brokerCountSample
	errors   []brokerCountSample
	duration []brokerHistSample
}

type brokerCountSample struct {
	operation string
	outcome   string
	value     uint64
}

type brokerHistSample struct {
	operation string
	buckets   []uint64
	count     uint64
	sum       float64
}

func (r *Registry) snapshotBroker() brokerSnapshot {
	r.brokerMu.Lock()
	defer r.brokerMu.Unlock()

	calls := make([]brokerCountSample, 0, len(r.brokerCalls))
	for k, v := range r.brokerCalls {
		calls = append(calls, brokerCountSample{operation: k.operation, outcome: k.outcome, value: v})
	}
	sort.Slice(calls, func(i, j int) bool {
		if calls[i].operation != calls[j].operation {
			return calls[i].operation < calls[j].operation
		}
		return calls[i].outcome < calls[j].outcome
	})

	errs := make([]brokerCountSample, 0, len(r.brokerErrors))
	for k, v := range r.brokerErrors {
		errs = append(errs, brokerCountSample{operation: k.operation, outcome: k.outcome, value: v})
	}
	sort.Slice(errs, func(i, j int) bool {
		if errs[i].operation != errs[j].operation {
			return errs[i].operation < errs[j].operation
		}
		return errs[i].outcome < errs[j].outcome
	})

	durs := make([]brokerHistSample, 0, len(r.brokerDuration))
	for op, h := range r.brokerDuration {
		cpBuckets := make([]uint64, len(h.buckets))
		copy(cpBuckets, h.buckets)
		durs = append(durs, brokerHistSample{
			operation: op,
			buckets:   cpBuckets,
			count:     h.count,
			sum:       h.sum,
		})
	}
	sort.Slice(durs, func(i, j int) bool {
		return durs[i].operation < durs[j].operation
	})

	return brokerSnapshot{
		calls:    calls,
		errors:   errs,
		duration: durs,
	}
}

type transportSnapshot struct {
	name     string
	active   int
	rejected uint64
}

func (r *Registry) snapshotTransports() []transportSnapshot {
	r.transportMu.RLock()
	providers := make(map[string]ConnectionStatsProvider, len(r.transports))
	for k, v := range r.transports {
		providers[k] = v
	}
	r.transportMu.RUnlock()

	out := make([]transportSnapshot, len(fixedTransports))
	for i, name := range fixedTransports {
		var active int
		var rejected uint64
		if p := providers[name]; p != nil {
			active = p.ActiveConnections()
			if active < 0 {
				active = 0
			}
			rejected = p.RejectedConnections()
		}
		out[i] = transportSnapshot{
			name:     name,
			active:   active,
			rejected: rejected,
		}
	}
	return out
}

// WritePrometheus renders all metrics in deterministic alphabetical order using
// Prometheus text exposition format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) error {
	if w == nil {
		return errors.New("metrics: writer is nil")
	}

	var hubSnap hub.HealthSnapshot
	if r.hub != nil {
		hubSnap = r.hub.Health()
	}

	var authSnap auth.VerifierStats
	if r.verifier != nil {
		authSnap = r.verifier.Stats()
	}

	transports := r.snapshotTransports()
	broker := r.snapshotBroker()

	var b bytes.Buffer
	b.Grow(4096)

	writeHeader := func(name, help, mtype string) {
		b.WriteString("# HELP ")
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(escapeHelp(help))
		b.WriteByte('\n')
		b.WriteString("# TYPE ")
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(mtype)
		b.WriteByte('\n')
	}
	writeInt := func(name string, v int64) {
		if v < 0 {
			v = 0
		}
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(v, 10))
		b.WriteByte('\n')
	}
	writeUint := func(name string, v uint64) {
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(v, 10))
		b.WriteByte('\n')
	}
	writeFloat := func(name string, v float64) {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			v = 0
		}
		b.WriteString(name)
		b.WriteByte(' ')
		b.WriteString(formatFloat(v))
		b.WriteByte('\n')
	}

	// Strictly sorted alphabetical order across all 20 metric families.

	writeHeader("alchat_active_peers", "Number of active peer presence entries across all rooms.", "gauge")
	writeInt("alchat_active_peers", int64(hubSnap.ActivePeers))

	writeHeader("alchat_active_rooms", "Number of currently active in-memory chat rooms.", "gauge")
	writeInt("alchat_active_rooms", int64(hubSnap.ActiveRooms))

	writeHeader("alchat_active_waiters", "Number of currently blocked Wait and Watch listeners.", "gauge")
	writeInt("alchat_active_waiters", int64(hubSnap.ActiveWaiters))

	writeHeader("alchat_auth_failures_total", "Total number of rejected Ed25519 authentication or authorization attempts.", "counter")
	writeUint("alchat_auth_failures_total", authSnap.FailureTotal)

	writeHeader("alchat_auth_nonce_cache_entries", "Current number of active entries in the bounded Ed25519 replay cache.", "gauge")
	writeInt("alchat_auth_nonce_cache_entries", int64(authSnap.NonceCacheSize))

	writeHeader("alchat_auth_replays_total", "Total number of requests rejected due to nonce replay detection.", "counter")
	writeUint("alchat_auth_replays_total", authSnap.ReplayRejectedTotal)

	writeHeader("alchat_auth_revoked_rejected_total", "Total number of requests rejected due to revoked Ed25519 keys.", "counter")
	writeUint("alchat_auth_revoked_rejected_total", authSnap.RevokedRejected)

	writeHeader("alchat_auth_room_denied_total", "Total number of authenticated requests denied by allowed_rooms ACLs.", "counter")
	writeUint("alchat_auth_room_denied_total", authSnap.RoomDeniedTotal)

	writeHeader("alchat_auth_skew_rejected_total", "Total number of requests rejected due to timestamp clock skew.", "counter")
	writeUint("alchat_auth_skew_rejected_total", authSnap.SkewRejectedTotal)

	writeHeader("alchat_auth_success_total", "Total number of successfully authenticated and authorized Ed25519 requests.", "counter")
	writeUint("alchat_auth_success_total", authSnap.SuccessTotal)

	writeHeader("alchat_broker_call_duration_seconds", "Duration of outbound ndx-netd broker calls in seconds.", "histogram")
	for _, h := range broker.duration {
		opEsc := escapeLabelValue(h.operation)
		for i, bound := range defaultBrokerDurationBuckets {
			b.WriteString(`alchat_broker_call_duration_seconds_bucket{operation="`)
			b.WriteString(opEsc)
			b.WriteString(`",le="`)
			b.WriteString(formatFloat(bound))
			b.WriteString(`"} `)
			b.WriteString(strconv.FormatUint(h.buckets[i], 10))
			b.WriteByte('\n')
		}
		b.WriteString(`alchat_broker_call_duration_seconds_bucket{operation="`)
		b.WriteString(opEsc)
		b.WriteString(`",le="+Inf"} `)
		b.WriteString(strconv.FormatUint(h.count, 10))
		b.WriteByte('\n')

		b.WriteString(`alchat_broker_call_duration_seconds_sum{operation="`)
		b.WriteString(opEsc)
		b.WriteString(`"} `)
		b.WriteString(formatFloat(h.sum))
		b.WriteByte('\n')

		b.WriteString(`alchat_broker_call_duration_seconds_count{operation="`)
		b.WriteString(opEsc)
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(h.count, 10))
		b.WriteByte('\n')
	}

	writeHeader("alchat_broker_calls_total", "Total number of outbound ndx-netd broker calls by operation and outcome.", "counter")
	for _, s := range broker.calls {
		b.WriteString(`alchat_broker_calls_total{operation="`)
		b.WriteString(escapeLabelValue(s.operation))
		b.WriteString(`",outcome="`)
		b.WriteString(escapeLabelValue(s.outcome))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(s.value, 10))
		b.WriteByte('\n')
	}

	writeHeader("alchat_broker_errors_total", "Total number of failed outbound ndx-netd broker calls by operation and outcome.", "counter")
	for _, s := range broker.errors {
		b.WriteString(`alchat_broker_errors_total{operation="`)
		b.WriteString(escapeLabelValue(s.operation))
		b.WriteString(`",outcome="`)
		b.WriteString(escapeLabelValue(s.outcome))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(s.value, 10))
		b.WriteByte('\n')
	}

	writeHeader("alchat_buffered_bytes", "Total accounted in-memory bytes buffered across all chat rooms.", "gauge")
	writeInt("alchat_buffered_bytes", int64(hubSnap.BufferedBytes))

	writeHeader("alchat_buffered_messages", "Total number of chat messages currently buffered across all rooms.", "gauge")
	writeUint("alchat_buffered_messages", hubSnap.BufferedMessages)

	writeHeader("alchat_connections_active", "Current number of active client connections by transport.", "gauge")
	for _, t := range transports {
		b.WriteString(`alchat_connections_active{transport="`)
		b.WriteString(escapeLabelValue(t.name))
		b.WriteString(`"} `)
		b.WriteString(strconv.Itoa(t.active))
		b.WriteByte('\n')
	}

	writeHeader("alchat_connections_rejected_total", "Total number of client connections rejected due to connection limits by transport.", "counter")
	for _, t := range transports {
		b.WriteString(`alchat_connections_rejected_total{transport="`)
		b.WriteString(escapeLabelValue(t.name))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(t.rejected, 10))
		b.WriteByte('\n')
	}

	writeHeader("alchat_dedup_hits_total", "Total number of idempotent Post op_id deduplication hits.", "counter")
	writeUint("alchat_dedup_hits_total", hubSnap.DedupHitsTotal)

	writeHeader("alchat_evictions_total", "Total number of oldest ring-buffer messages evicted across all rooms.", "counter")
	writeUint("alchat_evictions_total", hubSnap.EvictionsTotal)

	writeHeader("alchat_uptime_seconds", "Daemon Hub uptime in seconds.", "gauge")
	uptimeSecs := float64(hubSnap.UptimeMS) / 1000.0
	if uptimeSecs < 0 {
		uptimeSecs = 0
	}
	writeFloat("alchat_uptime_seconds", uptimeSecs)

	_, err := w.Write(b.Bytes())
	return err
}

// Handler returns an http.Handler serving Prometheus 0.0.4 metrics on GET/HEAD.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var buf bytes.Buffer
		if err := r.WritePrometheus(&buf); err != nil {
			http.Error(w, "metrics render failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(buf.Bytes())
	})
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}
