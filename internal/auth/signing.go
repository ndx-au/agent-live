package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Default verification and replay-protection bounds from PRD Section 5 / FR-32.
const (
	DefaultSkewWindow    = 30 * time.Second
	DefaultNonceTTL      = 60 * time.Second
	DefaultNonceCacheMax = 16384
	NonceRawBytes        = 16
	NonceHexLen          = NonceRawBytes * 2
)

// RequestHeaders carries the four canonical Ed25519 request authentication fields.
type RequestHeaders struct {
	KeyID string
	TS    string // Unix milliseconds base-10 string
	Nonce string // 16-byte lowercase hex string (32 hex chars)
	Sig   string // base64url (raw, unpadded) Ed25519 signature
}

// ToMap renders the headers using canonical lowercase metadata/header keys.
func (h RequestHeaders) ToMap() map[string]string {
	return map[string]string{
		HeaderKey:   h.KeyID,
		HeaderTS:    h.TS,
		HeaderNonce: h.Nonce,
		HeaderSig:   h.Sig,
	}
}

// HeadersFromGetter constructs RequestHeaders from a case-insensitive header/metadata lookup.
func HeadersFromGetter(get func(string) string) RequestHeaders {
	return RequestHeaders{
		KeyID: strings.TrimSpace(get(HeaderKey)),
		TS:    strings.TrimSpace(get(HeaderTS)),
		Nonce: strings.TrimSpace(get(HeaderNonce)),
		Sig:   strings.TrimSpace(get(HeaderSig)),
	}
}

// CanonicalSigningInput builds the exact FR-32 / ADR 0002 canonical signing string:
// "alchat-auth-v1\n" + method + "\n" + target + "\n" + ts + "\n" + nonce + "\n" + sha256_hex(body)
func CanonicalSigningInput(method, target, ts, nonce string, body []byte) ([]byte, error) {
	if method == "" || strings.ContainsAny(method, "\r\n") {
		return nil, fmt.Errorf("%w: invalid auth method", ErrInvalidArgument)
	}
	if strings.ContainsAny(target, "\r\n") {
		return nil, fmt.Errorf("%w: invalid auth target", ErrInvalidArgument)
	}
	if ts == "" || strings.ContainsAny(ts, "\r\n") {
		return nil, fmt.Errorf("%w: invalid auth timestamp", ErrInvalidArgument)
	}
	if !isValidNonceHex(nonce) {
		return nil, fmt.Errorf("%w: nonce must be 32 lowercase hex chars", ErrInvalidArgument)
	}
	bodySum := sha256.Sum256(body)
	var b strings.Builder
	b.Grow(len(AuthDomainSeparator) + len(method) + len(target) + len(ts) + len(nonce) + 64 + 6)
	b.WriteString(AuthDomainSeparator)
	b.WriteByte('\n')
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(target)
	b.WriteByte('\n')
	b.WriteString(ts)
	b.WriteByte('\n')
	b.WriteString(nonce)
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(bodySum[:]))
	return []byte(b.String()), nil
}

func isValidNonceHex(nonce string) bool {
	if len(nonce) != NonceHexLen {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// GenerateNonce returns a cryptographically random 16-byte lowercase hex nonce.
func GenerateNonce() (string, error) {
	var raw [NonceRawBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// SignRequest signs a request using kp.PrivateKey at timestamp now, generating a
// fresh 16-byte cryptographic nonce unless nonceOverride is non-empty.
func SignRequest(kp *KeyPair, method, target string, body []byte, now time.Time) (RequestHeaders, error) {
	nonce, err := GenerateNonce()
	if err != nil {
		return RequestHeaders{}, err
	}
	return SignRequestWithNonce(kp, method, target, body, now, nonce)
}

// SignRequestWithNonce signs a request with an explicit 32-char lowercase hex nonce.
func SignRequestWithNonce(kp *KeyPair, method, target string, body []byte, now time.Time, nonce string) (RequestHeaders, error) {
	if kp == nil || len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return RequestHeaders{}, fmt.Errorf("%w: valid ed25519 keypair required", ErrInvalidArgument)
	}
	if err := ValidateKeyID(kp.KeyID); err != nil {
		return RequestHeaders{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ts := strconv.FormatInt(now.UTC().UnixMilli(), 10)
	canonical, err := CanonicalSigningInput(method, target, ts, nonce, body)
	if err != nil {
		return RequestHeaders{}, err
	}
	sig := ed25519.Sign(kp.PrivateKey, canonical)
	return RequestHeaders{
		KeyID: kp.KeyID,
		TS:    ts,
		Nonce: nonce,
		Sig:   base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

// Principal identifies a verified Ed25519 client key.
type Principal struct {
	KeyID          string
	Harness        string
	Fingerprint    string
	AllowsAllRooms bool
}

// VerifyInput specifies a request to verify.
type VerifyInput struct {
	Headers         RequestHeaders
	Method          string
	Target          string
	Body            []byte
	Rooms           []string // every target room that must be allowed by allowed_rooms ACL
	RequireAllRooms bool     // when true, key must hold explicit wildcard room access ("*")
}

// VerifierStats captures concurrency-safe verification counters for observability.
type VerifierStats struct {
	SuccessTotal        uint64
	FailureTotal        uint64
	ReplayRejectedTotal uint64
	SkewRejectedTotal   uint64
	RevokedRejected     uint64
	RoomDeniedTotal     uint64
	NonceCacheSize      int
}

// RegistryState captures the server-authoritative loaded public-key policy
// snapshot exposed via StatusResponse (FR-39).
type RegistryState struct {
	Generation uint64
	Hash       string
	LoadedAt   time.Time
}

// VerifierConfig configures a thread-safe Ed25519 request Verifier.
type VerifierConfig struct {
	ConfigDir     string // optional directory holding authorized_keys.json for Reload()
	Clock         func() time.Time
	SkewWindow    time.Duration
	NonceTTL      time.Duration
	NonceCacheMax int
}

type verifiedKey struct {
	meta   AuthorizedKey
	pubKey ed25519.PublicKey
}

// Verifier performs thread-safe Ed25519 request verification, room ACL checks,
// atomic live registry reloads, and bounded 60s nonce replay protection.
type Verifier struct {
	configDir     string
	clock         func() time.Time
	skewWindow    time.Duration
	nonceTTL      time.Duration
	nonceCacheMax int

	regMu           sync.RWMutex
	keys            map[string]verifiedKey
	regState        RegistryState
	reloadCh        chan struct{}
	nextListenerID  uint64
	reloadListeners map[uint64]func(RegistryState)

	nonceMu    sync.Mutex
	nonceCache map[string]time.Time // key_id + "\x00" + nonce -> expiresAt

	successTotal    atomic.Uint64
	failureTotal    atomic.Uint64
	replayRejected  atomic.Uint64
	skewRejected    atomic.Uint64
	revokedRejected atomic.Uint64
	roomDenied      atomic.Uint64
}

// NewVerifier constructs a Verifier backed by reg (may be nil to start empty,
// which fails closed on all requests until Reload or UpdateRegistry succeeds).
func NewVerifier(reg *Registry, cfg VerifierConfig) (*Verifier, error) {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.SkewWindow == 0 {
		cfg.SkewWindow = DefaultSkewWindow
	}
	if cfg.NonceTTL == 0 {
		cfg.NonceTTL = DefaultNonceTTL
	}
	if cfg.NonceCacheMax == 0 {
		cfg.NonceCacheMax = DefaultNonceCacheMax
	}
	if cfg.SkewWindow <= 0 || cfg.NonceTTL <= 0 || cfg.NonceCacheMax < 1 {
		return nil, fmt.Errorf("%w: verifier bounds must be positive", ErrInvalidArgument)
	}
	if cfg.SkewWindow > math.MaxInt64/2 || cfg.NonceTTL < 2*cfg.SkewWindow {
		return nil, fmt.Errorf("%w: nonce_ttl (%s) must be >= 2*skew_window (%s)", ErrInvalidArgument, cfg.NonceTTL, cfg.SkewWindow)
	}

	v := &Verifier{
		configDir:       cfg.ConfigDir,
		clock:           cfg.Clock,
		skewWindow:      cfg.SkewWindow,
		nonceTTL:        cfg.NonceTTL,
		nonceCacheMax:   cfg.NonceCacheMax,
		keys:            make(map[string]verifiedKey),
		reloadCh:        make(chan struct{}),
		reloadListeners: make(map[uint64]func(RegistryState)),
		nonceCache:      make(map[string]time.Time),
	}
	if reg != nil {
		if err := v.UpdateRegistry(reg); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// NewVerifierFromDir loads authorized_keys.json from configDir (reading public
// keys ONLY) and constructs a Verifier ready for live Reload().
func NewVerifierFromDir(configDir string, cfg VerifierConfig) (*Verifier, error) {
	cfg.ConfigDir = configDir
	reg, err := LoadRegistry(configDir)
	if err != nil {
		return nil, err
	}
	return NewVerifier(reg, cfg)
}

// UpdateRegistry atomically replaces the active public key table, advances
// RegistryState.Generation monotonically by 1, updates PolicyHash and LoadedAt,
// and notifies reload subscribers. On validation failure the previous table and
// RegistryState remain untouched.
func (v *Verifier) UpdateRegistry(reg *Registry) error {
	if err := reg.Validate(); err != nil {
		return err
	}
	next := make(map[string]verifiedKey, len(reg.Keys))
	for _, entry := range reg.Keys {
		pub, err := entry.PublicKeyBytes()
		if err != nil {
			return err
		}
		cp := entry
		cp.AllowedRooms = append([]string(nil), entry.AllowedRooms...)
		next[entry.KeyID] = verifiedKey{meta: cp, pubKey: pub}
	}
	policyHash := reg.PolicyHash()
	loadedAt := v.clock().UTC().Round(0)

	v.regMu.Lock()
	v.keys = next
	v.regState.Generation++
	v.regState.Hash = policyHash
	v.regState.LoadedAt = loadedAt
	state := v.regState
	oldCh := v.reloadCh
	v.reloadCh = make(chan struct{})
	close(oldCh)
	var listeners []func(RegistryState)
	if len(v.reloadListeners) > 0 {
		listeners = make([]func(RegistryState), 0, len(v.reloadListeners))
		for _, fn := range v.reloadListeners {
			listeners = append(listeners, fn)
		}
	}
	v.regMu.Unlock()

	for _, fn := range listeners {
		fn(state)
	}
	return nil
}

// RegistryState returns the current server-authoritative loaded registry state
// (generation, canonical SHA-256 PolicyHash, and UTC LoadedAt timestamp).
func (v *Verifier) RegistryState() RegistryState {
	v.regMu.RLock()
	defer v.regMu.RUnlock()
	return v.regState
}

// ReloadChan returns a channel that is closed on the next successful
// UpdateRegistry or Reload call. Callers watching for live policy changes
// should capture ReloadChan() BEFORE checking effective policy so no reload
// transition can be missed between check and wait.
func (v *Verifier) ReloadChan() <-chan struct{} {
	v.regMu.RLock()
	defer v.regMu.RUnlock()
	return v.reloadCh
}

// OnReload registers a callback invoked after every successful UpdateRegistry
// or Reload with the newly committed RegistryState. Callbacks run outside the
// registry lock so they may safely query CheckKeyRooms, FilterPermittedRooms,
// RegistryState, or call the returned unsubscribe function.
func (v *Verifier) OnReload(fn func(RegistryState)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}
	v.regMu.Lock()
	v.nextListenerID++
	id := v.nextListenerID
	v.reloadListeners[id] = fn
	v.regMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			v.regMu.Lock()
			delete(v.reloadListeners, id)
			v.regMu.Unlock()
		})
	}
}

// CheckKeyRooms evaluates whether keyID currently exists, is not revoked, and
// is authorized by its allowed_rooms ACL for every room in rooms.
func (v *Verifier) CheckKeyRooms(keyID string, rooms []string) error {
	return v.CheckKeyAccess(keyID, rooms, false)
}

// CheckKeyAccess evaluates whether keyID currently exists, is not revoked, and
// satisfies both requireAllRooms (literal "*") and allowed_rooms for rooms.
func (v *Verifier) CheckKeyAccess(keyID string, rooms []string, requireAllRooms bool) error {
	v.regMu.RLock()
	vk, exists := v.keys[keyID]
	v.regMu.RUnlock()
	if !exists {
		return fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrKeyNotFound, keyID)
	}
	if vk.meta.Revoked {
		return fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrKeyRevoked, keyID)
	}
	if (requireAllRooms && !vk.meta.AllowsAllRooms()) || !vk.meta.PermitsRooms(rooms) {
		return fmt.Errorf("%w: key %q not authorized for requested room(s)", ErrPermissionDenied, keyID)
	}
	return nil
}

// FilterPermittedRooms returns a new slice containing only the rooms from rooms
// permitted by keyID's active allowed_rooms ACL, preserving input order.
// Unknown or revoked keys receive an empty slice.
func (v *Verifier) FilterPermittedRooms(keyID string, rooms []string) []string {
	v.regMu.RLock()
	vk, exists := v.keys[keyID]
	v.regMu.RUnlock()
	if !exists || vk.meta.Revoked || len(rooms) == 0 {
		return nil
	}
	out := make([]string, 0, len(rooms))
	for _, room := range rooms {
		if vk.meta.PermitsRooms([]string{room}) {
			out = append(out, room)
		}
	}
	return out
}

// Reload re-reads authorized_keys.json from the Verifier's configured directory
// and atomically swaps the active public key table (designed for SIGHUP reload).
// If loading fails, the previous table stays active and the error is returned.
func (v *Verifier) Reload() error {
	if strings.TrimSpace(v.configDir) == "" {
		return fmt.Errorf("%w: verifier has no configDir configured for reload", ErrInvalidArgument)
	}
	reg, err := LoadRegistry(v.configDir)
	if err != nil {
		return err
	}
	return v.UpdateRegistry(reg)
}

// ActiveKeyCount returns the number of non-revoked keys currently loaded.
func (v *Verifier) ActiveKeyCount() int {
	v.regMu.RLock()
	defer v.regMu.RUnlock()
	n := 0
	for _, k := range v.keys {
		if !k.meta.Revoked {
			n++
		}
	}
	return n
}

// withinSkewMS reports whether tsMS is non-negative and within ±maxSkewMS of
// nowMS without signed int64 subtraction/negation overflow.
func withinSkewMS(nowMS, tsMS, maxSkewMS int64) bool {
	if tsMS < 0 || maxSkewMS < 0 {
		return false
	}
	var diff uint64
	if tsMS <= nowMS {
		diff = uint64(nowMS) - uint64(tsMS)
	} else {
		diff = uint64(tsMS) - uint64(nowMS)
	}
	return diff <= uint64(maxSkewMS)
}

// VerifyRequest authenticates headers/signature/clock-skew/replay-cache and
// authorizes every room in in.Rooms against the key's allowed_rooms ACL.
func (v *Verifier) VerifyRequest(in VerifyInput) (Principal, error) {
	hdr := in.Headers
	if hdr.KeyID == "" || hdr.TS == "" || hdr.Nonce == "" || hdr.Sig == "" {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: missing required x-alchat-* authentication headers", ErrUnauthenticated)
	}
	if err := ValidateKeyID(hdr.KeyID); err != nil {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if !isValidNonceHex(hdr.Nonce) {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: malformed x-alchat-nonce", ErrUnauthenticated)
	}
	tsMS, err := strconv.ParseInt(hdr.TS, 10, 64)
	if err != nil {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: malformed x-alchat-ts", ErrUnauthenticated)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(hdr.Sig)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: malformed x-alchat-sig", ErrUnauthenticated)
	}

	// Overflow-safe clock skew check (±30s default). Strip any monotonic clock
	// reading so wall-clock now.UnixMilli() and replay-cache now.Before(exp)
	// always evaluate against the exact same wall-clock instant.
	now := v.clock().UTC().Round(0)
	nowMS := now.UnixMilli()
	maxSkewMS := v.skewWindow.Milliseconds()
	if !withinSkewMS(nowMS, tsMS, maxSkewMS) {
		v.failureTotal.Add(1)
		v.skewRejected.Add(1)
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrClockSkew)
	}

	// Key lookup & revocation check.
	v.regMu.RLock()
	vk, exists := v.keys[hdr.KeyID]
	v.regMu.RUnlock()
	if !exists {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrKeyNotFound, hdr.KeyID)
	}
	if vk.meta.Revoked {
		v.failureTotal.Add(1)
		v.revokedRejected.Add(1)
		return Principal{}, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrKeyRevoked, hdr.KeyID)
	}

	// Canonical signing input + Ed25519 signature verification BEFORE mutating
	// the replay cache so unauthenticated garbage cannot saturate the cache.
	canonical, err := CanonicalSigningInput(in.Method, in.Target, hdr.TS, hdr.Nonce, in.Body)
	if err != nil {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if !ed25519.Verify(vk.pubKey, canonical, sigBytes) {
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: signature verification failed", ErrUnauthenticated)
	}

	// Bounded replay cache check & insertion (fail closed if saturated).
	// Retain each accepted (key_id, nonce) until strictly past the last
	// millisecond that tsMS can pass withinSkewMS, preventing replay at the
	// inclusive +skew boundary (e.g., ts=t0+30s replayed at t0+60.000s..+60.000999s).
	var skewExp time.Time
	if tsMS <= math.MaxInt64-maxSkewMS-1 {
		skewExp = time.UnixMilli(tsMS + maxSkewMS + 1).UTC()
	} else {
		skewExp = time.UnixMilli(math.MaxInt64).UTC()
	}
	expiresAt := now.Add(v.nonceTTL)
	if skewExp.After(expiresAt) {
		expiresAt = skewExp
	}

	cacheKey := hdr.KeyID + "\x00" + hdr.Nonce
	v.nonceMu.Lock()
	for k, exp := range v.nonceCache {
		if !now.Before(exp) {
			delete(v.nonceCache, k)
		}
	}
	if _, replayed := v.nonceCache[cacheKey]; replayed {
		v.nonceMu.Unlock()
		v.failureTotal.Add(1)
		v.replayRejected.Add(1)
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrReplayDetected)
	}
	if len(v.nonceCache) >= v.nonceCacheMax {
		v.nonceMu.Unlock()
		v.failureTotal.Add(1)
		return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrReplayCacheFull)
	}
	v.nonceCache[cacheKey] = expiresAt
	v.nonceMu.Unlock()

	// Room ACL authorization check.
	if (in.RequireAllRooms && !vk.meta.AllowsAllRooms()) || !vk.meta.PermitsRooms(in.Rooms) {
		v.failureTotal.Add(1)
		v.roomDenied.Add(1)
		return Principal{}, fmt.Errorf("%w: key %q not authorized for requested room(s)", ErrPermissionDenied, hdr.KeyID)
	}

	v.successTotal.Add(1)
	return Principal{
		KeyID:          vk.meta.KeyID,
		Harness:        vk.meta.Harness,
		Fingerprint:    vk.meta.Fingerprint,
		AllowsAllRooms: vk.meta.AllowsAllRooms(),
	}, nil
}

// Stats returns a snapshot of verification counters and current replay cache size.
func (v *Verifier) Stats() VerifierStats {
	v.nonceMu.Lock()
	cacheLen := len(v.nonceCache)
	v.nonceMu.Unlock()
	return VerifierStats{
		SuccessTotal:        v.successTotal.Load(),
		FailureTotal:        v.failureTotal.Load(),
		ReplayRejectedTotal: v.replayRejected.Load(),
		SkewRejectedTotal:   v.skewRejected.Load(),
		RevokedRejected:     v.revokedRejected.Load(),
		RoomDeniedTotal:     v.roomDenied.Load(),
		NonceCacheSize:      cacheLen,
	}
}
