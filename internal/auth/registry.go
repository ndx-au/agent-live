package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// RegistryVersion is the schema version of authorized_keys.json.
const RegistryVersion = 1

const policyHashDomain = "alchat-registry-policy-v1"

// MaxPublicKeyPayloadBytes bounds imported public-key JSON payloads.
const MaxPublicKeyPayloadBytes = 64 * 1024

var pemPrivateKeyPattern = regexp.MustCompile(`(?i)-----BEGIN (?:[^\r\n]* )?PRIVATE KEY-----`)

var forbiddenPublicKeyFields = map[string]struct{}{
	"private_key":     {},
	"private_key_b64": {},
	"privkey":         {},
	"priv_key":        {},
	"seed":            {},
	"seed_b64":        {},
	"ciphertext":      {},
	"ciphertext_b64":  {},
	"salt":            {},
	"salt_b64":        {},
	"nonce":           {},
	"nonce_b64":       {},
	"kdf":             {},
	"cipher":          {},
	"passphrase":      {},
	"password":        {},
	"secret":          {},
	"encrypted_key":   {},
}

// PublicKeyExport represents the public-only JSON payload emitted by
// `alchat key export-pub --json` and consumed by `alchat key import-pub` and
// `alchat init --authorize-key` / `--peer-key` (FR-53).
type PublicKeyExport struct {
	Status       string   `json:"status,omitempty"`
	KeyID        string   `json:"key_id"`
	Harness      string   `json:"harness,omitempty"`
	PublicKeyB64 string   `json:"public_key_b64"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
	CreatedAt    string   `json:"created_at,omitempty"`
	AllowedRooms []string `json:"allowed_rooms,omitempty"`
	Revoked      bool     `json:"revoked,omitempty"`
}

// ContainsPrivateKeyMaterial reports whether raw bytes contain a PEM private-key
// header (FR-53, SEC-05).
func ContainsPrivateKeyMaterial(raw []byte) bool {
	return pemPrivateKeyPattern.Match(raw)
}

func scanForbiddenPublicKeyValue(v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			norm := strings.ToLower(strings.TrimSpace(k))
			if _, forbidden := forbiddenPublicKeyFields[norm]; forbidden {
				return fmt.Errorf("%w: refusing private-key or encrypted-keystore field %q in public-key payload", ErrInvalidArgument, k)
			}
			if err := scanForbiddenPublicKeyValue(x[k]); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := scanForbiddenPublicKeyValue(item); err != nil {
				return err
			}
		}
	case string:
		if pemPrivateKeyPattern.MatchString(x) {
			return fmt.Errorf("%w: refusing PEM private key material in public-key payload", ErrInvalidArgument)
		}
	}
	return nil
}

// ParsePublicKeyJSON strictly parses and validates an exported public-key JSON
// payload (such as `alchat key export-pub --json` output). It fails closed on
// malformed JSON, trailing data, unknown or private-key/encrypted-keystore
// fields, PEM private key headers, revoked exports, invalid key_id, malformed
// 32-byte Ed25519 public keys, or fingerprint/room-ACL mismatches.
func ParsePublicKeyJSON(raw []byte) (AuthorizedKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return AuthorizedKey{}, fmt.Errorf("%w: public-key payload is empty", ErrInvalidArgument)
	}
	if len(trimmed) > MaxPublicKeyPayloadBytes {
		return AuthorizedKey{}, fmt.Errorf("%w: public-key payload exceeds %d byte limit", ErrInvalidArgument, MaxPublicKeyPayloadBytes)
	}
	if ContainsPrivateKeyMaterial(trimmed) {
		return AuthorizedKey{}, fmt.Errorf("%w: refusing PEM private key material in public-key payload", ErrInvalidArgument)
	}

	var generic any
	gdec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := gdec.Decode(&generic); err != nil {
		return AuthorizedKey{}, fmt.Errorf("%w: invalid public-key JSON: %v", ErrInvalidArgument, err)
	}
	var trailing any
	if err := gdec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return AuthorizedKey{}, fmt.Errorf("%w: invalid public-key JSON: unexpected trailing content", ErrInvalidArgument)
	}
	rawMap, ok := generic.(map[string]any)
	if !ok {
		return AuthorizedKey{}, fmt.Errorf("%w: public-key payload must be a JSON object", ErrInvalidArgument)
	}
	if err := scanForbiddenPublicKeyValue(rawMap); err != nil {
		return AuthorizedKey{}, err
	}

	var exp PublicKeyExport
	sdec := json.NewDecoder(bytes.NewReader(trimmed))
	sdec.DisallowUnknownFields()
	if err := sdec.Decode(&exp); err != nil {
		return AuthorizedKey{}, fmt.Errorf("%w: invalid public-key JSON: %v", ErrInvalidArgument, err)
	}
	if exp.Status != "" && exp.Status != "ok" {
		return AuthorizedKey{}, fmt.Errorf("%w: public-key payload has non-ok status %q", ErrInvalidArgument, exp.Status)
	}
	if exp.Revoked {
		return AuthorizedKey{}, fmt.Errorf("%w: refusing to import revoked public key %q", ErrKeyRevoked, exp.KeyID)
	}
	if strings.ContainsAny(exp.PublicKeyB64, " \t\r\n") {
		return AuthorizedKey{}, fmt.Errorf("%w: public_key_b64 must not contain whitespace", ErrInvalidArgument)
	}

	rooms := exp.AllowedRooms
	if _, hasRooms := rawMap["allowed_rooms"]; hasRooms {
		if len(rooms) == 0 {
			return AuthorizedKey{}, fmt.Errorf("%w: allowed_rooms must be non-empty when provided", ErrInvalidArgument)
		}
	} else {
		rooms = []string{"*"}
	}

	entry := AuthorizedKey{
		KeyID:        exp.KeyID,
		Harness:      strings.TrimSpace(exp.Harness),
		PublicKeyB64: exp.PublicKeyB64,
		Fingerprint:  strings.TrimSpace(exp.Fingerprint),
		CreatedAt:    strings.TrimSpace(exp.CreatedAt),
		AllowedRooms: append([]string(nil), rooms...),
		Revoked:      false,
	}
	if err := entry.Validate(); err != nil {
		return AuthorizedKey{}, err
	}
	pub, err := entry.PublicKeyBytes()
	if err != nil {
		return AuthorizedKey{}, err
	}
	if entry.Fingerprint == "" {
		entry.Fingerprint = Fingerprint(pub)
	}
	return entry, nil
}

// ParsePublicKeyBytes constructs and validates an AuthorizedKey from raw flag
// inputs (keyID, harness, base64 public key, allowedRooms).
func ParsePublicKeyBytes(keyID, harness, pubB64 string, allowedRooms []string) (AuthorizedKey, error) {
	if ContainsPrivateKeyMaterial([]byte(pubB64)) || ContainsPrivateKeyMaterial([]byte(keyID)) || ContainsPrivateKeyMaterial([]byte(harness)) {
		return AuthorizedKey{}, fmt.Errorf("%w: refusing PEM private key material in public-key input", ErrInvalidArgument)
	}
	if err := ValidateKeyID(keyID); err != nil {
		return AuthorizedKey{}, err
	}
	if pubB64 == "" || strings.ContainsAny(pubB64, " \t\r\n") {
		return AuthorizedKey{}, fmt.Errorf("%w: public key must be non-empty base64 without whitespace", ErrInvalidArgument)
	}
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return AuthorizedKey{}, fmt.Errorf("%w: malformed ed25519 public key for %q (expected 32-byte base64)", ErrInvalidArgument, keyID)
	}
	rooms := allowedRooms
	if len(rooms) == 0 {
		rooms = []string{"*"}
	} else {
		rooms = append([]string(nil), rooms...)
	}
	entry := AuthorizedKey{
		KeyID:        keyID,
		Harness:      strings.TrimSpace(harness),
		PublicKeyB64: base64.StdEncoding.EncodeToString(raw),
		Fingerprint:  Fingerprint(ed25519.PublicKey(raw)),
		AllowedRooms: rooms,
		Revoked:      false,
	}
	if err := entry.Validate(); err != nil {
		return AuthorizedKey{}, err
	}
	return entry, nil
}

// AuthorizedKey stores PUBLIC key metadata ONLY (FR-33). Private key material
// is strictly excluded from this struct and from authorized_keys.json.
type AuthorizedKey struct {
	KeyID        string   `json:"key_id"`
	Harness      string   `json:"harness,omitempty"`
	PublicKeyB64 string   `json:"public_key_b64"`
	Fingerprint  string   `json:"fingerprint"`
	CreatedAt    string   `json:"created_at"`
	AllowedRooms []string `json:"allowed_rooms"`
	Revoked      bool     `json:"revoked"`
}

// PublicKeyBytes decodes and validates the 32-byte Ed25519 public key.
func (k AuthorizedKey) PublicKeyBytes() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(k.PublicKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: malformed ed25519 public key for %q", ErrInvalidArgument, k.KeyID)
	}
	return ed25519.PublicKey(raw), nil
}

// Validate verifies all public metadata fields and room ACL glob patterns.
func (k AuthorizedKey) Validate() error {
	if err := ValidateKeyID(k.KeyID); err != nil {
		return err
	}
	pub, err := k.PublicKeyBytes()
	if err != nil {
		return err
	}
	wantFP := Fingerprint(pub)
	if k.Fingerprint != "" && k.Fingerprint != wantFP {
		return fmt.Errorf("%w: fingerprint mismatch for key %q", ErrInvalidArgument, k.KeyID)
	}
	if len(k.AllowedRooms) == 0 {
		return fmt.Errorf("%w: allowed_rooms must be non-empty for key %q", ErrInvalidArgument, k.KeyID)
	}
	for _, pat := range k.AllowedRooms {
		if strings.TrimSpace(pat) == "" || strings.Contains(pat, "/") {
			return fmt.Errorf("%w: invalid room glob %q for key %q", ErrInvalidArgument, pat, k.KeyID)
		}
		if _, err := path.Match(pat, "test"); err != nil {
			return fmt.Errorf("%w: malformed room glob %q for key %q: %v", ErrInvalidArgument, pat, k.KeyID, err)
		}
	}
	return nil
}

// AllowsAllRooms reports whether the key holds an explicit unrestricted
// wildcard room pattern ("*") authorizing operations across all rooms (such as
// Clear with all=true). Scoped globs and character classes like "[0az_*]*" or
// "proj-*" do not qualify.
func (k AuthorizedKey) AllowsAllRooms() bool {
	for _, pat := range k.AllowedRooms {
		if pat == "*" {
			return true
		}
	}
	return false
}

// PermitsRooms checks whether every target room matches at least one glob in
// AllowedRooms. If rooms is empty (non-room-scoped RPC), returns true.
func (k AuthorizedKey) PermitsRooms(rooms []string) bool {
	if len(rooms) == 0 {
		return true
	}
	for _, room := range rooms {
		if room == "" || strings.Contains(room, "/") {
			return false
		}
		matched := false
		for _, pat := range k.AllowedRooms {
			if ok, err := path.Match(pat, room); err == nil && ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// Registry represents the on-disk public-only authorized_keys.json document.
type Registry struct {
	Version int             `json:"version"`
	Keys    []AuthorizedKey `json:"keys"`
}

// NewRegistry returns an empty v1 Registry.
func NewRegistry() *Registry {
	return &Registry{
		Version: RegistryVersion,
		Keys:    []AuthorizedKey{},
	}
}

// RegistryPath returns <configDir>/authorized_keys.json.
func RegistryPath(configDir string) string {
	return filepath.Join(configDir, AuthorizedKeysFile)
}

// Add inserts or replaces a public key entry in the Registry.
// AllowedRooms defaults to ["*"] when omitted.
func (r *Registry) Add(keyID, harness string, pub ed25519.PublicKey, allowedRooms []string, now time.Time) (AuthorizedKey, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return AuthorizedKey{}, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return AuthorizedKey{}, fmt.Errorf("%w: invalid ed25519 public key length", ErrInvalidArgument)
	}
	if len(allowedRooms) == 0 {
		allowedRooms = []string{"*"}
	} else {
		cp := make([]string, len(allowedRooms))
		copy(cp, allowedRooms)
		allowedRooms = cp
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	entry := AuthorizedKey{
		KeyID:        keyID,
		Harness:      harness,
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		Fingerprint:  Fingerprint(pub),
		CreatedAt:    now.UTC().Format(KeyTimestampFormat),
		AllowedRooms: allowedRooms,
		Revoked:      false,
	}
	if err := entry.Validate(); err != nil {
		return AuthorizedKey{}, err
	}

	for i := range r.Keys {
		if r.Keys[i].KeyID == keyID {
			r.Keys[i] = entry
			r.sortKeys()
			return entry, nil
		}
	}
	r.Keys = append(r.Keys, entry)
	r.sortKeys()
	return entry, nil
}

// ImportPublicKey inserts or updates a validated public-only AuthorizedKey entry.
// Unless force is true, it fails closed on revoked entries, conflicting public
// keys, or differing allowed_rooms/harness metadata, while treating an identical
// active entry as an idempotent no-op (unchanged=true).
func (r *Registry) ImportPublicKey(entry AuthorizedKey, force bool, now time.Time) (AuthorizedKey, bool, error) {
	if r == nil {
		return AuthorizedKey{}, false, fmt.Errorf("%w: registry is nil", ErrInvalidArgument)
	}
	if entry.Revoked {
		return AuthorizedKey{}, false, fmt.Errorf("%w: refusing to import revoked public key %q", ErrKeyRevoked, entry.KeyID)
	}
	if len(entry.AllowedRooms) == 0 {
		entry.AllowedRooms = []string{"*"}
	} else {
		entry.AllowedRooms = append([]string(nil), entry.AllowedRooms...)
	}
	entry.Harness = strings.TrimSpace(entry.Harness)
	if err := entry.Validate(); err != nil {
		return AuthorizedKey{}, false, err
	}
	pub, err := entry.PublicKeyBytes()
	if err != nil {
		return AuthorizedKey{}, false, err
	}
	entry.PublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	entry.Fingerprint = Fingerprint(pub)
	entry.Revoked = false

	if strings.TrimSpace(entry.CreatedAt) == "" {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		entry.CreatedAt = now.UTC().Format(KeyTimestampFormat)
	}

	for i := range r.Keys {
		if r.Keys[i].KeyID != entry.KeyID {
			continue
		}
		existing := r.Keys[i]
		if !force {
			if existing.Revoked {
				return AuthorizedKey{}, false, fmt.Errorf("%w: key %q is revoked in authorized_keys.json (refusing silent un-revocation; pass --force to replace)", ErrKeyRevoked, entry.KeyID)
			}
			if existing.PublicKeyB64 != entry.PublicKeyB64 {
				return AuthorizedKey{}, false, fmt.Errorf("%w: key %q already exists in authorized_keys.json with a different public key (pass --force to overwrite)", ErrInvalidArgument, entry.KeyID)
			}
			if !equalStringSlices(canonicalizeAllowedRooms(existing.AllowedRooms), canonicalizeAllowedRooms(entry.AllowedRooms)) {
				return AuthorizedKey{}, false, fmt.Errorf("%w: key %q already exists in authorized_keys.json with different allowed_rooms (pass --force to overwrite)", ErrInvalidArgument, entry.KeyID)
			}
			if entry.Harness != "" && entry.Harness != existing.Harness {
				return AuthorizedKey{}, false, fmt.Errorf("%w: key %q already exists in authorized_keys.json with harness %q (pass --force to overwrite)", ErrInvalidArgument, entry.KeyID, existing.Harness)
			}
			cp := existing
			cp.AllowedRooms = append([]string(nil), existing.AllowedRooms...)
			return cp, true, nil
		}
		r.Keys[i] = entry
		r.sortKeys()
		cp := entry
		cp.AllowedRooms = append([]string(nil), entry.AllowedRooms...)
		return cp, false, nil
	}

	r.Keys = append(r.Keys, entry)
	r.sortKeys()
	cp := entry
	cp.AllowedRooms = append([]string(nil), entry.AllowedRooms...)
	return cp, false, nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// List returns a deterministic copy of all entries sorted by key_id.
func (r *Registry) List() []AuthorizedKey {
	out := make([]AuthorizedKey, len(r.Keys))
	for i, k := range r.Keys {
		cp := k
		cp.AllowedRooms = append([]string(nil), k.AllowedRooms...)
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out
}

// Get looks up one public key entry by key_id.
func (r *Registry) Get(keyID string) (AuthorizedKey, bool) {
	for _, k := range r.Keys {
		if k.KeyID == keyID {
			cp := k
			cp.AllowedRooms = append([]string(nil), k.AllowedRooms...)
			return cp, true
		}
	}
	return AuthorizedKey{}, false
}

// Revoke marks keyID as revoked in the Registry.
func (r *Registry) Revoke(keyID string) error {
	for i := range r.Keys {
		if r.Keys[i].KeyID == keyID {
			r.Keys[i].Revoked = true
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrKeyNotFound, keyID)
}

func (r *Registry) sortKeys() {
	sort.Slice(r.Keys, func(i, j int) bool { return r.Keys[i].KeyID < r.Keys[j].KeyID })
}

type canonicalPolicyKey struct {
	KeyID        string   `json:"key_id"`
	PublicKeyB64 string   `json:"public_key_b64"`
	AllowedRooms []string `json:"allowed_rooms"`
	Revoked      bool     `json:"revoked"`
}

type canonicalPolicyDoc struct {
	Domain  string               `json:"domain"`
	Version int                  `json:"version"`
	Keys    []canonicalPolicyKey `json:"keys"`
}

func canonicalizeAllowedRooms(rooms []string) []string {
	if len(rooms) == 0 {
		return []string{}
	}
	cp := append([]string(nil), rooms...)
	sort.Strings(cp)
	out := cp[:0]
	for _, pat := range cp {
		if len(out) == 0 || out[len(out)-1] != pat {
			out = append(out, pat)
		}
	}
	return out
}

// PolicyHash computes a deterministic canonical SHA-256 digest over the
// authorization-relevant public key policy (version, key_id, canonical
// public_key_b64, sorted unique allowed_rooms, and revoked flag), ordered by
// key_id and independent of JSON whitespace, formatting, or non-policy
// metadata (harness, created_at).
func (r *Registry) PolicyHash() string {
	doc := canonicalPolicyDoc{
		Domain:  policyHashDomain,
		Version: RegistryVersion,
		Keys:    []canonicalPolicyKey{},
	}
	if r != nil {
		if r.Version != 0 {
			doc.Version = r.Version
		}
		listed := r.List()
		doc.Keys = make([]canonicalPolicyKey, 0, len(listed))
		for _, k := range listed {
			pubB64 := k.PublicKeyB64
			if pub, err := k.PublicKeyBytes(); err == nil {
				pubB64 = base64.StdEncoding.EncodeToString(pub)
			}
			doc.Keys = append(doc.Keys, canonicalPolicyKey{
				KeyID:        k.KeyID,
				PublicKeyB64: pubB64,
				AllowedRooms: canonicalizeAllowedRooms(k.AllowedRooms),
				Revoked:      k.Revoked,
			})
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		// canonicalPolicyDoc contains only primitive JSON-safe types.
		panic(fmt.Sprintf("auth: marshal canonical policy: %v", err))
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Validate checks schema version, uniqueness, and every public key entry.
func (r *Registry) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: registry is nil", ErrInvalidArgument)
	}
	if r.Version != RegistryVersion {
		return fmt.Errorf("%w: unsupported authorized_keys version %d", ErrInvalidArgument, r.Version)
	}
	seen := make(map[string]struct{}, len(r.Keys))
	for _, k := range r.Keys {
		if _, dup := seen[k.KeyID]; dup {
			return fmt.Errorf("%w: duplicate key_id %q in authorized_keys.json", ErrInvalidArgument, k.KeyID)
		}
		seen[k.KeyID] = struct{}{}
		if err := k.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// SaveRegistry atomically writes authorized_keys.json (mode 0600 inside 0700
// configDir). Only public key metadata is serialized.
func SaveRegistry(configDir string, reg *Registry) (string, error) {
	if err := reg.Validate(); err != nil {
		return "", err
	}
	if err := ensureSecureDir(configDir); err != nil {
		return "", err
	}
	cp := &Registry{
		Version: RegistryVersion,
		Keys:    reg.List(),
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal authorized_keys.json: %w", err)
	}
	raw = append(raw, '\n')
	regPath := RegistryPath(configDir)
	if err := writeSecureFileAtomic(regPath, raw); err != nil {
		return "", err
	}
	return regPath, nil
}

// LoadRegistry validates configDir (0700) and authorized_keys.json (0600,
// non-symlink, owner-only) and returns the parsed public key Registry.
// The daemon calls ONLY LoadRegistry and never touches keys/*.key.enc.
func LoadRegistry(configDir string) (*Registry, error) {
	if err := validateSecureDir(configDir); err != nil {
		return nil, err
	}
	raw, err := readSecureFile(RegistryPath(configDir))
	if err != nil {
		return nil, err
	}
	var reg Registry
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reg); err != nil {
		return nil, fmt.Errorf("%w: invalid authorized_keys.json: %v", ErrInvalidArgument, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: invalid authorized_keys.json: unexpected trailing content", ErrInvalidArgument)
	}
	if reg.Keys == nil {
		reg.Keys = []AuthorizedKey{}
	}
	// Backfill missing fingerprints / default allowed_rooms only if omitted?
	// No: fail closed on malformed files; validate strictly.
	if err := reg.Validate(); err != nil {
		return nil, err
	}
	return &reg, nil
}
