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
	"sort"
	"strings"
	"time"
)

// RegistryVersion is the schema version of authorized_keys.json.
const RegistryVersion = 1

const policyHashDomain = "alchat-registry-policy-v1"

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
