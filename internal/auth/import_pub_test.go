//go:build unix

package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePublicKeyJSONAndKnownBadControl6e(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair("hostb-codex", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(kp.PublicKey)

	// 1. Full `alchat key export-pub --json` round-trip payload.
	fullPayload, err := json.Marshal(PublicKeyExport{
		Status:       "ok",
		KeyID:        "hostb-codex",
		Harness:      "codex",
		PublicKeyB64: pubB64,
		Fingerprint:  kp.Fingerprint,
		CreatedAt:    now.Format(KeyTimestampFormat),
		AllowedRooms: []string{"proj-*", "general"},
		Revoked:      false,
	})
	if err != nil {
		t.Fatalf("marshal fullPayload: %v", err)
	}
	parsed, err := ParsePublicKeyJSON(fullPayload)
	if err != nil {
		t.Fatalf("ParsePublicKeyJSON fullPayload: %v", err)
	}
	if parsed.KeyID != "hostb-codex" || parsed.Harness != "codex" || parsed.PublicKeyB64 != pubB64 ||
		parsed.Fingerprint != kp.Fingerprint || len(parsed.AllowedRooms) != 2 || parsed.Revoked {
		t.Fatalf("unexpected parsed fullPayload: %+v", parsed)
	}

	// 2. Minimal payload (omitting status, fingerprint, created_at, allowed_rooms).
	minimalPayload := []byte(`{"key_id":"peer-min","public_key_b64":"` + pubB64 + `"}`)
	parsedMin, err := ParsePublicKeyJSON(minimalPayload)
	if err != nil {
		t.Fatalf("ParsePublicKeyJSON minimal: %v", err)
	}
	if parsedMin.KeyID != "peer-min" || parsedMin.Fingerprint != kp.Fingerprint ||
		len(parsedMin.AllowedRooms) != 1 || parsedMin.AllowedRooms[0] != "*" {
		t.Fatalf("unexpected parsed minimal: %+v", parsedMin)
	}

	// 3. Known-Bad Control 6e: malformed, invalid key/pubkey, revoked, and
	// private-key / encrypted-keystore payloads must fail closed.
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
	pemPKCS8 := "-----BEGIN " + "PRIVATE KEY" + "-----"

	// Real encrypted keystore envelope generated on disk must be rejected.
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	keyFile, err := SaveEncryptedKey(cfgDir, kp, []byte("SYNTH_TEST_PASS_6E"))
	if err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}
	encEnvelopeRaw, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("read encrypted keyfile: %v", err)
	}

	badPayloads := []struct {
		name    string
		payload []byte
		wantSub string
	}{
		{"empty", []byte("   \n"), "empty"},
		{"malformed_json", []byte(`{"key_id":"a","public_key_b64":`), "invalid"},
		{"trailing_json", append(append([]byte(nil), minimalPayload...), []byte(` {"extra":1}`)...), "trailing"},
		{"array_json", []byte(`["a"]`), "JSON object"},
		{"invalid_key_id_traversal", []byte(`{"key_id":"../bad","public_key_b64":"` + pubB64 + `"}`), "invalid key_id"},
		{"invalid_key_id_upper", []byte(`{"key_id":"BAD","public_key_b64":"` + pubB64 + `"}`), "invalid key_id"},
		{"invalid_pubkey_b64", []byte(`{"key_id":"peer-a","public_key_b64":"!!!not-b64!!!"}`), "malformed"},
		{"wrong_length_pubkey", []byte(`{"key_id":"peer-a","public_key_b64":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`), "malformed"},
		{"whitespace_in_pubkey", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64[:8] + `\n` + pubB64[8:] + `"}`), "whitespace"},
		{"fingerprint_mismatch", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","fingerprint":"SHA256:wrong"}`), "fingerprint mismatch"},
		{"empty_allowed_rooms", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","allowed_rooms":[]}`), "non-empty"},
		{"invalid_room_glob", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","allowed_rooms":["a/b"]}`), "invalid room glob"},
		{"non_ok_status", []byte(`{"status":"error","key_id":"peer-a","public_key_b64":"` + pubB64 + `"}`), "non-ok status"},
		{"revoked_export", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","revoked":true}`), "revoked"},
		{"unknown_field", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","unexpected":"x"}`), "unknown field"},
		{"registry_document", []byte(`{"version":1,"keys":[]}`), "unknown field"},
		{"field_private_key", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","private_key":"secret"}`), "private_key"},
		{"field_seed", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","seed":"secret"}`), "seed"},
		{"field_ciphertext", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","ciphertext":"abc"}`), "ciphertext"},
		{"field_salt", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","salt":"abc"}`), "salt"},
		{"field_nonce", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","nonce":"abc"}`), "nonce"},
		{"nested_salt", []byte(`{"key_id":"peer-a","public_key_b64":"` + pubB64 + `","meta":{"salt":"abc"}}`), "salt"},
		{"real_encrypted_key_envelope", encEnvelopeRaw, "refusing private-key or encrypted-keystore field"},
		{"raw_pem_openssh", []byte(pemHeader + "\nAAAA\n"), "PEM private key"},
		{"json_embedded_pem_pkcs8", []byte(`{"key_id":"peer-a","public_key_b64":"` + pemPKCS8 + `"}`), "PEM private key"},
	}

	for _, tc := range badPayloads {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			_, err := ParsePublicKeyJSON(tc.payload)
			if err == nil {
				t.Fatalf("expected ParsePublicKeyJSON to fail for %s", tc.name)
			}
			if tc.wantSub != "" && !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
				t.Fatalf("%s: error %q missing substring %q", tc.name, err.Error(), tc.wantSub)
			}
		})
	}
}

func TestReadPublicKeyFileSymlinkAndBounds(t *testing.T) {
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "pub.json")
	if err := os.WriteFile(goodFile, []byte(`{"key_id":"a"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPublicKeyFile(goodFile, MaxPublicKeyPayloadBytes)
	if err != nil {
		t.Fatalf("ReadPublicKeyFile 0644 regular file failed: %v", err)
	}
	if string(got) != `{"key_id":"a"}` {
		t.Fatalf("unexpected file contents: %q", string(got))
	}

	symFile := filepath.Join(dir, "pub-link.json")
	if err := os.Symlink(goodFile, symFile); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(symFile, MaxPublicKeyPayloadBytes); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("expected ErrSymlinkRejected on symlinked file, got %v", err)
	}

	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(subDir, MaxPublicKeyPayloadBytes); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("expected ErrInsecurePermissions on directory, got %v", err)
	}

	bigFile := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigFile, make([]byte, MaxPublicKeyPayloadBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(bigFile, MaxPublicKeyPayloadBytes); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on oversized file, got %v", err)
	}
}

func TestRegistryImportPublicKeyConflictAndForce(t *testing.T) {
	now := time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC)
	kp1, err := GenerateKeyPair("peer-a", now)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := GenerateKeyPair("peer-a", now)
	if err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	entry1 := AuthorizedKey{
		KeyID:        "peer-a",
		Harness:      "codex",
		PublicKeyB64: base64.StdEncoding.EncodeToString(kp1.PublicKey),
		AllowedRooms: []string{"proj-*", "general"},
	}

	imported, unchanged, err := reg.ImportPublicKey(entry1, false, now)
	if err != nil || unchanged {
		t.Fatalf("initial ImportPublicKey failed: unchanged=%v err=%v", unchanged, err)
	}
	if imported.Fingerprint != Fingerprint(kp1.PublicKey) || imported.CreatedAt == "" || imported.Revoked {
		t.Fatalf("unexpected imported entry: %+v", imported)
	}

	// Idempotent re-import (even with reordered rooms and empty harness) returns unchanged=true.
	sameReordered := AuthorizedKey{
		KeyID:        "peer-a",
		PublicKeyB64: base64.StdEncoding.EncodeToString(kp1.PublicKey),
		AllowedRooms: []string{"general", "proj-*"},
	}
	_, unchanged, err = reg.ImportPublicKey(sameReordered, false, now)
	if err != nil || !unchanged {
		t.Fatalf("idempotent re-import failed: unchanged=%v err=%v", unchanged, err)
	}

	// Conflicting public key fails closed without force.
	conflictKey := AuthorizedKey{
		KeyID:        "peer-a",
		Harness:      "codex",
		PublicKeyB64: base64.StdEncoding.EncodeToString(kp2.PublicKey),
		AllowedRooms: []string{"proj-*", "general"},
	}
	if _, _, err := reg.ImportPublicKey(conflictKey, false, now); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on conflicting key without force, got %v", err)
	}

	// Differing allowed_rooms fails closed without force.
	conflictRooms := AuthorizedKey{
		KeyID:        "peer-a",
		Harness:      "codex",
		PublicKeyB64: base64.StdEncoding.EncodeToString(kp1.PublicKey),
		AllowedRooms: []string{"*"},
	}
	if _, _, err := reg.ImportPublicKey(conflictRooms, false, now); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on conflicting rooms without force, got %v", err)
	}

	// Revoked entry refuses silent un-revocation even for identical public key.
	if err := reg.Revoke("peer-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reg.ImportPublicKey(entry1, false, now); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("expected ErrKeyRevoked on revoked entry without force, got %v", err)
	}
	// Confirm still revoked and still kp1.
	got, ok := reg.Get("peer-a")
	if !ok || !got.Revoked || got.PublicKeyB64 != base64.StdEncoding.EncodeToString(kp1.PublicKey) {
		t.Fatalf("revoked entry mutated after rejected import: ok=%v got=%+v", ok, got)
	}

	// Explicit force=true replaces revoked entry with kp2.
	replaced, unchanged, err := reg.ImportPublicKey(conflictKey, true, now)
	if err != nil || unchanged {
		t.Fatalf("ImportPublicKey with force=true failed: unchanged=%v err=%v", unchanged, err)
	}
	if replaced.Revoked || replaced.PublicKeyB64 != base64.StdEncoding.EncodeToString(kp2.PublicKey) {
		t.Fatalf("unexpected replaced entry: %+v", replaced)
	}

	// Verify ParsePublicKeyBytes helper.
	rawEntry, err := ParsePublicKeyBytes("peer-b", "claude-code", base64.StdEncoding.EncodeToString(kp1.PublicKey), nil)
	if err != nil {
		t.Fatalf("ParsePublicKeyBytes: %v", err)
	}
	if rawEntry.KeyID != "peer-b" || len(rawEntry.AllowedRooms) != 1 || rawEntry.AllowedRooms[0] != "*" {
		t.Fatalf("unexpected ParsePublicKeyBytes result: %+v", rawEntry)
	}
	if _, err := ParsePublicKeyBytes("peer-b", "", base64.StdEncoding.EncodeToString(ed25519.PublicKey([]byte("bad"))), nil); err == nil {
		t.Fatal("expected error for wrong-length key in ParsePublicKeyBytes")
	}
}
