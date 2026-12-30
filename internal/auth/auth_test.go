package auth_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

func makeSecureConfigDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "alchat")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir %q: %v", dir, err)
	}
	return dir
}

func TestConfigDirAndKeyIDValidation(t *testing.T) {
	fakeEnv := map[string]string{
		auth.EnvConfigDir:     "/custom/env/alchat",
		auth.EnvXDGConfigHome: "/custom/xdg",
	}
	getenv := func(k string) string { return fakeEnv[k] }
	home := func() (string, error) { return "/home/tester", nil }

	// 1. Explicit override wins.
	if got, err := auth.ResolveConfigDir("/explicit/dir", getenv, home); err != nil || got != "/explicit/dir" {
		t.Fatalf("override got (%q, %v)", got, err)
	}
	// 2. ALCHAT_CONFIG_DIR next.
	if got, err := auth.ResolveConfigDir("", getenv, home); err != nil || got != "/custom/env/alchat" {
		t.Fatalf("ALCHAT_CONFIG_DIR got (%q, %v)", got, err)
	}
	// 3. $XDG_CONFIG_HOME/alchat next.
	delete(fakeEnv, auth.EnvConfigDir)
	if got, err := auth.ResolveConfigDir("", getenv, home); err != nil || got != "/custom/xdg/alchat" {
		t.Fatalf("XDG_CONFIG_HOME got (%q, %v)", got, err)
	}
	// 4. ~/.config/alchat fallback.
	delete(fakeEnv, auth.EnvXDGConfigHome)
	if got, err := auth.ResolveConfigDir("", getenv, home); err != nil || got != "/home/tester/.config/alchat" {
		t.Fatalf("home fallback got (%q, %v)", got, err)
	}

	// Key ID validation.
	for _, valid := range []string{"codex", "claude-code", "a", "agent_01.v2", strings.Repeat("k", 64)} {
		if err := auth.ValidateKeyID(valid); err != nil {
			t.Errorf("ValidateKeyID(%q) unexpected error: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "UPPER", "../escape", "a..b", "a/b", ".dot", "-dash", "has space", strings.Repeat("k", 65)} {
		if err := auth.ValidateKeyID(bad); !errors.Is(err, auth.ErrInvalidKeyID) {
			t.Errorf("ValidateKeyID(%q) got %v, want ErrInvalidKeyID", bad, err)
		}
	}
}

func TestEncryptedKeystoreRoundTripPermissionsAndReencrypt(t *testing.T) {
	cfgDir := makeSecureConfigDir(t)
	createdAt := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	kp, err := auth.GenerateKeyPair("codex", createdAt)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected fingerprint format: %q", kp.Fingerprint)
	}

	pass1 := []byte("synthetic-passphrase-alpha-1")
	keyPath, err := auth.SaveEncryptedKey(cfgDir, kp, pass1)
	if err != nil {
		t.Fatalf("SaveEncryptedKey: %v", err)
	}

	// Verify 0700 directories and 0600 keyfile.
	for _, dir := range []string{cfgDir, filepath.Join(cfgDir, auth.KeysSubdir)} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %q: %v", dir, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir %q mode = %04o, want 0700", dir, fi.Mode().Perm())
		}
	}
	kfi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat %q: %v", keyPath, err)
	}
	if kfi.Mode().Perm() != 0o600 {
		t.Fatalf("keyfile mode = %04o, want 0600", kfi.Mode().Perm())
	}

	// Inspect raw encrypted file: Argon2id/XChaCha20-Poly1305 params exact, zero plaintext seed/passphrase.
	rawKeyFile, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read keyfile: %v", err)
	}
	if bytes.Contains(rawKeyFile, pass1) ||
		bytes.Contains(rawKeyFile, kp.PrivateKey.Seed()) ||
		strings.Contains(string(rawKeyFile), base64.StdEncoding.EncodeToString(kp.PrivateKey.Seed())) {
		t.Fatalf("keyfile leaked plaintext passphrase or private seed!")
	}
	var env auth.EncryptedKeyEnvelope
	if err := json.Unmarshal(rawKeyFile, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.Version != auth.KeyFormatVersion ||
		env.KeyID != "codex" ||
		env.Algorithm != "ed25519" ||
		env.Cipher != "xchacha20-poly1305" ||
		env.KDF.Name != "argon2id" ||
		env.KDF.Time != 3 ||
		env.KDF.MemoryKiB != 64*1024 ||
		env.KDF.Threads != 4 {
		t.Fatalf("unexpected envelope metadata: %+v", env)
	}
	salt1, _ := base64.StdEncoding.DecodeString(env.KDF.SaltB64)
	nonce1, _ := base64.StdEncoding.DecodeString(env.NonceB64)
	if len(salt1) != 16 || len(nonce1) != 24 {
		t.Fatalf("unexpected salt/nonce lengths: salt=%d nonce=%d", len(salt1), len(nonce1))
	}

	// Decrypt with matching passphrase.
	loaded, err := auth.LoadEncryptedKey(cfgDir, "codex", pass1)
	if err != nil {
		t.Fatalf("LoadEncryptedKey: %v", err)
	}
	if !bytes.Equal(loaded.PrivateKey, kp.PrivateKey) || !bytes.Equal(loaded.PublicKey, kp.PublicKey) {
		t.Fatalf("decrypted keypair mismatch")
	}

	// Atomic passphrase re-encryption rotates salt & nonce while preserving keypair.
	pass2 := []byte("synthetic-passphrase-beta-2")
	if err := auth.ReencryptKey(cfgDir, "codex", pass1, pass2); err != nil {
		t.Fatalf("ReencryptKey: %v", err)
	}
	// Old passphrase MUST fail closed now.
	if _, err := auth.LoadEncryptedKey(cfgDir, "codex", pass1); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for old passphrase after ReencryptKey, got %v", err)
	}
	reloaded, err := auth.LoadEncryptedKey(cfgDir, "codex", pass2)
	if err != nil {
		t.Fatalf("LoadEncryptedKey with new passphrase: %v", err)
	}
	if !bytes.Equal(reloaded.PrivateKey, kp.PrivateKey) {
		t.Fatalf("re-encrypted keypair changed private key")
	}
	var env2 auth.EncryptedKeyEnvelope
	raw2, _ := os.ReadFile(keyPath)
	_ = json.Unmarshal(raw2, &env2)
	if env2.KDF.SaltB64 == env.KDF.SaltB64 || env2.NonceB64 == env.NonceB64 {
		t.Fatalf("ReencryptKey reused salt or nonce")
	}
}

func TestAuthorizedKeysPublicOnlyAndRoomACLs(t *testing.T) {
	cfgDir := makeSecureConfigDir(t)
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	kpAll, err := auth.GenerateKeyPair("codex", now)
	if err != nil {
		t.Fatal(err)
	}
	kpProj, err := auth.GenerateKeyPair("claude-code", now)
	if err != nil {
		t.Fatal(err)
	}

	reg := auth.NewRegistry()
	if _, err := reg.Add("codex", "codex", kpAll.PublicKey, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Add("claude-code", "claude-code", kpProj.PublicKey, []string{"proj-*", "general"}, now); err != nil {
		t.Fatal(err)
	}

	regPath, err := auth.SaveRegistry(cfgDir, reg)
	if err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	fi, err := os.Stat(regPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys.json mode = %04o (err=%v), want 0600", fi.Mode().Perm(), err)
	}

	// Verify authorized_keys.json contains PUBLIC keys ONLY (zero private key bytes/fields).
	rawReg, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(rawReg)
	for _, forbidden := range []string{
		"private_key",
		"ciphertext",
		"salt_b64",
		base64.StdEncoding.EncodeToString(kpAll.PrivateKey),
		base64.StdEncoding.EncodeToString(kpAll.PrivateKey.Seed()),
		base64.StdEncoding.EncodeToString(kpProj.PrivateKey),
		base64.StdEncoding.EncodeToString(kpProj.PrivateKey.Seed()),
	} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("authorized_keys.json leaked private material substring %q", forbidden)
		}
	}

	// Verify NewVerifierFromDir works with NO keys/ subdirectory present (daemon never touches private keys).
	if _, err := os.Stat(filepath.Join(cfgDir, auth.KeysSubdir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected keys/ subdir not to exist in daemon-only dir")
	}
	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	if verifier.ActiveKeyCount() != 2 {
		t.Fatalf("ActiveKeyCount = %d, want 2", verifier.ActiveKeyCount())
	}

	// Test allowed_rooms ACL matching: wildcard "*", exact "general", prefix "proj-*", multi-room.
	signAndVerify := func(kp *auth.KeyPair, method, target string, body []byte, rooms []string) (auth.Principal, error) {
		hdr, err := auth.SignRequest(kp, method, target, body, now)
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		return verifier.VerifyRequest(auth.VerifyInput{
			Headers: hdr,
			Method:  method,
			Target:  target,
			Body:    body,
			Rooms:   rooms,
		})
	}

	// codex has default ["*"] -> allowed on any room and non-room RPCs.
	p, err := signAndVerify(kpAll, "/agentlive.v1.ChatService/Post", "any-room", []byte(`{"text":"hi"}`), []string{"any-room"})
	if err != nil || p.KeyID != "codex" || p.Fingerprint != kpAll.Fingerprint {
		t.Fatalf("codex verify failed: principal=%+v err=%v", p, err)
	}
	// Streaming Watch method check.
	if _, err := signAndVerify(kpProj, "/agentlive.v1.ChatService/Watch", "general,proj-alpha", nil, []string{"general", "proj-alpha"}); err != nil {
		t.Fatalf("claude-code allowed multi-room watch failed: %v", err)
	}
	// Disallowed room in multi-room request MUST fail closed with ErrPermissionDenied!
	if _, err := signAndVerify(kpProj, "/agentlive.v1.ChatService/Wait", "proj-alpha,secret-room", nil, []string{"proj-alpha", "secret-room"}); !errors.Is(err, auth.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for disallowed room in multi-room wait, got %v", err)
	}
}

func TestCanonicalSigningInputAndPassphrasePrecedence(t *testing.T) {
	// Golden check on exact FR-32 / ADR 0002 canonical signing string.
	body := []byte(`{"room":"alpha","text":"hello"}`)
	sum := sha256.Sum256(body)
	nonce := "0123456789abcdef0123456789abcdef"
	got, err := auth.CanonicalSigningInput("/agentlive.v1.ChatService/Post", "alpha", "1798588800000", nonce, body)
	if err != nil {
		t.Fatalf("CanonicalSigningInput: %v", err)
	}
	want := "alchat-auth-v1\n/agentlive.v1.ChatService/Post\nalpha\n1798588800000\n" + nonce + "\n" + hex.EncodeToString(sum[:])
	if string(got) != want {
		t.Fatalf("canonical input mismatch:\ngot:  %q\nwant: %q", string(got), want)
	}

	// Passphrase acquisition precedence: FD -> FILE -> ENV -> TTY -> fail closed on non-TTY.
	tmpDir := t.TempDir()
	passFile := filepath.Join(tmpDir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Real OS pipe for ALCHAT_PASSPHRASE_FD beats FILE and ENV.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wPipe.Write([]byte("from-fd\r\n"))
	_ = wPipe.Close()
	envAll := map[string]string{
		auth.EnvPassphraseFD:   strconv.Itoa(int(rPipe.Fd())),
		auth.EnvPassphraseFile: passFile,
		auth.EnvPassphrase:     "from-env",
	}
	pFD, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: func(k string) string { return envAll[k] },
		IsTTY:  func() bool { return false },
	})
	if err != nil || string(pFD) != "from-fd" {
		t.Fatalf("FD precedence got (%q, %v), want from-fd", string(pFD), err)
	}

	// 2. FILE beats ENV.
	delete(envAll, auth.EnvPassphraseFD)
	pFile, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: func(k string) string { return envAll[k] },
		IsTTY:  func() bool { return false },
	})
	if err != nil || string(pFile) != "from-file" {
		t.Fatalf("FILE precedence got (%q, %v), want from-file", string(pFile), err)
	}

	// 3. ENV beats TTY.
	delete(envAll, auth.EnvPassphraseFile)
	pEnv, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv:    func(k string) string { return envAll[k] },
		IsTTY:     func() bool { return true },
		PromptTTY: func(string) ([]byte, error) { return []byte("from-tty"), nil },
	})
	if err != nil || string(pEnv) != "from-env" {
		t.Fatalf("ENV precedence got (%q, %v), want from-env", string(pEnv), err)
	}

	// 4. TTY prompt used when TTY and no env/file/fd.
	delete(envAll, auth.EnvPassphrase)
	pTTY, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv:    func(k string) string { return envAll[k] },
		IsTTY:     func() bool { return true },
		PromptTTY: func(string) ([]byte, error) { return []byte("from-tty\n"), nil },
	})
	if err != nil || string(pTTY) != "from-tty" {
		t.Fatalf("TTY prompt got (%q, %v), want from-tty", string(pTTY), err)
	}

	// 5. Non-TTY with no source fails closed with actionable ErrPassphraseRequired.
	if _, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: func(string) string { return "" },
		IsTTY:  func() bool { return false },
	}); !errors.Is(err, auth.ErrPassphraseRequired) {
		t.Fatalf("non-TTY with no source got %v, want ErrPassphraseRequired", err)
	}
}

func TestKnownBadControlsGate4c(t *testing.T) {
	cfgDir := makeSecureConfigDir(t)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	curTime := now

	kp, err := auth.GenerateKeyPair("codex", now)
	if err != nil {
		t.Fatal(err)
	}
	realPass := []byte("real-secret-passphrase-999")
	wrongPass := []byte("wrong-secret-passphrase-000")
	keyPath, err := auth.SaveEncryptedKey(cfgDir, kp, realPass)
	if err != nil {
		t.Fatal(err)
	}

	reg := auth.NewRegistry()
	if _, err := reg.Add("codex", "codex", kp.PublicKey, []string{"proj-*"}, now); err != nil {
		t.Fatal(err)
	}
	regPath, err := auth.SaveRegistry(cfgDir, reg)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{
		Clock:         func() time.Time { return curTime },
		SkewWindow:    30 * time.Second,
		NonceTTL:      60 * time.Second,
		NonceCacheMax: 3,
	})
	if err != nil {
		t.Fatal(err)
	}

	// --- Control 1: Wrong passphrase fails closed with ZERO passphrase leakage ---
	if _, err := auth.LoadEncryptedKey(cfgDir, "codex", wrongPass); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("wrong passphrase got %v, want ErrDecryptionFailed", err)
	} else if strings.Contains(err.Error(), string(wrongPass)) || strings.Contains(err.Error(), string(realPass)) {
		t.Fatalf("error leaked passphrase: %q", err.Error())
	}

	// --- Control 2: Keyfile renamed to mismatch AAD key_id (both raw rename and rewritten key_id JSON) ---
	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	renamedPath := filepath.Join(cfgDir, auth.KeysSubdir, "imposter.key.enc")
	if err := os.WriteFile(renamedPath, rawKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "imposter", realPass); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("renamed keyfile got %v, want ErrDecryptionFailed", err)
	}
	// Even if attacker edits plaintext JSON key_id to "imposter", XChaCha20-Poly1305 AAD rejects it!
	tamperedJSON := bytes.Replace(rawKey, []byte(`"key_id": "codex"`), []byte(`"key_id": "imposter"`), 1)
	if err := os.WriteFile(renamedPath, tamperedJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "imposter", realPass); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("AAD-mismatched rewritten keyfile got %v, want ErrDecryptionFailed", err)
	}
	_ = os.Remove(renamedPath)

	// --- Control 3: Loose permissions (0644 / 0755) & symlinks all fail closed ---
	// 3a. 0644 keyfile
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "codex", realPass); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0644 keyfile got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(keyPath, 0o600)

	// 3b. Symlinked keyfile
	symKeyPath := filepath.Join(cfgDir, auth.KeysSubdir, "symkey.key.enc")
	if err := os.Symlink(keyPath, symKeyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "symkey", realPass); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("symlinked keyfile got %v, want ErrSymlinkRejected", err)
	}
	_ = os.Remove(symKeyPath)

	// 3c. 0755 keystore directory
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "codex", realPass); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0755 keystore dir got %v, want ErrInsecurePermissions", err)
	}
	if _, err := auth.LoadRegistry(cfgDir); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0755 dir on LoadRegistry got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(cfgDir, 0o700)

	// 3d. 0644 authorized_keys.json
	if err := os.Chmod(regPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Reload(); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0644 authorized_keys.json Reload got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(regPath, 0o600)

	// 3e. 0644 passphrase file & symlinked passphrase file
	pfDir := t.TempDir()
	pf := filepath.Join(pfDir, "secret.pass")
	if err := os.WriteFile(pf, []byte("file-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicitly chmod 0644 (os.WriteFile masks by process umask, e.g. 0077).
	if err := os.Chmod(pf, 0o644); err != nil {
		t.Fatal(err)
	}
	if pfi, err := os.Stat(pf); err != nil || pfi.Mode().Perm() != 0o644 {
		t.Fatalf("failed to stage 0644 passphrase file control: mode=%04o err=%v", pfi.Mode().Perm(), err)
	}
	if _, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: func(k string) string {
			if k == auth.EnvPassphraseFile {
				return pf
			}
			return ""
		},
		IsTTY: func() bool { return false },
	}); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("0644 ALCHAT_PASSPHRASE_FILE got %v, want ErrInsecurePermissions", err)
	}
	_ = os.Chmod(pf, 0o600)
	symPF := filepath.Join(pfDir, "sym.pass")
	if err := os.Symlink(pf, symPF); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: func(k string) string {
			if k == auth.EnvPassphraseFile {
				return symPF
			}
			return ""
		},
		IsTTY: func() bool { return false },
	}); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("symlinked ALCHAT_PASSPHRASE_FILE got %v, want ErrSymlinkRejected", err)
	}

	// --- Control 4: Tampered sig / method / target / body / ts / nonce all fail closed ---
	method := "/agentlive.v1.ChatService/Post"
	target := "proj-1"
	body := []byte(`{"text":"authentic"}`)
	hdr, err := auth.SignRequest(kp, method, target, body, curTime)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered signature byte.
	sigRaw, _ := base64.RawURLEncoding.DecodeString(hdr.Sig)
	sigRaw[0] ^= 0xff
	badSigHdr := hdr
	badSigHdr.Sig = base64.RawURLEncoding.EncodeToString(sigRaw)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: badSigHdr, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered sig got %v, want ErrUnauthenticated", err)
	}
	// Tampered method.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: "/agentlive.v1.ChatService/Clear", Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered method got %v, want ErrUnauthenticated", err)
	}
	// Tampered target.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: "proj-2", Body: body, Rooms: []string{"proj-2"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered target got %v, want ErrUnauthenticated", err)
	}
	// Tampered body.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: []byte(`{"text":"forged"}`), Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered body got %v, want ErrUnauthenticated", err)
	}
	// Tampered ts (shifted by 1ms without re-signing).
	badTSHdr := hdr
	badTSHdr.TS = strconv.FormatInt(curTime.UnixMilli()+1, 10)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: badTSHdr, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered ts got %v, want ErrUnauthenticated", err)
	}
	// Tampered nonce.
	badNonceHdr := hdr
	badNonceHdr.Nonce = "ffffffffffffffffffffffffffffffff"
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: badNonceHdr, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Fatalf("tampered nonce got %v, want ErrUnauthenticated", err)
	}

	// --- Control 5: Clock skew > ±30s fails closed (past and future), ±30s passes ---
	hdrPast, _ := auth.SignRequest(kp, method, target, body, curTime.Add(-31*time.Second))
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrPast, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrClockSkew) {
		t.Fatalf("expired (-31s) ts got %v, want ErrClockSkew", err)
	}
	hdrFuture, _ := auth.SignRequest(kp, method, target, body, curTime.Add(31*time.Second))
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdrFuture, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrClockSkew) {
		t.Fatalf("future (+31s) ts got %v, want ErrClockSkew", err)
	}

	// --- Control 6: Passing request + immediate replay rejection + saturated nonce cache ---
	// Original hdr is still valid (failed attempts above did NOT pollute nonce cache!).
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); err != nil {
		t.Fatalf("valid signed request failed: %v", err)
	}
	// Replay within 60s window MUST fail closed.
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrReplayDetected) {
		t.Fatalf("replayed nonce got %v, want ErrReplayDetected", err)
	}
	// Fill remaining 2 slots of NonceCacheMax=3.
	for i := 0; i < 2; i++ {
		hN, _ := auth.SignRequest(kp, method, target, body, curTime)
		if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hN, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); err != nil {
			t.Fatalf("cache fill %d failed: %v", i, err)
		}
	}
	// 4th unexpired request MUST fail closed with ErrReplayCacheFull!
	hOverflow, _ := auth.SignRequest(kp, method, target, body, curTime)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hOverflow, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrReplayCacheFull) {
		t.Fatalf("saturated nonce cache got %v, want ErrReplayCacheFull", err)
	}
	// Advance clock past 60s TTL -> expired entries prune -> new valid request succeeds!
	curTime = curTime.Add(61 * time.Second)
	hAfterTTL, _ := auth.SignRequest(kp, method, target, body, curTime)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hAfterTTL, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); err != nil {
		t.Fatalf("post-TTL request failed: %v", err)
	}

	// --- Control 7: Unknown key_id, disallowed room, and live Reload() revocation ---
	kpUnknown, _ := auth.GenerateKeyPair("rogue", curTime)
	hUnknown, _ := auth.SignRequest(kpUnknown, method, target, body, curTime)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hUnknown, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrKeyNotFound) {
		t.Fatalf("unknown key got %v, want ErrKeyNotFound", err)
	}

	// Disallowed room.
	hBadRoom, _ := auth.SignRequest(kp, method, "private-room", body, curTime)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hBadRoom, Method: method, Target: "private-room", Body: body, Rooms: []string{"private-room"}}); !errors.Is(err, auth.ErrPermissionDenied) {
		t.Fatalf("disallowed room got %v, want ErrPermissionDenied", err)
	}

	// Revoke key in authorized_keys.json and call Reload() -> next valid signed request immediately fails closed!
	if err := reg.Revoke("codex"); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Reload(); err != nil {
		t.Fatalf("Reload after revoke failed: %v", err)
	}
	hAfterRevoke, _ := auth.SignRequest(kp, method, target, body, curTime)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{Headers: hAfterRevoke, Method: method, Target: target, Body: body, Rooms: []string{"proj-1"}}); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("revoked key after Reload got %v, want ErrKeyRevoked", err)
	}

	stats := verifier.Stats()
	if stats.SuccessTotal == 0 || stats.ReplayRejectedTotal == 0 || stats.SkewRejectedTotal == 0 || stats.RevokedRejected == 0 || stats.RoomDeniedTotal == 0 {
		t.Fatalf("expected non-zero verifier counters, got %+v", stats)
	}
}

func TestVerifierConcurrencyAndLiveReloadRace(t *testing.T) {
	cfgDir := makeSecureConfigDir(t)
	var unixMS atomic.Int64
	baseTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	unixMS.Store(baseTime.UnixMilli())

	kpA, _ := auth.GenerateKeyPair("agent-a", baseTime)
	kpB, _ := auth.GenerateKeyPair("agent-b", baseTime)

	reg := auth.NewRegistry()
	_, _ = reg.Add("agent-a", "codex", kpA.PublicKey, []string{"*"}, baseTime)
	_, _ = reg.Add("agent-b", "pi", kpB.PublicKey, []string{"proj-*"}, baseTime)
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatal(err)
	}

	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{
		Clock:         func() time.Time { return time.UnixMilli(unixMS.Load()).UTC() },
		SkewWindow:    5 * time.Second,
		NonceTTL:      10 * time.Second,
		NonceCacheMax: 2048,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	// Concurrent signers + verifiers.
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			kp := kpA
			room := "general"
			if id%2 == 1 {
				kp = kpB
				room = "proj-race"
			}
			for i := 0; i < 60; i++ {
				now := time.UnixMilli(unixMS.Load()).UTC()
				body := []byte(fmt.Sprintf(`{"g":%d,"i":%d}`, id, i))
				hdr, err := auth.SignRequest(kp, "/agentlive.v1.ChatService/Post", room, body, now)
				if err != nil {
					t.Errorf("SignRequest: %v", err)
					return
				}
				_, _ = verifier.VerifyRequest(auth.VerifyInput{
					Headers: hdr,
					Method:  "/agentlive.v1.ChatService/Post",
					Target:  room,
					Body:    body,
					Rooms:   []string{room},
				})
				// Deliberate duplicate replay check under concurrency: regardless of
				// clock tick interleaving, NonceTTL >= 2*SkewWindow guarantees replay
				// fails closed (ErrReplayDetected, ErrClockSkew, or ErrKeyRevoked).
				if i%10 == 0 {
					if _, err := verifier.VerifyRequest(auth.VerifyInput{
						Headers: hdr,
						Method:  "/agentlive.v1.ChatService/Post",
						Target:  room,
						Body:    body,
						Rooms:   []string{room},
					}); !errors.Is(err, auth.ErrUnauthenticated) {
						t.Errorf("expected ErrUnauthenticated on concurrent replay, got %v", err)
					}
				}
			}
		}(g)
	}

	// Concurrent live reloads + clock advancement (+1s x 15 = +15s > 10s NonceTTL)
	// triggering real replay cache pruning concurrently with sign/verify/reload.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			if i == 7 {
				// Revoke agent-b mid-flight and reload atomically.
				reg2 := auth.NewRegistry()
				_, _ = reg2.Add("agent-a", "codex", kpA.PublicKey, []string{"*"}, baseTime)
				_, _ = reg2.Add("agent-b", "pi", kpB.PublicKey, []string{"proj-*"}, baseTime)
				_ = reg2.Revoke("agent-b")
				if _, err := auth.SaveRegistry(cfgDir, reg2); err != nil {
					t.Errorf("SaveRegistry during concurrent reload: %v", err)
				}
			}
			if err := verifier.Reload(); err != nil {
				t.Errorf("Reload #%d failed: %v", i, err)
			}
			unixMS.Add(1000)
			_ = verifier.Stats()
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()

	if stats := verifier.Stats(); stats.SuccessTotal == 0 {
		t.Fatalf("expected non-zero successful verifications, got %+v", stats)
	}

	// Confirm agent-b is revoked after concurrent reload completed.
	now := time.UnixMilli(unixMS.Load()).UTC()
	hdrB, _ := auth.SignRequest(kpB, "/agentlive.v1.ChatService/Post", "proj-race", nil, now)
	if _, err := verifier.VerifyRequest(auth.VerifyInput{
		Headers: hdrB,
		Method:  "/agentlive.v1.ChatService/Post",
		Target:  "proj-race",
		Rooms:   []string{"proj-race"},
	}); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("expected agent-b revoked after concurrent reload, got %v", err)
	}

	// Confirm key size sanity (unused ed25519 reference keeps import honest).
	if len(kpA.PublicKey) != ed25519.PublicKeySize {
		t.Fatal("unexpected key size")
	}
}

func signWithRawTS(t *testing.T, kp *auth.KeyPair, method, target, rawTS string, body []byte) auth.RequestHeaders {
	t.Helper()
	nonce, err := auth.GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	canonical, err := auth.CanonicalSigningInput(method, target, rawTS, nonce, body)
	if err != nil {
		t.Fatalf("CanonicalSigningInput: %v", err)
	}
	sig := ed25519.Sign(kp.PrivateKey, canonical)
	return auth.RequestHeaders{
		KeyID: kp.KeyID,
		TS:    rawTS,
		Nonce: nonce,
		Sig:   base64.RawURLEncoding.EncodeToString(sig),
	}
}

func TestReplayBoundaryAndVerifierConfigValidation(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	kp, err := auth.GenerateKeyPair("codex", base)
	if err != nil {
		t.Fatal(err)
	}
	reg := auth.NewRegistry()
	if _, err := reg.Add("codex", "codex", kp.PublicKey, []string{"*"}, base); err != nil {
		t.Fatal(err)
	}

	// F02: NewVerifier MUST reject NonceTTL < 2*SkewWindow and overflow-prone SkewWindow.
	badConfigs := []struct {
		name string
		cfg  auth.VerifierConfig
	}{
		{
			name: "nonce_ttl_5s_lt_2x_30s",
			cfg:  auth.VerifierConfig{SkewWindow: 30 * time.Second, NonceTTL: 5 * time.Second},
		},
		{
			name: "nonce_ttl_just_below_2x_skew",
			cfg:  auth.VerifierConfig{SkewWindow: 30 * time.Second, NonceTTL: 60*time.Second - time.Millisecond},
		},
		{
			name: "large_skew_with_default_60s_nonce_ttl",
			cfg:  auth.VerifierConfig{SkewWindow: 31 * time.Second},
		},
		{
			name: "skew_overflow_max_int64",
			cfg:  auth.VerifierConfig{SkewWindow: time.Duration(math.MaxInt64), NonceTTL: time.Duration(math.MaxInt64)},
		},
	}
	for _, tc := range badConfigs {
		if _, err := auth.NewVerifier(reg, tc.cfg); !errors.Is(err, auth.ErrInvalidArgument) {
			t.Errorf("NewVerifier(%s): got err=%v, want ErrInvalidArgument", tc.name, err)
		}
	}

	// F02: Under default SkewWindow=30s, NonceTTL=60s, a valid request signed at ts=base+30s
	// accepted at base MUST NOT be accepted a second time at base+60s or base+60s+500µs.
	curTime := base
	v, err := auth.NewVerifier(reg, auth.VerifierConfig{
		Clock: func() time.Time { return curTime },
	})
	if err != nil {
		t.Fatalf("NewVerifier default: %v", err)
	}

	method := "/agentlive.v1.ChatService/Post"
	target := "general"
	body := []byte(`{"text":"boundary-probe"}`)
	hdr, err := auth.SignRequest(kp, method, target, body, base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	// First verification at t = base succeeds (diff = +30000ms <= 30000ms).
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{target}}); err != nil {
		t.Fatalf("initial verify at base failed: %v", err)
	}

	// Exact +60.000s, +60.000500s, and +60.000999999s all share UnixMilli() == base+60000ms
	// (still within ±30000ms of ts=base+30000ms), so every replay MUST hit ErrReplayDetected!
	for _, offset := range []time.Duration{
		60 * time.Second,
		60*time.Second + 500*time.Microsecond,
		60*time.Second + 999999*time.Nanosecond,
	} {
		curTime = base.Add(offset)
		if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{target}}); !errors.Is(err, auth.ErrReplayDetected) {
			t.Fatalf("replay at base+%s got %v, want ErrReplayDetected", offset, err)
		}
	}

	// At +60.001s, now.UnixMilli() - tsMS == 30001ms > 30000ms -> rejected with ErrClockSkew,
	// and a fresh request prunes the now-expired replay entry cleanly.
	curTime = base.Add(60*time.Second + time.Millisecond)
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{target}}); !errors.Is(err, auth.ErrClockSkew) {
		t.Fatalf("replay at base+60.001s got %v, want ErrClockSkew", err)
	}
	freshHdr, err := auth.SignRequest(kp, method, target, body, curTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: freshHdr, Method: method, Target: target, Body: body, Rooms: []string{target}}); err != nil {
		t.Fatalf("fresh request after expiry failed: %v", err)
	}
	if gotSize := v.Stats().NonceCacheSize; gotSize != 1 {
		t.Fatalf("expected old nonce pruned so NonceCacheSize=1, got %d", gotSize)
	}

	// Sub-millisecond acceptance offset: accepted at base+700µs with ts=base+30s,
	// replayed at base+60s+800µs -> MUST still fail with ErrReplayDetected!
	curTime = base.Add(700 * time.Microsecond)
	hdrSub, err := auth.SignRequest(kp, method, target, body, base.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdrSub, Method: method, Target: target, Body: body, Rooms: []string{target}}); err != nil {
		t.Fatalf("sub-ms initial verify failed: %v", err)
	}
	curTime = base.Add(60*time.Second + 800*time.Microsecond)
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdrSub, Method: method, Target: target, Body: body, Rooms: []string{target}}); !errors.Is(err, auth.ErrReplayDetected) {
		t.Fatalf("sub-ms replay at base+60s+800µs got %v, want ErrReplayDetected", err)
	}
}

func TestClockSkewInt64OverflowAndExtremeTimestamps(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	curTime := base
	kp, err := auth.GenerateKeyPair("codex", base)
	if err != nil {
		t.Fatal(err)
	}
	reg := auth.NewRegistry()
	if _, err := reg.Add("codex", "codex", kp.PublicKey, []string{"*"}, base); err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(reg, auth.VerifierConfig{
		Clock: func() time.Time { return curTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	method := "/agentlive.v1.ChatService/Post"
	target := "general"
	body := []byte(`{"text":"skew-overflow-probe"}`)
	nowMS := base.UnixMilli()

	// F03: Every extreme or negative signed int64 timestamp MUST fail closed with ErrClockSkew.
	rejectCases := []struct {
		name string
		tsMS int64
	}{
		{"nowMS_minus_MinInt64_wrap", nowMS - math.MinInt64},
		{"MinInt64", math.MinInt64},
		{"MaxInt64", math.MaxInt64},
		{"zero_epoch", 0},
		{"negative_one", -1},
		{"past_boundary_minus_30001ms", nowMS - 30001},
		{"future_boundary_plus_30001ms", nowMS + 30001},
	}
	for _, tc := range rejectCases {
		hdr := signWithRawTS(t, kp, method, target, strconv.FormatInt(tc.tsMS, 10), body)
		_, err := v.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{target}})
		if !errors.Is(err, auth.ErrUnauthenticated) || !errors.Is(err, auth.ErrClockSkew) {
			t.Errorf("%s (ts=%d): got err=%v, want ErrUnauthenticated+ErrClockSkew", tc.name, tc.tsMS, err)
		}
	}

	// Exact inclusive ±30000ms boundaries still succeed.
	for _, delta := range []int64{-30000, 0, 30000} {
		hdr := signWithRawTS(t, kp, method, target, strconv.FormatInt(nowMS+delta, 10), body)
		if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdr, Method: method, Target: target, Body: body, Rooms: []string{target}}); err != nil {
			t.Errorf("valid boundary delta=%dms failed: %v", delta, err)
		}
	}

	// Even when server clock is near Unix epoch (1000ms), negative tsMS=-1 MUST still fail closed.
	curTime = time.UnixMilli(1000).UTC()
	hdrNeg := signWithRawTS(t, kp, method, target, "-1", body)
	if _, err := v.VerifyRequest(auth.VerifyInput{Headers: hdrNeg, Method: method, Target: target, Body: body, Rooms: []string{target}}); !errors.Is(err, auth.ErrClockSkew) {
		t.Errorf("negative ts=-1 near epoch got %v, want ErrClockSkew", err)
	}
}

func TestAllowsAllRoomsExplicitWildcardOnly(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		keyID   string
		rooms   []string
		wantAll bool
	}{
		{keyID: "wild-only", rooms: []string{"*"}, wantAll: true},
		{keyID: "wild-mixed", rooms: []string{"proj-*", "*"}, wantAll: true},
		{keyID: "charclass", rooms: []string{"[0az_*]*"}, wantAll: false},
		{keyID: "multiglob", rooms: []string{"0*", "a*", "z*", "_*", `\*`}, wantAll: false},
		{keyID: "prefix", rooms: []string{"proj-*"}, wantAll: false},
		{keyID: "question", rooms: []string{"?"}, wantAll: false},
		{keyID: "double-star", rooms: []string{"**"}, wantAll: false},
	}

	reg := auth.NewRegistry()
	kps := make(map[string]*auth.KeyPair, len(cases))
	for _, tc := range cases {
		kp, err := auth.GenerateKeyPair(tc.keyID, now)
		if err != nil {
			t.Fatalf("GenerateKeyPair(%q): %v", tc.keyID, err)
		}
		kps[tc.keyID] = kp
		entry, err := reg.Add(tc.keyID, "test", kp.PublicKey, tc.rooms, now)
		if err != nil {
			t.Fatalf("reg.Add(%q): %v", tc.keyID, err)
		}
		if got := entry.AllowsAllRooms(); got != tc.wantAll {
			t.Fatalf("AuthorizedKey(%q, %v).AllowsAllRooms() = %v, want %v", tc.keyID, tc.rooms, got, tc.wantAll)
		}
	}

	verifier, err := auth.NewVerifier(reg, auth.VerifierConfig{
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	for _, tc := range cases {
		hdr, err := auth.SignRequest(kps[tc.keyID], "GRPC", "/agentlive.v1.ChatService/Clear", []byte("all"), now)
		if err != nil {
			t.Fatalf("SignRequest(%q): %v", tc.keyID, err)
		}
		p, err := verifier.VerifyRequest(auth.VerifyInput{
			Headers:         hdr,
			Method:          "GRPC",
			Target:          "/agentlive.v1.ChatService/Clear",
			Body:            []byte("all"),
			RequireAllRooms: true,
		})
		if tc.wantAll {
			if err != nil {
				t.Fatalf("%s (%v): expected RequireAllRooms to succeed, got %v", tc.keyID, tc.rooms, err)
			}
			if !p.AllowsAllRooms {
				t.Fatalf("%s: expected Principal.AllowsAllRooms=true", tc.keyID)
			}
		} else {
			if !errors.Is(err, auth.ErrPermissionDenied) {
				t.Fatalf("%s (%v): expected ErrPermissionDenied for RequireAllRooms, got %v", tc.keyID, tc.rooms, err)
			}
		}
	}
}

func TestRegistryPolicyHashCanonicalAndSensitivity(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	later := now.Add(2 * time.Hour)

	kpA, err := auth.GenerateKeyPair("alpha", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair alpha: %v", err)
	}
	kpA2, err := auth.GenerateKeyPair("alpha", later)
	if err != nil {
		t.Fatalf("GenerateKeyPair alpha2: %v", err)
	}
	kpB, err := auth.GenerateKeyPair("bravo", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair bravo: %v", err)
	}
	kpC, err := auth.GenerateKeyPair("charlie", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair charlie: %v", err)
	}

	// Build two registries with different insertion orders, duplicate/unsorted
	// allowed_rooms, different harness labels, and different created_at timestamps.
	reg1 := auth.NewRegistry()
	if _, err := reg1.Add("alpha", "claude-code", kpA.PublicKey, []string{"dev-*", "general"}, now); err != nil {
		t.Fatalf("reg1 add alpha: %v", err)
	}
	if _, err := reg1.Add("bravo", "codex", kpB.PublicKey, []string{"*"}, now); err != nil {
		t.Fatalf("reg1 add bravo: %v", err)
	}

	reg2 := &auth.Registry{
		Version: auth.RegistryVersion,
		Keys: []auth.AuthorizedKey{
			{
				KeyID:        "bravo",
				Harness:      "different-label",
				PublicKeyB64: base64.StdEncoding.EncodeToString(kpB.PublicKey),
				Fingerprint:  kpB.Fingerprint,
				CreatedAt:    later.Format(auth.KeyTimestampFormat),
				AllowedRooms: []string{"*", "*"},
				Revoked:      false,
			},
			{
				KeyID:        "alpha",
				Harness:      "other-harness",
				PublicKeyB64: base64.StdEncoding.EncodeToString(kpA.PublicKey),
				Fingerprint:  kpA.Fingerprint,
				CreatedAt:    later.Format(auth.KeyTimestampFormat),
				AllowedRooms: []string{"general", "dev-*", "general"},
				Revoked:      false,
			},
		},
	}

	h1 := reg1.PolicyHash()
	h2 := reg2.PolicyHash()
	if !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("unexpected PolicyHash format: %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("PolicyHash must be canonical across key/room order and non-policy metadata:\nh1=%s\nh2=%s", h1, h2)
	}

	// Reloading minified vs pretty-printed JSON from disk produces the exact same PolicyHash.
	cfgDir := makeSecureConfigDir(t)
	regPath, err := auth.SaveRegistry(cfgDir, reg1)
	if err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}
	loadedPretty, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry pretty: %v", err)
	}
	if loadedPretty.PolicyHash() != h1 {
		t.Fatalf("loaded pretty PolicyHash mismatch: got %s want %s", loadedPretty.PolicyHash(), h1)
	}
	compact, err := json.Marshal(reg2)
	if err != nil {
		t.Fatalf("marshal compact: %v", err)
	}
	if err := os.WriteFile(regPath, compact, 0o600); err != nil {
		t.Fatalf("write compact: %v", err)
	}
	loadedCompact, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry compact: %v", err)
	}
	if loadedCompact.PolicyHash() != h1 {
		t.Fatalf("PolicyHash changed across JSON whitespace/formatting: got %s want %s", loadedCompact.PolicyHash(), h1)
	}

	// Trailing garbage in authorized_keys.json fails closed.
	if err := os.WriteFile(regPath, append(compact, []byte(`{"extra":1}`)...), 0o600); err != nil {
		t.Fatalf("write trailing garbage: %v", err)
	}
	if _, err := auth.LoadRegistry(cfgDir); !errors.Is(err, auth.ErrInvalidArgument) {
		t.Fatalf("LoadRegistry trailing garbage: expected ErrInvalidArgument, got %v", err)
	}

	// Every policy-relevant mutation MUST change PolicyHash.
	// 1. Key add.
	regAdd := auth.NewRegistry()
	_, _ = regAdd.Add("alpha", "claude-code", kpA.PublicKey, []string{"dev-*", "general"}, now)
	_, _ = regAdd.Add("bravo", "codex", kpB.PublicKey, []string{"*"}, now)
	_, _ = regAdd.Add("charlie", "pi", kpC.PublicKey, []string{"*"}, now)
	if regAdd.PolicyHash() == h1 {
		t.Fatal("PolicyHash did not change after adding a key")
	}

	// 2. Key remove.
	regRemove := auth.NewRegistry()
	_, _ = regRemove.Add("alpha", "claude-code", kpA.PublicKey, []string{"dev-*", "general"}, now)
	if regRemove.PolicyHash() == h1 {
		t.Fatal("PolicyHash did not change after removing a key")
	}

	// 3. Key rotation (public_key_b64 changed).
	regRotate := auth.NewRegistry()
	_, _ = regRotate.Add("alpha", "claude-code", kpA2.PublicKey, []string{"dev-*", "general"}, now)
	_, _ = regRotate.Add("bravo", "codex", kpB.PublicKey, []string{"*"}, now)
	if regRotate.PolicyHash() == h1 {
		t.Fatal("PolicyHash did not change after rotating a public key")
	}

	// 4. Revocation toggle.
	regRevoke := auth.NewRegistry()
	_, _ = regRevoke.Add("alpha", "claude-code", kpA.PublicKey, []string{"dev-*", "general"}, now)
	_, _ = regRevoke.Add("bravo", "codex", kpB.PublicKey, []string{"*"}, now)
	if err := regRevoke.Revoke("bravo"); err != nil {
		t.Fatalf("Revoke bravo: %v", err)
	}
	if regRevoke.PolicyHash() == h1 {
		t.Fatal("PolicyHash did not change after revoking a key")
	}

	// 5. allowed_rooms edit.
	regACL := auth.NewRegistry()
	_, _ = regACL.Add("alpha", "claude-code", kpA.PublicKey, []string{"dev-*"}, now)
	_, _ = regACL.Add("bravo", "codex", kpB.PublicKey, []string{"*"}, now)
	if regACL.PolicyHash() == h1 {
		t.Fatal("PolicyHash did not change after editing allowed_rooms")
	}
}

func TestVerifierRegistryStateReloadNotificationsAndACLHelpers(t *testing.T) {
	cfgDir := makeSecureConfigDir(t)
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	// Empty verifier starts at generation 0 with zero LoadedAt and empty hash.
	emptyV, err := auth.NewVerifier(nil, auth.VerifierConfig{Clock: clock})
	if err != nil {
		t.Fatalf("NewVerifier(nil): %v", err)
	}
	if st := emptyV.RegistryState(); st.Generation != 0 || st.Hash != "" || !st.LoadedAt.IsZero() {
		t.Fatalf("empty verifier RegistryState = %+v, want zero state", st)
	}

	kpAdmin, err := auth.GenerateKeyPair("admin", curTime)
	if err != nil {
		t.Fatalf("GenerateKeyPair admin: %v", err)
	}
	kpSand, err := auth.GenerateKeyPair("sandbox", curTime)
	if err != nil {
		t.Fatalf("GenerateKeyPair sandbox: %v", err)
	}

	reg := auth.NewRegistry()
	_, _ = reg.Add("admin", "claude-code", kpAdmin.PublicKey, []string{"*"}, curTime)
	_, _ = reg.Add("sandbox", "codex", kpSand.PublicKey, []string{"sandbox-*", "shared"}, curTime)
	regPath, err := auth.SaveRegistry(cfgDir, reg)
	if err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	v, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{Clock: clock})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}

	st1 := v.RegistryState()
	if st1.Generation != 1 || st1.Hash != reg.PolicyHash() || !st1.LoadedAt.Equal(curTime) {
		t.Fatalf("initial RegistryState = %+v, want gen=1 hash=%s loadedAt=%s", st1, reg.PolicyHash(), curTime)
	}

	// CheckKeyRooms, CheckKeyAccess, and FilterPermittedRooms.
	if err := v.CheckKeyRooms("admin", []string{"general", "ops"}); err != nil {
		t.Fatalf("admin CheckKeyRooms failed: %v", err)
	}
	if err := v.CheckKeyAccess("admin", nil, true); err != nil {
		t.Fatalf("admin CheckKeyAccess(requireAllRooms) failed: %v", err)
	}
	if err := v.CheckKeyRooms("sandbox", []string{"sandbox-1", "shared"}); err != nil {
		t.Fatalf("sandbox permitted CheckKeyRooms failed: %v", err)
	}
	if err := v.CheckKeyRooms("sandbox", []string{"sandbox-1", "secret"}); !errors.Is(err, auth.ErrPermissionDenied) {
		t.Fatalf("sandbox forbidden CheckKeyRooms = %v, want ErrPermissionDenied", err)
	}
	if err := v.CheckKeyAccess("sandbox", nil, true); !errors.Is(err, auth.ErrPermissionDenied) {
		t.Fatalf("sandbox requireAllRooms = %v, want ErrPermissionDenied", err)
	}
	if err := v.CheckKeyRooms("missing", []string{"shared"}); !errors.Is(err, auth.ErrKeyNotFound) {
		t.Fatalf("missing CheckKeyRooms = %v, want ErrKeyNotFound", err)
	}

	gotFiltered := v.FilterPermittedRooms("sandbox", []string{"ops", "sandbox-a", "general", "shared", "sandbox-b", ""})
	wantFiltered := []string{"sandbox-a", "shared", "sandbox-b"}
	if strings.Join(gotFiltered, ",") != strings.Join(wantFiltered, ",") {
		t.Fatalf("FilterPermittedRooms(sandbox) = %v, want %v", gotFiltered, wantFiltered)
	}
	if got := v.FilterPermittedRooms("missing", []string{"shared"}); len(got) != 0 {
		t.Fatalf("FilterPermittedRooms(missing) = %v, want empty", got)
	}

	// Subscribe to reload notifications via BOTH ReloadChan and OnReload.
	ch1 := v.ReloadChan()
	var (
		cbMu     sync.Mutex
		cbStates []auth.RegistryState
	)
	unsub := v.OnReload(func(s auth.RegistryState) {
		// Verify callback runs outside regMu so re-entrant queries never deadlock.
		_ = v.RegistryState()
		_ = v.FilterPermittedRooms("admin", []string{"general"})
		cbMu.Lock()
		cbStates = append(cbStates, s)
		cbMu.Unlock()
	})
	defer unsub()

	// Successful reload increments generation to 2 and notifies subscribers.
	advance(5 * time.Second)
	if err := reg.Revoke("sandbox"); err != nil {
		t.Fatalf("Revoke sandbox: %v", err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("SaveRegistry revoked: %v", err)
	}
	if err := v.Reload(); err != nil {
		t.Fatalf("Reload after revoke: %v", err)
	}

	select {
	case <-ch1:
	default:
		t.Fatal("ReloadChan was not closed on successful Reload")
	}
	st2 := v.RegistryState()
	if st2.Generation != 2 || st2.Hash != reg.PolicyHash() || st2.Hash == st1.Hash || !st2.LoadedAt.Equal(clock()) {
		t.Fatalf("post-reload RegistryState = %+v, want gen=2 hash=%s loadedAt=%s", st2, reg.PolicyHash(), clock())
	}
	cbMu.Lock()
	if len(cbStates) != 1 || cbStates[0].Generation != 2 || cbStates[0].Hash != st2.Hash {
		cbMu.Unlock()
		t.Fatalf("OnReload callback states = %+v, want 1 entry with gen=2", cbStates)
	}
	cbMu.Unlock()

	// Revoked sandbox fails CheckKeyRooms and gets zero rooms from FilterPermittedRooms.
	if err := v.CheckKeyRooms("sandbox", []string{"sandbox-1"}); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("revoked sandbox CheckKeyRooms = %v, want ErrKeyRevoked", err)
	}
	if got := v.FilterPermittedRooms("sandbox", []string{"sandbox-1", "shared"}); len(got) != 0 {
		t.Fatalf("revoked sandbox FilterPermittedRooms = %v, want empty", got)
	}

	// Known-Bad Control 6b: Failed Reloads MUST retain prior keys and RegistryState
	// unchanged and MUST NOT fire reload notifications.
	ch2 := v.ReloadChan()
	advance(5 * time.Second)
	badCases := []struct {
		name  string
		setup func()
	}{
		{
			name: "malformed_json",
			setup: func() {
				if err := os.WriteFile(regPath, []byte("{not-json"), 0o600); err != nil {
					t.Fatalf("write malformed: %v", err)
				}
			},
		},
		{
			name: "unknown_field",
			setup: func() {
				if err := os.WriteFile(regPath, []byte(`{"version":1,"keys":[],"unexpected":true}`), 0o600); err != nil {
					t.Fatalf("write unknown field: %v", err)
				}
			},
		},
		{
			name: "duplicate_key",
			setup: func() {
				dup := auth.Registry{Version: 1, Keys: []auth.AuthorizedKey{
					{KeyID: "admin", PublicKeyB64: base64.StdEncoding.EncodeToString(kpAdmin.PublicKey), Fingerprint: kpAdmin.Fingerprint, AllowedRooms: []string{"*"}},
					{KeyID: "admin", PublicKeyB64: base64.StdEncoding.EncodeToString(kpAdmin.PublicKey), Fingerprint: kpAdmin.Fingerprint, AllowedRooms: []string{"*"}},
				}}
				raw, _ := json.Marshal(dup)
				if err := os.WriteFile(regPath, raw, 0o600); err != nil {
					t.Fatalf("write duplicate: %v", err)
				}
			},
		},
		{
			name: "insecure_0644",
			setup: func() {
				if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
					t.Fatalf("SaveRegistry: %v", err)
				}
				if err := os.Chmod(regPath, 0o644); err != nil {
					t.Fatalf("chmod 0644: %v", err)
				}
			},
		},
		{
			name: "symlink",
			setup: func() {
				target := filepath.Join(t.TempDir(), "other.json")
				_ = os.WriteFile(target, []byte(`{"version":1,"keys":[]}`), 0o600)
				_ = os.Remove(regPath)
				if err := os.Symlink(target, regPath); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
	}

	for _, tc := range badCases {
		t.Run("failed_reload_"+tc.name, func(t *testing.T) {
			tc.setup()
			if err := v.Reload(); err == nil {
				t.Fatalf("%s: expected Reload error, got nil", tc.name)
			}
			if got := v.RegistryState(); got != st2 {
				t.Fatalf("%s: RegistryState mutated on failed Reload: got %+v want %+v", tc.name, got, st2)
			}
			select {
			case <-ch2:
				t.Fatalf("%s: ReloadChan closed despite failed Reload", tc.name)
			default:
			}
			cbMu.Lock()
			if len(cbStates) != 1 {
				cbMu.Unlock()
				t.Fatalf("%s: OnReload fired on failed Reload: %+v", tc.name, cbStates)
			}
			cbMu.Unlock()
			if err := v.CheckKeyRooms("admin", []string{"general"}); err != nil {
				t.Fatalf("%s: prior active admin key lost after failed Reload: %v", tc.name, err)
			}
		})
	}

	// Unsubscribe stops further callback delivery; concurrent reads/updates remain race-free.
	unsub()
	_ = os.Remove(regPath)
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatalf("restore SaveRegistry: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = v.RegistryState()
				_ = v.ReloadChan()
				_ = v.CheckKeyRooms("admin", []string{"general"})
				_ = v.FilterPermittedRooms("admin", []string{"general", "ops"})
			}
		}()
	}
	for j := 0; j < 10; j++ {
		advance(time.Millisecond)
		if err := v.UpdateRegistry(reg); err != nil {
			t.Fatalf("concurrent UpdateRegistry %d: %v", j, err)
		}
	}
	wg.Wait()

	if got := v.RegistryState().Generation; got != 12 {
		t.Fatalf("expected final generation 12, got %d", got)
	}
	cbMu.Lock()
	if len(cbStates) != 1 {
		cbMu.Unlock()
		t.Fatalf("unsubscribed OnReload callback was still invoked: %d times", len(cbStates))
	}
	cbMu.Unlock()
}
