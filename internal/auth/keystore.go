package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Argon2id + XChaCha20-Poly1305 parameters required by FR-33 / ADR 0002.
const (
	Argon2Time       uint32 = 3
	Argon2MemoryKiB  uint32 = 64 * 1024 // 64 MiB
	Argon2Threads    uint8  = 4
	Argon2SaltBytes         = 16
	XChaChaNonceSize        = chacha20poly1305.NonceSizeX // 24 bytes

	KeysSubdir         = "keys"
	KeyFileSuffix      = ".key.enc"
	AuthorizedKeysFile = "authorized_keys.json"
	KeyTimestampFormat = "2006-01-02T15:04:05.000Z"
	maxPassphraseBytes = 4096
)

// KeyPair represents an in-memory Ed25519 harness identity.
type KeyPair struct {
	KeyID       string
	PublicKey   ed25519.PublicKey
	PrivateKey  ed25519.PrivateKey
	Fingerprint string
	CreatedAt   time.Time
}

type kdfParams struct {
	Name      string `json:"name"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	SaltB64   string `json:"salt_b64"`
}

// EncryptedKeyEnvelope is the on-disk versioned JSON format for keys/<key_id>.key.enc.
type EncryptedKeyEnvelope struct {
	Version       string    `json:"version"`
	KeyID         string    `json:"key_id"`
	Algorithm     string    `json:"algorithm"`
	KDF           kdfParams `json:"kdf"`
	Cipher        string    `json:"cipher"`
	NonceB64      string    `json:"nonce_b64"`
	CiphertextB64 string    `json:"ciphertext_b64"`
	PublicKeyB64  string    `json:"public_key_b64"`
	Fingerprint   string    `json:"fingerprint"`
	CreatedAt     string    `json:"created_at"`
}

// ValidateKeyID enforces FR-32: ^[a-z0-9][a-z0-9._-]{0,63}$ without "..".
func ValidateKeyID(keyID string) error {
	if len(keyID) < 1 || len(keyID) > 64 {
		return fmt.Errorf("%w: key_id must be 1..64 bytes", ErrInvalidKeyID)
	}
	if !isLowerAlnumByte(keyID[0]) {
		return fmt.Errorf("%w: key_id must start with [a-z0-9]", ErrInvalidKeyID)
	}
	if strings.Contains(keyID, "..") {
		return fmt.Errorf("%w: key_id must not contain '..'", ErrInvalidKeyID)
	}
	for i := 0; i < len(keyID); i++ {
		c := keyID[i]
		if !isLowerAlnumByte(c) && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("%w: invalid character in key_id", ErrInvalidKeyID)
		}
	}
	return nil
}

func isLowerAlnumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// Fingerprint computes a deterministic SHA-256 fingerprint for an Ed25519 public key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// GenerateKeyPair creates a fresh Ed25519 keypair for keyID using crypto/rand.
func GenerateKeyPair(keyID string, now time.Time) (*KeyPair, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	return &KeyPair{
		KeyID:       keyID,
		PublicKey:   pub,
		PrivateKey:  priv,
		Fingerprint: Fingerprint(pub),
		CreatedAt:   now.UTC(),
	}, nil
}

// ResolveConfigDir resolves the alchat configuration directory with precedence:
// explicit override -> ALCHAT_CONFIG_DIR -> $XDG_CONFIG_HOME/alchat -> ~/.config/alchat.
func ResolveConfigDir(override string, getenv func(string) string, homeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if homeDir == nil {
		homeDir = os.UserHomeDir
	}
	if strings.TrimSpace(override) != "" {
		return filepath.Clean(override), nil
	}
	if envDir := strings.TrimSpace(getenv(EnvConfigDir)); envDir != "" {
		return filepath.Clean(envDir), nil
	}
	if xdg := strings.TrimSpace(getenv(EnvXDGConfigHome)); xdg != "" {
		return filepath.Join(filepath.Clean(xdg), "alchat"), nil
	}
	home, err := homeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("%w: unable to determine home directory for config dir", ErrInvalidArgument)
	}
	return filepath.Join(filepath.Clean(home), ".config", "alchat"), nil
}

// KeyFilePath returns <configDir>/keys/<key_id>.key.enc after validating keyID.
func KeyFilePath(configDir, keyID string) (string, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return "", err
	}
	if strings.TrimSpace(configDir) == "" {
		return "", fmt.Errorf("%w: configDir is required", ErrInvalidArgument)
	}
	return filepath.Join(configDir, KeysSubdir, keyID+KeyFileSuffix), nil
}

func keyAAD(keyID string) []byte {
	return []byte(KeyFormatVersion + ":" + keyID)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// EncryptKeyEnvelope encrypts an Ed25519 private key seed into an alchat-key-v1
// JSON envelope using Argon2id (t=3, m=64 MiB, p=4) and XChaCha20-Poly1305 with
// AAD bound to "alchat-key-v1:<key_id>".
func EncryptKeyEnvelope(kp *KeyPair, passphrase []byte) (*EncryptedKeyEnvelope, error) {
	if kp == nil {
		return nil, fmt.Errorf("%w: keypair is nil", ErrInvalidArgument)
	}
	if err := ValidateKeyID(kp.KeyID); err != nil {
		return nil, err
	}
	if len(kp.PrivateKey) != ed25519.PrivateKeySize || len(kp.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 key lengths", ErrInvalidArgument)
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("%w: passphrase must be non-empty", ErrPassphraseRequired)
	}

	salt := make([]byte, Argon2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate kdf salt: %w", err)
	}
	nonce := make([]byte, XChaChaNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate aead nonce: %w", err)
	}

	symKey := argon2.IDKey(passphrase, salt, Argon2Time, Argon2MemoryKiB, Argon2Threads, chacha20poly1305.KeySize)
	defer zeroBytes(symKey)

	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, fmt.Errorf("initialize xchacha20-poly1305: %w", err)
	}

	seed := append([]byte(nil), kp.PrivateKey.Seed()...)
	defer zeroBytes(seed)

	ct := aead.Seal(nil, nonce, seed, keyAAD(kp.KeyID))
	created := kp.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}

	return &EncryptedKeyEnvelope{
		Version:   KeyFormatVersion,
		KeyID:     kp.KeyID,
		Algorithm: "ed25519",
		KDF: kdfParams{
			Name:      "argon2id",
			Time:      Argon2Time,
			MemoryKiB: Argon2MemoryKiB,
			Threads:   Argon2Threads,
			SaltB64:   base64.StdEncoding.EncodeToString(salt),
		},
		Cipher:        "xchacha20-poly1305",
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
		PublicKeyB64:  base64.StdEncoding.EncodeToString(kp.PublicKey),
		Fingerprint:   Fingerprint(kp.PublicKey),
		CreatedAt:     created.UTC().Format(KeyTimestampFormat),
	}, nil
}

// DecryptKeyEnvelope decrypts an EncryptedKeyEnvelope for expectedKeyID.
// Both env.KeyID and XChaCha20-Poly1305 AAD ("alchat-key-v1:<expectedKeyID>")
// must match; errors never include passphrase or key material.
func DecryptKeyEnvelope(env *EncryptedKeyEnvelope, expectedKeyID string, passphrase []byte) (*KeyPair, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: envelope is nil", ErrInvalidArgument)
	}
	if err := ValidateKeyID(expectedKeyID); err != nil {
		return nil, err
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("%w: passphrase must be non-empty", ErrPassphraseRequired)
	}
	if env.Version != KeyFormatVersion {
		return nil, fmt.Errorf("%w: unsupported key version %q", ErrDecryptionFailed, env.Version)
	}
	if env.KeyID != expectedKeyID {
		return nil, fmt.Errorf("%w: key_id mismatch (file=%q, expected=%q)", ErrDecryptionFailed, env.KeyID, expectedKeyID)
	}
	if env.Algorithm != "ed25519" || env.Cipher != "xchacha20-poly1305" || env.KDF.Name != "argon2id" {
		return nil, fmt.Errorf("%w: unsupported cryptographic parameters", ErrDecryptionFailed)
	}
	if env.KDF.Time < 1 || env.KDF.MemoryKiB < 1024 || env.KDF.MemoryKiB > 1024*1024 || env.KDF.Threads < 1 {
		return nil, fmt.Errorf("%w: invalid argon2id parameters", ErrDecryptionFailed)
	}

	salt, err := base64.StdEncoding.DecodeString(env.KDF.SaltB64)
	if err != nil || len(salt) != Argon2SaltBytes {
		return nil, fmt.Errorf("%w: malformed kdf salt", ErrDecryptionFailed)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil || len(nonce) != XChaChaNonceSize {
		return nil, fmt.Errorf("%w: malformed aead nonce", ErrDecryptionFailed)
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ct) < chacha20poly1305.Overhead+ed25519.SeedSize {
		return nil, fmt.Errorf("%w: malformed ciphertext", ErrDecryptionFailed)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(env.PublicKeyB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: malformed public key", ErrDecryptionFailed)
	}

	symKey := argon2.IDKey(passphrase, salt, env.KDF.Time, env.KDF.MemoryKiB, env.KDF.Threads, chacha20poly1305.KeySize)
	defer zeroBytes(symKey)

	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, fmt.Errorf("%w: aead init failed", ErrDecryptionFailed)
	}

	// Authenticate with AAD bound to expectedKeyID (blocks renamed/rewritten keyfiles).
	seed, err := aead.Open(nil, nonce, ct, keyAAD(expectedKeyID))
	if err != nil {
		return nil, fmt.Errorf("%w: wrong passphrase or tampered keyfile", ErrDecryptionFailed)
	}
	defer zeroBytes(seed)

	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: unexpected decrypted seed length", ErrDecryptionFailed)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(pub, pubBytes) {
		return nil, fmt.Errorf("%w: decrypted public key mismatch", ErrDecryptionFailed)
	}

	createdAt, _ := time.Parse(KeyTimestampFormat, env.CreatedAt)
	return &KeyPair{
		KeyID:       expectedKeyID,
		PublicKey:   pub,
		PrivateKey:  priv,
		Fingerprint: Fingerprint(pub),
		CreatedAt:   createdAt,
	}, nil
}

// SaveEncryptedKey persists an encrypted Ed25519 keypair atomically to
// <configDir>/keys/<key_id>.key.enc (mode 0600 inside 0700 directories).
func SaveEncryptedKey(configDir string, kp *KeyPair, passphrase []byte) (string, error) {
	if err := ensureSecureDir(configDir); err != nil {
		return "", err
	}
	keysDir := filepath.Join(configDir, KeysSubdir)
	if err := ensureSecureDir(keysDir); err != nil {
		return "", err
	}
	keyPath, err := KeyFilePath(configDir, kp.KeyID)
	if err != nil {
		return "", err
	}
	env, err := EncryptKeyEnvelope(kp, passphrase)
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal encrypted key envelope: %w", err)
	}
	raw = append(raw, '\n')
	if err := writeSecureFileAtomic(keyPath, raw); err != nil {
		return "", err
	}
	return keyPath, nil
}

// LoadEncryptedKey validates keystore directory & file permissions (0700 / 0600,
// non-symlink, owner-only) and decrypts <configDir>/keys/<key_id>.key.enc.
func LoadEncryptedKey(configDir, keyID string, passphrase []byte) (*KeyPair, error) {
	if err := ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	if err := validateSecureDir(configDir); err != nil {
		return nil, err
	}
	keysDir := filepath.Join(configDir, KeysSubdir)
	if err := validateSecureDir(keysDir); err != nil {
		return nil, err
	}
	keyPath, err := KeyFilePath(configDir, keyID)
	if err != nil {
		return nil, err
	}
	raw, err := readSecureFile(keyPath)
	if err != nil {
		return nil, err
	}
	var env EncryptedKeyEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: invalid keyfile json: %v", ErrDecryptionFailed, err)
	}
	return DecryptKeyEnvelope(&env, keyID, passphrase)
}

// ReencryptKey decrypts <configDir>/keys/<key_id>.key.enc with oldPassphrase
// and atomically re-encrypts it with newPassphrase (fresh salt & nonce).
func ReencryptKey(configDir, keyID string, oldPassphrase, newPassphrase []byte) error {
	if len(newPassphrase) == 0 {
		return fmt.Errorf("%w: new passphrase must be non-empty", ErrPassphraseRequired)
	}
	kp, err := LoadEncryptedKey(configDir, keyID, oldPassphrase)
	if err != nil {
		return err
	}
	defer zeroBytes(kp.PrivateKey)
	_, err = SaveEncryptedKey(configDir, kp, newPassphrase)
	return err
}

// PassphraseSource classifies which FR-33 credential channel supplied (or would
// supply) a keystore passphrase without disclosing secret bytes or file paths
// (FR-33, FR-42, SEC-07).
type PassphraseSource string

const (
	PassphraseSourceFD                    PassphraseSource = "fd"
	PassphraseSourceFile                  PassphraseSource = "file"
	PassphraseSourceEnv                   PassphraseSource = "env"
	PassphraseSourceWorkstationUnlockFile PassphraseSource = "workstation_unlock_file"
	PassphraseSourceTTY                   PassphraseSource = "tty"
	PassphraseSourceNone                  PassphraseSource = "none"
)

// PassphraseOptions configures passphrase acquisition precedence (FR-33):
//  1. ALCHAT_PASSPHRASE_FD
//  2. ALCHAT_PASSPHRASE_FILE (strict 0600 owner-only regular non-symlink file)
//  3. ALCHAT_PASSPHRASE
//  4. Explicitly enrolled <ConfigDir>/client.json workstation_unlock_file
//     (only when AllowWorkstationUnlock is true and ConfigDir is non-empty)
//  5. Interactive TTY prompt callback (fails closed when non-TTY).
type PassphraseOptions struct {
	Getenv                 func(string) string
	OpenFD                 func(fd int) (io.ReadCloser, error)
	IsTTY                  func() bool
	PromptTTY              func(prompt string) ([]byte, error)
	Prompt                 string
	ConfigDir              string
	AllowWorkstationUnlock bool
}

func defaultIsTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func defaultOpenFD(fd int) (io.ReadCloser, error) {
	if fd < 0 {
		return nil, fmt.Errorf("%w: invalid file descriptor %d", ErrInvalidArgument, fd)
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("fd:%d", fd))
	if f == nil {
		return nil, fmt.Errorf("%w: invalid file descriptor %d", ErrInvalidArgument, fd)
	}
	return f, nil
}

func trimSingleTrailingNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	return b
}

// ResolvePassphrase acquires a keystore passphrase following FR-33 precedence.
// It never reads passphrases from CLI argv and never echoes passphrase bytes in errors.
func ResolvePassphrase(opts PassphraseOptions) ([]byte, error) {
	pass, _, err := ResolvePassphraseWithSource(opts)
	return pass, err
}

// ResolvePassphraseWithSource acquires a keystore passphrase following exact
// FR-33 5-step precedence and reports the resolved PassphraseSource without
// disclosing secret bytes or credential file paths. An invalid or unavailable
// explicitly selected source always fails closed without falling through to
// weaker channels (FR-33, FR-44, SEC-07).
func ResolvePassphraseWithSource(opts PassphraseOptions) ([]byte, PassphraseSource, error) {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	openFD := opts.OpenFD
	if openFD == nil {
		openFD = defaultOpenFD
	}
	isTTY := opts.IsTTY
	if isTTY == nil {
		isTTY = defaultIsTTY
	}

	// 1. ALCHAT_PASSPHRASE_FD
	if fdStr := strings.TrimSpace(getenv(EnvPassphraseFD)); fdStr != "" {
		fd, err := strconv.Atoi(fdStr)
		if err != nil || fd < 0 {
			return nil, PassphraseSourceFD, fmt.Errorf("%w: %s must be a non-negative integer", ErrInvalidArgument, EnvPassphraseFD)
		}
		rc, err := openFD(fd)
		if err != nil {
			return nil, PassphraseSourceFD, fmt.Errorf("open %s: %w", EnvPassphraseFD, err)
		}
		defer rc.Close()
		raw, err := io.ReadAll(io.LimitReader(rc, maxPassphraseBytes+1))
		if err != nil {
			return nil, PassphraseSourceFD, fmt.Errorf("read %s: %w", EnvPassphraseFD, err)
		}
		if len(raw) > maxPassphraseBytes {
			zeroBytes(raw)
			return nil, PassphraseSourceFD, fmt.Errorf("%w: passphrase from %s exceeds maximum size", ErrInvalidArgument, EnvPassphraseFD)
		}
		pass := trimSingleTrailingNewline(raw)
		if len(pass) == 0 {
			return nil, PassphraseSourceFD, fmt.Errorf("%w: empty passphrase from %s", ErrPassphraseRequired, EnvPassphraseFD)
		}
		return pass, PassphraseSourceFD, nil
	}

	// 2. ALCHAT_PASSPHRASE_FILE (strict 0600 non-symlink owner-only file)
	if filePath := strings.TrimSpace(getenv(EnvPassphraseFile)); filePath != "" {
		raw, err := readSecureFile(filePath)
		if err != nil {
			return nil, PassphraseSourceFile, fmt.Errorf("read %s: %w", EnvPassphraseFile, err)
		}
		if len(raw) > maxPassphraseBytes {
			zeroBytes(raw)
			return nil, PassphraseSourceFile, fmt.Errorf("%w: passphrase from %s exceeds maximum size", ErrInvalidArgument, EnvPassphraseFile)
		}
		pass := trimSingleTrailingNewline(raw)
		if len(pass) == 0 {
			return nil, PassphraseSourceFile, fmt.Errorf("%w: empty passphrase in %s", ErrPassphraseRequired, EnvPassphraseFile)
		}
		return pass, PassphraseSourceFile, nil
	}

	// 3. ALCHAT_PASSPHRASE
	if envPass := getenv(EnvPassphrase); envPass != "" {
		pass := []byte(envPass)
		if len(pass) > maxPassphraseBytes {
			zeroBytes(pass)
			return nil, PassphraseSourceEnv, fmt.Errorf("%w: %s exceeds maximum size", ErrInvalidArgument, EnvPassphrase)
		}
		return pass, PassphraseSourceEnv, nil
	}

	// 4. Explicitly enrolled <ConfigDir>/client.json workstation_unlock_file
	// (strictly resolved from managed ConfigDir, never arbitrary --config).
	if opts.AllowWorkstationUnlock && strings.TrimSpace(opts.ConfigDir) != "" {
		cfg, err := LoadClientConfig(opts.ConfigDir)
		if err == nil {
			pass, readErr := ReadWorkstationUnlockFile(cfg.WorkstationUnlockFile)
			if readErr != nil {
				return nil, PassphraseSourceWorkstationUnlockFile, readErr
			}
			return pass, PassphraseSourceWorkstationUnlockFile, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, PassphraseSourceWorkstationUnlockFile, err
		}
	}

	// 5. Interactive TTY prompt (fails closed if non-TTY)
	if isTTY() && opts.PromptTTY != nil {
		prompt := opts.Prompt
		if prompt == "" {
			prompt = "Enter alchat key passphrase: "
		}
		pass, err := opts.PromptTTY(prompt)
		if err != nil {
			return nil, PassphraseSourceTTY, err
		}
		pass = trimSingleTrailingNewline(pass)
		if len(pass) == 0 {
			return nil, PassphraseSourceTTY, fmt.Errorf("%w: empty passphrase", ErrPassphraseRequired)
		}
		return pass, PassphraseSourceTTY, nil
	}

	return nil, PassphraseSourceNone, fmt.Errorf("%w: no passphrase source available (stdin is not a TTY; set %s, %s, or %s)",
		ErrPassphraseRequired, EnvPassphraseFD, EnvPassphraseFile, EnvPassphrase)
}

// ClassifyPassphraseSource reports the highest-precedence FR-33 credential
// channel applicable to opts without reading or disclosing any secret bytes
// or credential file paths (FR-33, FR-42, SEC-07).
func ClassifyPassphraseSource(opts PassphraseOptions) PassphraseSource {
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	isTTY := opts.IsTTY
	if isTTY == nil {
		isTTY = defaultIsTTY
	}

	if strings.TrimSpace(getenv(EnvPassphraseFD)) != "" {
		return PassphraseSourceFD
	}
	if strings.TrimSpace(getenv(EnvPassphraseFile)) != "" {
		return PassphraseSourceFile
	}
	if getenv(EnvPassphrase) != "" {
		return PassphraseSourceEnv
	}
	if opts.AllowWorkstationUnlock && strings.TrimSpace(opts.ConfigDir) != "" {
		if _, err := LoadClientConfig(opts.ConfigDir); err == nil {
			return PassphraseSourceWorkstationUnlockFile
		}
	}
	if isTTY() {
		return PassphraseSourceTTY
	}
	return PassphraseSourceNone
}

// IsInsecurePermissions reports whether err represents a file/dir permission or symlink violation.
func IsInsecurePermissions(err error) bool {
	return errors.Is(err, ErrInsecurePermissions) || errors.Is(err, ErrSymlinkRejected)
}
