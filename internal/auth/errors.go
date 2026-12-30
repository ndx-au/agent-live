// Package auth implements default-ON per-harness Ed25519 request signing,
// verification, public-only authorized_keys.json management, and Argon2id +
// XChaCha20-Poly1305 encrypted private key storage for agent-live (alchat).
package auth

import "errors"

// Canonical metadata / HTTP header names for Ed25519 request authentication (FR-32).
const (
	HeaderKey   = "x-alchat-key"
	HeaderTS    = "x-alchat-ts"
	HeaderNonce = "x-alchat-nonce"
	HeaderSig   = "x-alchat-sig"

	AuthDomainSeparator = "alchat-auth-v1"
	KeyFormatVersion    = "alchat-key-v1"
)

// Environment variable names for config dir and passphrase acquisition (FR-33).
const (
	EnvConfigDir      = "ALCHAT_CONFIG_DIR"
	EnvXDGConfigHome  = "XDG_CONFIG_HOME"
	EnvPassphraseFD   = "ALCHAT_PASSPHRASE_FD"
	EnvPassphraseFile = "ALCHAT_PASSPHRASE_FILE"
	EnvPassphrase     = "ALCHAT_PASSPHRASE"
)

// Sentinel errors returned by internal/auth. Error messages never include
// passphrases or raw private key material (SEC-05).
var (
	ErrUnauthenticated     = errors.New("unauthenticated")
	ErrPermissionDenied    = errors.New("permission denied")
	ErrReplayDetected      = errors.New("replay detected")
	ErrReplayCacheFull     = errors.New("auth nonce replay cache saturated")
	ErrClockSkew           = errors.New("request timestamp outside allowed clock skew")
	ErrKeyRevoked          = errors.New("key revoked")
	ErrKeyNotFound         = errors.New("key not found")
	ErrInsecurePermissions = errors.New("insecure file or directory permissions")
	ErrSymlinkRejected     = errors.New("symlink rejected")
	ErrInvalidKeyID        = errors.New("invalid key_id")
	ErrInvalidArgument     = errors.New("invalid argument")
	ErrDecryptionFailed    = errors.New("key decryption failed")
	ErrPassphraseRequired  = errors.New("passphrase required")
)
