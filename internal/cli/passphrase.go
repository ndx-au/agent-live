package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

type rewrittenError struct {
	msg string
	err error
}

func (e *rewrittenError) Error() string { return e.msg }
func (e *rewrittenError) Unwrap() error { return e.err }

// Environment variable names for acquiring a new passphrase on `alchat key passwd`.
const (
	EnvNewPassphraseFD   = "ALCHAT_NEW_PASSPHRASE_FD"
	EnvNewPassphraseFile = "ALCHAT_NEW_PASSPHRASE_FILE"
	EnvNewPassphrase     = "ALCHAT_NEW_PASSPHRASE"
)

// IO holds injectable streams and environment accessors for CLI execution and testing.
type IO struct {
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	LookupEnv  func(string) (string, bool)
	HomeDir    func() (string, error)
	Geteuid    func() int
	IsWSL2     func() bool
	OpenFD     func(int) (io.ReadCloser, error)
	IsStdinTTY func() bool
	PromptTTY  func(prompt string) ([]byte, error)
	StdoutTTY  *bool // optional override for tests
}

func (ioCfg IO) normalize() IO {
	if ioCfg.Stdin == nil {
		ioCfg.Stdin = os.Stdin
	}
	if ioCfg.Stdout == nil {
		ioCfg.Stdout = os.Stdout
	}
	if ioCfg.Stderr == nil {
		ioCfg.Stderr = os.Stderr
	}
	if ioCfg.LookupEnv == nil {
		ioCfg.LookupEnv = os.LookupEnv
	}
	if ioCfg.HomeDir == nil {
		ioCfg.HomeDir = os.UserHomeDir
	}
	if ioCfg.Geteuid == nil {
		ioCfg.Geteuid = os.Geteuid
	}
	if ioCfg.IsStdinTTY == nil {
		ioCfg.IsStdinTTY = func() bool {
			return ReaderIsTerminal(ioCfg.Stdin)
		}
	}
	if ioCfg.PromptTTY == nil {
		ioCfg.PromptTTY = func(prompt string) ([]byte, error) {
			f, ok := ioCfg.Stdin.(*os.File)
			if !ok || f == nil {
				return nil, fmt.Errorf("%w: stdin is not a TTY", auth.ErrPassphraseRequired)
			}
			return ReadPasswordFromFD(int(f.Fd()), ioCfg.Stderr, prompt)
		}
	}
	return ioCfg
}

func (ioCfg IO) getenv(key string) string {
	v, ok := ioCfg.LookupEnv(key)
	if !ok {
		return ""
	}
	return v
}

func (ioCfg IO) stdoutIsTTY() bool {
	if ioCfg.StdoutTTY != nil {
		return *ioCfg.StdoutTTY
	}
	return WriterIsTerminal(ioCfg.Stdout)
}

// ZeroBytes overwrites sensitive byte buffers in place (SEC-05).
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func passphraseSourceToUnlockSource(src auth.PassphraseSource) UnlockSource {
	switch src {
	case auth.PassphraseSourceFD:
		return UnlockSourceFD
	case auth.PassphraseSourceFile:
		return UnlockSourceFile
	case auth.PassphraseSourceEnv:
		return UnlockSourceEnv
	case auth.PassphraseSourceWorkstationUnlockFile:
		return UnlockSourceWorkstationUnlockFile
	case auth.PassphraseSourceTTY:
		return UnlockSourceTTY
	default:
		return UnlockSourceNone
	}
}

// ResolveUnlockPassphrase acquires an existing key passphrase strictly following
// FR-33 steps 1-3 and TTY prompt when no managed configDir is supplied.
func ResolveUnlockPassphrase(ioCfg IO, prompt string) ([]byte, error) {
	pass, _, err := ResolveUnlockPassphraseWithSource("", ioCfg, prompt)
	return pass, err
}

// ResolveUnlockPassphraseWithSource acquires an existing key passphrase
// strictly following exact FR-33 5-step precedence:
//  1. ALCHAT_PASSPHRASE_FD
//  2. ALCHAT_PASSPHRASE_FILE (0600 owner-only regular non-symlink file)
//  3. ALCHAT_PASSPHRASE
//  4. Explicitly enrolled <configDir>/client.json workstation_unlock_file
//     (only when configDir is non-empty; resolved strictly from managed configDir)
//  5. Interactive no-echo TTY prompt (fails closed when stdin is non-TTY).
//
// Invalid or unavailable higher-priority sources fail closed without falling
// through to client.json or TTY (FR-33, FR-44, SEC-07).
func ResolveUnlockPassphraseWithSource(configDir string, ioCfg IO, prompt string) ([]byte, UnlockSource, error) {
	ioCfg = ioCfg.normalize()
	trimmedDir := strings.TrimSpace(configDir)
	pass, src, err := auth.ResolvePassphraseWithSource(auth.PassphraseOptions{
		Getenv:                 ioCfg.getenv,
		OpenFD:                 ioCfg.OpenFD,
		IsTTY:                  ioCfg.IsStdinTTY,
		PromptTTY:              ioCfg.PromptTTY,
		Prompt:                 prompt,
		ConfigDir:              trimmedDir,
		AllowWorkstationUnlock: trimmedDir != "",
	})
	return pass, passphraseSourceToUnlockSource(src), err
}

// ResolveCreatePassphrase acquires a passphrase for newly generated keys using
// strict FR-33 steps 1-3 + double-entry TTY confirmation. Strict non-enrolled
// key generation NEVER silently consumes client.json (FR-33, FR-44).
func ResolveCreatePassphrase(ioCfg IO, keyID string) ([]byte, error) {
	ioCfg = ioCfg.normalize()
	prompt := fmt.Sprintf("Enter passphrase for new key %q: ", keyID)
	confirmPrompt := fmt.Sprintf("Confirm passphrase for new key %q: ", keyID)
	return auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: ioCfg.getenv,
		OpenFD: ioCfg.OpenFD,
		IsTTY:  ioCfg.IsStdinTTY,
		PromptTTY: func(p string) ([]byte, error) {
			return promptDoubleEntry(ioCfg.PromptTTY, p, confirmPrompt)
		},
		Prompt:                 prompt,
		AllowWorkstationUnlock: false,
	})
}

// ResolveNewPassphrase acquires a replacement passphrase for `alchat key passwd`
// using the exact same secure precedence on ALCHAT_NEW_PASSPHRASE_FD >
// ALCHAT_NEW_PASSPHRASE_FILE (0600 owner-only non-symlink) >
// ALCHAT_NEW_PASSPHRASE > interactive double-entry no-echo TTY prompt.
// Replacement passphrases NEVER silently consume client.json (FR-33, FR-44).
func ResolveNewPassphrase(ioCfg IO, keyID string) ([]byte, error) {
	ioCfg = ioCfg.normalize()

	oldFD := strings.TrimSpace(ioCfg.getenv(auth.EnvPassphraseFD))
	newFD := strings.TrimSpace(ioCfg.getenv(EnvNewPassphraseFD))
	if oldFD != "" && newFD != "" && oldFD == newFD {
		return nil, fmt.Errorf("%w: %s and %s cannot reference the same file descriptor", auth.ErrInvalidArgument, auth.EnvPassphraseFD, EnvNewPassphraseFD)
	}

	mappedGetenv := func(k string) string {
		switch k {
		case auth.EnvPassphraseFD:
			return ioCfg.getenv(EnvNewPassphraseFD)
		case auth.EnvPassphraseFile:
			return ioCfg.getenv(EnvNewPassphraseFile)
		case auth.EnvPassphrase:
			return ioCfg.getenv(EnvNewPassphrase)
		default:
			return ioCfg.getenv(k)
		}
	}

	prompt := fmt.Sprintf("Enter new passphrase for key %q: ", keyID)
	confirmPrompt := fmt.Sprintf("Confirm new passphrase for key %q: ", keyID)
	pass, err := auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv: mappedGetenv,
		OpenFD: ioCfg.OpenFD,
		IsTTY:  ioCfg.IsStdinTTY,
		PromptTTY: func(p string) ([]byte, error) {
			return promptDoubleEntry(ioCfg.PromptTTY, p, confirmPrompt)
		},
		Prompt:                 prompt,
		AllowWorkstationUnlock: false,
	})
	if err != nil {
		// Rewrite env var names in error messages so diagnostics point accurately
		// to ALCHAT_NEW_PASSPHRASE_*, while preserving the full sentinel error chain
		// via Unwrap() without duplicating error prefixes.
		msg := err.Error()
		msg = strings.ReplaceAll(msg, auth.EnvPassphraseFD, EnvNewPassphraseFD)
		msg = strings.ReplaceAll(msg, auth.EnvPassphraseFile, EnvNewPassphraseFile)
		msg = strings.ReplaceAll(msg, auth.EnvPassphrase, EnvNewPassphrase)
		return nil, &rewrittenError{msg: msg, err: err}
	}
	return pass, nil
}

func promptDoubleEntry(promptFn func(string) ([]byte, error), firstPrompt, secondPrompt string) ([]byte, error) {
	first, err := promptFn(firstPrompt)
	if err != nil {
		return nil, err
	}
	second, err := promptFn(secondPrompt)
	if err != nil {
		ZeroBytes(first)
		return nil, err
	}
	defer ZeroBytes(second)

	if !bytes.Equal(first, second) {
		ZeroBytes(first)
		return nil, fmt.Errorf("%w: passphrases do not match", auth.ErrInvalidArgument)
	}
	return first, nil
}

// UnlockKey acquires the passphrase via FR-33 5-step precedence (including
// managed <configDir>/client.json when explicitly enrolled), decrypts
// <configDir>/keys/<keyID>.key.enc, and zeroes the passphrase buffer before
// returning the unlocked KeyPair.
func UnlockKey(configDir, keyID string, ioCfg IO) (*auth.KeyPair, error) {
	kp, _, err := UnlockKeyWithConfigDirs(configDir, configDir, keyID, ioCfg)
	return kp, err
}

// UnlockKeyWithConfigDirs acquires the passphrase using FR-33 5-step precedence
// with client.json strictly scoped to unlockConfigDir (isolated from arbitrary
// --config / ALCHAT_CONFIG overrides per FR-44/OPS-02), decrypts
// <keyConfigDir>/keys/<keyID>.key.enc, zeroes the passphrase buffer, and
// returns the unlocked KeyPair along with the resolved non-secret UnlockSource.
func UnlockKeyWithConfigDirs(keyConfigDir, unlockConfigDir, keyID string, ioCfg IO) (*auth.KeyPair, UnlockSource, error) {
	if err := auth.ValidateKeyID(keyID); err != nil {
		return nil, UnlockSourceNone, err
	}
	prompt := fmt.Sprintf("Enter passphrase for key %q: ", keyID)
	pass, src, err := ResolveUnlockPassphraseWithSource(unlockConfigDir, ioCfg, prompt)
	if err != nil {
		return nil, src, err
	}
	defer ZeroBytes(pass)

	kp, err := auth.LoadEncryptedKey(keyConfigDir, keyID, pass)
	if err != nil {
		return nil, src, err
	}
	return kp, src, nil
}
