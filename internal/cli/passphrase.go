package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

// Environment variable names for acquiring a new passphrase on `alchat key passwd`.
const (
	EnvNewPassphraseFD   = "ALCHAT_NEW_PASSPHRASE_FD"
	EnvNewPassphraseFile = "ALCHAT_NEW_PASSPHRASE_FILE"
	EnvNewPassphrase     = "ALCHAT_NEW_PASSPHRASE"
)

// IO holds injectable streams and environment accessors for CLI execution and testing.
type IO struct {
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	LookupEnv func(string) (string, bool)
	HomeDir   func() (string, error)
	Geteuid   func() int
	IsWSL2    func() bool
	OpenFD    func(int) (io.ReadCloser, error)
	IsStdinTTY func() bool
	PromptTTY func(prompt string) ([]byte, error)
	StdoutTTY *bool // optional override for tests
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

// ResolveUnlockPassphrase acquires an existing key passphrase strictly following
// FR-33 precedence:
//  1. ALCHAT_PASSPHRASE_FD
//  2. ALCHAT_PASSPHRASE_FILE (0600 owner-only regular non-symlink file)
//  3. ALCHAT_PASSPHRASE
//  4. Interactive no-echo TTY prompt (fails closed when stdin is non-TTY).
func ResolveUnlockPassphrase(ioCfg IO, prompt string) ([]byte, error) {
	ioCfg = ioCfg.normalize()
	return auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv:    ioCfg.getenv,
		OpenFD:    ioCfg.OpenFD,
		IsTTY:     ioCfg.IsStdinTTY,
		PromptTTY: ioCfg.PromptTTY,
		Prompt:    prompt,
	})
}

// ResolveCreatePassphrase acquires a passphrase for newly generated keys using
// FR-33 precedence, adding double-entry confirmation when prompting on a TTY.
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
		Prompt: prompt,
	})
}

// ResolveNewPassphrase acquires a replacement passphrase for `alchat key passwd`
// using the exact same secure precedence on ALCHAT_NEW_PASSPHRASE_FD >
// ALCHAT_NEW_PASSPHRASE_FILE (0600 owner-only non-symlink) >
// ALCHAT_NEW_PASSPHRASE > interactive double-entry no-echo TTY prompt.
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
		Prompt: prompt,
	})
	if err != nil {
		// Rewrite env var names in error messages so diagnostics point accurately to ALCHAT_NEW_PASSPHRASE_*.
		msg := err.Error()
		msg = strings.ReplaceAll(msg, auth.EnvPassphraseFD, EnvNewPassphraseFD)
		msg = strings.ReplaceAll(msg, auth.EnvPassphraseFile, EnvNewPassphraseFile)
		msg = strings.ReplaceAll(msg, auth.EnvPassphrase, EnvNewPassphrase)
		if errors.Is(err, auth.ErrPassphraseRequired) {
			return nil, fmt.Errorf("%w: %s", auth.ErrPassphraseRequired, strings.TrimPrefix(msg, auth.ErrPassphraseRequired.Error()+": "))
		}
		if errors.Is(err, auth.ErrInsecurePermissions) {
			return nil, fmt.Errorf("%w: %s", auth.ErrInsecurePermissions, msg)
		}
		if errors.Is(err, auth.ErrSymlinkRejected) {
			return nil, fmt.Errorf("%w: %s", auth.ErrSymlinkRejected, msg)
		}
		return nil, errors.New(msg)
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

// UnlockKey acquires the passphrase via FR-33 precedence, decrypts
// <configDir>/keys/<keyID>.key.enc, and zeroes the passphrase buffer before
// returning the unlocked KeyPair.
func UnlockKey(configDir, keyID string, ioCfg IO) (*auth.KeyPair, error) {
	if err := auth.ValidateKeyID(keyID); err != nil {
		return nil, err
	}
	prompt := fmt.Sprintf("Enter passphrase for key %q: ", keyID)
	pass, err := ResolveUnlockPassphrase(ioCfg, prompt)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(pass)

	return auth.LoadEncryptedKey(configDir, keyID, pass)
}
