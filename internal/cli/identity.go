package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

// KeySource classifies how the local CLI selected its Ed25519 key_id (FR-42).
type KeySource string

const (
	KeySourceFlag    KeySource = "flag"
	KeySourceEnv     KeySource = "env"
	KeySourceRuntime KeySource = "runtime"
	KeySourceNone    KeySource = "none"
)

// FromSource classifies how the local CLI resolved (or would resolve) its
// sender/presence handle (FR-42).
type FromSource string

const (
	FromSourceFlag  FromSource = "flag"
	FromSourceEnv   FromSource = "env"
	FromSourceKeyID FromSource = "key_id"
	FromSourceNone  FromSource = "none"
)

// UnlockSource classifies the highest-precedence FR-33 credential unlock
// channel applicable to the current client invocation without disclosing
// credential contents or filesystem paths (FR-42, SEC-05, SEC-07).
// UnlockSourceWorkstationUnlockFile is part of the FR-33/FR-42 contract and is
// populated by explicit client.json workstation enrollment (FR-44).
type UnlockSource string

const (
	UnlockSourceFD                    UnlockSource = "fd"
	UnlockSourceFile                  UnlockSource = "file"
	UnlockSourceEnv                   UnlockSource = "env"
	UnlockSourceWorkstationUnlockFile UnlockSource = "workstation_unlock_file"
	UnlockSourceTTY                   UnlockSource = "tty"
	UnlockSourceNone                  UnlockSource = "none"
)

var (
	// ErrAmbiguousRuntimeIdentity indicates simultaneous runtime markers from
	// two or more distinct canonical harnesses (for example nested Codex +
	// Antigravity sessions). Callers must fail closed and never guess (FR-42).
	ErrAmbiguousRuntimeIdentity = errors.New("ambiguous runtime harness identity")

	// ErrRuntimeIdentityNotProvisioned indicates a single qualified runtime
	// harness marker matched, but that canonical key_id is not provisioned in
	// the selected keystore directory (FR-42).
	ErrRuntimeIdentityNotProvisioned = errors.New("runtime harness identity not provisioned")

	// ErrMissingAuthKey indicates that authenticated local mode is active, no
	// explicit --key or ALCHAT_KEY was provided, and no qualified runtime
	// harness marker matched in the process environment (FR-42).
	ErrMissingAuthKey = errors.New("authentication required: no --key, ALCHAT_KEY, or qualified runtime harness identity found")
)

// RuntimeIdentityError reports a fail-closed runtime identity resolution error
// using only canonical harness IDs and secret-free diagnostics (never raw env
// marker values, passphrases, or credential paths per SEC-05/SEC-07).
type RuntimeIdentityError struct {
	Err        error
	Candidates []string
	Detail     string
}

func (e *RuntimeIdentityError) Error() string {
	switch {
	case errors.Is(e.Err, ErrAmbiguousRuntimeIdentity):
		return fmt.Sprintf("ambiguous runtime harness identity: multiple harnesses detected (%s); specify --key <key_id> or set ALCHAT_KEY",
			strings.Join(e.Candidates, ", "))
	case errors.Is(e.Err, ErrRuntimeIdentityNotProvisioned):
		id := ""
		if len(e.Candidates) > 0 {
			id = e.Candidates[0]
		}
		if e.Detail != "" {
			return fmt.Sprintf("runtime harness identity %q is not provisioned (%s); run 'alchat init' or 'alchat key gen --name %s', or specify --key <key_id> or ALCHAT_KEY",
				id, e.Detail, id)
		}
		return fmt.Sprintf("runtime harness identity %q is not provisioned; run 'alchat init' or 'alchat key gen --name %s', or specify --key <key_id> or ALCHAT_KEY",
			id, id)
	default:
		if e.Detail != "" {
			return fmt.Sprintf("%v: %s", e.Err, e.Detail)
		}
		if e.Err != nil {
			return e.Err.Error()
		}
		return "runtime harness identity resolution failed"
	}
}

func (e *RuntimeIdentityError) Unwrap() error {
	return e.Err
}

// RuntimeHarnessMarker describes one empirically qualified process environment
// signal that a standalone AI agent harness sets on child tool subprocesses.
//
// Installed binaries on $PATH, config directories under $HOME, config-path env
// overrides (such as HERMES_HOME, CODEX_HOME, CLAUDE_CONFIG_DIR,
// ANTIGRAVITY_APP_DATA_DIR, PI_CODING_AGENT_DIR, OPENCODE_CONFIG_DIR), API
// keys, and keystore cardinality are strictly excluded (FR-42, SEC-07).
type RuntimeHarnessMarker struct {
	// EnvVar is the exact process environment variable name.
	EnvVar string
	// KeyID is the canonical harness key_id matching installer.StandardHarnesses().
	KeyID string
	// BoolTruthy requires a truthy boolean value ("1", "true", "yes", "on")
	// rather than any non-empty string.
	BoolTruthy bool
	// RejectNone additionally rejects the literal value "none" (case-insensitive)
	// alongside falsy booleans ("0", "false", "no", "off").
	RejectNone bool
}

// qualifiedRuntimeHarnessMarkers lists all empirically qualified standalone
// harness runtime environment markers mapped to canonical key_ids:
//
//   - claude-code: CLAUDECODE (truthy), CLAUDE_CODE_ENTRYPOINT (non-empty)
//   - codex:       CODEX_THREAD_ID (non-empty), CODEX_SANDBOX (non-empty, non-falsy, != "none")
//   - antigravity: ANTIGRAVITY_CONVERSATION_ID (non-empty), ANTIGRAVITY_AGENT (truthy),
//     ANTIGRAVITY_TRAJECTORY_ID (non-empty)
//   - pi:          PI_CODING_AGENT (truthy), PI_SESSION_ID (non-empty)
//   - hermes:      HERMES_SESSION_ID (non-empty), HERMES_SESSION_KEY (non-empty)
//   - opencode:    OPENCODE (truthy), OPENCODE_CLIENT (non-empty)
//   - cursor:      CURSOR_AGENT (truthy), CURSOR_TRACE_ID (non-empty)
//
// Multiple markers belonging to the same canonical KeyID collapse into a single
// candidate; markers belonging to different canonical KeyIDs always fail closed
// with ErrAmbiguousRuntimeIdentity.
var qualifiedRuntimeHarnessMarkers = []RuntimeHarnessMarker{
	{EnvVar: "CLAUDECODE", KeyID: "claude-code", BoolTruthy: true},
	{EnvVar: "CLAUDE_CODE_ENTRYPOINT", KeyID: "claude-code", RejectNone: true},

	{EnvVar: "CODEX_THREAD_ID", KeyID: "codex"},
	{EnvVar: "CODEX_SANDBOX", KeyID: "codex", RejectNone: true},

	{EnvVar: "ANTIGRAVITY_CONVERSATION_ID", KeyID: "antigravity"},
	{EnvVar: "ANTIGRAVITY_AGENT", KeyID: "antigravity", BoolTruthy: true},
	{EnvVar: "ANTIGRAVITY_TRAJECTORY_ID", KeyID: "antigravity"},

	{EnvVar: "PI_CODING_AGENT", KeyID: "pi", BoolTruthy: true},
	{EnvVar: "PI_SESSION_ID", KeyID: "pi"},

	{EnvVar: "HERMES_SESSION_ID", KeyID: "hermes"},
	{EnvVar: "HERMES_SESSION_KEY", KeyID: "hermes"},

	{EnvVar: "OPENCODE", KeyID: "opencode", BoolTruthy: true},
	{EnvVar: "OPENCODE_CLIENT", KeyID: "opencode", RejectNone: true},

	{EnvVar: "CURSOR_AGENT", KeyID: "cursor", BoolTruthy: true},
	{EnvVar: "CURSOR_TRACE_ID", KeyID: "cursor"},
}

// QualifiedRuntimeHarnessMarkers returns a copy of the qualified runtime
// harness marker definitions.
func QualifiedRuntimeHarnessMarkers() []RuntimeHarnessMarker {
	out := make([]RuntimeHarnessMarker, len(qualifiedRuntimeHarnessMarkers))
	copy(out, qualifiedRuntimeHarnessMarkers)
	return out
}

func markerMatchesValue(m RuntimeHarnessMarker, raw string) bool {
	val := strings.TrimSpace(raw)
	if val == "" {
		return false
	}
	lower := strings.ToLower(val)
	if m.BoolTruthy {
		switch lower {
		case "1", "true", "yes", "on":
			return true
		default:
			return false
		}
	}
	if m.RejectNone {
		switch lower {
		case "0", "false", "no", "off", "none":
			return false
		}
	}
	return true
}

// DetectRuntimeHarnessCandidates evaluates every qualified runtime marker in
// lookupEnv, collapses multiple markers for the same canonical harness into one
// candidate, and returns the deterministically sorted distinct canonical
// key_ids. It never stops at the first match and never inspects $PATH, $HOME,
// or the keystore.
func DetectRuntimeHarnessCandidates(lookupEnv func(string) (string, bool)) []string {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	seen := make(map[string]struct{})
	for _, m := range qualifiedRuntimeHarnessMarkers {
		raw, ok := lookupEnv(m.EnvVar)
		if !ok {
			continue
		}
		if markerMatchesValue(m, raw) {
			seen[m.KeyID] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(seen))
	for id := range seen {
		candidates = append(candidates, id)
	}
	sort.Strings(candidates)
	return candidates
}

// ResolveRuntimeHarnessKey resolves a local harness key_id strictly from
// qualified runtime environment markers mapped to a provisioned canonical key
// in configDir (FR-42, SEC-07).
//
// Outcomes:
//   - 0 qualified markers matched: returns ("", nil).
//   - >=2 distinct canonical harnesses matched: returns ErrAmbiguousRuntimeIdentity
//     BEFORE consulting configDir so a contradictory candidate is never silently
//     discarded merely because one harness lacks a local key.
//   - 1 canonical harness matched: verifies the encrypted keyfile exists as a
//     regular non-symlink file (and, when authorized_keys.json exists in
//     configDir, that the key is registered there) before returning (keyID, nil).
func ResolveRuntimeHarnessKey(configDir string, lookupEnv func(string) (string, bool)) (string, error) {
	candidates := DetectRuntimeHarnessCandidates(lookupEnv)
	switch len(candidates) {
	case 0:
		return "", nil
	case 1:
		candidate := candidates[0]
		if err := verifyProvisionedRuntimeKey(configDir, candidate); err != nil {
			return "", err
		}
		return candidate, nil
	default:
		return "", &RuntimeIdentityError{
			Err:        ErrAmbiguousRuntimeIdentity,
			Candidates: candidates,
		}
	}
}

func verifyProvisionedRuntimeKey(configDir, keyID string) error {
	if err := auth.ValidateKeyID(keyID); err != nil {
		return err
	}
	keyPath, err := auth.KeyFilePath(configDir, keyID)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &RuntimeIdentityError{
				Err:        ErrRuntimeIdentityNotProvisioned,
				Candidates: []string{keyID},
				Detail:     "missing encrypted keyfile",
			}
		}
		return fmt.Errorf("runtime harness identity %q: unable to inspect keystore entry: %w", keyID, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("runtime harness identity %q: %w", keyID, auth.ErrSymlinkRejected)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("runtime harness identity %q: keyfile is not a regular file", keyID)
	}

	// When authorized_keys.json is present in configDir, confirm the key is
	// registered there too (failing closed on corrupt/insecure registries).
	// Client-only keystores without an adjacent authorized_keys.json continue to
	// work and remain subject to server-side registry verification on every RPC.
	regPath := auth.RegistryPath(configDir)
	if _, statErr := os.Lstat(regPath); statErr == nil {
		reg, loadErr := auth.LoadRegistry(configDir)
		if loadErr != nil {
			return fmt.Errorf("runtime harness identity %q: load authorized_keys.json: %w", keyID, loadErr)
		}
		if _, exists := reg.Get(keyID); !exists {
			return &RuntimeIdentityError{
				Err:        ErrRuntimeIdentityNotProvisioned,
				Candidates: []string{keyID},
				Detail:     "not registered in authorized_keys.json",
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("runtime harness identity %q: inspect authorized_keys.json: %w", keyID, statErr)
	}
	return nil
}

// ClassifyUnlockSource reports the highest-precedence FR-33 credential unlock
// source applicable to the current client environment without reading or
// disclosing any secret bytes or credential file paths (FR-42, SEC-05, SEC-07).
func ClassifyUnlockSource(configDir string, insecureNoAuth bool, ioCfg IO) UnlockSource {
	if insecureNoAuth {
		return UnlockSourceNone
	}
	ioCfg = ioCfg.normalize()
	trimmedDir := strings.TrimSpace(configDir)
	return passphraseSourceToUnlockSource(auth.ClassifyPassphraseSource(auth.PassphraseOptions{
		Getenv:                 ioCfg.getenv,
		IsTTY:                  ioCfg.IsStdinTTY,
		ConfigDir:              trimmedDir,
		AllowWorkstationUnlock: trimmedDir != "",
	}))
}
