//go:build unix

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultRevokeWaitTimeout = 5 * time.Second
	revokeStatusPollInterval = 20 * time.Millisecond
)

// afterRevokeSaveHook is nil in production and used only by internal/cli tests
// to deterministically simulate a malformed replacement authorized_keys.json
// between atomic save and SIGHUP signaling (Known-Bad Control 6b).
var afterRevokeSaveHook func(configDir, regPath string)

type csvStringListFlag struct {
	values []string
	set    bool
}

func (f *csvStringListFlag) String() string {
	return strings.Join(f.values, ",")
}

func (f *csvStringListFlag) Set(raw string) error {
	parts := strings.Split(raw, ",")
	if !f.set {
		f.values = nil
		f.set = true
	}
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return fmt.Errorf("empty room glob entry in %q", raw)
		}
		f.values = append(f.values, trimmed)
	}
	return nil
}

// RunKey executes `alchat key <gen|list|revoke|export-pub|passwd>` (PRD FR-33, FR-34).
func RunKey(args []string, ioCfg IO) int {
	ioCfg = ioCfg.normalize()
	if len(args) == 0 {
		printKeyUsage(ioCfg.Stdout)
		return 0
	}
	switch args[0] {
	case "gen":
		return runKeyGen(args[1:], ioCfg)
	case "list":
		return runKeyList(args[1:], ioCfg)
	case "revoke":
		return runKeyRevoke(args[1:], ioCfg)
	case "export-pub":
		return runKeyExportPub(args[1:], ioCfg)
	case "passwd":
		return runKeyPasswd(args[1:], ioCfg)
	case "help", "--help", "-h":
		printKeyUsage(ioCfg.Stdout)
		return 0
	default:
		fmt.Fprintf(ioCfg.Stderr, "alchat key: unknown subcommand \"%s\" (expected gen, list, revoke, export-pub, or passwd)\n", sanitizeTerminalQuoted(args[0]))
		return 1
	}
}

func printKeyUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: alchat key <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  gen         Generate and register an encrypted Ed25519 harness keypair")
	fmt.Fprintln(w, "  list        List registered public keys from authorized_keys.json")
	fmt.Fprintln(w, "  revoke      Revoke a key in authorized_keys.json (optional SIGHUP reload)")
	fmt.Fprintln(w, "  export-pub  Export public key metadata and fingerprint (never private key)")
	fmt.Fprintln(w, "  passwd      Atomically re-encrypt a private keyfile with a new passphrase")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Passphrases are NEVER accepted via CLI flags. Supply via:")
	fmt.Fprintln(w, "  ALCHAT_PASSPHRASE_FD > ALCHAT_PASSPHRASE_FILE (0600) > ALCHAT_PASSPHRASE > TTY")
}

func resolveKeyConfigDir(flagSet bool, flagVal string, ioCfg IO) (string, error) {
	if flagSet {
		trimmed := strings.TrimSpace(flagVal)
		if trimmed == "" {
			return "", errors.New("--config-dir must be non-empty")
		}
		return auth.ResolveConfigDir(trimmed, ioCfg.getenv, ioCfg.HomeDir)
	}
	return auth.ResolveConfigDir("", ioCfg.getenv, ioCfg.HomeDir)
}

func runKeyGen(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key gen", flag.ContinueOnError)

	var (
		name      string
		harness   string
		rooms     csvStringListFlag
		configDir string
		force     bool
		jsonFlag  bool
		humanFlag bool
	)
	fs.StringVar(&name, "name", "", "Key ID matching ^[a-z0-9][a-z0-9._-]{0,63}$ (required)")
	fs.StringVar(&harness, "harness", "", "Optional harness label (e.g. claude-code, codex, antigravity, pi, hermes)")
	fs.Var(&rooms, "rooms", "Allowed room glob(s), comma-separated or repeatable (default: *)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.BoolVar(&force, "force", false, "Overwrite an existing key with the same name")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	if help, ok := parseSubcommandFlags(fs, args, "key gen", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "key gen", ioCfg)
		return 1
	}
	format, err := resolveOutputFormat(jsonFlag, humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", SanitizeError(err))
		return 1
	}

	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", SanitizeError(err))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", SanitizeError(err))
		return 1
	}

	allowedRooms := rooms.values
	if len(allowedRooms) == 0 {
		allowedRooms = []string{"*"}
	}

	// Load existing public registry if present; fail closed on corrupt/insecure files.
	reg, err := loadOrInitRegistry(resolvedDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %v\n", err)
		return 1
	}

	keyPath, err := auth.KeyFilePath(resolvedDir, name)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %v\n", err)
		return 1
	}
	if !force {
		if _, exists := reg.Get(name); exists {
			fmt.Fprintf(ioCfg.Stderr, "alchat key gen: key %q already exists in %s (pass --force to overwrite)\n", name, auth.RegistryPath(resolvedDir))
			return 1
		}
		if _, statErr := os.Lstat(keyPath); statErr == nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key gen: encrypted keyfile %q already exists (pass --force to overwrite)\n", keyPath)
			return 1
		} else if !errors.Is(statErr, os.ErrNotExist) {
			fmt.Fprintf(ioCfg.Stderr, "alchat key gen: stat %q: %v\n", keyPath, statErr)
			return 1
		}
	}

	// Generate keypair and validate room globs BEFORE touching disk or prompting.
	now := time.Now().UTC()
	kp, err := auth.GenerateKeyPair(name, now)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %v\n", err)
		return 1
	}
	defer ZeroBytes(kp.PrivateKey)

	entry, err := reg.Add(name, strings.TrimSpace(harness), kp.PublicKey, allowedRooms, now)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %v\n", err)
		return 1
	}

	pass, err := ResolveCreatePassphrase(ioCfg, name)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %v\n", err)
		return 1
	}
	defer ZeroBytes(pass)

	savedKeyPath, err := auth.SaveEncryptedKey(resolvedDir, kp, pass)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: save encrypted key: %v\n", err)
		return 1
	}
	regPath, err := auth.SaveRegistry(resolvedDir, reg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: save authorized_keys.json: %v\n", err)
		return 1
	}

	if format == FormatHuman {
		fmt.Fprintf(ioCfg.Stdout, "Generated key %s (%s)\n", entry.KeyID, entry.Fingerprint)
		fmt.Fprintf(ioCfg.Stdout, "  key_file:             %s\n", savedKeyPath)
		fmt.Fprintf(ioCfg.Stdout, "  authorized_keys_file: %s\n", regPath)
		fmt.Fprintf(ioCfg.Stdout, "  allowed_rooms:        %s\n", strings.Join(entry.AllowedRooms, ","))
		return 0
	}

	out := struct {
		Status             string   `json:"status"`
		KeyID              string   `json:"key_id"`
		Harness            string   `json:"harness,omitempty"`
		PublicKeyB64       string   `json:"public_key_b64"`
		Fingerprint        string   `json:"fingerprint"`
		CreatedAt          string   `json:"created_at"`
		AllowedRooms       []string `json:"allowed_rooms"`
		Revoked            bool     `json:"revoked"`
		KeyFile            string   `json:"key_file"`
		AuthorizedKeysFile string   `json:"authorized_keys_file"`
	}{
		Status:             "ok",
		KeyID:              entry.KeyID,
		Harness:            entry.Harness,
		PublicKeyB64:       entry.PublicKeyB64,
		Fingerprint:        entry.Fingerprint,
		CreatedAt:          entry.CreatedAt,
		AllowedRooms:       entry.AllowedRooms,
		Revoked:            entry.Revoked,
		KeyFile:            savedKeyPath,
		AuthorizedKeysFile: regPath,
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: write output: %v\n", err)
		return 1
	}
	return 0
}

func runKeyList(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key list", flag.ContinueOnError)

	var (
		configDir string
		jsonFlag  bool
		humanFlag bool
	)
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	if help, ok := parseSubcommandFlags(fs, args, "key list", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "key list", ioCfg)
		return 1
	}
	format, err := resolveOutputFormat(jsonFlag, humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: %s\n", SanitizeError(err))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: %s\n", SanitizeError(err))
		return 1
	}

	reg, err := loadOrInitRegistry(resolvedDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: %v\n", err)
		return 1
	}
	keys := reg.List()
	if keys == nil {
		keys = []auth.AuthorizedKey{}
	}

	if format == FormatHuman {
		if len(keys) == 0 {
			fmt.Fprintln(ioCfg.Stdout, "No authorized keys found.")
			return 0
		}
		for _, k := range keys {
			state := "active"
			if k.Revoked {
				state = "revoked"
			}
			harnessLabel := k.Harness
			if harnessLabel == "" {
				harnessLabel = "-"
			}
			fmt.Fprintf(ioCfg.Stdout, "%s\tharness=%s\tstate=%s\trooms=%s\tfingerprint=%s\n",
				k.KeyID, harnessLabel, state, strings.Join(k.AllowedRooms, ","), k.Fingerprint)
		}
		return 0
	}

	out := struct {
		Status             string               `json:"status"`
		AuthorizedKeysFile string               `json:"authorized_keys_file"`
		Keys               []auth.AuthorizedKey `json:"keys"`
	}{
		Status:             "ok",
		AuthorizedKeysFile: auth.RegistryPath(resolvedDir),
		Keys:               keys,
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: write output: %v\n", err)
		return 1
	}
	return 0
}

type keyRevokeOutputJSON struct {
	Status             string `json:"status"`
	KeyID              string `json:"key_id"`
	Revoked            bool   `json:"revoked"`
	DiskUpdated        bool   `json:"disk_updated"`
	AuthorizedKeysFile string `json:"authorized_keys_file"`
	ReloadSignaled     bool   `json:"reload_signaled"`
	ReloadPID          int    `json:"reload_pid,omitempty"`
	WaitApplied        bool   `json:"wait_applied,omitempty"`
	Applied            bool   `json:"applied"`
	ExpectedHash       string `json:"expected_registry_hash"`
	ObservedHash       string `json:"observed_registry_hash,omitempty"`
	RegistryGeneration uint64 `json:"registry_generation,omitempty"`
	RegistryLoadedAt   string `json:"registry_loaded_at,omitempty"`
	Error              string `json:"error,omitempty"`
}

func emitKeyRevokeOutput(w io.Writer, format OutputFormat, out keyRevokeOutputJSON) error {
	if format == FormatHuman {
		fmt.Fprintf(w, "Revoked key %s\n", sanitizeTerminalInline(out.KeyID))
		fmt.Fprintf(w, "  disk_updated:         %t (%s)\n", out.DiskUpdated, sanitizeTerminalInline(out.AuthorizedKeysFile))
		if out.ReloadSignaled {
			fmt.Fprintf(w, "  reload_signaled:      true (SIGHUP -> pid %d)\n", out.ReloadPID)
		} else if out.ReloadPID > 0 {
			fmt.Fprintf(w, "  reload_signaled:      false (pid %d)\n", out.ReloadPID)
		} else {
			fmt.Fprintln(w, "  reload_signaled:      false (send SIGHUP to running alchat serve to reload immediately)")
		}
		if out.WaitApplied {
			if out.Applied {
				fmt.Fprintf(w, "  applied:              true (generation=%d loaded_at=%s)\n",
					out.RegistryGeneration, sanitizeTerminalInline(out.RegistryLoadedAt))
			} else {
				fmt.Fprintln(w, "  applied:              false")
			}
			fmt.Fprintf(w, "  expected_hash:        %s\n", sanitizeTerminalInline(out.ExpectedHash))
			if out.ObservedHash != "" {
				fmt.Fprintf(w, "  observed_hash:        %s (generation=%d loaded_at=%s)\n",
					sanitizeTerminalInline(out.ObservedHash), out.RegistryGeneration, sanitizeTerminalInline(out.RegistryLoadedAt))
			}
			if out.Error != "" {
				fmt.Fprintf(w, "  error:                %s\n", sanitizeTerminalInline(out.Error))
			}
		} else {
			fmt.Fprintf(w, "  applied:              false (not verified; pass --reload-pid <pid> --wait-applied to confirm)\n")
			fmt.Fprintf(w, "  expected_hash:        %s\n", sanitizeTerminalInline(out.ExpectedHash))
			if out.Error != "" {
				fmt.Fprintf(w, "  error:                %s\n", sanitizeTerminalInline(out.Error))
			}
		}
		return nil
	}
	return writeJSON(w, out)
}

func runKeyRevoke(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key revoke", flag.ContinueOnError)

	var (
		name        string
		configDir   string
		configPath  string
		socket      string
		keyID       string
		reloadPID   int
		waitApplied bool
		waitTimeout string
		jsonFlag    bool
		humanFlag   bool
	)
	fs.StringVar(&name, "name", "", "Key ID to revoke (required)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.StringVar(&configPath, "config", "", "Path to optional JSON config file (used with --wait-applied)")
	fs.StringVar(&socket, "socket", "", "AF_UNIX socket path for --wait-applied status verification (env: ALCHAT_SOCKET)")
	fs.StringVar(&keyID, "key", "", "Ed25519 key ID for authenticated --wait-applied status verification (env: ALCHAT_KEY)")
	fs.IntVar(&reloadPID, "reload-pid", 0, "Optional running alchat serve PID to signal with SIGHUP (required with --wait-applied)")
	fs.BoolVar(&waitApplied, "wait-applied", false, "Wait for running daemon Status to confirm updated registry_hash after SIGHUP")
	fs.StringVar(&waitTimeout, "wait-timeout", defaultRevokeWaitTimeout.String(), "Maximum wait duration for --wait-applied (seconds or Go duration, e.g. 5s, 500ms)")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	if help, ok := parseSubcommandFlags(fs, args, "key revoke", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "key revoke", ioCfg)
		return 1
	}
	format, err := resolveOutputFormat(jsonFlag, humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
		return 1
	}
	if setFlags["reload-pid"] && reloadPID <= 0 {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: --reload-pid must be a positive process ID (got %d)\n", reloadPID)
		return 1
	}
	if waitApplied && !setFlags["reload-pid"] {
		fmt.Fprintln(ioCfg.Stderr, "alchat key revoke: --wait-applied requires --reload-pid <pid> to signal SIGHUP reload")
		return 1
	}
	if setFlags["wait-timeout"] && !waitApplied {
		fmt.Fprintln(ioCfg.Stderr, "alchat key revoke: --wait-timeout requires --wait-applied")
		return 1
	}

	parsedWaitTimeout := defaultRevokeWaitTimeout
	if setFlags["wait-timeout"] {
		parsedWaitTimeout, err = parseWaitTimeout(waitTimeout)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", sanitizeTerminalInline(RedactSensitiveText(strings.ReplaceAll(err.Error(), "--timeout", "--wait-timeout"))))
			return 1
		}
		if parsedWaitTimeout <= 0 {
			fmt.Fprintln(ioCfg.Stderr, "alchat key revoke: --wait-timeout must be greater than 0")
			return 1
		}
	}

	var (
		resolvedDir string
		verifyCfg   resolvedClientConfig
		verifyConn  *chatConn
	)
	if waitApplied {
		verifyCfg, err = resolveClientConfig(clientFlagValues{
			configPath: configPath,
			configDir:  configDir,
			socket:     socket,
			keyID:      keyID,
			jsonFlag:   jsonFlag,
			humanFlag:  humanFlag,
		}, setFlags, ioCfg)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
			return 1
		}
		if verifyCfg.keyID == "" {
			fmt.Fprintln(ioCfg.Stderr, "alchat key revoke: --wait-applied requires authenticated status verification: specify --key <key_id> or ALCHAT_KEY")
			return 1
		}
		// FR-39: Status verification for --wait-applied MUST be authenticated.
		verifyCfg.insecureNoAuth = false
		resolvedDir = verifyCfg.configDir
		format = verifyCfg.format
	} else {
		if setFlags["config"] && strings.TrimSpace(configPath) == "" {
			fmt.Fprintln(ioCfg.Stderr, "alchat key revoke: --config must be non-empty")
			return 1
		}
		resolvedDir, err = resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
			return 1
		}
	}

	// Load and validate target key BEFORE unlocking or mutating disk so unknown
	// key_id or corrupt registry fails closed cleanly.
	reg, err := auth.LoadRegistry(resolvedDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
		return 1
	}
	if err := reg.Revoke(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
		return 1
	}
	expectedHash := reg.PolicyHash()

	var baselineGen uint64
	if waitApplied {
		// Unlock verification key and prepare gRPC client BEFORE writing disk so
		// missing/wrong passphrase or unknown --key fails closed without partial state.
		verifyConn, err = dialChatFn(verifyCfg, ioCfg)
		if err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", SanitizeError(err))
			return 1
		}
		defer verifyConn.Close()

		// Best-effort pre-reload baseline status check so we can assert
		// monotonic registry_generation advancement when the daemon is reachable.
		baseTimeout := parsedWaitTimeout / 4
		if baseTimeout > 300*time.Millisecond {
			baseTimeout = 300 * time.Millisecond
		}
		if baseTimeout < 50*time.Millisecond {
			baseTimeout = 50 * time.Millisecond
		}
		baseCtx, baseCancel := context.WithTimeout(context.Background(), baseTimeout)
		if baseResp, baseErr := verifyConn.client.Status(baseCtx, &agentlivev1.StatusRequest{}); baseErr == nil && baseResp.GetAuthRequired() {
			baselineGen = baseResp.GetRegistryGeneration()
		}
		baseCancel()
	}

	regPath, err := auth.SaveRegistry(resolvedDir, reg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: save authorized_keys.json: %v\n", err)
		return 1
	}
	if afterRevokeSaveHook != nil {
		afterRevokeSaveHook(resolvedDir, regPath)
	}

	out := keyRevokeOutputJSON{
		Status:             "ok",
		KeyID:              name,
		Revoked:            true,
		DiskUpdated:        true,
		AuthorizedKeysFile: regPath,
		ReloadPID:          reloadPID,
		WaitApplied:        waitApplied,
		ExpectedHash:       expectedHash,
	}

	if setFlags["reload-pid"] {
		if err := syscall.Kill(reloadPID, syscall.SIGHUP); err != nil {
			out.Status = "error"
			out.ReloadSignaled = false
			out.Applied = false
			out.Error = fmt.Sprintf("failed to send SIGHUP to pid %d: %v", reloadPID, err)
			_ = emitKeyRevokeOutput(ioCfg.Stdout, format, out)
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: key %q revoked in %s, but failed to send SIGHUP to pid %d: %v\n", name, regPath, reloadPID, err)
			return 1
		}
		out.ReloadSignaled = true
	}

	if !waitApplied {
		if err := emitKeyRevokeOutput(ioCfg.Stdout, format, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: write output: %v\n", err)
			return 1
		}
		return 0
	}

	// Poll authenticated local Status until daemon reports expectedHash with
	// monotonic registry_generation, an authentication/policy error occurs, or
	// waitTimeout elapses.
	sigCtx, stopSig, _ := signalContext()
	defer stopSig()
	defer closeConnOnCancel(sigCtx, verifyConn)()

	deadline := time.Now().Add(parsedWaitTimeout)
	var (
		lastObserved *agentlivev1.StatusResponse
		lastCallErr  error
		verifyErr    string
	)
	for {
		if sigCtx.Err() != nil {
			verifyErr = "interrupted while waiting for daemon reload verification"
			break
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		callTimeout := rem
		if callTimeout > time.Second {
			callTimeout = time.Second
		}
		rpcCtx, rpcCancel := context.WithTimeout(sigCtx, callTimeout)
		resp, callErr := verifyConn.client.Status(rpcCtx, &agentlivev1.StatusRequest{})
		rpcCancel()

		if callErr != nil {
			stCode := status.Code(callErr)
			if stCode == codes.Unauthenticated || stCode == codes.PermissionDenied {
				// Current daemon state cannot be verified once the caller's
				// verification key is rejected (e.g., self-revocation of last key).
				lastObserved = nil
				if verifyCfg.keyID == name && stCode == codes.Unauthenticated {
					verifyErr = fmt.Sprintf("daemon rejected verification key %q with Unauthenticated after reload (cannot verify effective registry_hash using the revoked key; re-verify with another active key via 'alchat status')", verifyCfg.keyID)
				} else {
					verifyErr = fmt.Sprintf("authenticated status verification failed (%s): %v", stCode, callErr)
				}
				break
			}
			lastCallErr = callErr
		} else {
			lastObserved = resp
			lastCallErr = nil
			if !resp.GetAuthRequired() {
				verifyErr = "running daemon has authentication disabled (--insecure-no-auth) and does not enforce authorized_keys.json"
				break
			}
			genOK := resp.GetRegistryGeneration() >= 1 && (baselineGen == 0 || resp.GetRegistryGeneration() > baselineGen)
			if resp.GetRegistryHash() == expectedHash && genOK {
				out.Applied = true
				out.ObservedHash = resp.GetRegistryHash()
				out.RegistryGeneration = resp.GetRegistryGeneration()
				out.RegistryLoadedAt = resp.GetRegistryLoadedAt()
				break
			}
		}

		sleepDur := revokeStatusPollInterval
		if rem = time.Until(deadline); rem <= 0 {
			break
		}
		if rem < sleepDur {
			sleepDur = rem
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-sigCtx.Done():
			timer.Stop()
			verifyErr = "interrupted while waiting for daemon reload verification"
		case <-timer.C:
		}
		if verifyErr != "" {
			break
		}
	}

	if out.Applied {
		out.Status = "ok"
		if err := emitKeyRevokeOutput(ioCfg.Stdout, format, out); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: write output: %v\n", err)
			return 1
		}
		return 0
	}

	out.Status = "unverified"
	out.Applied = false
	if lastObserved != nil {
		out.ObservedHash = lastObserved.GetRegistryHash()
		out.RegistryGeneration = lastObserved.GetRegistryGeneration()
		out.RegistryLoadedAt = lastObserved.GetRegistryLoadedAt()
	}
	if verifyErr == "" {
		if lastObserved != nil {
			verifyErr = fmt.Sprintf("timed out after %s waiting for daemon registry_hash to match expected %s (observed %s at generation %d)",
				parsedWaitTimeout, expectedHash, lastObserved.GetRegistryHash(), lastObserved.GetRegistryGeneration())
		} else if lastCallErr != nil {
			verifyErr = fmt.Sprintf("failed to reach daemon status within %s: %v", parsedWaitTimeout, lastCallErr)
		} else {
			verifyErr = fmt.Sprintf("timed out after %s verifying daemon status", parsedWaitTimeout)
		}
	}
	out.Error = verifyErr
	_ = emitKeyRevokeOutput(ioCfg.Stdout, format, out)
	fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: key %q updated on disk and SIGHUP signaled to pid %d, but effective application could not be verified: %s\n",
		name, reloadPID, sanitizeTerminalInline(verifyErr))
	return 1
}

func runKeyExportPub(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key export-pub", flag.ContinueOnError)

	var (
		name      string
		configDir string
		jsonFlag  bool
		humanFlag bool
	)
	fs.StringVar(&name, "name", "", "Key ID to export public key for (required)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	if help, ok := parseSubcommandFlags(fs, args, "key export-pub", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "key export-pub", ioCfg)
		return 1
	}
	format, err := resolveOutputFormat(jsonFlag, humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", SanitizeError(err))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", SanitizeError(err))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", SanitizeError(err))
		return 1
	}

	reg, err := auth.LoadRegistry(resolvedDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %v\n", err)
		return 1
	}
	entry, ok := reg.Get(name)
	if !ok {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %v: %q\n", auth.ErrKeyNotFound, name)
		return 1
	}

	if format == FormatHuman {
		fmt.Fprintf(ioCfg.Stdout, "key_id:        %s\n", entry.KeyID)
		if entry.Harness != "" {
			fmt.Fprintf(ioCfg.Stdout, "harness:       %s\n", entry.Harness)
		}
		fmt.Fprintf(ioCfg.Stdout, "public_key:    %s\n", entry.PublicKeyB64)
		fmt.Fprintf(ioCfg.Stdout, "fingerprint:   %s\n", entry.Fingerprint)
		fmt.Fprintf(ioCfg.Stdout, "allowed_rooms: %s\n", strings.Join(entry.AllowedRooms, ","))
		fmt.Fprintf(ioCfg.Stdout, "revoked:       %t\n", entry.Revoked)
		return 0
	}

	out := struct {
		Status       string   `json:"status"`
		KeyID        string   `json:"key_id"`
		Harness      string   `json:"harness,omitempty"`
		PublicKeyB64 string   `json:"public_key_b64"`
		Fingerprint  string   `json:"fingerprint"`
		CreatedAt    string   `json:"created_at"`
		AllowedRooms []string `json:"allowed_rooms"`
		Revoked      bool     `json:"revoked"`
	}{
		Status:       "ok",
		KeyID:        entry.KeyID,
		Harness:      entry.Harness,
		PublicKeyB64: entry.PublicKeyB64,
		Fingerprint:  entry.Fingerprint,
		CreatedAt:    entry.CreatedAt,
		AllowedRooms: entry.AllowedRooms,
		Revoked:      entry.Revoked,
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: write output: %v\n", err)
		return 1
	}
	return 0
}

func runKeyPasswd(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key passwd", flag.ContinueOnError)

	var (
		name      string
		configDir string
		jsonFlag  bool
		humanFlag bool
	)
	fs.StringVar(&name, "name", "", "Key ID to re-encrypt (required)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	if help, ok := parseSubcommandFlags(fs, args, "key passwd", ioCfg); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "key passwd", ioCfg)
		return 1
	}
	format, err := resolveOutputFormat(jsonFlag, humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", SanitizeError(err))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", SanitizeError(err))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", SanitizeError(err))
		return 1
	}

	keyPath, err := auth.KeyFilePath(resolvedDir, name)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}

	oldPass, _, err := ResolveUnlockPassphraseWithSource(resolvedDir, ioCfg, fmt.Sprintf("Enter current passphrase for key %q: ", name))
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}
	defer ZeroBytes(oldPass)

	// Verify current passphrase BEFORE requesting a new passphrase so wrong
	// passphrases fail fast without prompting or touching the keyfile.
	kp, err := auth.LoadEncryptedKey(resolvedDir, name, oldPass)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}
	fingerprint := kp.Fingerprint
	ZeroBytes(kp.PrivateKey)

	newPass, err := ResolveNewPassphrase(ioCfg, name)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}
	defer ZeroBytes(newPass)

	if err := auth.ReencryptKey(resolvedDir, name, oldPass, newPass); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}

	if format == FormatHuman {
		fmt.Fprintf(ioCfg.Stdout, "Re-encrypted key %s (%s) at %s\n", name, fingerprint, keyPath)
		return 0
	}

	out := struct {
		Status      string `json:"status"`
		KeyID       string `json:"key_id"`
		Fingerprint string `json:"fingerprint"`
		KeyFile     string `json:"key_file"`
		Reencrypted bool   `json:"reencrypted"`
	}{
		Status:      "ok",
		KeyID:       name,
		Fingerprint: fingerprint,
		KeyFile:     keyPath,
		Reencrypted: true,
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: write output: %v\n", err)
		return 1
	}
	return 0
}

// loadOrInitRegistry loads authorized_keys.json if it exists, or returns an
// empty Registry when configDir or authorized_keys.json does not yet exist.
// Existing directories or files with insecure permissions, symlinks, or corrupt
// JSON always fail closed.
func loadOrInitRegistry(configDir string) (*auth.Registry, error) {
	if _, err := os.Lstat(configDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return auth.NewRegistry(), nil
		}
		return nil, err
	}
	reg, err := auth.LoadRegistry(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return auth.NewRegistry(), nil
		}
		return nil, err
	}
	return reg, nil
}
