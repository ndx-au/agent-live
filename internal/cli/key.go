//go:build unix

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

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
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}

	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key gen: %s\n", sanitizeTerminalInline(err.Error()))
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
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key list: %s\n", sanitizeTerminalInline(err.Error()))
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

func runKeyRevoke(args []string, ioCfg IO) int {
	fs := flag.NewFlagSet("key revoke", flag.ContinueOnError)

	var (
		name      string
		configDir string
		reloadPID int
		jsonFlag  bool
		humanFlag bool
	)
	fs.StringVar(&name, "name", "", "Key ID to revoke (required)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.IntVar(&reloadPID, "reload-pid", 0, "Optional running alchat serve PID to signal with SIGHUP")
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
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	if setFlags["reload-pid"] && reloadPID <= 0 {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: --reload-pid must be a positive process ID (got %d)\n", reloadPID)
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}

	reg, err := auth.LoadRegistry(resolvedDir)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %v\n", err)
		return 1
	}
	if err := reg.Revoke(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: %v\n", err)
		return 1
	}
	regPath, err := auth.SaveRegistry(resolvedDir, reg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: save authorized_keys.json: %v\n", err)
		return 1
	}

	reloadSignaled := false
	if setFlags["reload-pid"] {
		if err := syscall.Kill(reloadPID, syscall.SIGHUP); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: key %q revoked in %s, but failed to send SIGHUP to pid %d: %v\n", name, regPath, reloadPID, err)
			return 1
		}
		reloadSignaled = true
	}

	if format == FormatHuman {
		if reloadSignaled {
			fmt.Fprintf(ioCfg.Stdout, "Revoked key %s in %s and signaled SIGHUP to pid %d\n", name, regPath, reloadPID)
		} else {
			fmt.Fprintf(ioCfg.Stdout, "Revoked key %s in %s (send SIGHUP to running alchat serve to reload immediately)\n", name, regPath)
		}
		return 0
	}

	out := struct {
		Status             string `json:"status"`
		KeyID              string `json:"key_id"`
		Revoked            bool   `json:"revoked"`
		AuthorizedKeysFile string `json:"authorized_keys_file"`
		ReloadSignaled     bool   `json:"reload_signaled"`
		ReloadPID          int    `json:"reload_pid,omitempty"`
	}{
		Status:             "ok",
		KeyID:              name,
		Revoked:            true,
		AuthorizedKeysFile: regPath,
		ReloadSignaled:     reloadSignaled,
		ReloadPID:          reloadPID,
	}
	if err := writeJSON(ioCfg.Stdout, out); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key revoke: write output: %v\n", err)
		return 1
	}
	return 0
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
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key export-pub: %s\n", sanitizeTerminalInline(err.Error()))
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
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if err := auth.ValidateKeyID(name); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}
	resolvedDir, err := resolveKeyConfigDir(setFlags["config-dir"], configDir, ioCfg)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %s\n", sanitizeTerminalInline(err.Error()))
		return 1
	}

	keyPath, err := auth.KeyFilePath(resolvedDir, name)
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat key passwd: %v\n", err)
		return 1
	}

	oldPass, err := ResolveUnlockPassphrase(ioCfg, fmt.Sprintf("Enter current passphrase for key %q: ", name))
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
