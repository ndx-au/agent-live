package installer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

// Sentinel errors returned by internal/installer. Error strings never include
// passphrases or raw private key material (SEC-05).
var (
	ErrNoHarnessesSelected = errors.New("no harnesses selected")
	ErrKeyAlreadyExists    = errors.New("key already exists")
	ErrSelectionCancelled  = errors.New("selection cancelled")
	ErrUnsupportedPlatform = errors.New("unsupported platform")
	ErrInvalidOption       = errors.New("invalid option")
)

// Options configures one invocation of the harness-scanning installer.
type Options struct {
	Scanner          Scanner
	ConfigDir        string
	Harnesses        []string
	AllDetected      bool
	NonInteractive   bool
	AllowedRooms     []string
	Force            bool
	InstallService   bool
	ServiceScope     ServiceScope
	ServiceDir       string
	ServiceInstaller ServiceInstaller
	BinaryPath       string
	SocketPath       string

	Stdin      io.Reader
	PromptOut  io.Writer
	LookupEnv  func(string) (string, bool)
	HomeDir    func() (string, error)
	OpenFD     func(int) (io.ReadCloser, error)
	IsStdinTTY func() bool
	PromptTTY  func(prompt string) ([]byte, error)
	Now        func() time.Time
	GOOS       string
}

// UsageSnippet holds safe copy-pasteable invocation guidance for a provisioned
// harness key. It never includes passphrases or private key bytes (SEC-05).
type UsageSnippet struct {
	KeyID         string `json:"key_id"`
	ConfigDir     string `json:"config_dir"`
	EnvExample    string `json:"env_example"`
	StatusCommand string `json:"status_command"`
	SayCommand    string `json:"say_command"`
}

// ProvisionedKey summarizes one newly generated encrypted Ed25519 harness keypair
// using public metadata only.
type ProvisionedKey struct {
	KeyID        string       `json:"key_id"`
	Harness      string       `json:"harness,omitempty"`
	PublicKeyB64 string       `json:"public_key_b64"`
	Fingerprint  string       `json:"fingerprint"`
	CreatedAt    string       `json:"created_at"`
	AllowedRooms []string     `json:"allowed_rooms"`
	KeyFile      string       `json:"key_file"`
	Usage        UsageSnippet `json:"usage"`
}

// Result is the structured summary returned by Run (safe for JSON serialization).
type Result struct {
	Status             string                `json:"status"`
	ConfigDir          string                `json:"config_dir"`
	AuthorizedKeysFile string                `json:"authorized_keys_file,omitempty"`
	DetectedHarnesses  []DetectedHarness     `json:"detected_harnesses"`
	SelectedHarnesses  []string              `json:"selected_harnesses"`
	Provisioned        []ProvisionedKey      `json:"provisioned"`
	Service            *ServiceInstallResult `json:"service,omitempty"`
}

// Run executes the full harness scan, harness selection (interactive or
// scripted), encrypted Ed25519 key generation & public-only registry update,
// usage snippet generation, and optional OS service installation.
func Run(opts Options) (*Result, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	getenv := func(k string) string {
		v, ok := lookupEnv(k)
		if !ok {
			return ""
		}
		return v
	}
	homeDirFn := opts.HomeDir
	if homeDirFn == nil {
		homeDirFn = os.UserHomeDir
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	goos := strings.ToLower(strings.TrimSpace(opts.GOOS))
	if goos == "" {
		goos = strings.ToLower(strings.TrimSpace(opts.Scanner.TargetGOOS()))
	}
	if goos == "" {
		goos = runtime.GOOS
	}

	// Validate explicit options BEFORE probing or prompting.
	if strings.TrimSpace(opts.ServiceDir) != "" && !opts.InstallService {
		return nil, fmt.Errorf("%w: --service-dir requires --install-service", ErrInvalidOption)
	}
	if strings.TrimSpace(string(opts.ServiceScope)) != "" && !opts.InstallService {
		return nil, fmt.Errorf("%w: --service-scope requires --install-service", ErrInvalidOption)
	}
	var resolvedScope ServiceScope
	if opts.InstallService {
		var err error
		resolvedScope, err = ParseServiceScope(string(opts.ServiceScope), goos)
		if err != nil {
			return nil, err
		}
	}

	explicitTargets := make([]SelectionTarget, 0, len(opts.Harnesses))
	seenExplicit := make(map[string]struct{}, len(opts.Harnesses))
	for _, raw := range opts.Harnesses {
		id := strings.TrimSpace(raw)
		if err := auth.ValidateKeyID(id); err != nil {
			return nil, err
		}
		if _, dup := seenExplicit[id]; dup {
			continue
		}
		seenExplicit[id] = struct{}{}
		explicitTargets = append(explicitTargets, targetForKeyID(id))
	}

	allowedRooms, err := validateRoomGlobs(opts.AllowedRooms)
	if err != nil {
		return nil, err
	}

	configDir, err := auth.ResolveConfigDir(opts.ConfigDir, getenv, homeDirFn)
	if err != nil {
		return nil, err
	}
	configDir, err = filepath.Abs(configDir)
	if err != nil {
		return nil, fmt.Errorf("resolve config directory %q: %w", configDir, err)
	}

	var (
		resolvedBinPath    string
		resolvedSockPath   string
		resolvedServiceDir string
	)
	if opts.InstallService {
		resolvedBinPath = strings.TrimSpace(opts.BinaryPath)
		if resolvedBinPath == "" {
			if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
				resolvedBinPath = exe
			} else {
				resolvedBinPath = "/usr/local/bin/alchat"
			}
		}
		resolvedBinPath, err = filepath.Abs(resolvedBinPath)
		if err != nil {
			return nil, fmt.Errorf("resolve binary path %q: %w", resolvedBinPath, err)
		}

		resolvedSockPath = strings.TrimSpace(opts.SocketPath)
		if resolvedSockPath != "" {
			if isSystemdSpecifierPath(resolvedSockPath) {
				if goos != "linux" {
					return nil, fmt.Errorf("%w: systemd socket_path specifier %q is only supported on linux", ErrInvalidOption, resolvedSockPath)
				}
			} else {
				resolvedSockPath, err = filepath.Abs(resolvedSockPath)
				if err != nil {
					return nil, fmt.Errorf("resolve socket path %q: %w", resolvedSockPath, err)
				}
			}
		}

		resolvedServiceDir = strings.TrimSpace(opts.ServiceDir)
		if resolvedServiceDir != "" {
			resolvedServiceDir, err = filepath.Abs(resolvedServiceDir)
			if err != nil {
				return nil, fmt.Errorf("resolve service directory %q: %w", resolvedServiceDir, err)
			}
		}
	}

	// Scan host harnesses.
	scanner := opts.Scanner
	if !scanner.HomeDirExplicit && strings.TrimSpace(scanner.HomeDir) == "" {
		if h, hErr := homeDirFn(); hErr == nil && strings.TrimSpace(h) != "" {
			scanner.HomeDir = h
			scanner.HomeDirExplicit = true
		}
	}
	detected := scanner.Scan()
	if detected == nil {
		detected = []DetectedHarness{}
	}

	// Determine selected harnesses (scripted flags vs interactive prompt).
	var selected []SelectionTarget
	scriptedSelection := opts.AllDetected || len(explicitTargets) > 0
	if scriptedSelection {
		if opts.AllDetected {
			detTargets := make([]SelectionTarget, 0, len(detected))
			for _, d := range detected {
				detTargets = append(detTargets, SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
			}
			selected = mergeSelectionTargets(detTargets, explicitTargets)
		} else {
			selected = explicitTargets
		}
		if len(selected) == 0 {
			return nil, fmt.Errorf("%w: --all-detected found 0 harnesses on this host; pass --harnesses <id,...> or run interactively without --all-detected", ErrNoHarnessesSelected)
		}
	} else if opts.NonInteractive {
		return nil, fmt.Errorf("%w: --non-interactive requires --harnesses <id,...> or --all-detected", ErrNoHarnessesSelected)
	} else {
		isTTY := false
		if opts.IsStdinTTY != nil {
			isTTY = opts.IsStdinTTY()
		}
		selected, err = PromptSelection(opts.Stdin, opts.PromptOut, detected, isTTY)
		if err != nil {
			return nil, err
		}
	}

	selectedIDs := make([]string, 0, len(selected))
	for _, s := range selected {
		if err := auth.ValidateKeyID(s.KeyID); err != nil {
			return nil, err
		}
		selectedIDs = append(selectedIDs, s.KeyID)
	}

	res := &Result{
		Status:            "ok",
		ConfigDir:         configDir,
		DetectedHarnesses: detected,
		SelectedHarnesses: selectedIDs,
		Provisioned:       []ProvisionedKey{},
	}

	if len(selected) > 0 {
		// Validate existing keystore dir & public registry BEFORE prompting or creating files.
		reg, err := loadOrInitRegistry(configDir)
		if err != nil {
			return nil, err
		}
		if err := preflightKeysDir(configDir); err != nil {
			return nil, err
		}

		existingKeyFile := make(map[string]bool, len(selected))
		for _, target := range selected {
			keyPath, err := auth.KeyFilePath(configDir, target.KeyID)
			if err != nil {
				return nil, err
			}
			fi, statErr := os.Lstat(keyPath)
			switch {
			case statErr == nil:
				if fi.Mode()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("%w: %w: encrypted keyfile %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, keyPath)
				}
				existingKeyFile[target.KeyID] = true
			case !errors.Is(statErr, os.ErrNotExist):
				return nil, fmt.Errorf("stat %q: %w", keyPath, statErr)
			}

			if !opts.Force {
				if _, exists := reg.Get(target.KeyID); exists {
					return nil, fmt.Errorf("%w: key %q already exists in %s (pass --force to overwrite)", ErrKeyAlreadyExists, target.KeyID, auth.RegistryPath(configDir))
				}
				if existingKeyFile[target.KeyID] {
					return nil, fmt.Errorf("%w: encrypted keyfile %q already exists (pass --force to overwrite)", ErrKeyAlreadyExists, keyPath)
				}
			}
		}

		// Generate all keypairs and stage public registry entries in memory BEFORE
		// acquiring passphrase or writing anything to disk.
		now := nowFn().UTC()
		type stagedKey struct {
			target SelectionTarget
			kp     *auth.KeyPair
			entry  auth.AuthorizedKey
		}
		staged := make([]stagedKey, 0, len(selected))
		defer func() {
			for _, sk := range staged {
				if sk.kp != nil {
					zeroBytes(sk.kp.PrivateKey)
				}
			}
		}()

		for _, target := range selected {
			kp, err := auth.GenerateKeyPair(target.KeyID, now)
			if err != nil {
				return nil, err
			}
			entry, err := reg.Add(target.KeyID, target.Harness, kp.PublicKey, allowedRooms, now)
			if err != nil {
				zeroBytes(kp.PrivateKey)
				return nil, err
			}
			staged = append(staged, stagedKey{
				target: target,
				kp:     kp,
				entry:  entry,
			})
		}

		// Acquire passphrase strictly via FR-33 precedence (never argv) BEFORE
		// touching configDir, keys/, or authorized_keys.json.
		pass, err := resolveBatchPassphrase(opts, getenv, selectedIDs)
		if err != nil {
			return nil, err
		}
		defer zeroBytes(pass)

		// Persist encrypted keyfiles (0600 inside 0700 dirs) and public-only
		// authorized_keys.json (0600). Roll back newly created keyfiles on error.
		createdKeyPaths := make([]string, 0, len(staged))
		rollbackNewKeys := func() {
			for _, p := range createdKeyPaths {
				_ = os.Remove(p)
			}
		}

		provisioned := make([]ProvisionedKey, 0, len(staged))
		for _, sk := range staged {
			savedKeyPath, err := auth.SaveEncryptedKey(configDir, sk.kp, pass)
			if err != nil {
				rollbackNewKeys()
				return nil, fmt.Errorf("save encrypted key %q: %w", sk.target.KeyID, err)
			}
			if !existingKeyFile[sk.target.KeyID] {
				createdKeyPaths = append(createdKeyPaths, savedKeyPath)
			}
			provisioned = append(provisioned, ProvisionedKey{
				KeyID:        sk.entry.KeyID,
				Harness:      sk.entry.Harness,
				PublicKeyB64: sk.entry.PublicKeyB64,
				Fingerprint:  sk.entry.Fingerprint,
				CreatedAt:    sk.entry.CreatedAt,
				AllowedRooms: append([]string(nil), sk.entry.AllowedRooms...),
				KeyFile:      savedKeyPath,
				Usage:        buildUsageSnippet(sk.entry.KeyID, configDir),
			})
		}

		regPath, err := auth.SaveRegistry(configDir, reg)
		if err != nil {
			rollbackNewKeys()
			return nil, fmt.Errorf("save authorized_keys.json: %w", err)
		}

		res.AuthorizedKeysFile = regPath
		res.Provisioned = provisioned
	}

	if opts.InstallService {
		if len(selected) == 0 {
			reg, regErr := auth.LoadRegistry(configDir)
			if regErr != nil || !hasActiveKey(reg) {
				return nil, fmt.Errorf("%w: cannot install service without at least one active authorized key in %s", ErrNoHarnessesSelected, configDir)
			}
			res.AuthorizedKeysFile = auth.RegistryPath(configDir)
		}
		svcInstaller := opts.ServiceInstaller
		if svcInstaller == nil {
			svcInstaller = DefaultServiceInstaller{}
		}
		home := scanner.HomeDir
		if home == "" {
			if h, hErr := homeDirFn(); hErr == nil {
				home = h
			}
		}
		svcRes, err := svcInstaller.Install(ServiceInstallRequest{
			GOOS:       goos,
			Scope:      resolvedScope,
			ServiceDir: resolvedServiceDir,
			HomeDir:    home,
			ConfigDir:  configDir,
			BinaryPath: resolvedBinPath,
			SocketPath: resolvedSockPath,
			Getenv:     getenv,
		})
		if err != nil {
			return nil, fmt.Errorf("install service: %w", err)
		}
		res.Service = svcRes
	}

	return res, nil
}

// FormatJSON writes res as a single compact JSON line to w.
func FormatJSON(w io.Writer, res *Result) error {
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// FormatHuman writes a concise operator-friendly summary (including per-harness
// usage snippets and service enablement commands) with zero secrets to w.
func FormatHuman(w io.Writer, res *Result) error {
	if _, err := fmt.Fprintf(w, "Initialized alchat keystore in %s\n", res.ConfigDir); err != nil {
		return err
	}
	if res.AuthorizedKeysFile != "" {
		if _, err := fmt.Fprintf(w, "  authorized_keys: %s\n", res.AuthorizedKeysFile); err != nil {
			return err
		}
	}

	if len(res.Provisioned) == 0 {
		if _, err := fmt.Fprintln(w, "\nNo harness keypairs were generated."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "\nProvisioned %d harness keypair(s):\n", len(res.Provisioned)); err != nil {
			return err
		}
		for _, p := range res.Provisioned {
			harness := p.Harness
			if harness == "" {
				harness = "-"
			}
			if _, err := fmt.Fprintf(w, "  - %s (harness=%s, rooms=%s, fingerprint=%s)\n",
				p.KeyID, harness, strings.Join(p.AllowedRooms, ","), p.Fingerprint); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "    key_file: %s\n", p.KeyFile); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "    status:   %s\n", p.Usage.StatusCommand); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "    say:      %s\n", p.Usage.SayCommand); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(w, "\nPassphrase reminder: unlock keys via ALCHAT_PASSPHRASE_FD, a 0600 ALCHAT_PASSPHRASE_FILE, or ALCHAT_PASSPHRASE (never CLI flags)."); err != nil {
			return err
		}
	}

	if res.Service != nil {
		if _, err := fmt.Fprintf(w, "\nInstalled %s service unit (%s):\n", res.Service.Manager, res.Service.Scope); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  unit_path: %s\n", res.Service.UnitPath); err != nil {
			return err
		}
		if len(res.Service.NextSteps) > 0 {
			if _, err := fmt.Fprintln(w, "  next steps:"); err != nil {
				return err
			}
			for _, step := range res.Service.NextSteps {
				if _, err := fmt.Fprintf(w, "    %s\n", step); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func buildUsageSnippet(keyID, configDir string) UsageSnippet {
	quotedDir := shellQuote(configDir)
	return UsageSnippet{
		KeyID:         keyID,
		ConfigDir:     configDir,
		EnvExample:    fmt.Sprintf("export ALCHAT_KEY=%s ALCHAT_CONFIG_DIR=%s ALCHAT_PASSPHRASE_FILE=/path/to/passphrase", keyID, quotedDir),
		StatusCommand: fmt.Sprintf("ALCHAT_KEY=%s ALCHAT_CONFIG_DIR=%s alchat status", keyID, quotedDir),
		SayCommand:    fmt.Sprintf("ALCHAT_KEY=%s ALCHAT_CONFIG_DIR=%s alchat say --room general --from %s \"hello\"", keyID, quotedDir, keyID),
	}
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '+') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func validateRoomGlobs(rooms []string) ([]string, error) {
	if len(rooms) == 0 {
		return []string{"*"}, nil
	}
	out := make([]string, 0, len(rooms))
	for _, raw := range rooms {
		pat := strings.TrimSpace(raw)
		if pat == "" || strings.Contains(pat, "/") {
			return nil, fmt.Errorf("%w: invalid room glob %q", auth.ErrInvalidArgument, raw)
		}
		if _, err := path.Match(pat, "test"); err != nil {
			return nil, fmt.Errorf("%w: malformed room glob %q: %v", auth.ErrInvalidArgument, raw, err)
		}
		out = append(out, pat)
	}
	return out, nil
}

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

func preflightKeysDir(configDir string) error {
	keysDir := filepath.Join(configDir, auth.KeysSubdir)
	fi, err := os.Lstat(keysDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %w: directory %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, keysDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", auth.ErrInsecurePermissions, keysDir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: directory %q has mode %04o, must not allow group/other access", auth.ErrInsecurePermissions, keysDir, fi.Mode().Perm())
	}
	return nil
}

func resolveBatchPassphrase(opts Options, getenv func(string) string, selectedIDs []string) ([]byte, error) {
	isTTY := func() bool {
		if opts.NonInteractive {
			return false
		}
		if opts.IsStdinTTY != nil {
			return opts.IsStdinTTY()
		}
		return false
	}

	var firstPrompt, confirmPrompt string
	if len(selectedIDs) == 1 {
		firstPrompt = fmt.Sprintf("Enter passphrase for new key %q: ", selectedIDs[0])
		confirmPrompt = fmt.Sprintf("Confirm passphrase for new key %q: ", selectedIDs[0])
	} else {
		firstPrompt = fmt.Sprintf("Enter passphrase for %d new alchat keys: ", len(selectedIDs))
		confirmPrompt = fmt.Sprintf("Confirm passphrase for %d new alchat keys: ", len(selectedIDs))
	}

	var promptTTY func(string) ([]byte, error)
	if opts.PromptTTY != nil {
		promptTTY = func(p string) ([]byte, error) {
			first, err := opts.PromptTTY(p)
			if err != nil {
				return nil, err
			}
			second, err := opts.PromptTTY(confirmPrompt)
			if err != nil {
				zeroBytes(first)
				return nil, err
			}
			defer zeroBytes(second)

			if !bytes.Equal(first, second) {
				zeroBytes(first)
				return nil, fmt.Errorf("%w: passphrases do not match", auth.ErrInvalidArgument)
			}
			return first, nil
		}
	}

	return auth.ResolvePassphrase(auth.PassphraseOptions{
		Getenv:    getenv,
		OpenFD:    opts.OpenFD,
		IsTTY:     isTTY,
		PromptTTY: promptTTY,
		Prompt:    firstPrompt,
	})
}

func hasActiveKey(reg *auth.Registry) bool {
	if reg == nil {
		return false
	}
	for _, k := range reg.List() {
		if !k.Revoked {
			return true
		}
	}
	return false
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
