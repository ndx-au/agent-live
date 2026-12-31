package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/cli"
	"github.com/ndx-au/agent-live/internal/installer"
)

type initCSVFlag struct {
	label  string
	values []string
	set    bool
}

func (f *initCSVFlag) String() string {
	return strings.Join(f.values, ",")
}

func (f *initCSVFlag) Set(raw string) error {
	parts := strings.Split(raw, ",")
	if !f.set {
		f.values = nil
		f.set = true
	}
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return fmt.Errorf("empty %s entry in %q", f.label, raw)
		}
		f.values = append(f.values, trimmed)
	}
	return nil
}

type initRepeatableFlag struct {
	label  string
	values []string
}

func (f *initRepeatableFlag) String() string {
	return strings.Join(f.values, ",")
}

func (f *initRepeatableFlag) Set(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("--%s must be non-empty", f.label)
	}
	f.values = append(f.values, raw)
	return nil
}

func runInit(cmdName string, args []string, ioCfg cli.IO) int {
	if cmdName == "" {
		cmdName = "init"
	}
	if ioCfg.Stdin == nil {
		ioCfg.Stdin = os.Stdin
	}
	if ioCfg.Stdout == nil {
		ioCfg.Stdout = os.Stdout
	}
	if ioCfg.Stderr == nil {
		ioCfg.Stderr = os.Stderr
	}
	lookupEnv := ioCfg.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	homeDirFn := ioCfg.HomeDir
	if homeDirFn == nil {
		homeDirFn = func() (string, error) {
			if h, ok := lookupEnv("HOME"); ok && strings.TrimSpace(h) != "" {
				return strings.TrimSpace(h), nil
			}
			return os.UserHomeDir()
		}
	}

	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	harnessesFlag := initCSVFlag{label: "harness"}
	roomsFlag := initCSVFlag{label: "room glob"}
	authorizeKeysFlag := initRepeatableFlag{label: "authorize-key"}
	peerKeysFlag := initRepeatableFlag{label: "peer-key"}

	var (
		allDetected              bool
		nonInteractive           bool
		keepExisting             bool
		dryRun                   bool
		noSkills                 bool
		skillsOnly               bool
		configDir                string
		force                    bool
		installService           bool
		activateService          bool
		serviceScope             string
		serviceDir               string
		workstationUnlockFile    string
		disableWorkstationUnlock bool
		ndxBrokerSocket          string
		jsonFlag                 bool
		humanFlag                bool
	)

	fs.Var(&harnessesFlag, "harnesses", "Comma-separated or repeatable harness key IDs to authorize (detected or custom)")
	fs.BoolVar(&allDetected, "all-detected", false, "Authorize all standard harnesses detected on this host")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable interactive prompting (requires --harnesses, --all-detected, or a maintenance flag)")
	fs.BoolVar(&keepExisting, "keep-existing", false, "Preserve existing healthy identities, ACLs, and revocations; generate keys only for missing harnesses")
	fs.BoolVar(&dryRun, "dry-run", false, "Validate and emit the install plan without mutating files or prompting for passphrases")
	fs.BoolVar(&noSkills, "no-skills", false, "Skip installing/reconciling the embedded canonical five-skill bundle (conflicts with --skills-only)")
	fs.BoolVar(&skillsOnly, "skills-only", false, "Reconcile only the embedded five-skill bundle (zero key/passphrase/registry/service mutations; conflicts with --no-skills)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.Var(&roomsFlag, "rooms", "Allowed room glob(s) for newly generated keys, comma-separated or repeatable (default: *)")
	fs.BoolVar(&force, "force", false, "Overwrite existing encrypted keyfiles and authorized_keys entries (conflicts with --keep-existing)")
	fs.BoolVar(&installService, "install-service", false, "Render and write the OS service definition (systemd, launchd, or rc.d)")
	fs.BoolVar(&activateService, "activate-service", false, "Perform bounded non-interactive enable/start after writing the OS service unit (requires --install-service)")
	fs.StringVar(&serviceScope, "service-scope", "", "Service scope: 'user' or 'system' (default: user on Linux/macOS, system on OpenBSD)")
	fs.StringVar(&serviceDir, "service-dir", "", "Override output directory for the rendered service unit (requires --install-service)")
	fs.StringVar(&workstationUnlockFile, "workstation-unlock-file", "", "Explicitly opt into workstation unlock via an absolute 0600 credential file stored in <config-dir>/client.json (same-UID custody boundary)")
	fs.BoolVar(&disableWorkstationUnlock, "disable-workstation-unlock", false, "Remove managed <config-dir>/client.json workstation unlock enrollment and restore strict mode")
	fs.StringVar(&ndxBrokerSocket, "ndx-broker-socket", "", "Validate an outbound ndx-netd /broker/v1/* Unix socket fail-closed and persist ndx_broker_socket in <config-dir>/config.json")
	fs.Var(&authorizeKeysFlag, "authorize-key", "Authorize a peer public key without generating local private keys (repeatable: <path>, inline JSON, or <key_id>=<pub_b64>)")
	fs.Var(&peerKeysFlag, "peer-key", "Alias for --authorize-key (repeatable: <path>, inline JSON, or <key_id>=<pub_b64>)")
	fs.BoolVar(&jsonFlag, "json", false, "Emit machine-readable JSON output")
	fs.BoolVar(&humanFlag, "human", false, "Emit concise human-readable output")

	fs.Usage = func() {
		printInitUsage(fs.Output(), cmdName)
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(ioCfg.Stderr)
			fs.Usage()
			return 0
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdName, cli.SanitizeError(err))
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: unexpected positional arguments (%d); this command accepts flags only\n", cmdName, fs.NArg())
		return 1
	}
	if jsonFlag && humanFlag {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --json and --human cannot both be combined\n", cmdName)
		return 1
	}
	if keepExisting && force {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --keep-existing and --force cannot be combined\n", cmdName)
		return 1
	}
	if noSkills && skillsOnly {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --no-skills and --skills-only cannot be combined\n", cmdName)
		return 1
	}
	if err := installer.ValidateActivateServiceRequest(installService, activateService); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdName, cli.SanitizeError(err))
		return 1
	}

	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if skillsOnly {
		if installService || activateService {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --skills-only cannot be combined with --install-service or --activate-service\n", cmdName)
			return 1
		}
		if setFlags["workstation-unlock-file"] || disableWorkstationUnlock {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --skills-only cannot be combined with --workstation-unlock-file or --disable-workstation-unlock\n", cmdName)
			return 1
		}
		if setFlags["ndx-broker-socket"] {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --skills-only cannot be combined with --ndx-broker-socket\n", cmdName)
			return 1
		}
		if len(authorizeKeysFlag.values) > 0 || len(peerKeysFlag.values) > 0 {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --skills-only cannot be combined with --authorize-key or --peer-key\n", cmdName)
			return 1
		}
		if force {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --skills-only cannot be combined with --force\n", cmdName)
			return 1
		}
	}

	if setFlags["config-dir"] && strings.TrimSpace(configDir) == "" {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: --config-dir must be non-empty\n", cmdName)
		return 1
	}
	if setFlags["service-dir"] && strings.TrimSpace(serviceDir) == "" {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: --service-dir must be non-empty\n", cmdName)
		return 1
	}
	if setFlags["service-scope"] && strings.TrimSpace(serviceScope) == "" {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: --service-scope must be 'user' or 'system'\n", cmdName)
		return 1
	}
	if setFlags["workstation-unlock-file"] && strings.TrimSpace(workstationUnlockFile) == "" {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: --workstation-unlock-file must be a non-empty absolute path\n", cmdName)
		return 1
	}
	if setFlags["workstation-unlock-file"] && disableWorkstationUnlock {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: conflicting flags: --workstation-unlock-file and --disable-workstation-unlock cannot be combined\n", cmdName)
		return 1
	}
	if setFlags["ndx-broker-socket"] && strings.TrimSpace(ndxBrokerSocket) == "" {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: --ndx-broker-socket must be a non-empty absolute Unix socket path\n", cmdName)
		return 1
	}

	isStdinTTY := ioCfg.IsStdinTTY
	if isStdinTTY == nil {
		isStdinTTY = func() bool { return cli.ReaderIsTerminal(ioCfg.Stdin) }
	}
	stdinIsTTY := isStdinTTY()

	stdoutIsTTY := cli.WriterIsTerminal(ioCfg.Stdout)
	if ioCfg.StdoutTTY != nil {
		stdoutIsTTY = *ioCfg.StdoutTTY
	}

	// Compute the strict agent-first interactivity gate once at the CLI boundary
	// (FR-45, Control 6e): NEVER prompt, NEVER read ordinary stdin, and NEVER
	// fall back to /dev/tty under --json, --non-interactive, --dry-run, or
	// non-TTY stdin/stdout.
	allowPrompt := stdinIsTTY && stdoutIsTTY && !nonInteractive && !jsonFlag && !dryRun

	useHuman := humanFlag || (!jsonFlag && stdoutIsTTY)

	promptOut := ioCfg.Stderr
	if useHuman {
		promptOut = ioCfg.Stdout
	}

	promptTTY := ioCfg.PromptTTY
	if promptTTY == nil {
		promptTTY = func(prompt string) ([]byte, error) {
			if !allowPrompt {
				return nil, fmt.Errorf("%w: interactive prompting is disabled", auth.ErrPassphraseRequired)
			}
			f, ok := ioCfg.Stdin.(*os.File)
			if !ok || f == nil {
				return nil, fmt.Errorf("%w: stdin is not a TTY", auth.ErrPassphraseRequired)
			}
			return cli.ReadPasswordFromFD(int(f.Fd()), ioCfg.Stderr, prompt)
		}
	}

	scanner := installer.Scanner{
		HomeDirExplicit: true,
	}
	if h, err := homeDirFn(); err == nil {
		scanner.HomeDir = strings.TrimSpace(h)
	}
	pathEnv, _ := lookupEnv("PATH")
	scanner.PathDirs = installer.SplitPathEnv(pathEnv)

	res, err := installer.Run(installer.Options{
		Scanner:                  scanner,
		ConfigDir:                strings.TrimSpace(configDir),
		Harnesses:                harnessesFlag.values,
		AllDetected:              allDetected,
		NonInteractive:           nonInteractive,
		JSONOutput:               jsonFlag,
		DryRun:                   dryRun,
		KeepExisting:             keepExisting,
		AllowedRooms:             roomsFlag.values,
		Force:                    force,
		NoSkills:                 noSkills,
		SkillsOnly:               skillsOnly,
		InstallService:           installService,
		ActivateService:          activateService,
		ServiceScope:             installer.ServiceScope(strings.TrimSpace(serviceScope)),
		ServiceDir:               strings.TrimSpace(serviceDir),
		WorkstationUnlockFile:    workstationUnlockFile,
		DisableWorkstationUnlock: disableWorkstationUnlock,
		NdxBrokerSocket:          ndxBrokerSocket,
		AuthorizeKeys:            authorizeKeysFlag.values,
		PeerKeys:                 peerKeysFlag.values,
		AllowPrompt:              &allowPrompt,
		Stdin:                    ioCfg.Stdin,
		PromptOut:                promptOut,
		LookupEnv:                lookupEnv,
		HomeDir:                  homeDirFn,
		OpenFD:                   ioCfg.OpenFD,
		IsStdinTTY:               func() bool { return stdinIsTTY },
		IsStdoutTTY:              func() bool { return stdoutIsTTY },
		PromptTTY:                promptTTY,
	})
	if err != nil {
		// Emit structured partial-failure output (e.g. unit written, activation
		// refused or failed) before returning exit 1 so JSON and human callers
		// see exact state honestly.
		if res != nil {
			if useHuman {
				_ = installer.FormatHuman(ioCfg.Stdout, res)
			} else {
				_ = installer.FormatJSON(ioCfg.Stdout, res)
			}
		}
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdName, cli.SanitizeError(err))
		return 1
	}

	if useHuman {
		if err := installer.FormatHuman(ioCfg.Stdout, res); err != nil {
			fmt.Fprintf(ioCfg.Stderr, "alchat %s: write output: %v\n", cmdName, err)
			return 1
		}
		return 0
	}

	if err := installer.FormatJSON(ioCfg.Stdout, res); err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: write output: %v\n", cmdName, err)
		return 1
	}
	return 0
}

func printInitUsage(w io.Writer, cmdName string) {
	fmt.Fprintf(w, "Usage: alchat %s [flags]\n\n", cmdName)
	fmt.Fprintln(w, "Scan this host for installed AI agent harnesses, select which harnesses to")
	fmt.Fprintln(w, "authorize, generate encrypted Ed25519 keypairs in ~/.config/alchat/,")
	fmt.Fprintln(w, "install/reconcile the embedded canonical five-skill bundle, and optionally")
	fmt.Fprintln(w, "write and activate an OS service definition.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --harnesses <list>             Comma-separated or repeatable harness key IDs (detected or custom)")
	fmt.Fprintln(w, "  --all-detected                 Authorize all standard harnesses detected on this host")
	fmt.Fprintln(w, "  --non-interactive              Disable prompts; requires --harnesses, --all-detected, or a maintenance flag")
	fmt.Fprintln(w, "  --keep-existing                Preserve existing healthy keys/ACLs/revocations; add only missing harnesses")
	fmt.Fprintln(w, "  --dry-run                      Validate and emit the install plan without mutating files or prompting")
	fmt.Fprintln(w, "  --no-skills                    Skip installing/reconciling the embedded canonical five-skill bundle")
	fmt.Fprintln(w, "  --skills-only                  Reconcile only the embedded five-skill bundle (zero key/passphrase/service writes)")
	fmt.Fprintln(w, "  --config-dir <dir>             Config/keystore directory (default: ~/.config/alchat)")
	fmt.Fprintln(w, "  --rooms <glob,...>             Allowed room glob(s) for newly generated keys (default: *)")
	fmt.Fprintln(w, "  --force                        Overwrite existing encrypted keyfiles and registry entries (conflicts with --keep-existing)")
	fmt.Fprintln(w, "  --install-service              Render and write OS service unit (systemd, launchd, or rc.d)")
	fmt.Fprintln(w, "  --activate-service             Perform bounded non-interactive enable/start (requires --install-service)")
	fmt.Fprintln(w, "  --service-scope <scope>        Service scope: user or system")
	fmt.Fprintln(w, "  --service-dir <dir>            Override directory for rendered service unit")
	fmt.Fprintln(w, "  --workstation-unlock-file <p>  Explicitly opt into workstation unlock via 0600 file in <config-dir>/client.json")
	fmt.Fprintln(w, "  --disable-workstation-unlock   Remove managed <config-dir>/client.json enrollment and restore strict mode")
	fmt.Fprintln(w, "  --ndx-broker-socket <path>     Validate outbound ndx-netd Unix socket and persist ndx_broker_socket in config.json")
	fmt.Fprintln(w, "  --authorize-key <spec>         Authorize a peer public key in authorized_keys.json only (<path>, JSON, or <id>=<pub_b64>; repeatable)")
	fmt.Fprintln(w, "  --peer-key <spec>              Alias for --authorize-key (repeatable)")
	fmt.Fprintln(w, "  --json                         Emit machine-readable JSON output")
	fmt.Fprintln(w, "  --human                        Emit concise human-readable output")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Passphrases are NEVER accepted via CLI flags. Supply via:")
	fmt.Fprintln(w, "  ALCHAT_PASSPHRASE_FD (FD >= 3 unattended) > ALCHAT_PASSPHRASE_FILE (0600) > ALCHAT_PASSPHRASE > client.json (opt-in) > TTY")
}
