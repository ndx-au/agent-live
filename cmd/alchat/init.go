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

	var (
		allDetected    bool
		nonInteractive bool
		configDir      string
		force          bool
		installService bool
		serviceScope   string
		serviceDir     string
		jsonFlag       bool
		humanFlag      bool
	)

	fs.Var(&harnessesFlag, "harnesses", "Comma-separated or repeatable harness key IDs to authorize (detected or custom)")
	fs.BoolVar(&allDetected, "all-detected", false, "Authorize all standard harnesses detected on this host")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Disable interactive prompting (fails closed without --harnesses or --all-detected)")
	fs.StringVar(&configDir, "config-dir", "", "Config/keystore directory (default: ~/.config/alchat)")
	fs.Var(&roomsFlag, "rooms", "Allowed room glob(s) for newly generated keys, comma-separated or repeatable (default: *)")
	fs.BoolVar(&force, "force", false, "Overwrite existing encrypted keyfiles and authorized_keys entries")
	fs.BoolVar(&installService, "install-service", false, "Render and write the OS service definition (systemd, launchd, or rc.d)")
	fs.StringVar(&serviceScope, "service-scope", "", "Service scope: 'user' or 'system' (default: user on Linux/macOS, system on OpenBSD)")
	fs.StringVar(&serviceDir, "service-dir", "", "Override output directory for the rendered service unit (requires --install-service)")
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
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdName, cli.SanitizeTerminalInline(err.Error()))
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

	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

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

	stdoutIsTTY := cli.WriterIsTerminal(ioCfg.Stdout)
	if ioCfg.StdoutTTY != nil {
		stdoutIsTTY = *ioCfg.StdoutTTY
	}
	useHuman := humanFlag || (!jsonFlag && stdoutIsTTY)

	// Keep stdout pure JSON when emitting JSON output by routing interactive
	// prompts to stderr.
	promptOut := ioCfg.Stderr
	if useHuman {
		promptOut = ioCfg.Stdout
	}

	isStdinTTY := ioCfg.IsStdinTTY
	if isStdinTTY == nil {
		isStdinTTY = func() bool { return cli.ReaderIsTerminal(ioCfg.Stdin) }
	}
	promptTTY := ioCfg.PromptTTY
	if promptTTY == nil {
		promptTTY = func(prompt string) ([]byte, error) {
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
		Scanner:        scanner,
		ConfigDir:      strings.TrimSpace(configDir),
		Harnesses:      harnessesFlag.values,
		AllDetected:    allDetected,
		NonInteractive: nonInteractive,
		AllowedRooms:   roomsFlag.values,
		Force:          force,
		InstallService: installService,
		ServiceScope:   installer.ServiceScope(strings.TrimSpace(serviceScope)),
		ServiceDir:     strings.TrimSpace(serviceDir),
		Stdin:          ioCfg.Stdin,
		PromptOut:      promptOut,
		LookupEnv:      lookupEnv,
		HomeDir:        homeDirFn,
		OpenFD:         ioCfg.OpenFD,
		IsStdinTTY:     isStdinTTY,
		PromptTTY:      promptTTY,
	})
	if err != nil {
		fmt.Fprintf(ioCfg.Stderr, "alchat %s: %s\n", cmdName, cli.SanitizeTerminalInline(err.Error()))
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
	fmt.Fprintln(w, "authorize, generate encrypted Ed25519 keypairs in ~/.config/alchat/, and")
	fmt.Fprintln(w, "optionally write an OS service definition.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --harnesses <list>       Comma-separated or repeatable harness key IDs (detected or custom)")
	fmt.Fprintln(w, "  --all-detected           Authorize all standard harnesses detected on this host")
	fmt.Fprintln(w, "  --non-interactive        Disable prompts; fails closed without --harnesses or --all-detected")
	fmt.Fprintln(w, "  --config-dir <dir>       Config/keystore directory (default: ~/.config/alchat)")
	fmt.Fprintln(w, "  --rooms <glob,...>       Allowed room glob(s) for newly generated keys (default: *)")
	fmt.Fprintln(w, "  --force                  Overwrite existing encrypted keyfiles and registry entries")
	fmt.Fprintln(w, "  --install-service        Render and write OS service unit (systemd, launchd, or rc.d)")
	fmt.Fprintln(w, "  --service-scope <scope>  Service scope: user or system")
	fmt.Fprintln(w, "  --service-dir <dir>      Override directory for rendered service unit")
	fmt.Fprintln(w, "  --json                   Emit machine-readable JSON output")
	fmt.Fprintln(w, "  --human                  Emit concise human-readable output")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Passphrases are NEVER accepted via CLI flags. Supply via:")
	fmt.Fprintln(w, "  ALCHAT_PASSPHRASE_FD > ALCHAT_PASSPHRASE_FILE (0600) > ALCHAT_PASSPHRASE > TTY")
}
