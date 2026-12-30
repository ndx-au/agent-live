package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// ServiceActivationAction values returned in ServiceActivationResult.Action.
	ServiceActivationAlreadyActive     = "already_active"
	ServiceActivationEnabledAndStarted = "enabled_and_started"
	ServiceActivationLoadedAndStarted  = "loaded_and_started"
	ServiceActivationDryRun            = "dry_run"
	ServiceActivationRefusedPrivilege  = "refused_privilege"
	ServiceActivationUnsupported       = "unsupported"
	ServiceActivationPartialFailure    = "partial_failure"

	defaultSystemdUnitName = "alchat.service"
	defaultLaunchdLabel    = "io.ndx.alchat"
	defaultOpenBSDUnitName = "alchat"

	defaultServiceCommandTimeout   = 15 * time.Second
	defaultServiceCommandWaitDelay = 2 * time.Second
	maxServiceCommandOutputBytes   = 64 * 1024
	maxServiceDiagnosticBytes      = 512
)

// ServiceCommandRunner executes bounded, non-interactive OS service manager
// commands and locates service manager binaries on PATH.
type ServiceCommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
	LookPath(file string) (string, error)
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.limit <= 0 {
		return origLen, nil
	}
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.truncated = true
		return origLen, nil
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	if !l.truncated {
		return l.buf.String()
	}
	return l.buf.String() + "...(truncated)"
}

// execServiceRunner is the production ServiceCommandRunner. It enforces a
// bounded per-command timeout, detaches stdin (cmd.Stdin = nil -> /dev/null) so
// service managers can never prompt or read stdin, bounds captured output, and
// refuses privilege escalation wrappers as defense in depth.
type execServiceRunner struct {
	timeout   time.Duration
	waitDelay time.Duration
}

// DefaultServiceCommandRunner returns the production bounded, non-interactive
// ServiceCommandRunner.
func DefaultServiceCommandRunner() ServiceCommandRunner {
	return execServiceRunner{
		timeout:   defaultServiceCommandTimeout,
		waitDelay: defaultServiceCommandWaitDelay,
	}
}

func (r execServiceRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (r execServiceRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	if err := rejectPrivilegeEscalationBinary(name); err != nil {
		return "", "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := r.timeout
	if timeout <= 0 {
		timeout = defaultServiceCommandTimeout
	}
	waitDelay := r.waitDelay
	if waitDelay <= 0 {
		waitDelay = defaultServiceCommandWaitDelay
	}

	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.Stdin = nil // Never prompt or consume stdin.
	cmd.WaitDelay = waitDelay

	stdoutBuf := &limitedBuffer{limit: maxServiceCommandOutputBytes}
	stderrBuf := &limitedBuffer{limit: maxServiceCommandOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	if err != nil && errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
		return stdoutBuf.String(), stderrBuf.String(), fmt.Errorf("command %q timed out after %s: %w", name, timeout, context.DeadlineExceeded)
	}
	return stdoutBuf.String(), stderrBuf.String(), err
}

func rejectPrivilegeEscalationBinary(name string) error {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(name)))
	switch base {
	case "sudo", "doas", "pkexec", "su", "run0":
		return fmt.Errorf("%w: privilege escalation binary %q is forbidden during service activation", ErrInvalidOption, base)
	default:
		return nil
	}
}

// ServiceActivationOptions configures one bounded, non-interactive
// --activate-service attempt against an already-rendered OS service unit.
type ServiceActivationOptions struct {
	// OS selects the target platform ("linux", "darwin", "openbsd"). Defaults to runtime.GOOS.
	OS string
	// Scope selects "user" or "system". Defaults to platform default ("system" on OpenBSD, "user" elsewhere).
	Scope string
	// ServicePath is the absolute path of the unit/plist/rc.d file written by --install-service.
	ServicePath string
	// UnitName overrides the platform unit/service name (defaults: "alchat.service",
	// "io.ndx.alchat", "alchat"). On darwin, a trailing ".plist" suffix is stripped
	// automatically so ServiceInstallResult.UnitName may be passed directly.
	UnitName string
	// EUID is the effective user ID for privilege checks and launchd gui/<uid>
	// targeting. When EUID <= 0 and EUIDSet is false, ActivateService defaults
	// to GetEUID() (or os.Geteuid() when nil), ensuring an omitted zero value
	// never silently grants root privileges on a non-root host. Set EUIDSet: true
	// (or supply GetEUID) when intentionally simulating EUID 0 in tests.
	EUID    int
	EUIDSet bool
	GetEUID func() int
	// DryRun validates all preconditions (including non-root privilege refusal)
	// and reports planned commands without executing any service manager command.
	DryRun bool
	// Runner executes service manager commands; defaults to execServiceRunner.
	Runner ServiceCommandRunner
}

// ServiceActivationResult is the JSON- and human-serializable outcome of
// ActivateService. It never contains secrets or passphrases.
type ServiceActivationResult struct {
	Requested      bool     `json:"requested"`
	Supported      bool     `json:"supported"`
	Attempted      bool     `json:"attempted"`
	Active         bool     `json:"active"`
	AlreadyRunning bool     `json:"already_running"`
	Restarted      bool     `json:"restarted"`
	Action         string   `json:"action"`
	Commands       []string `json:"commands,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	Error          string   `json:"error,omitempty"`
}

// ValidateActivateServiceRequest enforces fail-closed flag coupling:
// --activate-service requires --install-service.
func ValidateActivateServiceRequest(installService, activateService bool) error {
	if activateService && !installService {
		return fmt.Errorf("%w: --activate-service requires --install-service", ErrInvalidOption)
	}
	return nil
}

// ActivateService performs bounded, non-interactive OS service activation
// (FR-45, OPS-02, OPS-05). It never invokes sudo/doas/pkexec, never modifies
// unit files on disk, and always inspects live service state before mutating
// so an already-running alchat daemon is never blindly restarted.
func ActivateService(ctx context.Context, opts ServiceActivationOptions) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
	}

	if ctx == nil {
		ctx = context.Background()
	}

	goos := strings.ToLower(strings.TrimSpace(opts.OS))
	if goos == "" {
		goos = runtime.GOOS
	}

	scope, err := ParseServiceScope(opts.Scope, goos)
	if err != nil {
		res.Supported = false
		res.Action = ServiceActivationUnsupported
		res.Error = err.Error()
		return res
	}

	switch goos {
	case "linux", "darwin", "openbsd":
		// Supported OS; platform-specific scope checks follow below.
	default:
		res.Supported = false
		res.Action = ServiceActivationUnsupported
		res.Error = fmt.Sprintf("service activation is not supported on platform %q (supported: linux, darwin, openbsd)", goos)
		return res
	}

	if goos == "openbsd" && scope != ServiceScopeSystem {
		res.Supported = false
		res.Action = ServiceActivationUnsupported
		res.Error = "OpenBSD rc.d/rcctl service activation supports system scope only; run `alchat serve` directly for unprivileged user sessions or reinstall with --service-scope system as root"
		return res
	}

	res.Supported = true

	unitName, unitErr := normalizeActivationUnitName(goos, opts.UnitName)
	if unitErr != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = unitErr.Error()
		return res
	}

	servicePath, pathErr := normalizeActivationServicePath(opts.ServicePath)
	if pathErr != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = pathErr.Error()
		return res
	}

	euid := resolveActivationEUID(opts)
	if euid < 0 {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("invalid effective UID %d for service activation", euid)
		return res
	}

	// Enforce non-escalation fail-closed BEFORE DryRun, darwin plist requirement, or any command execution.
	if scope == ServiceScopeSystem && euid != 0 {
		return refusedPrivilegeResult(goos, unitName, servicePath, euid)
	}

	if goos == "darwin" && servicePath == "" {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("%s: launchd service activation requires an absolute service_path to the installed plist", ErrInvalidOption)
		return res
	}

	if opts.DryRun {
		return dryRunActivationResult(goos, scope, unitName, servicePath, euid)
	}

	runner := opts.Runner
	if runner == nil {
		runner = DefaultServiceCommandRunner()
	}

	switch goos {
	case "linux":
		return activateLinuxSystemd(ctx, runner, scope, unitName, servicePath)
	case "darwin":
		return activateDarwinLaunchd(ctx, runner, scope, unitName, servicePath, euid)
	case "openbsd":
		return activateOpenBSDRCD(ctx, runner, unitName, servicePath)
	default:
		res.Supported = false
		res.Action = ServiceActivationUnsupported
		res.Error = fmt.Sprintf("service activation is not supported on platform %q", goos)
		return res
	}
}

func resolveActivationEUID(opts ServiceActivationOptions) int {
	if opts.EUIDSet {
		return opts.EUID
	}
	if opts.EUID > 0 {
		return opts.EUID
	}
	if opts.GetEUID != nil {
		return opts.GetEUID()
	}
	return os.Geteuid()
}

func normalizeActivationUnitName(goos, raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if containsControlChars(name) {
		return "", fmt.Errorf("%w: unit_name contains disallowed control characters", ErrInvalidOption)
	}

	switch goos {
	case "linux":
		if name == "" {
			name = defaultSystemdUnitName
		}
		if err := validateUnitIdentifier(name, true); err != nil {
			return "", err
		}
		return name, nil

	case "darwin":
		if name == "" {
			name = defaultLaunchdLabel
		} else if strings.HasSuffix(name, ".plist") {
			name = strings.TrimSuffix(name, ".plist")
		}
		if err := validateUnitIdentifier(name, false); err != nil {
			return "", err
		}
		return name, nil

	case "openbsd":
		if name == "" {
			name = defaultOpenBSDUnitName
		}
		if err := validateUnitIdentifier(name, false); err != nil {
			return "", err
		}
		return name, nil

	default:
		return "", fmt.Errorf("%w: unsupported platform %q", ErrUnsupportedPlatform, goos)
	}
}

func validateUnitIdentifier(name string, allowAt bool) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("%w: invalid unit_name %q (must be 1..128 bytes)", ErrInvalidOption, name)
	}
	if strings.HasPrefix(name, "-") || name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("%w: invalid unit_name %q", ErrInvalidOption, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' ||
			(allowAt && (c == '@' || c == ':'))
		if !ok {
			return fmt.Errorf("%w: invalid character %q in unit_name %q", ErrInvalidOption, c, name)
		}
	}
	return nil
}

func normalizeActivationServicePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if containsControlChars(trimmed) {
		return "", fmt.Errorf("%w: service_path contains disallowed control characters", ErrInvalidOption)
	}
	if trimmed == "" {
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: service_path must be an absolute path: %q", ErrInvalidOption, trimmed)
	}
	return filepath.Clean(trimmed), nil
}

func refusedPrivilegeResult(goos, unitName, servicePath string, euid int) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
		Supported: true,
		Attempted: false,
		Active:    false,
		Action:    ServiceActivationRefusedPrivilege,
	}

	switch goos {
	case "linux":
		manual := fmt.Sprintf("sudo systemctl daemon-reload && sudo systemctl enable --now %s", shellQuote(unitName))
		res.Error = fmt.Sprintf("refused system-scope systemd activation as non-root (euid %d): alchat never invokes privilege escalation; run manually as root: %s", euid, manual)
		res.Warnings = []string{
			fmt.Sprintf("service unit remains intact on disk; activate manually with: %s", manual),
			fmt.Sprintf("if %s is already running and you only updated config/keys, prefer `sudo systemctl reload %s` to preserve in-memory rooms", unitName, shellQuote(unitName)),
		}
	case "darwin":
		plistHint := servicePath
		if plistHint == "" {
			plistHint = fmt.Sprintf("/Library/LaunchDaemons/%s.plist", unitName)
		}
		manual := fmt.Sprintf("sudo launchctl bootstrap system %s", shellQuote(plistHint))
		res.Error = fmt.Sprintf("refused system-scope launchd activation as non-root (euid %d): alchat never invokes privilege escalation; run manually as root: %s", euid, manual)
		res.Warnings = []string{
			fmt.Sprintf("LaunchDaemon plist remains intact on disk; activate manually with: %s", manual),
			fmt.Sprintf("if %s is already loaded and running, avoid bootout/kickstart to preserve in-memory rooms (use `sudo launchctl kill SIGHUP system/%s` for config reloads)", unitName, shellQuote(unitName)),
		}
	case "openbsd":
		manual := fmt.Sprintf("doas rcctl enable %s && doas rcctl start %s", shellQuote(unitName), shellQuote(unitName))
		res.Error = fmt.Sprintf("refused system-scope OpenBSD rc.d activation as non-root (euid %d): alchat never invokes privilege escalation; run manually as root: %s", euid, manual)
		res.Warnings = []string{
			fmt.Sprintf("rc.d script remains intact on disk; activate manually with: %s", manual),
			fmt.Sprintf("if %s is already running and you only updated config/keys, prefer `doas rcctl reload %s` to preserve in-memory rooms", unitName, shellQuote(unitName)),
		}
	}
	return res
}

func dryRunActivationResult(goos string, scope ServiceScope, unitName, servicePath string, euid int) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
		Supported: true,
		Attempted: false,
		Active:    false,
		Action:    ServiceActivationDryRun,
	}

	switch goos {
	case "linux":
		prefix := systemctlPrefix(scope)
		res.Commands = []string{
			formatCommand("systemctl", append(append([]string(nil), prefix...), "daemon-reload")...),
			formatCommand("systemctl", append(append([]string(nil), prefix...), "is-active", "--quiet", unitName)...),
			formatCommand("systemctl", append(append([]string(nil), prefix...), "enable", "--now", unitName)...),
		}
		res.Warnings = []string{
			fmt.Sprintf("dry-run: no service manager commands were executed; if %s is already active at apply time, only enablement is verified and the running daemon will NOT be restarted", unitName),
		}
	case "darwin":
		domain, target := launchdTargets(scope, unitName, euid)
		res.Commands = []string{
			formatCommand("launchctl", "print", target),
			formatCommand("launchctl", "bootstrap", domain, servicePath),
		}
		res.Warnings = []string{
			fmt.Sprintf("dry-run: no service manager commands were executed; if %s is already loaded at apply time, it will NOT be booted out or restarted", target),
		}
	case "openbsd":
		res.Commands = []string{
			formatCommand("rcctl", "check", unitName),
			formatCommand("rcctl", "enable", unitName),
			formatCommand("rcctl", "start", unitName),
		}
		res.Warnings = []string{
			fmt.Sprintf("dry-run: no service manager commands were executed; if %s is already running at apply time, only `rcctl enable` runs and the daemon will NOT be restarted", unitName),
		}
	}
	return res
}

func systemctlPrefix(scope ServiceScope) []string {
	if scope == ServiceScopeUser {
		return []string{"--user"}
	}
	return nil
}

func activateLinuxSystemd(ctx context.Context, runner ServiceCommandRunner, scope ServiceScope, unitName, servicePath string) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
		Supported: true,
		Attempted: true,
	}
	prefix := systemctlPrefix(scope)
	runSystemctl := func(subArgs ...string) (string, string, error) {
		args := make([]string, 0, len(prefix)+len(subArgs))
		args = append(args, prefix...)
		args = append(args, subArgs...)
		res.Commands = append(res.Commands, formatCommand("systemctl", args...))
		return runner.Run(ctx, "systemctl", args...)
	}

	if _, err := runner.LookPath("systemctl"); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("systemctl not found in PATH (%s); %s", sanitizeCommandDiagnostic("", "", err), preservedUnitHint(servicePath))
		return res
	}

	// 1. Always reload systemd unit definitions first so written/updated unit files are visible.
	if stdout, stderr, err := runSystemctl("daemon-reload"); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("systemd daemon-reload failed (%s); %s", sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		if scope == ServiceScopeUser {
			res.Warnings = append(res.Warnings, "user systemd activation requires an active user D-Bus/systemd session (not available in bare containers or WSL2 without systemd)")
		}
		return res
	}

	// 2. Inspect live state FIRST — never blindly restart an already-active alchat daemon.
	if _, _, activeErr := runSystemctl("is-active", "--quiet", unitName); activeErr == nil {
		res.AlreadyRunning = true
		res.Active = true
		res.Restarted = false

		reloadCmd := formatCommand("systemctl", append(append([]string(nil), prefix...), "reload", unitName)...)
		restartCmd := formatCommand("systemctl", append(append([]string(nil), prefix...), "restart", unitName)...)
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("existing running %s daemon was preserved without restarting to avoid wiping in-memory rooms and active presence (use `%s` to reload authorized_keys.json, or `%s` when idle if unit directives changed)", unitName, reloadCmd, restartCmd),
		)

		// Ensure the active unit is enabled without starting or restarting it.
		if _, _, enabledErr := runSystemctl("is-enabled", "--quiet", unitName); enabledErr != nil {
			if stdout, stderr, enableErr := runSystemctl("enable", unitName); enableErr != nil {
				res.Action = ServiceActivationPartialFailure
				res.Error = fmt.Sprintf("%s is already active and was not restarted, but enabling failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, enableErr), preservedUnitHint(servicePath))
				return res
			}
		}

		res.Action = ServiceActivationAlreadyActive
		return res
	}

	// 3. Not active: enable and start atomically, then verify active state.
	if stdout, stderr, err := runSystemctl("enable", "--now", unitName); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("systemd enable --now %s failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		return res
	}

	if stdout, stderr, err := runSystemctl("is-active", "--quiet", unitName); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("systemd enabled %s, but post-start is-active verification failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		return res
	}

	res.Active = true
	res.AlreadyRunning = false
	res.Restarted = false
	res.Action = ServiceActivationEnabledAndStarted
	return res
}

func launchdTargets(scope ServiceScope, label string, euid int) (domain, serviceTarget string) {
	if scope == ServiceScopeSystem {
		return "system", "system/" + label
	}
	domain = fmt.Sprintf("gui/%d", euid)
	return domain, fmt.Sprintf("%s/%s", domain, label)
}

func activateDarwinLaunchd(ctx context.Context, runner ServiceCommandRunner, scope ServiceScope, label, plistPath string, euid int) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
		Supported: true,
		Attempted: true,
	}
	domain, target := launchdTargets(scope, label, euid)
	runLaunchctl := func(args ...string) (string, string, error) {
		res.Commands = append(res.Commands, formatCommand("launchctl", args...))
		return runner.Run(ctx, "launchctl", args...)
	}

	if _, err := runner.LookPath("launchctl"); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("launchctl not found in PATH (%s); %s", sanitizeCommandDiagnostic("", "", err), preservedUnitHint(plistPath))
		return res
	}

	alreadyLoaded := false
	useLegacyList := false

	// 1. Inspect existing launchd state FIRST — never bootout or kickstart -k a running daemon.
	_, printStderr, printErr := runLaunchctl("print", target)
	if printErr == nil {
		alreadyLoaded = true
	} else if scope == ServiceScopeUser && isLaunchctlSubcommandUnsupported(printStderr, printErr) {
		useLegacyList = true
		if _, _, listErr := runLaunchctl("list", label); listErr == nil {
			alreadyLoaded = true
		}
	}

	if alreadyLoaded {
		res.AlreadyRunning = true
		res.Active = true
		res.Restarted = false
		res.Action = ServiceActivationAlreadyActive
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("existing launchd service %s was preserved without bootout or kickstart -k to avoid wiping in-memory rooms and active presence (use `launchctl kill SIGHUP %s` to reload authorized_keys.json, or manually bootout/bootstrap when idle if plist directives changed)", target, shellQuote(target)),
		)
		return res
	}

	// 2. Not loaded: bootstrap into the domain (falling back to legacy `load -w` only if bootstrap is unsupported).
	usedLegacyLoad := false
	stdout, stderr, bootErr := runLaunchctl("bootstrap", domain, plistPath)
	if bootErr != nil {
		if scope == ServiceScopeUser && (useLegacyList || isLaunchctlSubcommandUnsupported(stderr, bootErr)) {
			usedLegacyLoad = true
			if loadOut, loadErrOut, loadErr := runLaunchctl("load", "-w", plistPath); loadErr != nil {
				res.Action = ServiceActivationPartialFailure
				res.Error = fmt.Sprintf("launchctl load -w %s failed (%s); %s", plistPath, sanitizeCommandDiagnostic(loadErrOut, loadOut, loadErr), preservedUnitHint(plistPath))
				return res
			}
		} else {
			res.Action = ServiceActivationPartialFailure
			res.Error = fmt.Sprintf("launchctl bootstrap %s %s failed (%s); %s", domain, plistPath, sanitizeCommandDiagnostic(stderr, stdout, bootErr), preservedUnitHint(plistPath))
			return res
		}
	}

	// 3. Verify the job is loaded/running after bootstrap/load.
	if usedLegacyLoad {
		if vOut, vErrOut, vErr := runLaunchctl("list", label); vErr != nil {
			res.Action = ServiceActivationPartialFailure
			res.Error = fmt.Sprintf("launchctl loaded %s, but post-load verification failed (%s); %s", label, sanitizeCommandDiagnostic(vErrOut, vOut, vErr), preservedUnitHint(plistPath))
			return res
		}
	} else {
		if vOut, vErrOut, vErr := runLaunchctl("print", target); vErr != nil {
			res.Action = ServiceActivationPartialFailure
			res.Error = fmt.Sprintf("launchctl bootstrapped %s, but post-start verification failed (%s); %s", target, sanitizeCommandDiagnostic(vErrOut, vOut, vErr), preservedUnitHint(plistPath))
			return res
		}
	}

	res.Active = true
	res.AlreadyRunning = false
	res.Restarted = false
	res.Action = ServiceActivationLoadedAndStarted
	return res
}

func isLaunchctlSubcommandUnsupported(stderr string, err error) bool {
	combined := strings.ToLower(stderr)
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "unrecognized subcommand") ||
		strings.Contains(combined, "unknown subcommand") ||
		strings.Contains(combined, "usage: launchctl")
}

func activateOpenBSDRCD(ctx context.Context, runner ServiceCommandRunner, unitName, servicePath string) ServiceActivationResult {
	res := ServiceActivationResult{
		Requested: true,
		Supported: true,
		Attempted: true,
	}
	runRcctl := func(args ...string) (string, string, error) {
		res.Commands = append(res.Commands, formatCommand("rcctl", args...))
		return runner.Run(ctx, "rcctl", args...)
	}

	if _, err := runner.LookPath("rcctl"); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("rcctl not found in PATH (%s); %s", sanitizeCommandDiagnostic("", "", err), preservedUnitHint(servicePath))
		return res
	}

	// 1. Inspect existing state FIRST — never blindly restart an already-running daemon.
	if _, _, checkErr := runRcctl("check", unitName); checkErr == nil {
		res.AlreadyRunning = true
		res.Active = true
		res.Restarted = false
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("existing running %s daemon was preserved without restarting to avoid wiping in-memory rooms and active presence (use `rcctl reload %s` to reload authorized_keys.json, or `rcctl restart %s` when idle if the rc.d script changed)", unitName, shellQuote(unitName), shellQuote(unitName)),
		)

		if stdout, stderr, enableErr := runRcctl("enable", unitName); enableErr != nil {
			res.Action = ServiceActivationPartialFailure
			res.Error = fmt.Sprintf("%s is already running and was not restarted, but `rcctl enable` failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, enableErr), preservedUnitHint(servicePath))
			return res
		}

		res.Action = ServiceActivationAlreadyActive
		return res
	}

	// 2. Not running: enable, start, and verify with rcctl check.
	if stdout, stderr, err := runRcctl("enable", unitName); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("rcctl enable %s failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		return res
	}
	if stdout, stderr, err := runRcctl("start", unitName); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("rcctl start %s failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		return res
	}
	if stdout, stderr, err := runRcctl("check", unitName); err != nil {
		res.Action = ServiceActivationPartialFailure
		res.Error = fmt.Sprintf("rcctl started %s, but post-start check failed (%s); %s", unitName, sanitizeCommandDiagnostic(stderr, stdout, err), preservedUnitHint(servicePath))
		return res
	}

	res.Active = true
	res.AlreadyRunning = false
	res.Restarted = false
	res.Action = ServiceActivationEnabledAndStarted
	return res
}

func formatCommand(name string, args ...string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, shellQuote(name))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

func preservedUnitHint(servicePath string) string {
	if strings.TrimSpace(servicePath) != "" {
		return fmt.Sprintf("service unit file %s remains intact on disk", servicePath)
	}
	return "installed service unit file remains intact on disk"
}

func sanitizeCommandDiagnostic(stderr, stdout string, err error) string {
	msg := cleanSingleLine(stderr)
	if msg == "" {
		msg = cleanSingleLine(stdout)
	}
	errMsg := ""
	if err != nil {
		errMsg = cleanSingleLine(err.Error())
	}
	switch {
	case msg != "" && errMsg != "" && !strings.Contains(msg, errMsg):
		msg = msg + ": " + errMsg
	case msg == "":
		msg = errMsg
	}
	if len(msg) > maxServiceDiagnosticBytes {
		msg = msg[:maxServiceDiagnosticBytes-3] + "..."
	}
	return msg
}

func cleanSingleLine(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	prevSpace := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0x1b && i+1 < len(raw) && raw[i+1] == '[' {
			// Skip ANSI CSI escape sequence (ESC '[' params intermediates final).
			j := i + 2
			for j < len(raw) && (raw[j] < 0x40 || raw[j] > 0x7e) {
				j++
			}
			i = j
			continue
		}
		if c == '\n' || c == '\r' || c == '\t' || c == ' ' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}
