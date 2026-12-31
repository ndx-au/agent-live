//go:build unix

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/installer"
	"github.com/ndx-au/agent-live/internal/skills"
)

const defaultDoctorTimeout = 2 * time.Second

// DoctorCheckStatus classifies the outcome of one read-only diagnostic check.
type DoctorCheckStatus string

const (
	DoctorPass    DoctorCheckStatus = "pass"
	DoctorWarn    DoctorCheckStatus = "warn"
	DoctorFail    DoctorCheckStatus = "fail"
	DoctorSkipped DoctorCheckStatus = "skipped"
	DoctorUnknown DoctorCheckStatus = "unknown"
)

// DoctorCheck represents one stable diagnostic check emitted by `alchat doctor`.
type DoctorCheck struct {
	ID          string            `json:"id"`
	Status      DoctorCheckStatus `json:"status"`
	Summary     string            `json:"summary"`
	Detail      string            `json:"detail,omitempty"`
	Remediation []string          `json:"remediation,omitempty"`
}

// DoctorOutput is the machine-readable JSON envelope emitted by `alchat doctor --json`.
type DoctorOutput struct {
	Status     string        `json:"status"`
	CLIVersion string        `json:"cli_version"`
	Executable string        `json:"executable,omitempty"`
	OS         string        `json:"os"`
	Arch       string        `json:"arch"`
	Checks     []DoctorCheck `json:"checks"`
}

type doctorDeps struct {
	executableFn            func() (string, error)
	evalSymlinksFn          func(string) (string, error)
	lookPathFn              func(string) (string, error)
	runCmdFn                func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)
	dialUnixFn              func(ctx context.Context, sockPath string) error
	goos                    string
	goarch                  string
	serviceSystemdUserDir   string
	serviceSystemdSystemDir string
	serviceLaunchdUserDir   string
	serviceLaunchdSystemDir string
	serviceOpenBSDRCDir     string
}

func defaultDoctorDeps() doctorDeps {
	return doctorDeps{
		executableFn:   os.Executable,
		evalSymlinksFn: filepath.EvalSymlinks,
		lookPathFn:     exec.LookPath,
		runCmdFn: func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			return []byte(stdout.String()), []byte(stderr.String()), err
		},
		dialUnixFn: func(ctx context.Context, sockPath string) error {
			var d net.Dialer
			c, err := d.DialContext(ctx, "unix", sockPath)
			if err != nil {
				return err
			}
			_ = c.Close()
			return nil
		},
		goos:   runtime.GOOS,
		goarch: runtime.GOARCH,
	}
}

// RunDoctor executes read-only, bounded local diagnostics (`alchat doctor [--json]`)
// without mutating files, creating rooms, posting messages, running user shell
// startup files, or leaking secrets or raw credential file paths (FR-48, FR-49, OPS-07, SEC-05).
func RunDoctor(args []string, cliVersion string, ioCfg IO) int {
	return runDoctorWithDeps(args, cliVersion, ioCfg, defaultDoctorDeps())
}

func runDoctorWithDeps(args []string, cliVersion string, ioCfg IO, deps doctorDeps) int {
	ioCfg = ioCfg.normalize()
	nonInteractiveIO := ioCfg
	nonInteractiveIO.IsStdinTTY = func() bool { return false }
	nonInteractiveIO.PromptTTY = func(string) ([]byte, error) {
		return nil, errors.New("doctor is strictly non-interactive")
	}

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var common clientFlagValues
	registerClientFlags(fs, &common, false)
	var brokerSocketFlag string
	var timeoutSpec string
	fs.StringVar(&brokerSocketFlag, "ndx-broker-socket", "", "Optional ndx-netd /broker/v1/* socket path to inspect read-only")
	fs.StringVar(&timeoutSpec, "timeout", "2s", "Bounded per-probe timeout (seconds or Go duration, e.g. 2s, 500ms)")

	if help, ok := parseSubcommandFlags(fs, args, "doctor", nonInteractiveIO); !ok {
		if help {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		reportUnexpectedPositionalArgs(fs, args, "doctor", nonInteractiveIO)
		return 1
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	timeout, err := parseWaitTimeout(timeoutSpec)
	if err != nil {
		fmt.Fprintf(nonInteractiveIO.Stderr, "alchat doctor: %s\n", SanitizeError(err))
		return 1
	}
	if timeout <= 0 {
		fmt.Fprintln(nonInteractiveIO.Stderr, "alchat doctor: --timeout must be positive")
		return 1
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}

	format, err := resolveOutputFormat(common.jsonFlag, common.humanFlag, ioCfg.stdoutIsTTY())
	if err != nil {
		fmt.Fprintf(nonInteractiveIO.Stderr, "alchat doctor: %s\n", SanitizeError(err))
		return 1
	}

	// Resolve basic host home/config dirs even if client config resolution fails
	// so independent checks (PATH, skills, service) still report accurately.
	homeDir := ""
	if fn := nonInteractiveIO.HomeDir; fn != nil {
		homeDir, _ = fn()
	} else {
		homeDir, _ = os.UserHomeDir()
	}
	cliCfgDirOverride := ""
	if setFlags["config-dir"] {
		cliCfgDirOverride = strings.TrimSpace(common.configDir)
	}
	fallbackCfgDir, _ := auth.ResolveConfigDir(cliCfgDirOverride, nonInteractiveIO.getenv, nonInteractiveIO.HomeDir)

	cfg, cfgErr := resolveClientConfig(common, setFlags, nonInteractiveIO)
	unlockDir := fallbackCfgDir
	effectiveCfgDir := fallbackCfgDir
	if cfgErr == nil {
		effectiveCfgDir = cfg.configDir
		if cfg.unlockConfigDir != "" {
			unlockDir = cfg.unlockConfigDir
		} else {
			unlockDir = cfg.configDir
		}
	}

	// Collect all secret strings and raw credential file paths strictly in memory
	// so every diagnostic field and stderr line is scrubbed before emission.
	sensitiveLiterals := collectSensitiveDoctorLiterals(unlockDir, nonInteractiveIO)

	execPath, execErr := resolveExecutablePath(deps)
	checks := make([]DoctorCheck, 0, 7)

	// 1. Executable path, CLI version, and PATH shadowing.
	checks = append(checks, checkDoctorBinaryShadowing(execPath, execErr, nonInteractiveIO, deps))

	// 2. Runtime harness detection and effective identity/unlock posture.
	idCheck, unlockSource, canProbeDaemonRPC := checkDoctorIdentityUnlock(cfg, cfgErr, nonInteractiveIO)
	checks = append(checks, idCheck)

	// 3. Socket accessibility and authenticated daemon status.
	sockCheck, statusResp := checkDoctorDaemonSocket(cfg, cfgErr, unlockSource, canProbeDaemonRPC, timeout, nonInteractiveIO, deps)
	checks = append(checks, sockCheck)

	// 4. CLI vs daemon version drift.
	checks = append(checks, checkDoctorVersionDrift(cliVersion, sockCheck.Status, statusResp))

	// 5. Skill destination safety (0775 fail-closed + chmod g-w remediation) and bundle parity.
	checks = append(checks, checkDoctorSkills(homeDir, nonInteractiveIO))

	// 6. Installed OS service state (read-only, zero sudo/doas, bounded timeout).
	checks = append(checks, checkDoctorServiceState(homeDir, nonInteractiveIO, deps, timeout))

	// 7. Optional --ndx-broker-socket or configured ndx_broker_socket readiness.
	explicitConfigFile := strings.TrimSpace(common.configPath)
	if !setFlags["config"] {
		explicitConfigFile = strings.TrimSpace(nonInteractiveIO.getenv("ALCHAT_CONFIG"))
	}
	checks = append(checks, checkDoctorBrokerSocket(brokerSocketFlag, setFlags["ndx-broker-socket"], explicitConfigFile, effectiveCfgDir, timeout, nonInteractiveIO))

	out := DoctorOutput{
		Status:     overallDoctorStatus(checks),
		CLIVersion: strings.TrimSpace(cliVersion),
		Executable: execPath,
		OS:         deps.goos,
		Arch:       deps.goarch,
		Checks:     checks,
	}
	scrubDoctorOutput(&out, sensitiveLiterals)

	if format == FormatHuman {
		renderDoctorHuman(nonInteractiveIO.Stdout, out)
	} else {
		enc := json.NewEncoder(nonInteractiveIO.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(nonInteractiveIO.Stderr, "alchat doctor: encode output: %s\n", scrubDoctorText(SanitizeError(err), sensitiveLiterals))
			return 1
		}
	}

	if out.Status == string(DoctorFail) {
		return 1
	}
	return 0
}

func resolveExecutablePath(deps doctorDeps) (string, error) {
	if deps.executableFn == nil {
		return "", errors.New("executable resolver unavailable")
	}
	p, err := deps.executableFn()
	if err != nil {
		return "", err
	}
	p = filepath.Clean(strings.TrimSpace(p))
	if p == "" {
		return "", errors.New("empty executable path")
	}
	if deps.evalSymlinksFn != nil {
		if resolved, rErr := deps.evalSymlinksFn(p); rErr == nil && strings.TrimSpace(resolved) != "" {
			return filepath.Clean(resolved), nil
		}
	}
	return p, nil
}

func checkDoctorBinaryShadowing(execPath string, execErr error, ioCfg IO, deps doctorDeps) DoctorCheck {
	pathDirs := installer.SplitPathEnv(ioCfg.getenv("PATH"))
	binName := "alchat"
	if deps.goos == "windows" {
		binName = "alchat.exe"
	}

	var matches []string
	seenClean := make(map[string]struct{})
	for _, dir := range pathDirs {
		cand := filepath.Clean(filepath.Join(dir, binName))
		if _, dup := seenClean[cand]; dup {
			continue
		}
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
			continue
		}
		if deps.goos != "windows" && fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		seenClean[cand] = struct{}{}
		matches = append(matches, cand)
	}

	if len(matches) == 0 {
		detail := "no executable alchat binary found in PATH"
		if execPath != "" {
			detail = fmt.Sprintf("running executable=%s; no alchat binary found in PATH", execPath)
		} else if execErr != nil {
			detail = fmt.Sprintf("unable to resolve executable (%s) and no alchat binary found in PATH", execErr)
		}
		return DoctorCheck{
			ID:          "binary_path_shadowing",
			Status:      DoctorWarn,
			Summary:     "alchat not found on PATH",
			Detail:      detail,
			Remediation: []string{"add the alchat install bin directory to PATH (and verify login-shell /etc/profile)"},
		}
	}

	first := matches[0]
	if execPath != "" && !doctorSameBinary(first, execPath, deps.evalSymlinksFn) {
		return DoctorCheck{
			ID:          "binary_path_shadowing",
			Status:      DoctorFail,
			Summary:     "running alchat binary is shadowed by an earlier alchat on PATH",
			Detail:      fmt.Sprintf("PATH resolves first to %s before running executable %s", first, execPath),
			Remediation: []string{fmt.Sprintf("remove or rename shadowing binary %s or reorder PATH", skills.ShellQuote(first))},
		}
	}

	// Count distinct real binaries on PATH (resolving symlinks / inodes so symlink aliases don't false-warn).
	distinct := make([]string, 0, len(matches))
	for _, m := range matches {
		dup := false
		for _, prev := range distinct {
			if doctorSameBinary(m, prev, deps.evalSymlinksFn) {
				dup = true
				break
			}
		}
		if !dup {
			distinct = append(distinct, m)
		}
	}

	if len(distinct) > 1 {
		return DoctorCheck{
			ID:          "binary_path_shadowing",
			Status:      DoctorWarn,
			Summary:     fmt.Sprintf("multiple distinct alchat binaries found on PATH (%d)", len(distinct)),
			Detail:      fmt.Sprintf("active=%s; shadowed=%s", distinct[0], strings.Join(distinct[1:], ", ")),
			Remediation: []string{fmt.Sprintf("remove stale shadowed binary %s", skills.ShellQuote(distinct[1]))},
		}
	}

	return DoctorCheck{
		ID:      "binary_path_shadowing",
		Status:  DoctorPass,
		Summary: "executable resolved on PATH with no shadowing",
		Detail:  fmt.Sprintf("path=%s", first),
	}
}

func doctorSameBinary(a, b string, evalFn func(string) (string, error)) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	if evalFn != nil {
		ra, errA := evalFn(ca)
		rb, errB := evalFn(cb)
		if errA == nil && errB == nil && filepath.Clean(ra) == filepath.Clean(rb) {
			return true
		}
	}
	fiA, errA := os.Stat(ca)
	fiB, errB := os.Stat(cb)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}

func checkDoctorIdentityUnlock(cfg resolvedClientConfig, cfgErr error, ioCfg IO) (DoctorCheck, UnlockSource, bool) {
	candidates := DetectRuntimeHarnessCandidates(ioCfg.LookupEnv)
	candDesc := "none"
	if len(candidates) > 0 {
		candDesc = strings.Join(candidates, ",")
	}
	if cfgErr != nil {
		return DoctorCheck{
			ID:      "runtime_identity_unlock",
			Status:  DoctorFail,
			Summary: "client configuration/identity resolution failed",
			Detail:  SanitizeError(cfgErr),
		}, UnlockSourceNone, false
	}

	diag := buildStatusClientDiagnostics(cfg, nil, ioCfg)
	unlockSrc := UnlockSourceNone
	if diag != nil {
		unlockSrc = diag.UnlockSource
	}

	if cfg.insecureNoAuth {
		return DoctorCheck{
			ID:      "runtime_identity_unlock",
			Status:  DoctorWarn,
			Summary: "insecure-no-auth mode active (Ed25519 signing disabled)",
			Detail:  fmt.Sprintf("runtime_candidates=%s key_source=%s from_source=%s unlock_source=%s", candDesc, diag.KeySource, diag.FromSource, diag.UnlockSource),
		}, unlockSrc, true
	}

	if cfg.keyResolveErr != nil {
		return DoctorCheck{
			ID:          "runtime_identity_unlock",
			Status:      DoctorFail,
			Summary:     "runtime harness identity check failed",
			Detail:      fmt.Sprintf("runtime_candidates=%s error=%s", candDesc, SanitizeError(cfg.keyResolveErr)),
			Remediation: []string{"pass --key <harness> or set ALCHAT_KEY=<harness> to disambiguate, or run alchat init"},
		}, unlockSrc, false
	}

	if cfg.keyID == "" {
		return DoctorCheck{
			ID:          "runtime_identity_unlock",
			Status:      DoctorWarn,
			Summary:     "no local Ed25519 key selected",
			Detail:      fmt.Sprintf("runtime_candidates=%s key_source=%s from_source=%s unlock_source=%s", candDesc, diag.KeySource, diag.FromSource, diag.UnlockSource),
			Remediation: []string{"set ALCHAT_KEY=<harness> or pass --key <harness>, or launch inside a qualified harness runtime"},
		}, unlockSrc, false
	}

	// Verify keyfile presence & basic non-symlink/mode hygiene without decrypting or reading passphrase paths.
	keyPath, err := auth.KeyFilePath(cfg.configDir, cfg.keyID)
	if err != nil {
		return DoctorCheck{
			ID:      "runtime_identity_unlock",
			Status:  DoctorFail,
			Summary: "invalid selected key ID",
			Detail:  SanitizeError(err),
		}, unlockSrc, false
	}
	fi, err := os.Lstat(keyPath)
	if err != nil {
		return DoctorCheck{
			ID:          "runtime_identity_unlock",
			Status:      DoctorFail,
			Summary:     fmt.Sprintf("selected key %q is not provisioned or unreadable", cfg.keyID),
			Detail:      fmt.Sprintf("key_source=%s unlock_source=%s err=%s", diag.KeySource, diag.UnlockSource, SanitizeError(err)),
			Remediation: []string{fmt.Sprintf("run alchat init --harnesses %s (or alchat key gen --name %s)", cfg.keyID, cfg.keyID)},
		}, unlockSrc, false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return DoctorCheck{
			ID:          "runtime_identity_unlock",
			Status:      DoctorFail,
			Summary:     fmt.Sprintf("selected key %q keyfile fails permission/symlink safety", cfg.keyID),
			Detail:      fmt.Sprintf("mode=%04o", fi.Mode().Perm()),
			Remediation: []string{fmt.Sprintf("chmod 0600 %s", skills.ShellQuote(keyPath))},
		}, unlockSrc, false
	}

	detail := fmt.Sprintf("key_id=%s key_source=%s from_source=%s unlock_source=%s runtime_candidates=%s",
		diag.KeyID, diag.KeySource, diag.FromSource, diag.UnlockSource, candDesc)

	if unlockSrc == UnlockSourceNone || unlockSrc == UnlockSourceTTY {
		return DoctorCheck{
			ID:          "runtime_identity_unlock",
			Status:      DoctorWarn,
			Summary:     fmt.Sprintf("key %q resolved (%s) without non-interactive unlock credential", cfg.keyID, diag.KeySource),
			Detail:      detail,
			Remediation: []string{"provide ALCHAT_PASSPHRASE_FD / ALCHAT_PASSPHRASE_FILE (or enroll workstation unlock if configured)"},
		}, unlockSrc, false
	}

	return DoctorCheck{
		ID:      "runtime_identity_unlock",
		Status:  DoctorPass,
		Summary: fmt.Sprintf("key %q and non-interactive unlock (%s) ready", cfg.keyID, unlockSrc),
		Detail:  detail,
	}, unlockSrc, true
}

func checkDoctorDaemonSocket(cfg resolvedClientConfig, cfgErr error, unlockSource UnlockSource, canProbeRPC bool, timeout time.Duration, ioCfg IO, deps doctorDeps) (DoctorCheck, *agentlivev1.StatusResponse) {
	if cfgErr != nil {
		return DoctorCheck{
			ID:      "daemon_socket_auth",
			Status:  DoctorUnknown,
			Summary: "daemon socket not checked because client config failed to resolve",
			Detail:  SanitizeError(cfgErr),
		}, nil
	}

	fi, err := os.Lstat(cfg.socketPath)
	if err != nil {
		status := DoctorFail
		summary := "daemon socket is missing or inaccessible"
		if errors.Is(err, os.ErrNotExist) {
			summary = "daemon socket does not exist"
		}
		return DoctorCheck{
			ID:          "daemon_socket_auth",
			Status:      status,
			Summary:     summary,
			Detail:      fmt.Sprintf("socket=%s err=%s", cfg.socketPath, SanitizeError(err)),
			Remediation: []string{"start alchat serve (or verify --socket / ALCHAT_SOCKET)"},
		}, nil
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return DoctorCheck{
			ID:      "daemon_socket_auth",
			Status:  DoctorFail,
			Summary: "daemon socket path is not a regular Unix domain socket",
			Detail:  fmt.Sprintf("socket=%s mode=%s", cfg.socketPath, fi.Mode().String()),
		}, nil
	}

	if !canProbeRPC {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := deps.dialUnixFn(ctx, cfg.socketPath); err != nil {
			return DoctorCheck{
				ID:          "daemon_socket_auth",
				Status:      DoctorFail,
				Summary:     "daemon socket exists but is unreachable",
				Detail:      fmt.Sprintf("socket=%s err=%s", cfg.socketPath, SanitizeError(err)),
				Remediation: []string{"start or restart alchat serve"},
			}, nil
		}
		return DoctorCheck{
			ID:      "daemon_socket_auth",
			Status:  DoctorSkipped,
			Summary: "daemon socket is listening; authenticated Status RPC skipped",
			Detail:  fmt.Sprintf("socket=%s unlock_source=%s", cfg.socketPath, unlockSource),
		}, nil
	}

	conn, err := dialChatFn(cfg, ioCfg)
	if err != nil {
		return DoctorCheck{
			ID:          "daemon_socket_auth",
			Status:      DoctorFail,
			Summary:     "authenticated daemon connection failed",
			Detail:      fmt.Sprintf("socket=%s err=%s", cfg.socketPath, SanitizeError(err)),
			Remediation: []string{"verify daemon is running, key is authorized in authorized_keys.json, and unlock credential matches"},
		}, nil
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := conn.client.Status(ctx, &agentlivev1.StatusRequest{})
	if err != nil {
		return DoctorCheck{
			ID:      "daemon_socket_auth",
			Status:  DoctorFail,
			Summary: "daemon Status RPC failed",
			Detail:  fmt.Sprintf("socket=%s err=%s", cfg.socketPath, SanitizeError(err)),
		}, nil
	}

	return DoctorCheck{
		ID:      "daemon_socket_auth",
		Status:  DoctorPass,
		Summary: fmt.Sprintf("daemon reachable and Status RPC succeeded (auth=%s)", resp.GetAuthMode()),
		Detail: fmt.Sprintf("socket=%s epoch=%s auth_required=%t active_rooms=%d active_peers=%d",
			cfg.socketPath, resp.GetEpochId(), resp.GetAuthRequired(), resp.GetActiveRooms(), resp.GetActivePeers()),
	}, resp
}

func checkDoctorVersionDrift(cliVersion string, sockStatus DoctorCheckStatus, resp *agentlivev1.StatusResponse) DoctorCheck {
	if resp == nil {
		if sockStatus == DoctorSkipped {
			return DoctorCheck{
				ID:      "cli_daemon_version_drift",
				Status:  DoctorSkipped,
				Summary: "CLI vs daemon version check skipped (authenticated Status RPC skipped)",
			}
		}
		return DoctorCheck{
			ID:      "cli_daemon_version_drift",
			Status:  DoctorUnknown,
			Summary: "daemon version unknown (daemon unreachable or Status RPC failed)",
		}
	}
	cliVer := strings.TrimSpace(cliVersion)
	srvVer := strings.TrimSpace(resp.GetVersion())
	if cliVer == srvVer {
		return DoctorCheck{
			ID:      "cli_daemon_version_drift",
			Status:  DoctorPass,
			Summary: fmt.Sprintf("CLI and daemon versions match (%s)", cliVer),
			Detail:  fmt.Sprintf("cli=%s daemon=%s", cliVer, srvVer),
		}
	}
	return DoctorCheck{
		ID:          "cli_daemon_version_drift",
		Status:      DoctorFail,
		Summary:     fmt.Sprintf("CLI/daemon version drift detected (cli=%s, daemon=%s)", cliVer, srvVer),
		Detail:      fmt.Sprintf("cli=%s daemon=%s", cliVer, srvVer),
		Remediation: []string{"restart the running alchat serve daemon so it matches the installed alchat binary"},
	}
}

func checkDoctorSkills(homeDir string, ioCfg IO) DoctorCheck {
	bundle, err := skills.EmbeddedBundle()
	if err != nil {
		return DoctorCheck{
			ID:      "skills_safety_and_parity",
			Status:  DoctorFail,
			Summary: "unable to load embedded skill bundle",
			Detail:  SanitizeError(err),
		}
	}

	xdgCfgHome := strings.TrimSpace(ioCfg.getenv(auth.EnvXDGConfigHome))
	pathDirs := installer.SplitPathEnv(ioCfg.getenv("PATH"))
	scanner := installer.Scanner{
		HomeDir:         homeDir,
		HomeDirExplicit: homeDir != "",
		PathDirs:        pathDirs,
	}
	detected := scanner.Scan()
	harnessSet := make(map[string]struct{})
	coveredDirs := make(map[string]struct{})
	for _, d := range detected {
		harnessSet[d.KeyID] = struct{}{}
	}
	if len(harnessSet) > 0 {
		detectedList := make([]string, 0, len(harnessSet))
		for h := range harnessSet {
			detectedList = append(detectedList, h)
		}
		if detRes, rErr := skills.ResolveTargets(detectedList, skills.TargetOptions{
			HomeDir:       homeDir,
			XDGConfigHome: xdgCfgHome,
			LookupEnv:     ioCfg.LookupEnv,
		}); rErr == nil {
			for _, dest := range detRes.Destinations {
				coveredDirs[filepath.Clean(dest.Dir)] = struct{}{}
			}
		}
	}
	// Also inspect any canonical skill destination directory that already exists on disk,
	// even if the corresponding harness binary is absent from PATH (without forcing
	// shared-directory peer harnesses like pi onto a codex-only host).
	for _, cap := range skills.StandardTargetCapabilities() {
		res, rErr := skills.ResolveTargets([]string{cap.KeyID}, skills.TargetOptions{
			HomeDir:       homeDir,
			XDGConfigHome: xdgCfgHome,
			LookupEnv:     ioCfg.LookupEnv,
		})
		if rErr != nil {
			continue
		}
		for _, dest := range res.Destinations {
			cleanDir := filepath.Clean(dest.Dir)
			if _, covered := coveredDirs[cleanDir]; covered {
				continue
			}
			if _, statErr := os.Lstat(cleanDir); statErr == nil {
				coveredDirs[cleanDir] = struct{}{}
				addedFromManifest := false
				if manifestFI, mStatErr := os.Lstat(filepath.Join(cleanDir, skills.ManifestFilename)); mStatErr == nil && manifestFI.Mode()&os.ModeSymlink == 0 && manifestFI.Mode().IsRegular() {
					if rawManifest, mErr := os.ReadFile(filepath.Join(cleanDir, skills.ManifestFilename)); mErr == nil {
						var m skills.Manifest
						if jErr := json.Unmarshal(rawManifest, &m); jErr == nil && len(m.Harnesses) > 0 {
							for _, mh := range m.Harnesses {
								if _, ok := skills.CapabilityForHarness(mh); ok {
									harnessSet[mh] = struct{}{}
									addedFromManifest = true
								}
							}
						}
					}
				}
				if !addedFromManifest {
					harnessSet[cap.KeyID] = struct{}{}
				}
			}
		}
	}

	if len(harnessSet) == 0 {
		return DoctorCheck{
			ID:      "skills_safety_and_parity",
			Status:  DoctorSkipped,
			Summary: "no detected harnesses or existing skill directories found",
		}
	}

	harnesses := make([]string, 0, len(harnessSet))
	for h := range harnessSet {
		harnesses = append(harnesses, h)
	}
	sort.Strings(harnesses)

	resolution, err := skills.ResolveTargets(harnesses, skills.TargetOptions{
		HomeDir:       homeDir,
		XDGConfigHome: xdgCfgHome,
		LookupEnv:     ioCfg.LookupEnv,
	})
	if err != nil {
		return DoctorCheck{
			ID:      "skills_safety_and_parity",
			Status:  DoctorFail,
			Summary: "unable to resolve skill destinations",
			Detail:  SanitizeError(err),
		}
	}
	if len(resolution.Destinations) == 0 {
		return DoctorCheck{
			ID:      "skills_safety_and_parity",
			Status:  DoctorSkipped,
			Summary: "no supported skill destinations resolved",
		}
	}

	var (
		failDetails  []string
		warnDetails  []string
		remediations []string
		hasFail      bool
		hasWarn      bool
		checkedDirs  int
	)

	for _, dest := range resolution.Destinations {
		checkedDirs++
		plan, pErr := skills.PlanReconcile(bundle, dest.Dir, skills.ReconcileOptions{
			TrustBase: dest.TrustBase,
			Harnesses: dest.Harnesses,
		})
		if pErr != nil {
			hasFail = true
			if _, rem, ok := skills.ExtractGroupWritableRemediation(pErr); ok {
				remediations = append(remediations, rem)
			}
			failDetails = append(failDetails, fmt.Sprintf("%s (%s): %s", dest.Dir, strings.Join(dest.Harnesses, ","), SanitizeError(pErr)))
			continue
		}
		if plan.LegacyDetected {
			hasWarn = true
			warnDetails = append(warnDetails, fmt.Sprintf("legacy skill folder detected at %s", plan.LegacyPath))
			remediations = append(remediations, fmt.Sprintf("remove legacy skill folder %s after confirming al-chat-* skills are installed", skills.ShellQuote(plan.LegacyPath)))
		}
		if plan.Changed {
			hasWarn = true
			warnDetails = append(warnDetails, fmt.Sprintf("%s (%s) differs from embedded bundle %s", dest.Dir, strings.Join(dest.Harnesses, ","), plan.BundleVersion))
			remediations = append(remediations, fmt.Sprintf("alchat init --skills-only --non-interactive --harnesses %s", strings.Join(dest.Harnesses, ",")))
		}
	}

	if hasFail {
		details := append(failDetails, warnDetails...)
		return DoctorCheck{
			ID:          "skills_safety_and_parity",
			Status:      DoctorFail,
			Summary:     "skill destination safety check failed",
			Detail:      strings.Join(details, "; "),
			Remediation: uniqueSortedStrings(remediations),
		}
	}
	if hasWarn {
		return DoctorCheck{
			ID:          "skills_safety_and_parity",
			Status:      DoctorWarn,
			Summary:     "skill destinations safe, but bundle parity or legacy drift detected",
			Detail:      strings.Join(warnDetails, "; "),
			Remediation: uniqueSortedStrings(remediations),
		}
	}
	return DoctorCheck{
		ID:      "skills_safety_and_parity",
		Status:  DoctorPass,
		Summary: fmt.Sprintf("all %d skill destination(s) safe and up-to-date (%s)", checkedDirs, bundle.Version),
		Detail:  fmt.Sprintf("harnesses=%s bundle_version=%s", strings.Join(harnesses, ","), bundle.Version),
	}
}

func checkDoctorServiceState(homeDir string, ioCfg IO, deps doctorDeps, timeout time.Duration) DoctorCheck {
	probeTimeout := timeout
	if probeTimeout > time.Second {
		probeTimeout = time.Second
	}

	type candidateUnit struct {
		scope string
		path  string
		cmd   string
		args  []string
		start string
	}

	var candidates []candidateUnit
	switch deps.goos {
	case "linux":
		userDir := deps.serviceSystemdUserDir
		if userDir == "" {
			if xdg := strings.TrimSpace(ioCfg.getenv(auth.EnvXDGConfigHome)); xdg != "" {
				userDir = filepath.Join(filepath.Clean(xdg), "systemd", "user")
			} else if homeDir != "" {
				userDir = filepath.Join(homeDir, ".config", "systemd", "user")
			}
		}
		if userDir != "" {
			candidates = append(candidates, candidateUnit{
				scope: "user",
				path:  filepath.Join(userDir, "alchat.service"),
				cmd:   "systemctl",
				args:  []string{"--user", "is-active", "alchat.service"},
				start: "systemctl --user enable --now alchat.service",
			})
		}
		sysDir := deps.serviceSystemdSystemDir
		if sysDir == "" {
			sysDir = "/etc/systemd/system"
		}
		candidates = append(candidates, candidateUnit{
			scope: "system",
			path:  filepath.Join(sysDir, "alchat.service"),
			cmd:   "systemctl",
			args:  []string{"is-active", "alchat.service"},
			start: "sudo systemctl enable --now alchat.service",
		})
	case "darwin":
		userDir := deps.serviceLaunchdUserDir
		if userDir == "" && homeDir != "" {
			userDir = filepath.Join(homeDir, "Library", "LaunchAgents")
		}
		uid := os.Getuid()
		if ioCfg.Geteuid != nil {
			uid = ioCfg.Geteuid()
		}
		if userDir != "" {
			p := filepath.Join(userDir, "io.ndx.alchat.plist")
			candidates = append(candidates, candidateUnit{
				scope: "user",
				path:  p,
				cmd:   "launchctl",
				args:  []string{"print", fmt.Sprintf("gui/%s/io.ndx.alchat", strconv.Itoa(uid))},
				start: fmt.Sprintf("launchctl bootstrap gui/%d %s", uid, skills.ShellQuote(p)),
			})
		}
		sysDir := deps.serviceLaunchdSystemDir
		if sysDir == "" {
			sysDir = "/Library/LaunchDaemons"
		}
		sysP := filepath.Join(sysDir, "io.ndx.alchat.plist")
		candidates = append(candidates, candidateUnit{
			scope: "system",
			path:  sysP,
			cmd:   "launchctl",
			args:  []string{"print", "system/io.ndx.alchat"},
			start: fmt.Sprintf("sudo launchctl bootstrap system %s", skills.ShellQuote(sysP)),
		})
	case "openbsd":
		rcDir := deps.serviceOpenBSDRCDir
		if rcDir == "" {
			rcDir = "/etc/rc.d"
		}
		candidates = append(candidates, candidateUnit{
			scope: "system",
			path:  filepath.Join(rcDir, "alchat"),
			cmd:   "rcctl",
			args:  []string{"check", "alchat"},
			start: "doas rcctl enable alchat && doas rcctl start alchat",
		})
	default:
		return DoctorCheck{
			ID:      "os_service_state",
			Status:  DoctorSkipped,
			Summary: fmt.Sprintf("service unit inspection unsupported on %s", deps.goos),
		}
	}

	var present []candidateUnit
	for _, c := range candidates {
		if _, err := os.Lstat(c.path); err == nil {
			present = append(present, c)
		}
	}
	if len(present) == 0 {
		return DoctorCheck{
			ID:      "os_service_state",
			Status:  DoctorSkipped,
			Summary: "no installed OS service unit detected",
		}
	}

	var (
		activeSummaries   []string
		inactiveSummaries []string
		unknownSummaries  []string
		remediations      []string
	)
	for _, c := range present {
		if deps.lookPathFn != nil {
			if _, err := deps.lookPathFn(c.cmd); err != nil {
				unknownSummaries = append(unknownSummaries, fmt.Sprintf("%s unit %s present (%s not in PATH)", c.scope, c.path, c.cmd))
				continue
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		stdout, stderr, err := deps.runCmdFn(ctx, c.cmd, c.args...)
		cancel()
		outText := strings.TrimSpace(string(stdout))
		errText := strings.TrimSpace(string(stderr))
		if err == nil {
			activeSummaries = append(activeSummaries, fmt.Sprintf("%s unit %s is active", c.scope, c.path))
			continue
		}
		if c.cmd == "systemctl" && (strings.Contains(errText, "Failed to connect to bus") || strings.Contains(errText, "System has not been booted with systemd")) {
			unknownSummaries = append(unknownSummaries, fmt.Sprintf("%s unit %s present (service manager bus unavailable)", c.scope, c.path))
			continue
		}
		if outText == "inactive" || outText == "failed" || outText == "activating" || strings.Contains(errText, "not found") || c.cmd == "rcctl" || c.cmd == "launchctl" {
			inactiveSummaries = append(inactiveSummaries, fmt.Sprintf("%s unit %s is not active (%s)", c.scope, c.path, firstNonEmpty(outText, errText, "inactive")))
			remediations = append(remediations, c.start)
			continue
		}
		unknownSummaries = append(unknownSummaries, fmt.Sprintf("%s unit %s state unknown (%s)", c.scope, c.path, SanitizeError(err)))
	}

	if len(inactiveSummaries) > 0 && len(activeSummaries) == 0 {
		return DoctorCheck{
			ID:          "os_service_state",
			Status:      DoctorWarn,
			Summary:     "installed OS service unit is not active",
			Detail:      strings.Join(append(inactiveSummaries, unknownSummaries...), "; "),
			Remediation: uniqueSortedStrings(remediations),
		}
	}
	if len(activeSummaries) > 0 && len(inactiveSummaries) == 0 && len(unknownSummaries) == 0 {
		return DoctorCheck{
			ID:      "os_service_state",
			Status:  DoctorPass,
			Summary: "installed OS service is active",
			Detail:  strings.Join(activeSummaries, "; "),
		}
	}
	if len(activeSummaries) > 0 {
		return DoctorCheck{
			ID:          "os_service_state",
			Status:      DoctorWarn,
			Summary:     "mixed OS service state across installed units",
			Detail:      strings.Join(append(append(activeSummaries, inactiveSummaries...), unknownSummaries...), "; "),
			Remediation: uniqueSortedStrings(remediations),
		}
	}
	return DoctorCheck{
		ID:      "os_service_state",
		Status:  DoctorUnknown,
		Summary: "installed OS service unit found, but service manager state could not be queried",
		Detail:  strings.Join(unknownSummaries, "; "),
	}
}

func checkDoctorBrokerSocket(flagSock string, flagSet bool, explicitCfgPath, configDir string, timeout time.Duration, ioCfg IO) DoctorCheck {
	sock := strings.TrimSpace(flagSock)
	source := "flag"
	if !flagSet {
		source = "config"
		cfgPath := explicitCfgPath
		if cfgPath == "" && strings.TrimSpace(configDir) != "" {
			cfgPath = filepath.Join(configDir, config.DefaultConfigFileName)
		}
		if cfgPath != "" {
			readSock, err := installer.ReadNdxBrokerSocketFromFile(cfgPath)
			if err != nil {
				return DoctorCheck{
					ID:      "ndx_broker_socket",
					Status:  DoctorFail,
					Summary: "configured ndx_broker_socket could not be safely read",
					Detail:  SanitizeError(err),
				}
			}
			sock = readSock
		}
	}
	if sock == "" {
		return DoctorCheck{
			ID:      "ndx_broker_socket",
			Status:  DoctorSkipped,
			Summary: "--ndx-broker-socket not specified and ndx_broker_socket not configured",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	clean, summary, err := installer.ProbeNdxBrokerReadOnly(ctx, sock, ioCfg.IsWSL2, timeout)
	if err != nil {
		return DoctorCheck{
			ID:          "ndx_broker_socket",
			Status:      DoctorFail,
			Summary:     "ndx-netd broker socket check failed",
			Detail:      fmt.Sprintf("source=%s err=%s", source, SanitizeError(err)),
			Remediation: []string{"ensure ndx-netd is running and grants this UID access to the broker socket"},
		}
	}
	return DoctorCheck{
		ID:      "ndx_broker_socket",
		Status:  DoctorPass,
		Summary: fmt.Sprintf("ndx-netd broker socket ready (device_id=%s)", summary.DeviceID),
		Detail:  fmt.Sprintf("source=%s socket=%s generation=%d peers=%d", source, clean, summary.Generation, summary.Peers),
	}
}

func collectSensitiveDoctorLiterals(unlockDir string, ioCfg IO) []string {
	var raw []string
	for _, envName := range []string{auth.EnvPassphrase, EnvNewPassphrase} {
		if v := ioCfg.getenv(envName); len(v) >= 4 {
			raw = append(raw, v)
		}
	}
	for _, envName := range []string{auth.EnvPassphraseFile, EnvNewPassphraseFile} {
		if v := strings.TrimSpace(ioCfg.getenv(envName)); v != "" {
			raw = append(raw, v, filepath.Clean(v))
		}
	}
	if strings.TrimSpace(unlockDir) != "" {
		if cc, err := auth.LoadClientConfig(unlockDir); err == nil && strings.TrimSpace(cc.WorkstationUnlockFile) != "" {
			raw = append(raw, cc.WorkstationUnlockFile, filepath.Clean(cc.WorkstationUnlockFile))
		}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func scrubDoctorText(s string, literals []string) string {
	out := s
	for _, lit := range literals {
		if lit != "" && strings.Contains(out, lit) {
			out = strings.ReplaceAll(out, lit, "[REDACTED]")
		}
	}
	return sanitizeTerminalInline(RedactSensitiveText(out))
}

func scrubDoctorOutput(out *DoctorOutput, literals []string) {
	if out == nil {
		return
	}
	out.CLIVersion = scrubDoctorText(out.CLIVersion, literals)
	out.Executable = scrubDoctorText(out.Executable, literals)
	for i := range out.Checks {
		out.Checks[i].Summary = scrubDoctorText(out.Checks[i].Summary, literals)
		out.Checks[i].Detail = scrubDoctorText(out.Checks[i].Detail, literals)
		for j := range out.Checks[i].Remediation {
			out.Checks[i].Remediation[j] = scrubDoctorText(out.Checks[i].Remediation[j], literals)
		}
	}
}

func overallDoctorStatus(checks []DoctorCheck) string {
	hasWarnOrUnknown := false
	for _, c := range checks {
		switch c.Status {
		case DoctorFail:
			return string(DoctorFail)
		case DoctorWarn, DoctorUnknown:
			hasWarnOrUnknown = true
		}
	}
	if hasWarnOrUnknown {
		return string(DoctorWarn)
	}
	return "ok"
}

func renderDoctorHuman(w interface{ Write([]byte) (int, error) }, out DoctorOutput) {
	fmt.Fprintf(w, "alchat doctor status=%s cli_version=%s os=%s/%s\n", out.Status, out.CLIVersion, out.OS, out.Arch)
	if out.Executable != "" {
		fmt.Fprintf(w, "  executable: %s\n", out.Executable)
	}
	for _, c := range out.Checks {
		fmt.Fprintf(w, "  [%s] %s: %s\n", strings.ToUpper(string(c.Status)), c.ID, c.Summary)
		if c.Detail != "" {
			fmt.Fprintf(w, "    detail: %s\n", c.Detail)
		}
		for _, r := range c.Remediation {
			fmt.Fprintf(w, "    fix: %s\n", r)
		}
	}
}

func uniqueSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
