package installer

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/skills"
)

const defaultWorkstationUnlockFilename = "workstation.pass"

// DefaultWizard is the pure-stdlib, zero-dependency, line-oriented interactive
// TTY wizard for `alchat init` / `alchat install` (FR-45). It collects an
// InstallIntent from a read-only HostInventory and feeds the exact same
// BuildPlan -> ApplyPlan pipeline as scripted flags.
type DefaultWizard struct{}

// CollectIntent implements IntentCollector.
func (DefaultWizard) CollectIntent(inv *HostInventory, opts Options) (*InstallIntent, error) {
	return RunWizard(inv, opts)
}

// RunWizard executes the pure-stdlib TTY interactive setup wizard:
//   - Fresh host: 4 concise decisions (topology, harnesses, unlock posture, OS
//     service) + pre-apply review/edit confirmation (`[y/N, or "edit"]`).
//   - Existing initialized host: 1–2 response delta menu preserving existing
//     healthy identities, room ACLs, and revocations.
//
// RunWizard strictly enforces effectiveAllowPrompt(opts) and never reads stdin
// when interactive prompting is disallowed (Control 6e).
func RunWizard(inv *HostInventory, opts Options) (*InstallIntent, error) {
	if inv == nil {
		return nil, fmt.Errorf("%w: host inventory is nil", ErrInvalidOption)
	}
	if !effectiveAllowPrompt(opts) {
		return nil, fmt.Errorf("%w: %s", ErrNoHarnessesSelected, nonInteractiveSelectionGuidance(opts))
	}
	if opts.Stdin == nil {
		return nil, fmt.Errorf("%w: nil input stream", ErrSelectionCancelled)
	}
	out := opts.PromptOut
	if out == nil {
		out = io.Discard
	}

	if isExistingInstallation(inv) {
		return runExistingHostDeltaWizard(inv, opts, opts.Stdin, out)
	}
	return runFreshHostWizard(inv, opts, opts.Stdin, out)
}

func isExistingInstallation(inv *HostInventory) bool {
	if inv == nil {
		return false
	}
	return inv.RegistryExists && inv.RegistryValid && (inv.ActiveKeyCount > 0 || inv.RevokedKeyCount > 0)
}

// ParseWizardHarnessSelection parses a single-line wizard harness selection
// supporting 1-based indices, canonical harness names/aliases, "all", "none",
// and "custom:<id>" (and direct key_ids when no standard harnesses were
// detected).
func ParseWizardHarnessSelection(input string, detected []DetectedHarness) ([]SelectionTarget, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		if len(detected) == 0 {
			return []SelectionTarget{}, nil
		}
		out := make([]SelectionTarget, 0, len(detected))
		for _, d := range detected {
			out = append(out, SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
		}
		return out, nil
	}
	if strings.EqualFold(trimmed, "none") {
		return []SelectionTarget{}, nil
	}

	byAlias := make(map[string]DetectedHarness, len(detected)*2)
	for _, d := range detected {
		byAlias[strings.ToLower(d.KeyID)] = d
		if probe, ok := StandardHarnessByID(d.KeyID); ok {
			for _, bin := range probe.Binaries {
				lowerBin := strings.ToLower(bin)
				if _, exists := byAlias[lowerBin]; !exists {
					byAlias[lowerBin] = d
				}
			}
		}
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]SelectionTarget, 0, len(parts))

	addTarget := func(t SelectionTarget) {
		if _, dup := seen[t.KeyID]; dup {
			return
		}
		seen[t.KeyID] = struct{}{}
		out = append(out, t)
	}

	for _, rawPart := range parts {
		tok := strings.TrimSpace(rawPart)
		if tok == "" {
			return nil, fmt.Errorf("%w: empty item in harness selection %q", ErrInvalidOption, input)
		}
		if strings.EqualFold(tok, "none") {
			return nil, fmt.Errorf("%w: %q cannot be combined with other selections", ErrInvalidOption, tok)
		}
		if strings.EqualFold(tok, "all") {
			if len(detected) == 0 {
				return nil, fmt.Errorf("%w: 'all' requires detected harnesses; enter 'custom:<id>' or 'none'", ErrInvalidOption)
			}
			for _, d := range detected {
				addTarget(SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
			}
			continue
		}

		lowerTok := strings.ToLower(tok)
		if strings.HasPrefix(lowerTok, "custom:") {
			id := strings.TrimSpace(tok[len("custom:"):])
			if err := auth.ValidateKeyID(id); err != nil {
				return nil, err
			}
			addTarget(targetForKeyID(id))
			continue
		}

		if idx, err := strconv.Atoi(tok); err == nil {
			if len(detected) == 0 || idx < 1 || idx > len(detected) {
				return nil, fmt.Errorf("%w: selection index %d out of range (1..%d)", ErrInvalidOption, idx, len(detected))
			}
			d := detected[idx-1]
			addTarget(SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
			continue
		}

		if match, ok := byAlias[lowerTok]; ok {
			addTarget(SelectionTarget{KeyID: match.KeyID, Harness: match.KeyID})
			continue
		}

		if probe, isStd := StandardHarnessByID(lowerTok); isStd {
			addTarget(SelectionTarget{KeyID: probe.KeyID, Harness: probe.KeyID})
			continue
		}

		if len(detected) == 0 {
			if err := auth.ValidateKeyID(tok); err != nil {
				return nil, err
			}
			addTarget(targetForKeyID(tok))
			continue
		}

		return nil, fmt.Errorf("%w: %q is not a recognized harness (enter detected numbers/names, 'all', 'none', or 'custom:<id>')", ErrInvalidOption, tok)
	}

	return out, nil
}

func runFreshHostWizard(inv *HostInventory, opts Options, in io.Reader, out io.Writer) (*InstallIntent, error) {
	allowedRooms, err := validateRoomGlobs(opts.AllowedRooms)
	if err != nil {
		return nil, err
	}
	policy := ConflictFailClosed
	if opts.KeepExisting {
		policy = ConflictKeepExisting
	} else if opts.Force {
		policy = ConflictForce
	}

	draft := &InstallIntent{
		ConfigDir:              inv.ConfigDir,
		Topology:               TopologyLocalOnly,
		Targets:                []SelectionTarget{},
		AllowedRooms:           allowedRooms,
		ConflictPolicy:         policy,
		DryRun:                 false,
		NoSkills:               opts.NoSkills,
		ServiceScope:           opts.ServiceScope,
		ServiceDir:             strings.TrimSpace(opts.ServiceDir),
		BinaryPath:             strings.TrimSpace(opts.BinaryPath),
		SocketPath:             strings.TrimSpace(opts.SocketPath),
		NdxBrokerSocket:        strings.TrimSpace(opts.NdxBrokerSocket),
		allowPrompt:            true,
		planExtensions:         append([]PlanExtension(nil), opts.Extensions...),
		customServiceInstaller: opts.ServiceInstaller != nil,
		skillsBundle:           opts.SkillsBundle,
		skillsCapabilities:     append([]skills.TargetCapability(nil), opts.SkillsCapabilities...),
		serviceEUID:            opts.ServiceEUID,
		brokerProbeTimeout:     opts.NdxBrokerProbeTimeout,
		brokerProbeCtx:         opts.NdxBrokerContext,
		isWSL2:                 opts.IsWSL2,
	}
	if opts.Topology != "" {
		draft.Topology = opts.Topology
	} else if draft.NdxBrokerSocket != "" {
		draft.Topology = TopologyCrossHost
	}

	fmt.Fprintf(out, "alchat setup wizard — fresh host (%s)\n\n", inv.ConfigDir)

	// Step 1/4: Topology (local-only vs. cross-host ndx-ip outbound broker).
	topo, brokerSock, err := promptWizardTopology(in, out, inv, draft.Topology, draft.NdxBrokerSocket, opts.IsWSL2)
	if err != nil {
		return nil, err
	}
	draft.Topology = topo
	draft.NdxBrokerSocket = brokerSock

	// Step 2/4: Harnesses (+ embedded 5-skill bundle enabled by default).
	targets, err := promptWizardHarnesses(in, out, inv.DetectedHarnesses, draft.NoSkills)
	if err != nil {
		return nil, err
	}
	draft.Targets = targets

	// Step 3/4: Unlock posture (FR-33 strict default vs. informed FR-44 opt-in).
	unlockPath, err := promptWizardUnlockPosture(in, out, inv.ConfigDir, len(draft.Targets) > 0, draft.WorkstationUnlockFile)
	if err != nil {
		return nil, err
	}
	draft.WorkstationUnlockFile = unlockPath

	// Step 4/4: Background OS service installation and optional bounded activation.
	installSvc, activateSvc, err := promptWizardServiceOption(in, out, inv, opts, len(draft.Targets) > 0, draft.InstallService, draft.ActivateService)
	if err != nil {
		return nil, err
	}
	draft.InstallService = installSvc
	draft.ActivateService = activateSvc

	// Step 5: Review & edit loop (`[y/N, or "edit"]`).
	for {
		if err := populateDraftServiceFields(inv, opts, draft); err != nil {
			return nil, err
		}
		printWizardReview(out, inv, draft)
		fmt.Fprint(out, "Apply this plan? [y/N, or \"edit\"]: ")
		line, readErr := readLineNoOverread(in, maxPromptLineBytes)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				fmt.Fprintln(out)
				return nil, fmt.Errorf("%w: setup cancelled before applying changes", ErrSelectionCancelled)
			}
			return nil, readErr
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		switch ans {
		case "y", "yes":
			return draft, nil
		case "", "n", "no", "q", "quit", "cancel":
			return nil, fmt.Errorf("%w: setup cancelled before applying changes", ErrSelectionCancelled)
		case "e", "edit":
			if err := runWizardEditStep(in, out, inv, opts, draft); err != nil {
				return nil, err
			}
		default:
			fmt.Fprintln(out, "Please answer 'y' to apply, 'n' to cancel, or 'edit' to modify settings.")
		}
	}
}

func suggestedBrokerSocket(inv *HostInventory, current string) string {
	if s := strings.TrimSpace(current); s != "" {
		return s
	}
	if inv != nil && inv.NdxBroker != nil {
		if s := strings.TrimSpace(inv.NdxBroker.ConfiguredSocket); s != "" {
			return s
		}
		if len(inv.NdxBroker.DiscoveredSockets) > 0 {
			return inv.NdxBroker.DiscoveredSockets[0]
		}
	}
	return ""
}

func promptWizardBrokerSocket(in io.Reader, out io.Writer, inv *HostInventory, current string, required bool, isWSL2 func() bool) (string, error) {
	suggested := suggestedBrokerSocket(inv, current)
	if inv != nil && inv.NdxBroker != nil && len(inv.NdxBroker.DiscoveredSockets) > 0 {
		fmt.Fprintf(out, "  Discovered outbound ndx-netd socket(s): %s\n", strings.Join(inv.NdxBroker.DiscoveredSockets, ", "))
	}
	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		if suggested != "" {
			if required {
				fmt.Fprintf(out, "Outbound ndx-netd broker socket path [%s] (Enter to use, enter another path, or 'cancel'): ", suggested)
			} else {
				fmt.Fprintf(out, "Outbound ndx-netd broker socket path [%s] (Enter to use, enter another path, or 'skip'): ", suggested)
			}
		} else {
			if required {
				fmt.Fprint(out, "Outbound ndx-netd broker socket path (e.g. /run/ndx-netd/broker.sock; blank to cancel): ")
			} else {
				fmt.Fprint(out, "Outbound ndx-netd broker socket path (e.g. /run/ndx-netd/broker.sock; Enter or 'skip' if not yet provisioned): ")
			}
		}
		line, err := readLineNoOverread(in, maxPromptLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("%w: interactive input ended at broker socket step", ErrSelectionCancelled)
			}
			return "", err
		}
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if required {
			if lower == "cancel" || lower == "n" || lower == "no" || lower == "q" || lower == "quit" {
				return "", fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			}
			if trimmed == "" {
				if suggested == "" {
					return "", fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
				}
				trimmed = suggested
			}
		} else {
			if lower == "skip" || lower == "none" {
				fmt.Fprintln(out)
				return "", nil
			}
			if trimmed == "" {
				if suggested == "" {
					fmt.Fprintln(out)
					return "", nil
				}
				trimmed = suggested
			}
		}
		clean, valErr := ValidateNdxBrokerSocketPath(trimmed, isWSL2)
		if valErr == nil {
			fmt.Fprintln(out)
			return clean, nil
		}
		if attempt == maxTTYAttempts {
			return "", valErr
		}
		fmt.Fprintf(out, "Invalid broker socket path: %v\n", valErr)
	}
	return "", fmt.Errorf("%w: too many invalid broker socket paths", ErrInvalidOption)
}

func promptWizardTopology(in io.Reader, out io.Writer, inv *HostInventory, current TopologyMode, currentBrokerSock string, isWSL2 func() bool) (TopologyMode, string, error) {
	defaultChoice := "1"
	if current == TopologyCrossHost {
		defaultChoice = "2"
	}
	fmt.Fprintln(out, "[1/4] Communication topology:")
	fmt.Fprintln(out, "  [1] Local-only (default) — agents on this host share a local AF_UNIX daemon")
	fmt.Fprintln(out, "  [2] Cross-host (ndx-ip / ndx-netd) — configure outbound --ndx-broker-socket + overlay federation guide")
	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		fmt.Fprintf(out, "Choose topology [%s]: ", defaultChoice)
		line, err := readLineNoOverread(in, maxPromptLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", "", fmt.Errorf("%w: interactive input ended at topology step", ErrSelectionCancelled)
			}
			return "", "", err
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			ans = defaultChoice
		}
		switch ans {
		case "1", "local", "local-only":
			fmt.Fprintln(out)
			return TopologyLocalOnly, "", nil
		case "2", "cross", "cross-host", "cross_host", "ndx-ip", "ndx-netd":
			fmt.Fprintln(out)
			fmt.Fprintln(out, "  Cross-host note: alchat init can validate and persist an outbound ndx-netd broker")
			fmt.Fprintln(out, "  socket (--ndx-broker-socket) in config.json, but it does NOT configure ndx-ip /")
			fmt.Fprintln(out, "  ndx-netd enrollment, grants, or inbound PNX1 ingress automatically.")
			fmt.Fprintln(out, "  After setup, follow docs/install.md Section 10 (or the al-chat-setup skill) to wire")
			fmt.Fprintln(out, "  --ndx-ingress-socket and deploy/ndx-ip/ingress.json.")
			brokerSock, bErr := promptWizardBrokerSocket(in, out, inv, currentBrokerSock, false, isWSL2)
			if bErr != nil {
				return "", "", bErr
			}
			return TopologyCrossHost, brokerSock, nil
		default:
			if attempt == maxTTYAttempts {
				return "", "", fmt.Errorf("%w: invalid topology selection %q", ErrInvalidOption, line)
			}
			fmt.Fprintln(out, "Invalid choice: enter 1 (local-only) or 2 (cross-host).")
		}
	}
	return TopologyLocalOnly, "", nil
}

func promptWizardHarnesses(in io.Reader, out io.Writer, detected []DetectedHarness, noSkills bool) ([]SelectionTarget, error) {
	skillsNote := "embedded 5-skill bundle installed by default"
	if noSkills {
		skillsNote = "embedded skills skipped (--no-skills)"
	}
	if len(detected) > 0 {
		fmt.Fprintf(out, "[2/4] Select agent harnesses to authorize (%s):\n", skillsNote)
		for i, d := range detected {
			fmt.Fprintf(out, "  [%d] %-12s (%s)  [%s]\n", i+1, d.KeyID, d.Name, formatProbeSummary(d))
		}
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprint(out, "Harnesses [all] (indices, names, 'all', 'none', or 'custom:<id>'): ")
			line, err := readLineNoOverread(in, maxPromptLineBytes)
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil, fmt.Errorf("%w: interactive input ended at harness selection", ErrSelectionCancelled)
				}
				return nil, err
			}
			selected, parseErr := ParseWizardHarnessSelection(line, detected)
			if parseErr == nil {
				fmt.Fprintln(out)
				return selected, nil
			}
			if attempt == maxTTYAttempts {
				return nil, parseErr
			}
			fmt.Fprintf(out, "Invalid selection: %v\n", parseErr)
		}
		return nil, fmt.Errorf("%w: too many invalid harness selections", ErrInvalidOption)
	}

	fmt.Fprintf(out, "[2/4] No standard agent harnesses detected on this host (%s).\n", skillsNote)
	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		fmt.Fprint(out, "Enter harness ID(s) to authorize [none] (comma-separated IDs, 'custom:<id>', or 'none'): ")
		line, err := readLineNoOverread(in, maxPromptLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: interactive input ended at harness selection", ErrSelectionCancelled)
			}
			return nil, err
		}
		selected, parseErr := ParseWizardHarnessSelection(line, nil)
		if parseErr == nil {
			fmt.Fprintln(out)
			return selected, nil
		}
		if attempt == maxTTYAttempts {
			return nil, parseErr
		}
		fmt.Fprintf(out, "Invalid harness ID: %v\n", parseErr)
	}
	return nil, fmt.Errorf("%w: too many invalid harness selections", ErrInvalidOption)
}

func promptWizardUnlockPosture(in io.Reader, out io.Writer, configDir string, hasTargets bool, currentPath string) (string, error) {
	defaultPath := currentPath
	if strings.TrimSpace(defaultPath) == "" {
		defaultPath = filepath.Join(configDir, defaultWorkstationUnlockFilename)
	}
	defaultChoice := "1"
	if strings.TrimSpace(currentPath) != "" && hasTargets {
		defaultChoice = "2"
	}

	fmt.Fprintln(out, "[3/4] Key unlock posture:")
	fmt.Fprintln(out, "  [1] Strict unlock (default) — unlock via ALCHAT_PASSPHRASE_FD / _FILE / env / TTY")
	fmt.Fprintf(out, "  [2] Workstation convenience unlock (opt-in) — isolated 0600 client.json + %s\n", defaultPath)
	fmt.Fprintln(out, "      SEC-07 notice: same-OS-user opt-in; other processes running as your UID with filesystem")
	fmt.Fprintln(out, "      access can read this 0600 file. Daemon authentication (--auth=required) remains mandatory.")

	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		fmt.Fprintf(out, "Choose unlock posture [%s]: ", defaultChoice)
		line, err := readLineNoOverread(in, maxPromptLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("%w: interactive input ended at unlock posture step", ErrSelectionCancelled)
			}
			return "", err
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			ans = defaultChoice
		}
		switch ans {
		case "1", "strict":
			fmt.Fprintln(out)
			return "", nil
		case "2", "workstation", "convenience", "opt-in":
			if !hasTargets {
				fmt.Fprintln(out, "Workstation unlock requires at least one selected harness; keeping strict unlock.")
				fmt.Fprintln(out)
				return "", nil
			}
			fmt.Fprintln(out)
			return defaultPath, nil
		default:
			if attempt == maxTTYAttempts {
				return "", fmt.Errorf("%w: invalid unlock posture selection %q", ErrInvalidOption, line)
			}
			fmt.Fprintln(out, "Invalid choice: enter 1 (strict) or 2 (workstation convenience unlock).")
		}
	}
	return "", nil
}

func promptWizardServiceOption(in io.Reader, out io.Writer, inv *HostInventory, opts Options, hasTargets, curInstall, curActivate bool) (installSvc, activateSvc bool, err error) {
	if !inv.Platform.ServiceSupported {
		fmt.Fprintf(out, "[4/4] Background OS service: not supported on %s (skipping; run `alchat serve` manually).\n\n", inv.Platform.GOOS)
		return false, false, nil
	}

	euid := os.Geteuid()
	if opts.ServiceEUID != nil {
		euid = *opts.ServiceEUID
	}
	scope := inv.Platform.DefaultScope
	if opts.ServiceScope != "" {
		scope = opts.ServiceScope
	}

	defaultChoice := "1"
	if !hasTargets {
		defaultChoice = "3"
	} else if curInstall && curActivate {
		defaultChoice = "2"
	}

	fmt.Fprintf(out, "[4/4] Background daemon service (%s, %s scope):\n", inv.Platform.ServiceManager, scope)
	fmt.Fprintln(out, "  [1] Install service unit only (--install-service)")
	if scope == ServiceScopeSystem && euid != 0 {
		fmt.Fprintln(out, "  [2] Install and activate now (--install-service --activate-service; requires root — will refuse without sudo)")
	} else {
		fmt.Fprintln(out, "  [2] Install and activate now (--install-service --activate-service)")
	}
	fmt.Fprintln(out, "  [3] Skip service installation (run `alchat serve` manually)")

	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		fmt.Fprintf(out, "Choose service option [%s]: ", defaultChoice)
		line, readErr := readLineNoOverread(in, maxPromptLineBytes)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return false, false, fmt.Errorf("%w: interactive input ended at service step", ErrSelectionCancelled)
			}
			return false, false, readErr
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			ans = defaultChoice
		}
		switch ans {
		case "1", "y", "yes", "install":
			if !hasTargets {
				fmt.Fprintln(out, "OS service installation requires at least one authorized harness; skipping.")
				fmt.Fprintln(out)
				return false, false, nil
			}
			fmt.Fprintln(out)
			return true, false, nil
		case "2", "activate", "both":
			if !hasTargets {
				fmt.Fprintln(out, "OS service installation requires at least one authorized harness; skipping.")
				fmt.Fprintln(out)
				return false, false, nil
			}
			fmt.Fprintln(out)
			return true, true, nil
		case "3", "n", "no", "skip", "none":
			fmt.Fprintln(out)
			return false, false, nil
		default:
			if attempt == maxTTYAttempts {
				return false, false, fmt.Errorf("%w: invalid service selection %q", ErrInvalidOption, line)
			}
			fmt.Fprintln(out, "Invalid choice: enter 1 (install unit), 2 (install & activate), or 3 (skip).")
		}
	}
	return false, false, nil
}

func printWizardReview(out io.Writer, inv *HostInventory, draft *InstallIntent) {
	fmt.Fprintln(out, "Review planned changes:")
	fmt.Fprintf(out, "  Config dir:      %s\n", draft.ConfigDir)
	if draft.Topology == TopologyCrossHost {
		if draft.NdxBrokerSocket != "" {
			fmt.Fprintf(out, "  Topology:        cross-host (outbound broker: %s; full federation in docs/install.md Section 10)\n", draft.NdxBrokerSocket)
		} else {
			fmt.Fprintln(out, "  Topology:        cross-host (local setup only; federation follows docs/install.md Section 10)")
		}
	} else {
		fmt.Fprintln(out, "  Topology:        local-only")
	}

	ids := uniqueTargetKeyIDs(draft.Targets)
	if len(ids) == 0 {
		fmt.Fprintln(out, "  Harnesses:       none")
	} else {
		fmt.Fprintf(out, "  Harnesses:       %s (rooms: %s)\n", strings.Join(ids, ", "), strings.Join(draft.AllowedRooms, ", "))
	}

	if draft.NoSkills {
		fmt.Fprintln(out, "  Embedded skills: skipped (--no-skills)")
	} else if len(ids) == 0 {
		fmt.Fprintln(out, "  Embedded skills: none (no harnesses selected)")
	} else {
		fmt.Fprintln(out, "  Embedded skills: install/reconcile 5 canonical al-chat-* skills")
	}

	if draft.WorkstationUnlockFile != "" {
		fmt.Fprintf(out, "  Unlock posture:  workstation convenience (%s; isolated 0600 client.json)\n", draft.WorkstationUnlockFile)
	} else {
		fmt.Fprintln(out, "  Unlock posture:  strict (default)")
	}

	if draft.InstallService {
		svcDesc := fmt.Sprintf("install %s (%s scope)", inv.Platform.ServiceManager, draft.ServiceScope)
		if draft.ActivateService {
			svcDesc += " + bounded activation"
		}
		fmt.Fprintf(out, "  OS service:      %s\n", svcDesc)
	} else {
		fmt.Fprintln(out, "  OS service:      skip")
	}

	if eq := BuildEquivalentCommand(draft, inv); eq != "" {
		fmt.Fprintf(out, "  Equivalent CLI:  %s\n", eq)
	}
}

func runWizardEditStep(in io.Reader, out io.Writer, inv *HostInventory, opts Options, draft *InstallIntent) error {
	skillsLabel := "enabled"
	if draft.NoSkills {
		skillsLabel = "skipped"
	}
	unlockLabel := "strict"
	if draft.WorkstationUnlockFile != "" {
		unlockLabel = "workstation (" + draft.WorkstationUnlockFile + ")"
	}
	svcLabel := "skip"
	if draft.InstallService {
		svcLabel = "install unit"
		if draft.ActivateService {
			svcLabel = "install + activate"
		}
	}

	topoLabel := string(draft.Topology)
	if draft.NdxBrokerSocket != "" {
		topoLabel += " (" + draft.NdxBrokerSocket + ")"
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Edit which setting?")
	fmt.Fprintf(out, "  [1] Topology / outbound broker (%s)\n", topoLabel)
	fmt.Fprintf(out, "  [2] Harnesses (%s)\n", strings.Join(uniqueTargetKeyIDs(draft.Targets), ", "))
	fmt.Fprintf(out, "  [3] Allowed room globs (%s)\n", strings.Join(draft.AllowedRooms, ","))
	fmt.Fprintf(out, "  [4] Embedded skills (%s)\n", skillsLabel)
	fmt.Fprintf(out, "  [5] Unlock posture / credential path (%s)\n", unlockLabel)
	fmt.Fprintf(out, "  [6] OS service (%s)\n", svcLabel)
	fmt.Fprintln(out, "  [0] Back to review")
	fmt.Fprint(out, "Edit [0]: ")

	line, err := readLineNoOverread(in, maxPromptLineBytes)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: setup cancelled during edit", ErrSelectionCancelled)
		}
		return err
	}
	choice := strings.ToLower(strings.TrimSpace(line))
	fmt.Fprintln(out)

	switch choice {
	case "", "0", "back":
		return nil

	case "1", "topology":
		topo, brokerSock, tErr := promptWizardTopology(in, out, inv, draft.Topology, draft.NdxBrokerSocket, opts.IsWSL2)
		if tErr != nil {
			return tErr
		}
		draft.Topology = topo
		draft.NdxBrokerSocket = brokerSock

	case "2", "harnesses":
		targets, hErr := promptWizardHarnesses(in, out, inv.DetectedHarnesses, draft.NoSkills)
		if hErr != nil {
			return hErr
		}
		draft.Targets = targets
		if len(targets) == 0 {
			draft.WorkstationUnlockFile = ""
			draft.InstallService = false
			draft.ActivateService = false
		}

	case "3", "rooms":
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprintf(out, "Allowed room globs [%s] (comma-separated, e.g. 'proj-*,general'): ", strings.Join(draft.AllowedRooms, ","))
			rLine, rErr := readLineNoOverread(in, maxPromptLineBytes)
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					return fmt.Errorf("%w: setup cancelled during room edit", ErrSelectionCancelled)
				}
				return rErr
			}
			trimmed := strings.TrimSpace(rLine)
			if trimmed == "" {
				break
			}
			parts := strings.Split(trimmed, ",")
			validated, vErr := validateRoomGlobs(parts)
			if vErr == nil {
				draft.AllowedRooms = validated
				break
			}
			if attempt == maxTTYAttempts {
				return vErr
			}
			fmt.Fprintf(out, "Invalid room glob: %v\n", vErr)
		}
		fmt.Fprintln(out)

	case "4", "skills":
		defaultAns := "Y/n"
		if draft.NoSkills {
			defaultAns = "y/N"
		}
		fmt.Fprintf(out, "Install embedded 5-skill bundle? [%s]: ", defaultAns)
		sLine, sErr := readLineNoOverread(in, maxPromptLineBytes)
		if sErr != nil {
			if errors.Is(sErr, io.EOF) {
				return fmt.Errorf("%w: setup cancelled during skills edit", ErrSelectionCancelled)
			}
			return sErr
		}
		ans := strings.ToLower(strings.TrimSpace(sLine))
		switch ans {
		case "y", "yes":
			draft.NoSkills = false
		case "n", "no":
			draft.NoSkills = true
		case "":
			// Keep current.
		default:
			fmt.Fprintln(out, "Unchanged (enter 'y' or 'n').")
		}
		fmt.Fprintln(out)

	case "5", "unlock":
		unlockPath, uErr := promptWizardUnlockPosture(in, out, inv.ConfigDir, len(draft.Targets) > 0, draft.WorkstationUnlockFile)
		if uErr != nil {
			return uErr
		}
		if unlockPath == "" {
			draft.WorkstationUnlockFile = ""
			return nil
		}
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprintf(out, "Workstation unlock file path [%s]: ", unlockPath)
			pLine, pErr := readLineNoOverread(in, maxPromptLineBytes)
			if pErr != nil {
				if errors.Is(pErr, io.EOF) {
					return fmt.Errorf("%w: setup cancelled during unlock path edit", ErrSelectionCancelled)
				}
				return pErr
			}
			trimmed := strings.TrimSpace(pLine)
			candidate := unlockPath
			if trimmed != "" {
				candidate = trimmed
			}
			clean, vErr := auth.ValidateWorkstationUnlockPath(candidate)
			if vErr == nil {
				draft.WorkstationUnlockFile = clean
				break
			}
			if attempt == maxTTYAttempts {
				return fmt.Errorf("%w: --workstation-unlock-file: %w", ErrInvalidOption, vErr)
			}
			fmt.Fprintf(out, "Invalid path: %v\n", vErr)
		}
		fmt.Fprintln(out)

	case "6", "service":
		instSvc, actSvc, sErr := promptWizardServiceOption(in, out, inv, opts, len(draft.Targets) > 0, draft.InstallService, draft.ActivateService)
		if sErr != nil {
			return sErr
		}
		draft.InstallService = instSvc
		draft.ActivateService = actSvc

	default:
		fmt.Fprintln(out, "Unrecognized option; returning to review.")
	}
	return nil
}

func runExistingHostDeltaWizard(inv *HostInventory, opts Options, in io.Reader, out io.Writer) (*InstallIntent, error) {
	allowedRooms, err := validateRoomGlobs(opts.AllowedRooms)
	if err != nil {
		return nil, err
	}

	activeIDs := activeIdentityKeyIDs(inv)
	missingDetected := make([]DetectedHarness, 0)
	for _, d := range inv.DetectedHarnesses {
		if inv.Classify(d.KeyID).Status == IdentityStatusNew {
			missingDetected = append(missingDetected, d)
		}
	}

	unlockEnrolled := inv.WorkstationUnlock != nil && inv.WorkstationUnlock.Status == WorkstationUnlockEnrolled
	unlockSummary := "strict (default)"
	unlockMenuLabel := "Enroll workstation convenience unlock (--workstation-unlock-file)"
	if unlockEnrolled {
		unlockSummary = fmt.Sprintf("workstation (%s)", inv.WorkstationUnlock.WorkstationUnlockFile)
		unlockMenuLabel = "Disable workstation convenience unlock (--disable-workstation-unlock)"
	}

	fmt.Fprintf(out, "alchat setup — existing installation detected in %s\n", inv.ConfigDir)
	if len(activeIDs) > 0 {
		fmt.Fprintf(out, "  Active keys: %s (revoked: %d)\n", strings.Join(activeIDs, ", "), inv.RevokedKeyCount)
	} else {
		fmt.Fprintf(out, "  Active keys: none (revoked: %d)\n", inv.RevokedKeyCount)
	}
	fmt.Fprintf(out, "  Unlock:      %s\n", unlockSummary)
	if inv.NdxBroker != nil && inv.NdxBroker.ConfiguredSocket != "" {
		fmt.Fprintf(out, "  Broker:      %s\n", inv.NdxBroker.ConfiguredSocket)
	}
	if len(missingDetected) > 0 {
		missingNames := make([]string, 0, len(missingDetected))
		for _, d := range missingDetected {
			missingNames = append(missingNames, d.KeyID)
		}
		fmt.Fprintf(out, "  New detected harnesses: %s\n", strings.Join(missingNames, ", "))
	} else {
		fmt.Fprintln(out, "  New detected harnesses: none")
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Choose an action (existing healthy keys, ACLs, and revocations are preserved):")
	fmt.Fprintln(out, "  [1] Add missing harnesses & refresh embedded skills (--keep-existing)")
	fmt.Fprintln(out, "  [2] Refresh embedded 5-skill bundle only (--skills-only)")
	fmt.Fprintf(out, "  [3] %s\n", unlockMenuLabel)
	fmt.Fprintln(out, "  [4] Install / activate OS daemon service")
	fmt.Fprintln(out, "  [b] Configure outbound ndx-ip broker socket (--ndx-broker-socket)")
	fmt.Fprintln(out, "  [5] Exit without changes")

	baseIntent := func() *InstallIntent {
		return &InstallIntent{
			ConfigDir:              inv.ConfigDir,
			Topology:               TopologyLocalOnly,
			Targets:                []SelectionTarget{},
			AllowedRooms:           allowedRooms,
			ConflictPolicy:         ConflictFailClosed,
			DryRun:                 false,
			ServiceScope:           opts.ServiceScope,
			ServiceDir:             strings.TrimSpace(opts.ServiceDir),
			BinaryPath:             strings.TrimSpace(opts.BinaryPath),
			SocketPath:             strings.TrimSpace(opts.SocketPath),
			allowPrompt:            true,
			planExtensions:         append([]PlanExtension(nil), opts.Extensions...),
			customServiceInstaller: opts.ServiceInstaller != nil,
			skillsBundle:           opts.SkillsBundle,
			skillsCapabilities:     append([]skills.TargetCapability(nil), opts.SkillsCapabilities...),
			serviceEUID:            opts.ServiceEUID,
			brokerProbeTimeout:     opts.NdxBrokerProbeTimeout,
			brokerProbeCtx:         opts.NdxBrokerContext,
			isWSL2:                 opts.IsWSL2,
		}
	}

	var choice string
	for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
		fmt.Fprint(out, "Action [1]: ")
		line, readErr := readLineNoOverread(in, maxPromptLineBytes)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil, fmt.Errorf("%w: existing-host menu cancelled", ErrSelectionCancelled)
			}
			return nil, readErr
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "" {
			ans = "1"
		}
		switch ans {
		case "1", "2", "3", "4", "b", "broker", "5", "q", "quit", "exit", "n", "no":
			choice = ans
		default:
			if attempt == maxTTYAttempts {
				return nil, fmt.Errorf("%w: invalid action %q", ErrInvalidOption, line)
			}
			fmt.Fprintln(out, "Invalid choice: enter 1, 2, 3, 4, b, or 5.")
			continue
		}
		break
	}

	switch choice {
	case "5", "q", "quit", "exit", "n", "no":
		return nil, fmt.Errorf("%w: exited without changes", ErrSelectionCancelled)

	case "b", "broker":
		brokerSock, bErr := promptWizardBrokerSocket(in, out, inv, opts.NdxBrokerSocket, true, opts.IsWSL2)
		if bErr != nil {
			return nil, bErr
		}
		intent := baseIntent()
		intent.Topology = TopologyCrossHost
		intent.ConflictPolicy = ConflictKeepExisting
		intent.NdxBrokerSocket = brokerSock
		intent.MaintenanceOnly = true
		return intent, nil

	case "1":
		// Default target set mirrors --all-detected --keep-existing when standard
		// harnesses are detected, or existing active identities otherwise.
		defaultTargets := make([]SelectionTarget, 0, len(inv.DetectedHarnesses))
		for _, d := range inv.DetectedHarnesses {
			defaultTargets = append(defaultTargets, SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
		}
		if len(defaultTargets) == 0 {
			for _, id := range activeIDs {
				defaultTargets = append(defaultTargets, targetForKeyID(id))
			}
		}
		defaultCSV := strings.Join(uniqueTargetKeyIDs(defaultTargets), ",")
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprintf(out, "Harnesses to keep/add [%s] (Enter to apply, custom list, or 'n' to cancel): ", defaultCSV)
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
				}
				return nil, readErr
			}
			trimmed := strings.TrimSpace(line)
			lower := strings.ToLower(trimmed)
			if lower == "n" || lower == "no" || lower == "cancel" || lower == "q" || lower == "quit" {
				return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			}
			var targets []SelectionTarget
			if trimmed == "" || lower == "y" || lower == "yes" {
				targets = defaultTargets
			} else {
				var parseErr error
				targets, parseErr = ParseWizardHarnessSelection(trimmed, inv.DetectedHarnesses)
				if parseErr != nil {
					if attempt == maxTTYAttempts {
						return nil, parseErr
					}
					fmt.Fprintf(out, "Invalid selection: %v\n", parseErr)
					continue
				}
			}
			intent := baseIntent()
			intent.ConflictPolicy = ConflictKeepExisting
			intent.Targets = targets
			return intent, nil
		}
		return nil, fmt.Errorf("%w: too many invalid selections", ErrInvalidOption)

	case "2":
		fmt.Fprint(out, "Reconcile embedded 5-skill bundle only (touches zero keys/services)? [Y/n]: ")
		line, readErr := readLineNoOverread(in, maxPromptLineBytes)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			}
			return nil, readErr
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "" && ans != "y" && ans != "yes" {
			return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
		}
		intent := baseIntent()
		intent.SkillsOnly = true
		intent.MaintenanceOnly = true
		return intent, nil

	case "3":
		if unlockEnrolled {
			fmt.Fprintf(out, "Disable workstation unlock (%s) and restore strict mode? [y/N]: ", inv.WorkstationUnlock.ClientConfigFile)
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
				}
				return nil, readErr
			}
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans != "y" && ans != "yes" {
				return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			}
			intent := baseIntent()
			intent.DisableWorkstationUnlock = true
			intent.MaintenanceOnly = true
			return intent, nil
		}

		fmt.Fprintln(out, "SEC-07 notice: same-OS-user opt-in; other processes running as your UID with filesystem access can read the 0600 credential file.")
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprint(out, "Absolute path to existing 0600 credential file to enroll (blank to cancel): ")
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
				}
				return nil, readErr
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.EqualFold(trimmed, "n") || strings.EqualFold(trimmed, "cancel") {
				return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			}
			clean, vErr := auth.ValidateWorkstationUnlockPath(trimmed)
			if vErr != nil {
				if attempt == maxTTYAttempts {
					return nil, fmt.Errorf("%w: --workstation-unlock-file: %w", ErrInvalidOption, vErr)
				}
				fmt.Fprintf(out, "Invalid path: %v\n", vErr)
				continue
			}
			intent := baseIntent()
			intent.WorkstationUnlockFile = clean
			intent.MaintenanceOnly = true
			return intent, nil
		}
		return nil, fmt.Errorf("%w: too many invalid paths", ErrInvalidOption)

	case "4":
		if !inv.Platform.ServiceSupported {
			fmt.Fprintf(out, "OS service installation is not supported on %s.\n", inv.Platform.GOOS)
			return nil, fmt.Errorf("%w: unsupported platform %q", ErrUnsupportedPlatform, inv.Platform.GOOS)
		}
		for attempt := 1; attempt <= maxTTYAttempts; attempt++ {
			fmt.Fprintf(out, "OS service (%s): [1] Install unit only, [2] Install & activate now, [3] Cancel [1]: ", inv.Platform.ServiceManager)
			line, readErr := readLineNoOverread(in, maxPromptLineBytes)
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
				}
				return nil, readErr
			}
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans == "" {
				ans = "1"
			}
			switch ans {
			case "1", "install":
				intent := baseIntent()
				intent.InstallService = true
				intent.MaintenanceOnly = true
				if err := populateDraftServiceFields(inv, opts, intent); err != nil {
					return nil, err
				}
				return intent, nil
			case "2", "activate", "both":
				intent := baseIntent()
				intent.InstallService = true
				intent.ActivateService = true
				intent.MaintenanceOnly = true
				if err := populateDraftServiceFields(inv, opts, intent); err != nil {
					return nil, err
				}
				return intent, nil
			case "3", "n", "no", "cancel":
				return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
			default:
				if attempt == maxTTYAttempts {
					return nil, fmt.Errorf("%w: invalid service choice %q", ErrInvalidOption, line)
				}
				fmt.Fprintln(out, "Invalid choice: enter 1, 2, or 3.")
			}
		}
		return nil, fmt.Errorf("%w: too many invalid service selections", ErrInvalidOption)
	}

	return nil, fmt.Errorf("%w: cancelled", ErrSelectionCancelled)
}

func populateDraftServiceFields(inv *HostInventory, opts Options, draft *InstallIntent) error {
	if !draft.InstallService {
		draft.ServiceScope = ""
		draft.ServiceDir = ""
		draft.BinaryPath = ""
		draft.SocketPath = ""
		draft.ActivateService = false
		return nil
	}
	goos := inv.Platform.GOOS
	if goos == "" {
		goos = resolveTargetGOOS(opts)
	}
	scope, binPath, sockPath, svcDir, err := resolveServiceIntentFields(goos, draft.ServiceScope, opts.BinaryPath, opts.SocketPath, opts.ServiceDir)
	if err != nil {
		return err
	}
	draft.ServiceScope = scope
	draft.BinaryPath = binPath
	draft.SocketPath = sockPath
	draft.ServiceDir = svcDir
	return nil
}
