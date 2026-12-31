package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/skills"
	"golang.org/x/sys/unix"
)

const maxKeyFileInspectBytes = 64 * 1024

// IdentityStatus classifies the read-only on-disk and registry state of one
// harness key_id without requiring a passphrase.
type IdentityStatus string

const (
	IdentityStatusNew             IdentityStatus = "new"
	IdentityStatusHealthyExisting IdentityStatus = "healthy_existing"
	IdentityStatusRevoked         IdentityStatus = "revoked"
	IdentityStatusOrphanKeyFile   IdentityStatus = "orphan_key_file"
	IdentityStatusMissingKeyFile  IdentityStatus = "missing_key_file"
	IdentityStatusUnsafeTarget    IdentityStatus = "unsafe_target"
)

// ConfigDirStatus summarizes the read-only status of the target config directory.
type ConfigDirStatus string

const (
	ConfigDirAbsent ConfigDirStatus = "absent"
	ConfigDirValid  ConfigDirStatus = "valid"
	ConfigDirUnsafe ConfigDirStatus = "unsafe"
)

// ConflictPolicy controls how existing identities are reconciled during planning.
type ConflictPolicy string

const (
	ConflictFailClosed   ConflictPolicy = "fail_closed"
	ConflictKeepExisting ConflictPolicy = "keep_existing"
	ConflictForce        ConflictPolicy = "force"
)

// TopologyMode records the operator's deployment posture (extension point for
// P09-S05 interactive wizard guidance and P10 cross-host broker integration).
type TopologyMode string

const (
	TopologyLocalOnly TopologyMode = "local"
	TopologyCrossHost TopologyMode = "cross_host"
)

// KeyPlanAction describes the planned mutation (or preservation) for one key_id.
type KeyPlanAction string

const (
	KeyActionCreate          KeyPlanAction = "create"
	KeyActionPreserve        KeyPlanAction = "preserve"
	KeyActionPreserveRevoked KeyPlanAction = "preserve_revoked"
	KeyActionReplace         KeyPlanAction = "replace"
)

// ServicePlanAction describes the planned OS service unit action.
type ServicePlanAction string

const (
	ServiceActionNone     ServicePlanAction = "none"
	ServiceActionWrite    ServicePlanAction = "write"
	ServiceActionPreserve ServicePlanAction = "preserve"
)

// IntentCollector is an optional extension hook allowing interactive flows
// (such as P09-S05's pure-stdlib TTY wizard) to collect an InstallIntent from a
// HostInventory without duplicating planner or apply logic.
type IntentCollector interface {
	CollectIntent(inv *HostInventory, opts Options) (*InstallIntent, error)
}

// IntentCollectorFunc adapts a function to IntentCollector.
type IntentCollectorFunc func(inv *HostInventory, opts Options) (*InstallIntent, error)

// CollectIntent implements IntentCollector.
func (f IntentCollectorFunc) CollectIntent(inv *HostInventory, opts Options) (*InstallIntent, error) {
	return f(inv, opts)
}

// PlanExtension allows downstream installer capabilities (embedded skills in
// P09-S03/P09-S05, workstation unlock in P09-S04, bounded service activation
// in P09-S05, and outbound broker configuration in P10) to plug directly into
// InspectHost/BuildPlan/ApplyPlan without rewriting installer.go.
type PlanExtension interface {
	Name() string
	Plan(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) error
	Apply(plan *InstallPlan, res *InstallResult, opts Options) error
}

// PlatformInventory captures read-only host OS and service-manager metadata.
type PlatformInventory struct {
	GOOS             string       `json:"goos"`
	HomeDir          string       `json:"home_dir,omitempty"`
	DefaultScope     ServiceScope `json:"default_scope,omitempty"`
	ServiceManager   string       `json:"service_manager,omitempty"`
	ServiceSupported bool         `json:"service_supported"`

	xdgConfigHome string
}

// IdentityRecord captures the read-only inspection state of one harness key_id.
// It holds public metadata only (never passphrases or private key material).
type IdentityRecord struct {
	KeyID         string         `json:"key_id"`
	Harness       string         `json:"harness,omitempty"`
	Status        IdentityStatus `json:"status"`
	InRegistry    bool           `json:"in_registry"`
	KeyFileExists bool           `json:"key_file_exists"`
	KeyFile       string         `json:"key_file,omitempty"`
	PublicKeyB64  string         `json:"public_key_b64,omitempty"`
	Fingerprint   string         `json:"fingerprint,omitempty"`
	CreatedAt     string         `json:"created_at,omitempty"`
	AllowedRooms  []string       `json:"allowed_rooms,omitempty"`
	Revoked       bool           `json:"revoked,omitempty"`
	Diagnostic    string         `json:"diagnostic,omitempty"`

	err error
}

// HostInventory is the read-only host discovery snapshot produced by
// InspectHost. InspectHost performs zero filesystem mutations and zero
// passphrase prompts or reads.
type HostInventory struct {
	Platform           PlatformInventory           `json:"platform"`
	ConfigDir          string                      `json:"config_dir"`
	ConfigDirStatus    ConfigDirStatus             `json:"config_dir_status"`
	ConfigDirReason    string                      `json:"config_dir_reason,omitempty"`
	AuthorizedKeysFile string                      `json:"authorized_keys_file"`
	RegistryExists     bool                        `json:"registry_exists"`
	RegistryValid      bool                        `json:"registry_valid"`
	RegistryReason     string                      `json:"registry_reason,omitempty"`
	KeysDirExists      bool                        `json:"keys_dir_exists"`
	KeysDirValid       bool                        `json:"keys_dir_valid"`
	KeysDirReason      string                      `json:"keys_dir_reason,omitempty"`
	ActiveKeyCount     int                         `json:"active_key_count"`
	RevokedKeyCount    int                         `json:"revoked_key_count"`
	DetectedHarnesses  []DetectedHarness           `json:"detected_harnesses"`
	Identities         []IdentityRecord            `json:"identities"`
	WorkstationUnlock  *WorkstationUnlockInventory `json:"workstation_unlock,omitempty"`
	NdxBroker          *NdxBrokerInventory         `json:"ndx_broker,omitempty"`
	Extensions         map[string]any              `json:"extensions,omitempty"`

	configDirErr error
	registryErr  error
	keysDirErr   error
	registry     *auth.Registry
	byKeyID      map[string]IdentityRecord
}

// Classify returns the read-only IdentityRecord for keyID. Known identities
// discovered during InspectHost are returned from the snapshot; previously
// unseen valid key_ids are classified as IdentityStatusNew (or inspected if
// needed without mutating disk).
func (inv *HostInventory) Classify(keyID string) IdentityRecord {
	if inv == nil {
		return IdentityRecord{KeyID: keyID, Status: IdentityStatusNew}
	}
	if rec, ok := inv.byKeyID[keyID]; ok {
		cp := rec
		cp.AllowedRooms = append([]string(nil), rec.AllowedRooms...)
		return cp
	}
	return classifyIdentityReadOnly(inv.ConfigDir, keyID, inv.registry, inv.configDirErr, inv.keysDirErr)
}

// InstallIntent captures the normalized operator or agent request prior to
// reconciliation against HostInventory. Both scripted flags and interactive
// prompts/wizards converge onto this struct (FR-45).
type InstallIntent struct {
	ConfigDir                string               `json:"config_dir"`
	Topology                 TopologyMode         `json:"topology,omitempty"`
	Targets                  []SelectionTarget    `json:"targets"`
	AllowedRooms             []string             `json:"allowed_rooms"`
	ConflictPolicy           ConflictPolicy       `json:"conflict_policy"`
	DryRun                   bool                 `json:"dry_run"`
	NoSkills                 bool                 `json:"no_skills,omitempty"`
	SkillsOnly               bool                 `json:"skills_only,omitempty"`
	InstallService           bool                 `json:"install_service"`
	ActivateService          bool                 `json:"activate_service,omitempty"`
	ServiceScope             ServiceScope         `json:"service_scope,omitempty"`
	ServiceDir               string               `json:"service_dir,omitempty"`
	BinaryPath               string               `json:"binary_path,omitempty"`
	SocketPath               string               `json:"socket_path,omitempty"`
	WorkstationUnlockFile    string               `json:"workstation_unlock_file,omitempty"`
	DisableWorkstationUnlock bool                 `json:"disable_workstation_unlock,omitempty"`
	NdxBrokerSocket          string               `json:"ndx_broker_socket,omitempty"`
	AuthorizeKeys            []auth.AuthorizedKey `json:"authorize_keys,omitempty"`
	MaintenanceOnly          bool                 `json:"maintenance_only,omitempty"`
	Extensions               map[string]any       `json:"extensions,omitempty"`

	allowPrompt            bool
	planExtensions         []PlanExtension
	customServiceInstaller bool
	skillsBundle           *skills.Bundle
	skillsCapabilities     []skills.TargetCapability
	serviceEUID            *int
	brokerProbeTimeout     time.Duration
	brokerProbeCtx         context.Context
	isWSL2                 func() bool
}

// PlannedKey describes the validated action for one selected harness key_id.
type PlannedKey struct {
	KeyID          string         `json:"key_id"`
	Harness        string         `json:"harness,omitempty"`
	Action         KeyPlanAction  `json:"action"`
	ExistingStatus IdentityStatus `json:"existing_status"`
	KeyFile        string         `json:"key_file"`
	AllowedRooms   []string       `json:"allowed_rooms"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	Revoked        bool           `json:"revoked,omitempty"`
	Reason         string         `json:"reason,omitempty"`
}

// PlannedService describes the validated OS service unit action without writing
// any files.
type PlannedService struct {
	Action     ServicePlanAction        `json:"action"`
	Platform   string                   `json:"platform,omitempty"`
	Manager    string                   `json:"manager,omitempty"`
	Scope      ServiceScope             `json:"scope,omitempty"`
	UnitName   string                   `json:"unit_name,omitempty"`
	UnitPath   string                   `json:"unit_path,omitempty"`
	BinaryPath string                   `json:"binary_path,omitempty"`
	SocketPath string                   `json:"socket_path,omitempty"`
	Preserved  bool                     `json:"preserved,omitempty"`
	Reason     string                   `json:"reason,omitempty"`
	Activate   bool                     `json:"activate,omitempty"`
	Activation *ServiceActivationResult `json:"activation,omitempty"`
	NextSteps  []string                 `json:"next_steps,omitempty"`
}

// InstallPlan is the complete, validated, mutation-free execution plan produced
// by BuildPlan and consumed by ApplyPlan (or returned directly under --dry-run).
type InstallPlan struct {
	ConfigDir          string                    `json:"config_dir"`
	AuthorizedKeysFile string                    `json:"authorized_keys_file"`
	Topology           TopologyMode              `json:"topology,omitempty"`
	ConflictPolicy     ConflictPolicy            `json:"conflict_policy"`
	DryRun             bool                      `json:"dry_run"`
	MaintenanceOnly    bool                      `json:"maintenance_only,omitempty"`
	NeedsPassphrase    bool                      `json:"needs_passphrase"`
	WillMutate         bool                      `json:"will_mutate"`
	DetectedHarnesses  []DetectedHarness         `json:"detected_harnesses"`
	SelectedHarnesses  []string                  `json:"selected_harnesses"`
	Keys               []PlannedKey              `json:"keys"`
	AuthorizedKeys     []PlannedAuthorizedKey    `json:"authorized_keys,omitempty"`
	Skills             *PlannedSkills            `json:"skills,omitempty"`
	Service            *PlannedService           `json:"service,omitempty"`
	WorkstationUnlock  *PlannedWorkstationUnlock `json:"workstation_unlock,omitempty"`
	NdxBroker          *PlannedNdxBroker         `json:"ndx_broker,omitempty"`
	Warnings           []string                  `json:"warnings,omitempty"`
	Extensions         map[string]any            `json:"extensions,omitempty"`

	inventory        *HostInventory
	intent           *InstallIntent
	serviceRequest   *ServiceInstallRequest
	skillsBundle     *skills.Bundle
	skillsResolution *skills.TargetResolution
}

// InspectHost performs read-only host discovery: platform metadata, standard
// public harness scanning, configDir / keysDir / authorized_keys.json safety
// inspection, and 6-state identity classification (New, HealthyExisting,
// Revoked, OrphanKeyFile, MissingKeyFile, UnsafeTarget). It never creates or
// modifies files and never prompts for or reads passphrases.
func InspectHost(opts Options) (*HostInventory, error) {
	getenv := makeGetenv(opts.LookupEnv)
	homeDirFn := opts.HomeDir
	if homeDirFn == nil {
		homeDirFn = os.UserHomeDir
	}

	goos := resolveTargetGOOS(opts)
	home := resolveEffectiveHome(opts.Scanner, homeDirFn)

	configDir, err := auth.ResolveConfigDir(opts.ConfigDir, getenv, homeDirFn)
	if err != nil {
		return nil, err
	}
	configDir, err = filepath.Abs(configDir)
	if err != nil {
		return nil, fmt.Errorf("resolve config directory %q: %w", configDir, err)
	}

	platformInv := inspectPlatform(goos, home, getenv)

	scanner := opts.Scanner
	if !scanner.HomeDirExplicit && strings.TrimSpace(scanner.HomeDir) == "" && home != "" {
		scanner.HomeDir = home
		scanner.HomeDirExplicit = true
	}
	detected := scanner.Scan()
	if detected == nil {
		detected = []DetectedHarness{}
	}

	inv := &HostInventory{
		Platform:           platformInv,
		ConfigDir:          configDir,
		ConfigDirStatus:    ConfigDirAbsent,
		AuthorizedKeysFile: auth.RegistryPath(configDir),
		RegistryValid:      true,
		KeysDirValid:       true,
		DetectedHarnesses:  detected,
		Identities:         []IdentityRecord{},
		registry:           auth.NewRegistry(),
		byKeyID:            make(map[string]IdentityRecord),
	}

	// 1. Inspect configDir read-only (0700, non-symlink, owner-only).
	xdgRuntimeDir := strings.TrimSpace(getenv("XDG_RUNTIME_DIR"))
	cfgExists, cfgErr := validateExistingDirReadOnly(configDir)
	if cfgErr != nil {
		inv.ConfigDirStatus = ConfigDirUnsafe
		inv.ConfigDirReason = cfgErr.Error()
		inv.configDirErr = cfgErr
		inv.WorkstationUnlock = inspectWorkstationUnlockReadOnly(configDir, true, cfgErr)
		inv.NdxBroker = inspectNdxBrokerReadOnly(configDir, true, cfgErr, opts.NdxBrokerDiscoveryPaths, xdgRuntimeDir, opts.IsWSL2)
		return inv, nil
	}
	if !cfgExists {
		inv.WorkstationUnlock = inspectWorkstationUnlockReadOnly(configDir, false, nil)
		inv.NdxBroker = inspectNdxBrokerReadOnly(configDir, false, nil, opts.NdxBrokerDiscoveryPaths, xdgRuntimeDir, opts.IsWSL2)
		return inv, nil
	}
	inv.ConfigDirStatus = ConfigDirValid
	inv.WorkstationUnlock = inspectWorkstationUnlockReadOnly(configDir, true, nil)
	inv.NdxBroker = inspectNdxBrokerReadOnly(configDir, true, nil, opts.NdxBrokerDiscoveryPaths, xdgRuntimeDir, opts.IsWSL2)

	// 2. Inspect authorized_keys.json read-only (public keys only, zero passphrase).
	regPath := inv.AuthorizedKeysFile
	if _, statErr := os.Lstat(regPath); statErr == nil {
		inv.RegistryExists = true
		reg, loadErr := auth.LoadRegistry(configDir)
		if loadErr != nil {
			inv.RegistryValid = false
			inv.RegistryReason = loadErr.Error()
			inv.registryErr = loadErr
		} else {
			inv.registry = reg
			for _, k := range reg.List() {
				if k.Revoked {
					inv.RevokedKeyCount++
				} else {
					inv.ActiveKeyCount++
				}
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		inv.RegistryExists = true
		inv.RegistryValid = false
		inv.RegistryReason = statErr.Error()
		inv.registryErr = fmt.Errorf("stat %q: %w", regPath, statErr)
	}

	// 3. Inspect keys/ subdirectory read-only (0700, non-symlink, owner-only).
	keysDir := filepath.Join(configDir, auth.KeysSubdir)
	keysExists, keysErr := validateExistingDirReadOnly(keysDir)
	if keysErr != nil {
		inv.KeysDirExists = true
		inv.KeysDirValid = false
		inv.KeysDirReason = keysErr.Error()
		inv.keysDirErr = keysErr
	} else {
		inv.KeysDirExists = keysExists
		inv.KeysDirValid = true
	}

	// 4. Collect all known key_ids across authorized_keys.json and keys/*.key.enc.
	keyIDSet := make(map[string]struct{})
	if inv.RegistryValid && inv.registry != nil {
		for _, entry := range inv.registry.List() {
			keyIDSet[entry.KeyID] = struct{}{}
		}
	}
	if inv.KeysDirExists && inv.KeysDirValid {
		if entries, readErr := os.ReadDir(keysDir); readErr == nil {
			for _, de := range entries {
				name := de.Name()
				if !strings.HasSuffix(name, auth.KeyFileSuffix) {
					continue
				}
				stem := strings.TrimSuffix(name, auth.KeyFileSuffix)
				if err := auth.ValidateKeyID(stem); err != nil {
					// Ignore unmanaged non-key_id filenames cleanly.
					continue
				}
				keyIDSet[stem] = struct{}{}
			}
		}
	}

	sortedIDs := make([]string, 0, len(keyIDSet))
	for id := range keyIDSet {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	for _, id := range sortedIDs {
		rec := classifyIdentityReadOnly(configDir, id, inv.registry, inv.configDirErr, inv.keysDirErr)
		inv.byKeyID[id] = rec
		inv.Identities = append(inv.Identities, rec)
	}

	return inv, nil
}

// ResolveIntent validates CLI/library options against the host inventory,
// enforces the strict allowPrompt non-interactivity boundary (FR-45, Control
// 6e), and produces a normalized InstallIntent. When prompting is disallowed
// (--non-interactive, --json, --dry-run, or non-TTY stdin/stdout), ResolveIntent
// never prompts and never reads a single byte from opts.Stdin.
func ResolveIntent(inv *HostInventory, opts Options) (*InstallIntent, error) {
	if inv == nil {
		return nil, fmt.Errorf("%w: host inventory is nil", ErrInvalidOption)
	}

	// Validate explicit option conflicts and bounds BEFORE any prompting.
	if opts.KeepExisting && opts.Force {
		return nil, fmt.Errorf("%w: conflicting options: --keep-existing and --force cannot be combined", ErrInvalidOption)
	}
	if opts.NoSkills && opts.SkillsOnly {
		return nil, fmt.Errorf("%w: conflicting options: --no-skills and --skills-only cannot be combined", ErrInvalidOption)
	}
	if err := ValidateActivateServiceRequest(opts.InstallService, opts.ActivateService); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.WorkstationUnlockFile) != "" && opts.DisableWorkstationUnlock {
		return nil, fmt.Errorf("%w: conflicting options: --workstation-unlock-file and --disable-workstation-unlock cannot be combined", ErrInvalidOption)
	}
	if opts.SkillsOnly {
		if opts.InstallService || opts.ActivateService {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --install-service or --activate-service", ErrInvalidOption)
		}
		if strings.TrimSpace(opts.WorkstationUnlockFile) != "" || opts.DisableWorkstationUnlock {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --workstation-unlock-file or --disable-workstation-unlock", ErrInvalidOption)
		}
		if opts.NdxBrokerSocket != "" {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --ndx-broker-socket", ErrInvalidOption)
		}
		if len(opts.AuthorizeKeys) > 0 || len(opts.PeerKeys) > 0 {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --authorize-key or --peer-key", ErrInvalidOption)
		}
		if force := opts.Force; force {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --force", ErrInvalidOption)
		}
	}
	parsedAuthorizeKeys, err := parseAuthorizeKeySpecs(opts.AuthorizeKeys, opts.PeerKeys, opts.AllowedRooms)
	if err != nil {
		return nil, err
	}
	var validatedUnlockFile string
	if opts.WorkstationUnlockFile != "" {
		cleanUnlock, unlockErr := auth.ValidateWorkstationUnlockPath(opts.WorkstationUnlockFile)
		if unlockErr != nil {
			return nil, fmt.Errorf("%w: --workstation-unlock-file: %w", ErrInvalidOption, unlockErr)
		}
		validatedUnlockFile = cleanUnlock
	}
	var validatedBrokerSocket string
	if opts.NdxBrokerSocket != "" {
		cleanBroker, brokerErr := ValidateNdxBrokerSocketPath(opts.NdxBrokerSocket, opts.IsWSL2)
		if brokerErr != nil {
			return nil, brokerErr
		}
		validatedBrokerSocket = cleanBroker
	}
	if strings.TrimSpace(opts.ServiceDir) != "" && !opts.InstallService {
		return nil, fmt.Errorf("%w: --service-dir requires --install-service", ErrInvalidOption)
	}
	if strings.TrimSpace(string(opts.ServiceScope)) != "" && !opts.InstallService {
		return nil, fmt.Errorf("%w: --service-scope requires --install-service", ErrInvalidOption)
	}

	goos := inv.Platform.GOOS
	if goos == "" {
		goos = resolveTargetGOOS(opts)
	}

	var (
		resolvedScope      ServiceScope
		resolvedBinPath    string
		resolvedSockPath   string
		resolvedServiceDir string
	)
	if opts.InstallService {
		resolvedScope, resolvedBinPath, resolvedSockPath, resolvedServiceDir, err = resolveServiceIntentFields(
			goos, opts.ServiceScope, opts.BinaryPath, opts.SocketPath, opts.ServiceDir,
		)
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

	policy := ConflictFailClosed
	if opts.KeepExisting {
		policy = ConflictKeepExisting
	} else if opts.Force {
		policy = ConflictForce
	}

	topology := opts.Topology
	if topology == "" {
		if validatedBrokerSocket != "" {
			topology = TopologyCrossHost
		} else {
			topology = TopologyLocalOnly
		}
	}

	allowPrompt := effectiveAllowPrompt(opts)
	scriptedProvisioning := opts.AllDetected || len(explicitTargets) > 0
	explicitMaintenance := opts.InstallService || opts.ActivateService || opts.SkillsOnly || opts.MaintenanceRequested || validatedUnlockFile != "" || opts.DisableWorkstationUnlock || validatedBrokerSocket != "" || len(parsedAuthorizeKeys) > 0

	// Fail closed on keystore permission/corruption errors before launching
	// interactive prompts so operators aren't prompted against a broken keystore.
	if allowPrompt && !scriptedProvisioning && !explicitMaintenance {
		if inv.configDirErr != nil {
			return nil, inv.configDirErr
		}
		if inv.registryErr != nil {
			return nil, inv.registryErr
		}
		if inv.keysDirErr != nil {
			return nil, inv.keysDirErr
		}
	}

	intent := &InstallIntent{
		ConfigDir:                inv.ConfigDir,
		Topology:                 topology,
		Targets:                  []SelectionTarget{},
		AllowedRooms:             allowedRooms,
		ConflictPolicy:           policy,
		DryRun:                   opts.DryRun,
		NoSkills:                 opts.NoSkills,
		SkillsOnly:               opts.SkillsOnly,
		InstallService:           opts.InstallService,
		ActivateService:          opts.ActivateService,
		ServiceScope:             resolvedScope,
		ServiceDir:               resolvedServiceDir,
		BinaryPath:               resolvedBinPath,
		SocketPath:               resolvedSockPath,
		WorkstationUnlockFile:    validatedUnlockFile,
		DisableWorkstationUnlock: opts.DisableWorkstationUnlock,
		NdxBrokerSocket:          validatedBrokerSocket,
		AuthorizeKeys:            parsedAuthorizeKeys,
		allowPrompt:              allowPrompt,
		planExtensions:           append([]PlanExtension(nil), opts.Extensions...),
		customServiceInstaller:   opts.ServiceInstaller != nil,
		skillsBundle:             opts.SkillsBundle,
		skillsCapabilities:       append([]skills.TargetCapability(nil), opts.SkillsCapabilities...),
		serviceEUID:              opts.ServiceEUID,
		brokerProbeTimeout:       opts.NdxBrokerProbeTimeout,
		brokerProbeCtx:           opts.NdxBrokerContext,
		isWSL2:                   opts.IsWSL2,
	}

	switch {
	case scriptedProvisioning:
		if opts.AllDetected {
			detTargets := make([]SelectionTarget, 0, len(inv.DetectedHarnesses))
			for _, d := range inv.DetectedHarnesses {
				detTargets = append(detTargets, SelectionTarget{KeyID: d.KeyID, Harness: d.KeyID})
			}
			intent.Targets = mergeSelectionTargets(detTargets, explicitTargets)
		} else {
			intent.Targets = explicitTargets
		}
		if len(intent.Targets) == 0 {
			return nil, fmt.Errorf("%w: --all-detected found 0 harnesses on this host; pass --harnesses <id,...> or run interactively without --all-detected", ErrNoHarnessesSelected)
		}
		if opts.SkillsOnly {
			intent.MaintenanceOnly = true
		}

	case explicitMaintenance:
		// Explicit zero-harness maintenance (e.g. --skills-only, --install-service,
		// --workstation-unlock-file, --disable-workstation-unlock) never prompts
		// for harness selection.
		intent.MaintenanceOnly = true

	case !allowPrompt:
		return nil, fmt.Errorf("%w: %s", ErrNoHarnessesSelected, nonInteractiveSelectionGuidance(opts))

	case opts.IntentCollector != nil:
		collected, collectErr := opts.IntentCollector.CollectIntent(inv, opts)
		if collectErr != nil {
			return nil, collectErr
		}
		if collected == nil {
			return nil, fmt.Errorf("%w: interactive intent collection returned no intent", ErrSelectionCancelled)
		}
		collected.allowPrompt = allowPrompt
		if collected.ConfigDir == "" {
			collected.ConfigDir = inv.ConfigDir
		}
		if len(collected.AllowedRooms) == 0 {
			collected.AllowedRooms = allowedRooms
		}
		if collected.ConflictPolicy == "" {
			collected.ConflictPolicy = policy
		}
		if len(collected.planExtensions) == 0 && len(opts.Extensions) > 0 {
			collected.planExtensions = append([]PlanExtension(nil), opts.Extensions...)
		}
		if collected.WorkstationUnlockFile == "" && !collected.DisableWorkstationUnlock {
			collected.WorkstationUnlockFile = validatedUnlockFile
			collected.DisableWorkstationUnlock = opts.DisableWorkstationUnlock
		}
		if collected.NdxBrokerSocket == "" && validatedBrokerSocket != "" {
			collected.NdxBrokerSocket = validatedBrokerSocket
		}
		if len(collected.AuthorizeKeys) == 0 && len(parsedAuthorizeKeys) > 0 {
			collected.AuthorizeKeys = append([]auth.AuthorizedKey(nil), parsedAuthorizeKeys...)
		}
		if collected.skillsBundle == nil {
			collected.skillsBundle = opts.SkillsBundle
		}
		if len(collected.skillsCapabilities) == 0 && len(opts.SkillsCapabilities) > 0 {
			collected.skillsCapabilities = append([]skills.TargetCapability(nil), opts.SkillsCapabilities...)
		}
		if collected.serviceEUID == nil {
			collected.serviceEUID = opts.ServiceEUID
		}
		if collected.brokerProbeTimeout == 0 {
			collected.brokerProbeTimeout = opts.NdxBrokerProbeTimeout
		}
		if collected.brokerProbeCtx == nil {
			collected.brokerProbeCtx = opts.NdxBrokerContext
		}
		if collected.isWSL2 == nil {
			collected.isWSL2 = opts.IsWSL2
		}
		collected.customServiceInstaller = opts.ServiceInstaller != nil
		return collected, nil

	default:
		collected, wizardErr := RunWizard(inv, opts)
		if wizardErr != nil {
			return nil, wizardErr
		}
		return collected, nil
	}

	return intent, nil
}

// BuildPlan reconciles a normalized InstallIntent against a read-only
// HostInventory, validates all target safety/conflict/service invariants, and
// produces a deterministic, mutation-free InstallPlan. BuildPlan performs zero
// filesystem writes and zero passphrase reads.
func BuildPlan(inv *HostInventory, intent *InstallIntent) (*InstallPlan, error) {
	if inv == nil {
		return nil, fmt.Errorf("%w: host inventory is nil", ErrInvalidOption)
	}
	if intent == nil {
		return nil, fmt.Errorf("%w: install intent is nil", ErrInvalidOption)
	}

	// Validate flag/intent invariants fail-closed.
	if intent.NoSkills && intent.SkillsOnly {
		return nil, fmt.Errorf("%w: conflicting options: --no-skills and --skills-only cannot be combined", ErrInvalidOption)
	}
	if err := ValidateActivateServiceRequest(intent.InstallService, intent.ActivateService); err != nil {
		return nil, err
	}
	if intent.SkillsOnly {
		if intent.InstallService || intent.ActivateService {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --install-service or --activate-service", ErrInvalidOption)
		}
		if strings.TrimSpace(intent.WorkstationUnlockFile) != "" || intent.DisableWorkstationUnlock {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --workstation-unlock-file or --disable-workstation-unlock", ErrInvalidOption)
		}
		if strings.TrimSpace(intent.NdxBrokerSocket) != "" {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --ndx-broker-socket", ErrInvalidOption)
		}
		if len(intent.AuthorizeKeys) > 0 {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --authorize-key or --peer-key", ErrInvalidOption)
		}
		if intent.ConflictPolicy == ConflictForce {
			return nil, fmt.Errorf("%w: conflicting options: --skills-only cannot be combined with --force", ErrInvalidOption)
		}
	}

	// Validate keystore-level security & integrity invariants fail-closed
	// (skipped under --skills-only, which never reads or mutates keystore files).
	if !intent.SkillsOnly {
		if inv.configDirErr != nil {
			return nil, inv.configDirErr
		}
		if inv.registryErr != nil {
			return nil, inv.registryErr
		}
		if inv.keysDirErr != nil {
			return nil, inv.keysDirErr
		}
	}

	switch intent.ConflictPolicy {
	case "", ConflictFailClosed:
		// Normalize default conflict policy.
	case ConflictKeepExisting, ConflictForce:
	default:
		return nil, fmt.Errorf("%w: invalid conflict policy %q", ErrInvalidOption, intent.ConflictPolicy)
	}
	policy := intent.ConflictPolicy
	if policy == "" {
		policy = ConflictFailClosed
	}

	allowedRooms, err := validateRoomGlobs(intent.AllowedRooms)
	if err != nil {
		return nil, err
	}

	detected := make([]DetectedHarness, len(inv.DetectedHarnesses))
	copy(detected, inv.DetectedHarnesses)

	plan := &InstallPlan{
		ConfigDir:          inv.ConfigDir,
		AuthorizedKeysFile: inv.AuthorizedKeysFile,
		Topology:           intent.Topology,
		ConflictPolicy:     policy,
		DryRun:             intent.DryRun,
		MaintenanceOnly:    intent.MaintenanceOnly,
		DetectedHarnesses:  detected,
		SelectedHarnesses:  []string{},
		Keys:               []PlannedKey{},
		inventory:          inv,
		intent:             intent,
	}

	if intent.SkillsOnly {
		if err := planEmbeddedSkills(inv, intent, plan); err != nil {
			return nil, err
		}
		for _, ext := range intent.planExtensions {
			if ext == nil {
				continue
			}
			if err := ext.Plan(inv, intent, plan); err != nil {
				return nil, err
			}
		}
		return plan, nil
	}

	seen := make(map[string]struct{}, len(intent.Targets))
	activeDelta := 0

	for _, target := range intent.Targets {
		id := strings.TrimSpace(target.KeyID)
		if err := auth.ValidateKeyID(id); err != nil {
			return nil, err
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		harness := strings.TrimSpace(target.Harness)
		if harness == "" {
			harness = targetForKeyID(id).Harness
		}

		rec := inv.Classify(id)
		plan.SelectedHarnesses = append(plan.SelectedHarnesses, id)

		switch rec.Status {
		case IdentityStatusUnsafeTarget:
			if rec.err != nil {
				return nil, rec.err
			}
			return nil, fmt.Errorf("%w: unsafe key target %q: %s", auth.ErrInsecurePermissions, id, rec.Diagnostic)

		case IdentityStatusNew:
			plan.Keys = append(plan.Keys, PlannedKey{
				KeyID:          id,
				Harness:        harness,
				Action:         KeyActionCreate,
				ExistingStatus: IdentityStatusNew,
				KeyFile:        rec.KeyFile,
				AllowedRooms:   append([]string(nil), allowedRooms...),
				Reason:         "new encrypted keypair will be generated and registered",
			})
			plan.NeedsPassphrase = true
			plan.WillMutate = true
			activeDelta++

		case IdentityStatusHealthyExisting:
			switch policy {
			case ConflictFailClosed:
				return nil, fmt.Errorf("%w: key %q already exists in %s (pass --keep-existing to preserve or --force to overwrite)", ErrKeyAlreadyExists, id, inv.AuthorizedKeysFile)
			case ConflictKeepExisting:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        rec.Harness,
					Action:         KeyActionPreserve,
					ExistingStatus: IdentityStatusHealthyExisting,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), rec.AllowedRooms...),
					Fingerprint:    rec.Fingerprint,
					Reason:         "existing healthy identity preserved unchanged",
				})
			case ConflictForce:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        harness,
					Action:         KeyActionReplace,
					ExistingStatus: IdentityStatusHealthyExisting,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), allowedRooms...),
					Fingerprint:    rec.Fingerprint,
					Reason:         "existing identity will be replaced (--force)",
				})
				plan.NeedsPassphrase = true
				plan.WillMutate = true
			}

		case IdentityStatusRevoked:
			switch policy {
			case ConflictFailClosed:
				return nil, fmt.Errorf("%w: key %q already exists in %s and is revoked (pass --force to replace)", ErrKeyAlreadyExists, id, inv.AuthorizedKeysFile)
			case ConflictKeepExisting:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        rec.Harness,
					Action:         KeyActionPreserveRevoked,
					ExistingStatus: IdentityStatusRevoked,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), rec.AllowedRooms...),
					Fingerprint:    rec.Fingerprint,
					Revoked:        true,
					Reason:         "revoked identity preserved unchanged under --keep-existing",
				})
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("key %q is revoked in %s and was preserved unchanged under --keep-existing (pass --force to replace)", id, inv.AuthorizedKeysFile))
			case ConflictForce:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        harness,
					Action:         KeyActionReplace,
					ExistingStatus: IdentityStatusRevoked,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), allowedRooms...),
					Fingerprint:    rec.Fingerprint,
					Revoked:        true,
					Reason:         "revoked identity will be replaced with a new active keypair (--force)",
				})
				plan.NeedsPassphrase = true
				plan.WillMutate = true
				activeDelta++
			}

		case IdentityStatusOrphanKeyFile:
			switch policy {
			case ConflictFailClosed, ConflictKeepExisting:
				return nil, fmt.Errorf("%w: encrypted keyfile %q already exists without an entry in %s (pass --force to overwrite)", ErrKeyAlreadyExists, rec.KeyFile, inv.AuthorizedKeysFile)
			case ConflictForce:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        harness,
					Action:         KeyActionReplace,
					ExistingStatus: IdentityStatusOrphanKeyFile,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), allowedRooms...),
					Reason:         "orphan encrypted keyfile will be replaced and registered (--force)",
				})
				plan.NeedsPassphrase = true
				plan.WillMutate = true
				activeDelta++
			}

		case IdentityStatusMissingKeyFile:
			switch policy {
			case ConflictFailClosed, ConflictKeepExisting:
				return nil, fmt.Errorf("%w: key %q exists in %s but encrypted keyfile %q is missing (pass --force to replace)", ErrKeyAlreadyExists, id, inv.AuthorizedKeysFile, rec.KeyFile)
			case ConflictForce:
				plan.Keys = append(plan.Keys, PlannedKey{
					KeyID:          id,
					Harness:        harness,
					Action:         KeyActionReplace,
					ExistingStatus: IdentityStatusMissingKeyFile,
					KeyFile:        rec.KeyFile,
					AllowedRooms:   append([]string(nil), allowedRooms...),
					Fingerprint:    rec.Fingerprint,
					Reason:         "registry entry with missing encrypted keyfile will be replaced (--force)",
				})
				plan.NeedsPassphrase = true
				plan.WillMutate = true
			}
		}
	}

	authKeyDelta, err := planAuthorizedKeys(inv, intent, plan)
	if err != nil {
		return nil, err
	}
	activeDelta += authKeyDelta

	if intent.InstallService {
		activeAfter := inv.ActiveKeyCount + activeDelta
		if activeAfter <= 0 {
			return nil, fmt.Errorf("%w: cannot install service without at least one active authorized key in %s", ErrNoHarnessesSelected, inv.ConfigDir)
		}
		plannedSvc, svcReq, svcErr := planServiceInstall(inv, intent)
		if svcErr != nil {
			return nil, svcErr
		}
		if intent.ActivateService {
			plannedSvc.Activate = true
			actOpts := ServiceActivationOptions{
				OS:          plannedSvc.Platform,
				Scope:       string(plannedSvc.Scope),
				ServicePath: plannedSvc.UnitPath,
				UnitName:    plannedSvc.UnitName,
				DryRun:      true,
			}
			if intent.serviceEUID != nil {
				actOpts.EUID = *intent.serviceEUID
				actOpts.EUIDSet = true
			}
			dryAct := ActivateService(context.Background(), actOpts)
			plannedSvc.Activation = &dryAct
		}
		plan.Service = plannedSvc
		plan.serviceRequest = svcReq
		if plannedSvc.Action == ServiceActionWrite {
			plan.WillMutate = true
		}
	}

	if err := planWorkstationUnlock(inv, intent, plan); err != nil {
		return nil, err
	}

	if err := planNdxBroker(inv, intent, plan); err != nil {
		return nil, err
	}

	if err := planEmbeddedSkills(inv, intent, plan); err != nil {
		return nil, err
	}

	for _, ext := range intent.planExtensions {
		if ext == nil {
			continue
		}
		if err := ext.Plan(inv, intent, plan); err != nil {
			return nil, err
		}
	}

	return plan, nil
}

// effectiveAllowPrompt computes the strict agent-first interactivity gate
// (FR-45, Control 6e): interactive prompting is permitted ONLY when both stdin
// and stdout are interactive TTYs AND none of --non-interactive, --json, or
// --dry-run are active.
func effectiveAllowPrompt(opts Options) bool {
	if opts.NonInteractive || opts.JSONOutput || opts.DryRun {
		return false
	}
	if opts.AllowPrompt != nil {
		return *opts.AllowPrompt
	}
	stdinTTY := opts.IsStdinTTY != nil && opts.IsStdinTTY()
	stdoutTTY := opts.IsStdoutTTY != nil && opts.IsStdoutTTY()
	return stdinTTY && stdoutTTY
}

func nonInteractiveSelectionGuidance(opts Options) string {
	switch {
	case opts.NonInteractive:
		return "--non-interactive requires --harnesses <id,...>, --all-detected, or an explicit maintenance flag such as --skills-only, --install-service, --workstation-unlock-file, --disable-workstation-unlock, --ndx-broker-socket, --authorize-key, or --peer-key"
	case opts.JSONOutput:
		return "--json disables interactive prompting; pass --harnesses <id,...>, --all-detected, or an explicit maintenance flag such as --skills-only, --install-service, --workstation-unlock-file, --disable-workstation-unlock, --ndx-broker-socket, --authorize-key, or --peer-key"
	case opts.DryRun:
		return "--dry-run disables interactive prompting; pass --harnesses <id,...>, --all-detected, or an explicit maintenance flag such as --skills-only, --install-service, --workstation-unlock-file, --disable-workstation-unlock, --ndx-broker-socket, --authorize-key, or --peer-key"
	default:
		return "interactive prompting requires a TTY on both stdin and stdout; pass --harnesses <id,...>, --all-detected, or an explicit maintenance flag with --non-interactive"
	}
}

func resolveServiceIntentFields(goos string, scopeOpt ServiceScope, binaryPathOpt, socketPathOpt, serviceDirOpt string) (ServiceScope, string, string, string, error) {
	resolvedScope, err := ParseServiceScope(string(scopeOpt), goos)
	if err != nil {
		return "", "", "", "", err
	}

	resolvedBinPath := strings.TrimSpace(binaryPathOpt)
	if resolvedBinPath == "" {
		if exe, exeErr := os.Executable(); exeErr == nil && strings.TrimSpace(exe) != "" {
			resolvedBinPath = exe
		} else {
			resolvedBinPath = "/usr/local/bin/alchat"
		}
	}
	if containsControlChars(resolvedBinPath) {
		return "", "", "", "", fmt.Errorf("%w: binary_path contains disallowed control characters", ErrInvalidOption)
	}
	resolvedBinPath, err = filepath.Abs(resolvedBinPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("resolve binary path %q: %w", resolvedBinPath, err)
	}

	resolvedSockPath := strings.TrimSpace(socketPathOpt)
	if resolvedSockPath != "" {
		if containsControlChars(resolvedSockPath) {
			return "", "", "", "", fmt.Errorf("%w: socket_path contains disallowed control characters", ErrInvalidOption)
		}
		if isSystemdSpecifierPath(resolvedSockPath) {
			if goos != "linux" {
				return "", "", "", "", fmt.Errorf("%w: systemd socket_path specifier %q is only supported on linux", ErrInvalidOption, resolvedSockPath)
			}
		} else {
			resolvedSockPath, err = filepath.Abs(resolvedSockPath)
			if err != nil {
				return "", "", "", "", fmt.Errorf("resolve socket path %q: %w", resolvedSockPath, err)
			}
		}
	}

	resolvedServiceDir := strings.TrimSpace(serviceDirOpt)
	if resolvedServiceDir != "" {
		if containsControlChars(resolvedServiceDir) {
			return "", "", "", "", fmt.Errorf("%w: service_dir contains disallowed control characters", ErrInvalidOption)
		}
		resolvedServiceDir, err = filepath.Abs(resolvedServiceDir)
		if err != nil {
			return "", "", "", "", fmt.Errorf("resolve service directory %q: %w", resolvedServiceDir, err)
		}
	}

	return resolvedScope, resolvedBinPath, resolvedSockPath, resolvedServiceDir, nil
}

func makeGetenv(lookup func(string) (string, bool)) func(string) string {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return func(k string) string {
		v, ok := lookup(k)
		if !ok {
			return ""
		}
		return v
	}
}

func resolveTargetGOOS(opts Options) string {
	goos := strings.ToLower(strings.TrimSpace(opts.GOOS))
	if goos == "" {
		goos = strings.ToLower(strings.TrimSpace(opts.Scanner.TargetGOOS()))
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	return goos
}

func resolveEffectiveHome(scanner Scanner, homeDirFn func() (string, error)) string {
	if scanner.HomeDirExplicit || strings.TrimSpace(scanner.HomeDir) != "" {
		return strings.TrimSpace(scanner.HomeDir)
	}
	if homeDirFn != nil {
		if h, err := homeDirFn(); err == nil && strings.TrimSpace(h) != "" {
			return strings.TrimSpace(h)
		}
	}
	return ""
}

func inspectPlatform(goos, home string, getenv func(string) string) PlatformInventory {
	p := PlatformInventory{
		GOOS:          goos,
		HomeDir:       home,
		xdgConfigHome: strings.TrimSpace(getenv(auth.EnvXDGConfigHome)),
	}
	switch goos {
	case "linux":
		p.DefaultScope = ServiceScopeUser
		p.ServiceManager = "systemd"
		p.ServiceSupported = true
	case "darwin":
		p.DefaultScope = ServiceScopeUser
		p.ServiceManager = "launchd"
		p.ServiceSupported = true
	case "openbsd":
		p.DefaultScope = ServiceScopeSystem
		p.ServiceManager = "rc.d"
		p.ServiceSupported = true
	default:
		p.DefaultScope = ServiceScopeUser
		p.ServiceSupported = false
	}
	return p
}

// validateExistingDirReadOnly inspects dir without creating or modifying it.
// Returns (false, nil) if dir does not exist; returns a wrapped
// auth.ErrInsecurePermissions / auth.ErrSymlinkRejected error on any safety
// violation (symlink, non-directory, wrong UID, group/other mode bits).
func validateExistingDirReadOnly(dir string) (bool, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat directory %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, fmt.Errorf("%w: %w: directory %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, dir)
	}
	if !fi.IsDir() {
		return true, fmt.Errorf("%w: %q is not a directory", auth.ErrInsecurePermissions, dir)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return true, fmt.Errorf("%w: %w: directory %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, dir)
		}
		if errors.Is(err, unix.ENOTDIR) {
			return true, fmt.Errorf("%w: %q is not a directory", auth.ErrInsecurePermissions, dir)
		}
		return true, fmt.Errorf("open directory %q: %w", dir, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return true, fmt.Errorf("fstat directory %q: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return true, fmt.Errorf("%w: %q is not a directory", auth.ErrInsecurePermissions, dir)
	}
	if int(st.Uid) != os.Geteuid() {
		return true, fmt.Errorf("%w: directory %q is owned by uid %d, want %d", auth.ErrInsecurePermissions, dir, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return true, fmt.Errorf("%w: directory %q has mode %04o, must not allow group/other access", auth.ErrInsecurePermissions, dir, st.Mode&0o7777)
	}
	return true, nil
}

// inspectKeyFileReadOnly validates an existing encrypted keyfile's safety
// invariants (regular, non-symlink via O_NOFOLLOW, current eUID, mode 0600) and
// parses its public JSON metadata envelope without ever touching a passphrase.
func inspectKeyFileReadOnly(keyPath string) (exists bool, env *auth.EncryptedKeyEnvelope, parseErr error, safetyErr error) {
	fi, err := os.Lstat(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil, nil, nil
		}
		return false, nil, nil, fmt.Errorf("stat %q: %w", keyPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, nil, nil, fmt.Errorf("%w: %w: encrypted keyfile %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, keyPath)
	}
	if !fi.Mode().IsRegular() {
		return true, nil, nil, fmt.Errorf("%w: encrypted keyfile %q is not a regular file", auth.ErrInsecurePermissions, keyPath)
	}
	fd, err := unix.Open(keyPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return true, nil, nil, fmt.Errorf("%w: %w: encrypted keyfile %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, keyPath)
		}
		return true, nil, nil, fmt.Errorf("open encrypted keyfile %q: %w", keyPath, err)
	}
	f := os.NewFile(uintptr(fd), keyPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return true, nil, nil, fmt.Errorf("fstat %q: %w", keyPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return true, nil, nil, fmt.Errorf("%w: encrypted keyfile %q is not a regular file", auth.ErrInsecurePermissions, keyPath)
	}
	if int(st.Uid) != os.Geteuid() {
		return true, nil, nil, fmt.Errorf("%w: encrypted keyfile %q is owned by uid %d, want %d", auth.ErrInsecurePermissions, keyPath, st.Uid, os.Geteuid())
	}
	if st.Mode&0o077 != 0 {
		return true, nil, nil, fmt.Errorf("%w: encrypted keyfile %q has mode %04o, must not allow group/other access", auth.ErrInsecurePermissions, keyPath, st.Mode&0o7777)
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, maxKeyFileInspectBytes+1))
	if readErr != nil {
		return true, nil, nil, fmt.Errorf("read encrypted keyfile %q: %w", keyPath, readErr)
	}
	if len(raw) > maxKeyFileInspectBytes {
		return true, nil, fmt.Errorf("%w: encrypted keyfile %q exceeds inspection size limit", auth.ErrDecryptionFailed, keyPath), nil
	}

	var parsed auth.EncryptedKeyEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return true, nil, fmt.Errorf("%w: encrypted keyfile %q has invalid JSON: %v", auth.ErrDecryptionFailed, keyPath, err), nil
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return true, nil, fmt.Errorf("%w: encrypted keyfile %q has trailing content", auth.ErrDecryptionFailed, keyPath), nil
	}
	return true, &parsed, nil, nil
}

func classifyIdentityReadOnly(configDir, keyID string, reg *auth.Registry, configDirErr, keysDirErr error) IdentityRecord {
	keyPath, pathErr := auth.KeyFilePath(configDir, keyID)
	rec := IdentityRecord{
		KeyID:   keyID,
		KeyFile: keyPath,
	}
	if pathErr != nil {
		rec.Status = IdentityStatusUnsafeTarget
		rec.Diagnostic = pathErr.Error()
		rec.err = pathErr
		return rec
	}

	var (
		regEntry   auth.AuthorizedKey
		inRegistry bool
	)
	if reg != nil {
		regEntry, inRegistry = reg.Get(keyID)
	}
	if inRegistry {
		rec.InRegistry = true
		rec.Harness = regEntry.Harness
		rec.PublicKeyB64 = regEntry.PublicKeyB64
		rec.Fingerprint = regEntry.Fingerprint
		rec.CreatedAt = regEntry.CreatedAt
		rec.AllowedRooms = append([]string(nil), regEntry.AllowedRooms...)
		rec.Revoked = regEntry.Revoked
	}

	if configDirErr != nil {
		rec.Status = IdentityStatusUnsafeTarget
		rec.Diagnostic = configDirErr.Error()
		rec.err = configDirErr
		return rec
	}
	if keysDirErr != nil {
		rec.Status = IdentityStatusUnsafeTarget
		rec.Diagnostic = keysDirErr.Error()
		rec.err = keysDirErr
		return rec
	}

	exists, env, parseErr, safetyErr := inspectKeyFileReadOnly(keyPath)
	rec.KeyFileExists = exists

	// Safety violations (symlink, non-regular file, 0644 perms, wrong owner)
	// always classify as UnsafeTarget regardless of registry state.
	if safetyErr != nil {
		rec.Status = IdentityStatusUnsafeTarget
		rec.Diagnostic = safetyErr.Error()
		rec.err = safetyErr
		return rec
	}

	if inRegistry {
		if regEntry.Revoked {
			rec.Status = IdentityStatusRevoked
			rec.Diagnostic = "key is revoked in authorized_keys.json"
			return rec
		}
		if !exists {
			rec.Status = IdentityStatusMissingKeyFile
			rec.Diagnostic = "entry exists in authorized_keys.json but encrypted keyfile is missing"
			return rec
		}
		if parseErr != nil {
			rec.Status = IdentityStatusUnsafeTarget
			rec.Diagnostic = parseErr.Error()
			rec.err = parseErr
			return rec
		}
		if env == nil ||
			env.Version != auth.KeyFormatVersion ||
			env.KeyID != keyID ||
			env.Algorithm != "ed25519" ||
			env.Cipher != "xchacha20-poly1305" ||
			env.KDF.Name != "argon2id" ||
			env.PublicKeyB64 != regEntry.PublicKeyB64 ||
			(env.Fingerprint != "" && regEntry.Fingerprint != "" && env.Fingerprint != regEntry.Fingerprint) {
			mismatchErr := fmt.Errorf("%w: encrypted keyfile %q does not match authorized_keys.json entry for %q", auth.ErrDecryptionFailed, keyPath, keyID)
			rec.Status = IdentityStatusUnsafeTarget
			rec.Diagnostic = mismatchErr.Error()
			rec.err = mismatchErr
			return rec
		}
		rec.Status = IdentityStatusHealthyExisting
		return rec
	}

	if exists {
		rec.Status = IdentityStatusOrphanKeyFile
		rec.Diagnostic = "encrypted keyfile exists without an authorized_keys.json entry"
		if env != nil {
			rec.PublicKeyB64 = env.PublicKeyB64
			rec.Fingerprint = env.Fingerprint
			rec.CreatedAt = env.CreatedAt
		}
		return rec
	}

	rec.Status = IdentityStatusNew
	return rec
}

func planServiceInstall(inv *HostInventory, intent *InstallIntent) (*PlannedService, *ServiceInstallRequest, error) {
	goos := inv.Platform.GOOS
	scope, err := ParseServiceScope(string(intent.ServiceScope), goos)
	if err != nil {
		return nil, nil, err
	}

	binPath := strings.TrimSpace(intent.BinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/alchat"
	}
	cfgDir := strings.TrimSpace(inv.ConfigDir)
	sockPath := strings.TrimSpace(intent.SocketPath)
	svcDir := strings.TrimSpace(intent.ServiceDir)

	for _, field := range []struct {
		name string
		val  string
	}{
		{"binary_path", binPath},
		{"config_dir", cfgDir},
		{"socket_path", sockPath},
		{"service_dir", svcDir},
	} {
		if containsControlChars(field.val) {
			return nil, nil, fmt.Errorf("%w: %s contains disallowed control characters", ErrInvalidOption, field.name)
		}
	}

	if !filepath.IsAbs(binPath) {
		return nil, nil, fmt.Errorf("%w: binary_path must be an absolute path: %q", ErrInvalidOption, binPath)
	}
	binPath = filepath.Clean(binPath)

	if !filepath.IsAbs(cfgDir) {
		return nil, nil, fmt.Errorf("%w: config_dir must be an absolute path: %q", ErrInvalidOption, cfgDir)
	}
	cfgDir = filepath.Clean(cfgDir)

	if sockPath != "" {
		if isSystemdSpecifierPath(sockPath) {
			if goos != "linux" {
				return nil, nil, fmt.Errorf("%w: systemd socket_path specifier %q is only supported on linux", ErrInvalidOption, sockPath)
			}
		} else if !filepath.IsAbs(sockPath) {
			return nil, nil, fmt.Errorf("%w: socket_path must be an absolute path: %q", ErrInvalidOption, sockPath)
		} else {
			sockPath = filepath.Clean(sockPath)
		}
	}

	getenv := func(k string) string {
		if k == auth.EnvXDGConfigHome {
			return inv.Platform.xdgConfigHome
		}
		return ""
	}

	req := &ServiceInstallRequest{
		GOOS:       goos,
		Scope:      scope,
		ServiceDir: svcDir,
		HomeDir:    inv.Platform.HomeDir,
		ConfigDir:  cfgDir,
		BinaryPath: binPath,
		SocketPath: sockPath,
		Getenv:     getenv,
	}

	var (
		manager   string
		unitName  string
		unitDir   string
		nextSteps []string
	)

	switch goos {
	case "linux":
		manager = "systemd"
		unitName = "alchat.service"
		unitDir, err = resolveLinuxSystemdDir(svcDir, scope, inv.Platform.HomeDir, getenv)
		if err != nil {
			return nil, nil, err
		}
		if scope == ServiceScopeUser {
			nextSteps = []string{
				"systemctl --user daemon-reload",
				"systemctl --user enable --now alchat.service",
			}
		} else {
			nextSteps = []string{
				"systemctl daemon-reload",
				"systemctl enable --now alchat.service",
			}
		}

	case "darwin":
		manager = "launchd"
		unitName = "io.ndx.alchat.plist"
		unitDir, err = resolveDarwinLaunchdDir(svcDir, scope, inv.Platform.HomeDir)
		if err != nil {
			return nil, nil, err
		}
		unitPath := filepath.Join(unitDir, unitName)
		if scope == ServiceScopeUser {
			nextSteps = []string{
				fmt.Sprintf("launchctl bootstrap gui/$(id -u) %s", shellQuote(unitPath)),
				"launchctl kickstart -k gui/$(id -u)/io.ndx.alchat",
			}
		} else {
			nextSteps = []string{
				fmt.Sprintf("sudo launchctl bootstrap system %s", shellQuote(unitPath)),
			}
		}

	case "openbsd":
		manager = "rc.d"
		unitName = "alchat"
		if svcDir == "" {
			unitDir = "/etc/rc.d"
		} else {
			unitDir, err = filepath.Abs(svcDir)
			if err != nil {
				return nil, nil, fmt.Errorf("resolve service directory %q: %w", svcDir, err)
			}
		}
		nextSteps = []string{
			"rcctl enable alchat",
			"rcctl start alchat",
		}

	default:
		if !intent.customServiceInstaller {
			return nil, nil, fmt.Errorf("%w: unsupported service platform %q (supported: linux, darwin, openbsd)", ErrUnsupportedPlatform, goos)
		}
		return &PlannedService{
			Action:     ServiceActionWrite,
			Platform:   goos,
			Manager:    "custom",
			Scope:      scope,
			BinaryPath: binPath,
			SocketPath: sockPath,
		}, req, nil
	}

	unitPath := filepath.Join(unitDir, unitName)
	unitExists := false
	// Read-only destination symlink/directory/parent validation so --dry-run
	// catches unsafe or invalid service unit targets before apply without
	// mutating disk.
	if !intent.customServiceInstaller {
		if err := validateServiceDirReadOnly(unitDir); err != nil {
			return nil, nil, err
		}
		if fi, statErr := os.Lstat(unitPath); statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("%w: service unit destination %q is a symlink", auth.ErrSymlinkRejected, unitPath)
			}
			if fi.IsDir() || !fi.Mode().IsRegular() {
				return nil, nil, fmt.Errorf("%w: service unit destination %q is not a regular file", ErrInvalidOption, unitPath)
			}
			unitExists = true
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: stat service unit %q: %v", ErrInvalidOption, unitPath, statErr)
		}
	}

	if unitExists && intent.ConflictPolicy == ConflictKeepExisting {
		return &PlannedService{
			Action:     ServiceActionPreserve,
			Platform:   goos,
			Manager:    manager,
			Scope:      scope,
			UnitName:   unitName,
			UnitPath:   unitPath,
			BinaryPath: binPath,
			SocketPath: sockPath,
			Preserved:  true,
			Reason:     "existing service unit preserved unchanged under --keep-existing (pass --force to overwrite)",
			NextSteps:  nextSteps,
		}, req, nil
	}

	return &PlannedService{
		Action:     ServiceActionWrite,
		Platform:   goos,
		Manager:    manager,
		Scope:      scope,
		UnitName:   unitName,
		UnitPath:   unitPath,
		BinaryPath: binPath,
		SocketPath: sockPath,
		NextSteps:  nextSteps,
	}, req, nil
}

// validateServiceDirReadOnly checks that unitDir (when present) is a regular
// non-symlink directory, and when absent that no existing ancestor component is
// a non-directory regular file.
func validateServiceDirReadOnly(unitDir string) error {
	fi, statErr := os.Lstat(unitDir)
	if statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: service directory %q is a symlink", auth.ErrSymlinkRejected, unitDir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: service directory %q is not a directory", ErrInvalidOption, unitDir)
		}
		return nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("%w: service directory %q is invalid: %v", ErrInvalidOption, unitDir, statErr)
	}

	// Walk upward to the deepest existing ancestor and reject non-directory parents
	// (for example when an existing regular file blocks MkdirAll).
	cur := filepath.Dir(filepath.Clean(unitDir))
	for {
		afi, err := os.Lstat(cur)
		if err == nil {
			if afi.Mode()&os.ModeSymlink != 0 {
				// Allow OS root symlinks (e.g. /var -> /private/var on macOS) only
				// when they resolve to an actual directory.
				resolved, rErr := os.Stat(cur)
				if rErr != nil || !resolved.IsDir() {
					return fmt.Errorf("%w: service directory ancestor %q is not a directory", ErrInvalidOption, cur)
				}
				return nil
			}
			if !afi.IsDir() {
				return fmt.Errorf("%w: service directory ancestor %q is not a directory", ErrInvalidOption, cur)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: service directory ancestor %q is invalid: %v", ErrInvalidOption, cur, err)
		}
		next := filepath.Dir(cur)
		if next == cur {
			return nil
		}
		cur = next
	}
}

func cloneRegistry(reg *auth.Registry) *auth.Registry {
	cp := auth.NewRegistry()
	if reg == nil {
		return cp
	}
	cp.Version = reg.Version
	if cp.Version == 0 {
		cp.Version = auth.RegistryVersion
	}
	cp.Keys = reg.List()
	return cp
}
