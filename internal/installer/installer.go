package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/skills"
)

// Sentinel errors returned by internal/installer. Error strings never include
// passphrases or raw private key material (SEC-05).
var (
	ErrNoHarnessesSelected     = errors.New("no harnesses selected")
	ErrKeyAlreadyExists        = errors.New("key already exists")
	ErrSelectionCancelled      = errors.New("selection cancelled")
	ErrUnsupportedPlatform     = errors.New("unsupported platform")
	ErrInvalidOption           = errors.New("invalid option")
	ErrServiceActivationFailed = errors.New("service activation failed")
)

// Options configures one invocation of the harness-scanning installer.
type Options struct {
	Scanner                  Scanner
	ConfigDir                string
	Topology                 TopologyMode
	Harnesses                []string
	AllDetected              bool
	NonInteractive           bool
	JSONOutput               bool
	DryRun                   bool
	KeepExisting             bool
	AllowedRooms             []string
	Force                    bool
	NoSkills                 bool
	SkillsOnly               bool
	InstallService           bool
	ActivateService          bool
	ServiceScope             ServiceScope
	ServiceDir               string
	ServiceInstaller         ServiceInstaller
	ServiceRunner            ServiceCommandRunner
	ServiceEUID              *int
	ServiceContext           context.Context
	SkillsBundle             *skills.Bundle
	SkillsCapabilities       []skills.TargetCapability
	BinaryPath               string
	SocketPath               string
	WorkstationUnlockFile    string
	DisableWorkstationUnlock bool
	NdxBrokerSocket          string
	AuthorizeKeys            []string
	PeerKeys                 []string
	NdxBrokerProbeTimeout    time.Duration
	NdxBrokerContext         context.Context
	NdxBrokerDiscoveryPaths  []string
	IsWSL2                   func() bool

	// MaintenanceRequested may be set by downstream extension slices (e.g.
	// --skills-only, --workstation-unlock-file, --disable-workstation-unlock)
	// to declare an explicit zero-harness maintenance invocation.
	MaintenanceRequested bool

	// AllowPrompt overrides the computed stdinIsTTY && stdoutIsTTY gate when
	// non-nil. Even if true, NonInteractive, JSONOutput, and DryRun always
	// force prompting off.
	AllowPrompt *bool

	// Optional downstream planner & interactive wizard extension hooks.
	IntentCollector IntentCollector
	Extensions      []PlanExtension

	Stdin       io.Reader
	PromptOut   io.Writer
	LookupEnv   func(string) (string, bool)
	HomeDir     func() (string, error)
	OpenFD      func(int) (io.ReadCloser, error)
	IsStdinTTY  func() bool
	IsStdoutTTY func() bool
	PromptTTY   func(prompt string) ([]byte, error)
	Now         func() time.Time
	GOOS        string
}

// UsageSnippet holds safe copy-pasteable invocation guidance for a provisioned
// or preserved harness key. It never includes passphrases or private key bytes (SEC-05).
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

// PreservedKey summarizes one existing harness identity left untouched during
// additive --keep-existing reconciliation (public metadata only).
type PreservedKey struct {
	KeyID        string         `json:"key_id"`
	Harness      string         `json:"harness,omitempty"`
	Status       IdentityStatus `json:"status"`
	PublicKeyB64 string         `json:"public_key_b64,omitempty"`
	Fingerprint  string         `json:"fingerprint,omitempty"`
	CreatedAt    string         `json:"created_at,omitempty"`
	AllowedRooms []string       `json:"allowed_rooms,omitempty"`
	Revoked      bool           `json:"revoked,omitempty"`
	KeyFile      string         `json:"key_file,omitempty"`
	Usage        *UsageSnippet  `json:"usage,omitempty"`
}

// InstallResult is the structured summary returned by ApplyPlan and Run (safe
// for JSON serialization; zero passphrases or private key bytes).
type InstallResult struct {
	Status             string                   `json:"status"`
	DryRun             bool                     `json:"dry_run,omitempty"`
	ConfigDir          string                   `json:"config_dir"`
	AuthorizedKeysFile string                   `json:"authorized_keys_file,omitempty"`
	DetectedHarnesses  []DetectedHarness        `json:"detected_harnesses"`
	SelectedHarnesses  []string                 `json:"selected_harnesses"`
	Provisioned        []ProvisionedKey         `json:"provisioned"`
	Preserved          []PreservedKey           `json:"preserved,omitempty"`
	AuthorizedKeys     []AuthorizedPeerKey      `json:"authorized_keys,omitempty"`
	PairingRecipes     []PairingRecipe          `json:"pairing_recipes,omitempty"`
	Skills             *SkillsResult            `json:"skills,omitempty"`
	Service            *ServiceInstallResult    `json:"service,omitempty"`
	ServiceActivation  *ServiceActivationResult `json:"service_activation,omitempty"`
	WorkstationUnlock  *WorkstationUnlockResult `json:"workstation_unlock,omitempty"`
	NdxBroker          *NdxBrokerResult         `json:"ndx_broker,omitempty"`
	EquivalentCommand  string                   `json:"equivalent_command,omitempty"`
	Plan               *InstallPlan             `json:"plan,omitempty"`
	Warnings           []string                 `json:"warnings,omitempty"`
	Extensions         map[string]any           `json:"extensions,omitempty"`
}

// Result is a backward-compatible alias for InstallResult.
type Result = InstallResult

// Run executes the unified HostInventory -> InstallIntent -> InstallPlan ->
// ApplyPlan -> InstallResult pipeline for `alchat init` / `alchat install`.
func Run(opts Options) (*InstallResult, error) {
	inv, err := InspectHost(opts)
	if err != nil {
		return nil, err
	}
	intent, err := ResolveIntent(inv, opts)
	if err != nil {
		return nil, err
	}
	plan, err := BuildPlan(inv, intent)
	if err != nil {
		return nil, err
	}
	return ApplyPlan(plan, opts)
}

// ApplyPlan executes a validated InstallPlan. Under --dry-run, ApplyPlan
// performs zero filesystem mutations and zero passphrase prompts, returning a
// structured InstallResult with status "planned" and the validated InstallPlan.
func ApplyPlan(plan *InstallPlan, opts Options) (*InstallResult, error) {
	if plan == nil {
		return nil, fmt.Errorf("%w: install plan is nil", ErrInvalidOption)
	}

	detected := make([]DetectedHarness, len(plan.DetectedHarnesses))
	copy(detected, plan.DetectedHarnesses)
	selectedIDs := make([]string, len(plan.SelectedHarnesses))
	copy(selectedIDs, plan.SelectedHarnesses)
	warnings := append([]string(nil), plan.Warnings...)

	equivCmd := BuildEquivalentCommand(plan.intent, plan.inventory)

	if plan.DryRun {
		authFile := ""
		if !(plan.Skills != nil && plan.Skills.SkillsOnly) {
			if (plan.inventory != nil && plan.inventory.RegistryExists) || plan.NeedsPassphrase || len(plan.AuthorizedKeys) > 0 {
				authFile = plan.AuthorizedKeysFile
			}
		}
		dryRes := &InstallResult{
			Status:             "planned",
			DryRun:             true,
			ConfigDir:          plan.ConfigDir,
			AuthorizedKeysFile: authFile,
			DetectedHarnesses:  detected,
			SelectedHarnesses:  selectedIDs,
			Provisioned:        []ProvisionedKey{},
			EquivalentCommand:  equivCmd,
			Plan:               plan,
			Warnings:           warnings,
		}
		if recipes := buildPairingRecipes(plan, dryRes); len(recipes) > 0 {
			dryRes.PairingRecipes = recipes
		}
		if plan.Service != nil && plan.Service.Activation != nil {
			actCopy := *plan.Service.Activation
			dryRes.ServiceActivation = &actCopy
			if actCopy.Error != "" {
				dryRes.Warnings = appendUniqueStrings(dryRes.Warnings, actCopy.Warnings...)
				return dryRes, fmt.Errorf("%w: %s", ErrServiceActivationFailed, actCopy.Error)
			}
		}
		return dryRes, nil
	}

	getenv := makeGetenv(opts.LookupEnv)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	allowPrompt := effectiveAllowPrompt(opts)
	if plan.intent != nil && !plan.intent.allowPrompt {
		allowPrompt = false
	}

	res := &InstallResult{
		Status:            "ok",
		ConfigDir:         plan.ConfigDir,
		DetectedHarnesses: detected,
		SelectedHarnesses: selectedIDs,
		Provisioned:       []ProvisionedKey{},
		EquivalentCommand: equivCmd,
		Warnings:          warnings,
	}

	// Fast path for --skills-only: touch ZERO keys, passphrases,
	// authorized_keys.json, client.json, or OS service units.
	if plan.Skills != nil && plan.Skills.SkillsOnly {
		skillsRes, err := applyEmbeddedSkills(plan)
		if err != nil {
			return nil, err
		}
		res.Skills = skillsRes
		if skillsRes != nil {
			res.Warnings = appendUniqueStrings(res.Warnings, skillsRes.Warnings...)
		}
		if plan.intent != nil {
			for _, ext := range plan.intent.planExtensions {
				if ext == nil {
					continue
				}
				if err := ext.Apply(plan, res, opts); err != nil {
					return nil, err
				}
			}
		}
		return res, nil
	}

	willHaveWorkstationUnlock := plan.WorkstationUnlock != nil && (plan.WorkstationUnlock.Action == WorkstationUnlockActionCreateAndEnroll ||
		plan.WorkstationUnlock.Action == WorkstationUnlockActionEnrollExisting ||
		plan.WorkstationUnlock.Action == WorkstationUnlockActionPreserve)

	toWrite := make([]PlannedKey, 0, len(plan.Keys))
	preserved := make([]PreservedKey, 0, len(plan.Keys))
	for _, pk := range plan.Keys {
		switch pk.Action {
		case KeyActionCreate, KeyActionReplace:
			toWrite = append(toWrite, pk)
		case KeyActionPreserve, KeyActionPreserveRevoked:
			var rec IdentityRecord
			if plan.inventory != nil {
				rec = plan.inventory.Classify(pk.KeyID)
			}
			item := PreservedKey{
				KeyID:        pk.KeyID,
				Harness:      pk.Harness,
				Status:       pk.ExistingStatus,
				PublicKeyB64: rec.PublicKeyB64,
				Fingerprint:  pk.Fingerprint,
				CreatedAt:    rec.CreatedAt,
				AllowedRooms: append([]string(nil), pk.AllowedRooms...),
				Revoked:      pk.Revoked,
				KeyFile:      pk.KeyFile,
			}
			if pk.Action == KeyActionPreserve {
				snippet := buildUsageSnippet(pk.KeyID, plan.ConfigDir, willHaveWorkstationUnlock)
				item.Usage = &snippet
			}
			preserved = append(preserved, item)
		}
	}
	if len(preserved) > 0 {
		res.Preserved = preserved
	}

	var (
		unlockPass              []byte
		createdUnlockCredPath   string
		rollbackCreatedCredFile = func() {
			if createdUnlockCredPath != "" {
				_ = os.Remove(createdUnlockCredPath)
			}
		}
	)
	defer func() {
		if unlockPass != nil {
			zeroBytes(unlockPass)
		}
	}()

	// Pre-acquire/validate explicit workstation unlock credential BEFORE mutating
	// keys or authorized_keys.json so incompatible existing credentials or
	// permission violations fail closed with zero partial writes (FR-44).
	if plan.WorkstationUnlock != nil {
		switch plan.WorkstationUnlock.Action {
		case WorkstationUnlockActionEnrollExisting:
			p, err := auth.ReadWorkstationUnlockFile(plan.WorkstationUnlock.WorkstationUnlockFile)
			if err != nil {
				return nil, err
			}
			unlockPass = p
			if len(plan.WorkstationUnlock.VerifiedKeyIDs) > 0 {
				if err := auth.VerifyPassphraseForKeys(plan.ConfigDir, plan.WorkstationUnlock.VerifiedKeyIDs, unlockPass); err != nil {
					return nil, err
				}
			}
		}
	}

	configDirExistedPrior := plan.inventory != nil && plan.inventory.ConfigDirStatus != ConfigDirAbsent
	keysDirExistedPrior := plan.inventory != nil && plan.inventory.KeysDirExists
	regExistedPrior := plan.inventory != nil && plan.inventory.RegistryExists
	var (
		priorRegBytes      []byte
		hasPriorRegBytes   bool
		regWritten         bool
		priorClientBytes   []byte
		clientExistedPrior bool
		clientWritten      bool
		clientConfigPath   = auth.ClientConfigPath(plan.ConfigDir)
		priorConfigBytes   []byte
		configExistedPrior bool
		configWritten      bool
		configJSONPath     = configFilePath(plan.ConfigDir)
	)
	if regExistedPrior {
		if raw, rErr := os.ReadFile(plan.AuthorizedKeysFile); rErr == nil {
			priorRegBytes = raw
			hasPriorRegBytes = true
		}
	}
	if plan.WorkstationUnlock != nil && (plan.WorkstationUnlock.Action == WorkstationUnlockActionCreateAndEnroll ||
		plan.WorkstationUnlock.Action == WorkstationUnlockActionEnrollExisting ||
		plan.WorkstationUnlock.Action == WorkstationUnlockActionDisable) {
		if raw, rErr := os.ReadFile(clientConfigPath); rErr == nil {
			priorClientBytes = raw
			clientExistedPrior = true
		}
	}
	if plan.NdxBroker != nil && (plan.NdxBroker.Action == NdxBrokerActionConfigure ||
		plan.NdxBroker.Action == NdxBrokerActionUpdate) {
		if raw, rErr := os.ReadFile(configJSONPath); rErr == nil {
			priorConfigBytes = raw
			configExistedPrior = true
		}
	}

	createdKeyPaths := make([]string, 0, len(toWrite))
	overwrittenKeyBytes := make(map[string][]byte)
	rollbackAll := func() {
		if configWritten {
			if configExistedPrior {
				_ = os.WriteFile(configJSONPath, priorConfigBytes, 0o600)
			} else {
				_ = os.Remove(configJSONPath)
			}
		}
		if clientWritten {
			if clientExistedPrior {
				_ = os.WriteFile(clientConfigPath, priorClientBytes, 0o600)
			} else {
				_ = os.Remove(clientConfigPath)
			}
		}
		if regWritten {
			if regExistedPrior && hasPriorRegBytes {
				_ = os.WriteFile(plan.AuthorizedKeysFile, priorRegBytes, 0o600)
			} else if !regExistedPrior {
				_ = os.Remove(plan.AuthorizedKeysFile)
			}
		}
		for p, raw := range overwrittenKeyBytes {
			_ = os.WriteFile(p, raw, 0o600)
		}
		for _, p := range createdKeyPaths {
			_ = os.Remove(p)
		}
		rollbackCreatedCredFile()
		if !keysDirExistedPrior {
			_ = os.Remove(filepath.Join(plan.ConfigDir, auth.KeysSubdir))
		}
		if !configDirExistedPrior {
			_ = os.Remove(plan.ConfigDir)
		}
	}

	toAuthorize := make([]PlannedAuthorizedKey, 0, len(plan.AuthorizedKeys))
	preservedAuth := make([]AuthorizedPeerKey, 0, len(plan.AuthorizedKeys))
	for _, pak := range plan.AuthorizedKeys {
		switch pak.Action {
		case KeyActionAuthorizePub, KeyActionReplace:
			toAuthorize = append(toAuthorize, pak)
		case KeyActionPreserve:
			var createdAt string
			if plan.inventory != nil {
				createdAt = plan.inventory.Classify(pak.KeyID).CreatedAt
			}
			preservedAuth = append(preservedAuth, AuthorizedPeerKey{
				KeyID:        pak.KeyID,
				Harness:      pak.Harness,
				Action:       KeyActionPreserve,
				PublicKeyB64: pak.PublicKeyB64,
				Fingerprint:  pak.Fingerprint,
				CreatedAt:    createdAt,
				AllowedRooms: append([]string(nil), pak.AllowedRooms...),
			})
		}
	}

	if len(toWrite) > 0 || len(toAuthorize) > 0 {
		var baseReg *auth.Registry
		if plan.inventory != nil && plan.inventory.registry != nil {
			baseReg = cloneRegistry(plan.inventory.registry)
		} else {
			baseReg = auth.NewRegistry()
		}

		now := nowFn().UTC()
		if len(toWrite) > 0 {
			// Generate all keypairs and stage public registry entries in memory
			// BEFORE acquiring passphrase or writing anything to disk.
			type stagedKey struct {
				planned      PlannedKey
				kp           *auth.KeyPair
				entry        auth.AuthorizedKey
				existedPrior bool
			}
			staged := make([]stagedKey, 0, len(toWrite))
			writeIDs := make([]string, 0, len(toWrite))
			defer func() {
				for _, sk := range staged {
					if sk.kp != nil {
						zeroBytes(sk.kp.PrivateKey)
					}
				}
			}()

			for _, pk := range toWrite {
				kp, err := auth.GenerateKeyPair(pk.KeyID, now)
				if err != nil {
					return nil, err
				}
				entry, err := baseReg.Add(pk.KeyID, pk.Harness, kp.PublicKey, pk.AllowedRooms, now)
				if err != nil {
					zeroBytes(kp.PrivateKey)
					return nil, err
				}
				existedPrior := false
				if plan.inventory != nil {
					existedPrior = plan.inventory.Classify(pk.KeyID).KeyFileExists
				}
				staged = append(staged, stagedKey{
					planned:      pk,
					kp:           kp,
					entry:        entry,
					existedPrior: existedPrior,
				})
				writeIDs = append(writeIDs, pk.KeyID)
			}

			// Acquire passphrase:
			//  - When explicitly enrolling a new workstation unlock credential file
			//    on a fresh install, create it exclusively (O_CREAT|O_EXCL|O_NOFOLLOW,
			//    0600, crypto/rand) and encrypt provisioned keys with it.
			//  - When explicitly enrolling an existing validated workstation unlock
			//    credential file, encrypt provisioned keys with that validated secret.
			//  - Otherwise follow strict FR-33 precedence (allowing step 4 client.json
			//    ONLY when --keep-existing preserves an already-enrolled client.json).
			var pass []byte
			switch {
			case plan.WorkstationUnlock != nil && plan.WorkstationUnlock.Action == WorkstationUnlockActionCreateAndEnroll:
				createdPass, createErr := auth.CreateWorkstationUnlockFile(plan.WorkstationUnlock.WorkstationUnlockFile)
				if createErr != nil {
					return nil, createErr
				}
				createdUnlockCredPath = plan.WorkstationUnlock.WorkstationUnlockFile
				unlockPass = createdPass
				pass = createdPass
			case plan.WorkstationUnlock != nil && plan.WorkstationUnlock.Action == WorkstationUnlockActionEnrollExisting:
				pass = unlockPass
			default:
				allowExistingEnrollment := plan.ConflictPolicy == ConflictKeepExisting &&
					plan.WorkstationUnlock != nil &&
					plan.WorkstationUnlock.Action == WorkstationUnlockActionPreserve
				resolvedPass, passErr := resolveBatchPassphrase(opts, getenv, writeIDs, allowPrompt, plan.ConfigDir, allowExistingEnrollment)
				if passErr != nil {
					return nil, passErr
				}
				defer zeroBytes(resolvedPass)
				pass = resolvedPass
			}

			// Persist encrypted keyfiles (0600 inside 0700 dirs) and public-only
			// authorized_keys.json (0600). Roll back newly created/modified files on error.
			provisioned := make([]ProvisionedKey, 0, len(staged))
			for _, sk := range staged {
				if sk.existedPrior && sk.planned.KeyFile != "" {
					if priorRaw, rErr := os.ReadFile(sk.planned.KeyFile); rErr == nil {
						overwrittenKeyBytes[sk.planned.KeyFile] = priorRaw
					}
				}
				savedKeyPath, err := auth.SaveEncryptedKey(plan.ConfigDir, sk.kp, pass)
				if err != nil {
					rollbackAll()
					return nil, fmt.Errorf("save encrypted key %q: %w", sk.planned.KeyID, err)
				}
				if !sk.existedPrior {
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
					Usage:        buildUsageSnippet(sk.entry.KeyID, plan.ConfigDir, willHaveWorkstationUnlock),
				})
			}
			res.Provisioned = provisioned
		}

		var authorizedRes []AuthorizedPeerKey
		if len(preservedAuth) > 0 {
			authorizedRes = append(authorizedRes, preservedAuth...)
		}
		for _, pak := range toAuthorize {
			pubEntry, err := auth.ParsePublicKeyBytes(pak.KeyID, pak.Harness, pak.PublicKeyB64, pak.AllowedRooms)
			if err != nil {
				rollbackAll()
				return nil, err
			}
			imported, _, err := baseReg.ImportPublicKey(pubEntry, pak.Action == KeyActionReplace, now)
			if err != nil {
				rollbackAll()
				return nil, err
			}
			authorizedRes = append(authorizedRes, AuthorizedPeerKey{
				KeyID:        imported.KeyID,
				Harness:      imported.Harness,
				Action:       pak.Action,
				PublicKeyB64: imported.PublicKeyB64,
				Fingerprint:  imported.Fingerprint,
				CreatedAt:    imported.CreatedAt,
				AllowedRooms: append([]string(nil), imported.AllowedRooms...),
			})
		}
		if len(authorizedRes) > 0 {
			res.AuthorizedKeys = authorizedRes
		}

		regPath, err := auth.SaveRegistry(plan.ConfigDir, baseReg)
		if err != nil {
			rollbackAll()
			return nil, fmt.Errorf("save authorized_keys.json: %w", err)
		}
		regWritten = true

		res.AuthorizedKeysFile = regPath
	} else {
		if len(preservedAuth) > 0 {
			res.AuthorizedKeys = preservedAuth
		}
		if plan.inventory != nil && plan.inventory.RegistryExists {
			res.AuthorizedKeysFile = plan.AuthorizedKeysFile
		}
	}

	// Apply planned workstation unlock enrollment or disablement atomically.
	if plan.WorkstationUnlock != nil {
		switch plan.WorkstationUnlock.Action {
		case WorkstationUnlockActionCreateAndEnroll, WorkstationUnlockActionEnrollExisting:
			savedClientPath, err := auth.SaveClientConfig(plan.ConfigDir, &auth.ClientConfig{
				WorkstationUnlockFile: plan.WorkstationUnlock.WorkstationUnlockFile,
			})
			if err != nil {
				rollbackAll()
				return nil, fmt.Errorf("save %s: %w", auth.ClientConfigFile, err)
			}
			clientWritten = true
			res.WorkstationUnlock = &WorkstationUnlockResult{
				Action:                plan.WorkstationUnlock.Action,
				Enabled:               true,
				ClientConfigFile:      savedClientPath,
				WorkstationUnlockFile: plan.WorkstationUnlock.WorkstationUnlockFile,
				CredentialCreated:     createdUnlockCredPath != "",
				VerifiedKeyIDs:        append([]string(nil), plan.WorkstationUnlock.VerifiedKeyIDs...),
			}
		case WorkstationUnlockActionDisable:
			removed, err := auth.DisableWorkstationUnlock(plan.ConfigDir)
			if err != nil {
				rollbackAll()
				return nil, fmt.Errorf("disable workstation unlock: %w", err)
			}
			if removed {
				clientWritten = true
			}
			res.WorkstationUnlock = &WorkstationUnlockResult{
				Action:           WorkstationUnlockActionDisable,
				Enabled:          false,
				ClientConfigFile: plan.WorkstationUnlock.ClientConfigFile,
				Removed:          removed,
			}
		case WorkstationUnlockActionNone:
			res.WorkstationUnlock = &WorkstationUnlockResult{
				Action:           WorkstationUnlockActionNone,
				Enabled:          false,
				ClientConfigFile: plan.WorkstationUnlock.ClientConfigFile,
				Removed:          false,
			}
		case WorkstationUnlockActionPreserve:
			res.WorkstationUnlock = &WorkstationUnlockResult{
				Action:                WorkstationUnlockActionPreserve,
				Enabled:               true,
				ClientConfigFile:      plan.WorkstationUnlock.ClientConfigFile,
				WorkstationUnlockFile: plan.WorkstationUnlock.WorkstationUnlockFile,
			}
		}
	}

	// Persist validated outbound ndx-netd broker socket into <config-dir>/config.json
	// without altering client.json, authorized_keys.json, or ndx-netd enrollment.
	if plan.NdxBroker != nil {
		switch plan.NdxBroker.Action {
		case NdxBrokerActionConfigure, NdxBrokerActionUpdate:
			writtenCfgPath, err := saveNdxBrokerConfig(plan.ConfigDir, plan.NdxBroker.SocketPath)
			if err != nil {
				rollbackAll()
				return nil, fmt.Errorf("save config.json ndx_broker_socket: %w", err)
			}
			configWritten = true
			res.NdxBroker = &NdxBrokerResult{
				Action:             plan.NdxBroker.Action,
				ConfigFile:         writtenCfgPath,
				SocketPath:         plan.NdxBroker.SocketPath,
				PreviousSocketPath: plan.NdxBroker.PreviousSocketPath,
				Probed:             plan.NdxBroker.Probed,
				DeviceID:           plan.NdxBroker.DeviceID,
				Generation:         plan.NdxBroker.Generation,
				Peers:              plan.NdxBroker.Peers,
				Written:            true,
			}
		case NdxBrokerActionUnchanged, NdxBrokerActionPreserve:
			res.NdxBroker = &NdxBrokerResult{
				Action:     plan.NdxBroker.Action,
				ConfigFile: plan.NdxBroker.ConfigFile,
				SocketPath: plan.NdxBroker.SocketPath,
				Probed:     plan.NdxBroker.Probed,
				DeviceID:   plan.NdxBroker.DeviceID,
				Generation: plan.NdxBroker.Generation,
				Peers:      plan.NdxBroker.Peers,
				Written:    false,
				Preserved:  true,
			}
		}
	}

	// Write (or preserve under --keep-existing) the OS service unit BEFORE
	// applying skills so a service unit write failure rolls back all newly
	// created keystore/client.json files atomically with zero residue.
	if plan.Service != nil {
		switch plan.Service.Action {
		case ServiceActionWrite:
			if plan.serviceRequest == nil {
				rollbackAll()
				return nil, fmt.Errorf("%w: planned service action missing install request", ErrInvalidOption)
			}
			svcInstaller := opts.ServiceInstaller
			if svcInstaller == nil {
				svcInstaller = DefaultServiceInstaller{}
			}
			svcReq := *plan.serviceRequest
			svcReq.Getenv = getenv
			svcRes, err := svcInstaller.Install(svcReq)
			if err != nil {
				rollbackAll()
				return nil, fmt.Errorf("install service: %w", err)
			}
			res.Service = svcRes
		case ServiceActionPreserve:
			res.Service = &ServiceInstallResult{
				Platform:  plan.Service.Platform,
				Manager:   plan.Service.Manager,
				Scope:     plan.Service.Scope,
				UnitName:  plan.Service.UnitName,
				UnitPath:  plan.Service.UnitPath,
				Written:   false,
				Preserved: true,
				NextSteps: append([]string(nil), plan.Service.NextSteps...),
			}
		}
	}

	if plan.Skills != nil {
		skillsRes, err := applyEmbeddedSkills(plan)
		if err != nil {
			return nil, err
		}
		res.Skills = skillsRes
		if skillsRes != nil {
			res.Warnings = appendUniqueStrings(res.Warnings, skillsRes.Warnings...)
		}
	}

	// Run bounded service activation LAST so any partial activation failure or
	// privilege refusal preserves the valid keystore, skills, and written unit.
	if plan.Service != nil && plan.Service.Activate && res.Service != nil {
		actCtx := opts.ServiceContext
		if actCtx == nil {
			actCtx = context.Background()
		}
		actOpts := ServiceActivationOptions{
			OS:          res.Service.Platform,
			Scope:       string(res.Service.Scope),
			ServicePath: res.Service.UnitPath,
			UnitName:    res.Service.UnitName,
			Runner:      opts.ServiceRunner,
		}
		if opts.ServiceEUID != nil {
			actOpts.EUID = *opts.ServiceEUID
			actOpts.EUIDSet = true
		} else if plan.intent != nil && plan.intent.serviceEUID != nil {
			actOpts.EUID = *plan.intent.serviceEUID
			actOpts.EUIDSet = true
		}
		actRes := ActivateService(actCtx, actOpts)
		res.ServiceActivation = &actRes
		res.Warnings = appendUniqueStrings(res.Warnings, actRes.Warnings...)
		if actRes.Error != "" {
			res.Status = "partial_failure"
		}
	}

	if plan.intent != nil {
		for _, ext := range plan.intent.planExtensions {
			if ext == nil {
				continue
			}
			if err := ext.Apply(plan, res, opts); err != nil {
				return nil, err
			}
		}
	}

	if recipes := buildPairingRecipes(plan, res); len(recipes) > 0 {
		res.PairingRecipes = recipes
	}

	if res.ServiceActivation != nil && res.ServiceActivation.Error != "" {
		return res, fmt.Errorf("%w: %s", ErrServiceActivationFailed, res.ServiceActivation.Error)
	}

	return res, nil
}

// FormatJSON writes res as a single compact JSON line to w.
func FormatJSON(w io.Writer, res *InstallResult) error {
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// FormatHuman writes a concise operator-friendly summary (for both dry-run
// plans and applied results, including preserved identities, usage snippets,
// warnings, and service enablement commands) with zero secrets to w.
func FormatHuman(w io.Writer, res *InstallResult) error {
	if res == nil {
		return nil
	}
	if res.DryRun || res.Status == "planned" {
		return formatHumanDryRun(w, res)
	}

	skillsOnly := res.Skills != nil && res.Skills.SkillsOnly
	if skillsOnly {
		if _, err := fmt.Fprintln(w, "Reconciled embedded alchat skills (skills-only mode; keystore and OS services untouched)"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "Initialized alchat keystore in %s\n", res.ConfigDir); err != nil {
			return err
		}
		if res.AuthorizedKeysFile != "" {
			if _, err := fmt.Fprintf(w, "  authorized_keys: %s\n", res.AuthorizedKeysFile); err != nil {
				return err
			}
		}
	}

	if !skillsOnly {
		if len(res.Provisioned) == 0 {
			if len(res.Preserved) > 0 {
				if _, err := fmt.Fprintln(w, "\nNo new harness keypairs were generated (existing identities preserved)."); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintln(w, "\nNo harness keypairs were generated."); err != nil {
					return err
				}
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
	}

	if len(res.Preserved) > 0 {
		if _, err := fmt.Fprintf(w, "\nPreserved %d existing harness identity(ies):\n", len(res.Preserved)); err != nil {
			return err
		}
		for _, p := range res.Preserved {
			harness := p.Harness
			if harness == "" {
				harness = "-"
			}
			statusLabel := string(p.Status)
			if p.Revoked {
				statusLabel = "revoked"
			}
			if _, err := fmt.Fprintf(w, "  - %s (status=%s, harness=%s, rooms=%s, fingerprint=%s)\n",
				p.KeyID, statusLabel, harness, strings.Join(p.AllowedRooms, ","), p.Fingerprint); err != nil {
				return err
			}
		}
	}

	if len(res.AuthorizedKeys) > 0 {
		if _, err := fmt.Fprintf(w, "\nAuthorized %d peer public key(s) (public-only; zero local private keys):\n", len(res.AuthorizedKeys)); err != nil {
			return err
		}
		for _, ak := range res.AuthorizedKeys {
			harness := ak.Harness
			if harness == "" {
				harness = "-"
			}
			if _, err := fmt.Fprintf(w, "  - %s (action=%s, harness=%s, rooms=%s, fingerprint=%s)\n",
				ak.KeyID, ak.Action, harness, strings.Join(ak.AllowedRooms, ","), ak.Fingerprint); err != nil {
				return err
			}
		}
	}

	if len(res.PairingRecipes) > 0 {
		if _, err := fmt.Fprintln(w, "\nCross-host SSH pairing recipes (public keys only; never copy *.key.enc):"); err != nil {
			return err
		}
		for _, r := range res.PairingRecipes {
			if _, err := fmt.Fprintf(w, "  %s\n", r.Command); err != nil {
				return err
			}
		}
	} else if len(res.AuthorizedKeys) > 0 {
		if _, err := fmt.Fprintln(w, "\nCross-host SSH pairing recipe (share your local public key with peer):"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "  alchat key export-pub --name <local-key-id> --json | ssh <ssh-target> alchat key import-pub --stdin"); err != nil {
			return err
		}
	}

	if res.WorkstationUnlock != nil {
		switch res.WorkstationUnlock.Action {
		case WorkstationUnlockActionCreateAndEnroll, WorkstationUnlockActionEnrollExisting:
			if _, err := fmt.Fprintf(w, "\nWorkstation unlock enrolled (%s):\n", res.WorkstationUnlock.Action); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "  client_config: %s (mode 0600, client-only)\n", res.WorkstationUnlock.ClientConfigFile); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "  unlock_file:   %s (mode 0600)\n", res.WorkstationUnlock.WorkstationUnlockFile); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(w, "  custody note:  same-OS-user opt-in; other processes running as your UID with filesystem access can read this 0600 credential file. Daemon authentication (--auth=required) remains mandatory."); err != nil {
				return err
			}
		case WorkstationUnlockActionDisable:
			if _, err := fmt.Fprintf(w, "\nWorkstation unlock disabled (removed %s; existing keys and credential file preserved).\n", res.WorkstationUnlock.ClientConfigFile); err != nil {
				return err
			}
		case WorkstationUnlockActionNone:
			if _, err := fmt.Fprintln(w, "\nWorkstation unlock was already disabled (strict unlock mode active)."); err != nil {
				return err
			}
		case WorkstationUnlockActionPreserve:
			if _, err := fmt.Fprintf(w, "\nWorkstation unlock enrollment preserved (%s).\n", res.WorkstationUnlock.ClientConfigFile); err != nil {
				return err
			}
		}
	}

	if res.NdxBroker != nil {
		if _, err := fmt.Fprintf(w, "\nOutbound ndx-ip broker (%s):\n", res.NdxBroker.Action); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  config_file: %s\n", res.NdxBroker.ConfigFile); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  socket_path: %s\n", res.NdxBroker.SocketPath); err != nil {
			return err
		}
		if res.NdxBroker.PreviousSocketPath != "" {
			if _, err := fmt.Fprintf(w, "  previous:    %s\n", res.NdxBroker.PreviousSocketPath); err != nil {
				return err
			}
		}
		if res.NdxBroker.Probed && res.NdxBroker.DeviceID != "" {
			if _, err := fmt.Fprintf(w, "  device_id:   %s (generation=%d, peers=%d)\n",
				res.NdxBroker.DeviceID, res.NdxBroker.Generation, res.NdxBroker.Peers); err != nil {
				return err
			}
		}
		if res.NdxBroker.Written {
			if _, err := fmt.Fprintln(w, "  boundary:    config.json updated only (client.json, authorized_keys.json, and ndx-netd enrollment untouched)"); err != nil {
				return err
			}
		}
	}

	if res.Skills != nil {
		if res.Skills.Skipped {
			if _, err := fmt.Fprintln(w, "\nEmbedded skills: skipped (--no-skills)."); err != nil {
				return err
			}
		} else if len(res.Skills.Destinations) > 0 || len(res.Skills.Unsupported) > 0 {
			if _, err := fmt.Fprintf(w, "\nEmbedded skills (%s):\n", shortBundleVersion(res.Skills.BundleVersion)); err != nil {
				return err
			}
			for _, dest := range res.Skills.Destinations {
				c := countSkillActions(dest.Skills)
				if _, err := fmt.Fprintf(w, "  - %s (harnesses=%s): installed=%d upgraded=%d unchanged=%d preserved=%d\n",
					dest.DestDir, strings.Join(dest.Harnesses, ","), c.installed, c.upgraded, c.unchanged, c.preserved); err != nil {
					return err
				}
			}
			for _, u := range res.Skills.Unsupported {
				if _, err := fmt.Fprintf(w, "  - %s: unsupported automatic destination (manual install needed)\n", u.Harness); err != nil {
					return err
				}
			}
		}
	}

	if res.Service != nil {
		if res.Service.Preserved {
			if _, err := fmt.Fprintf(w, "\nPreserved existing %s service unit (%s):\n", res.Service.Manager, res.Service.Scope); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "\nInstalled %s service unit (%s):\n", res.Service.Manager, res.Service.Scope); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "  unit_path: %s\n", res.Service.UnitPath); err != nil {
			return err
		}
		if res.ServiceActivation == nil || !res.ServiceActivation.Active {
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
	}

	if res.ServiceActivation != nil {
		if _, err := fmt.Fprintf(w, "\nService activation (%s):\n", res.ServiceActivation.Action); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  active:          %t\n", res.ServiceActivation.Active); err != nil {
			return err
		}
		if res.ServiceActivation.AlreadyRunning {
			if _, err := fmt.Fprintln(w, "  already_running: true (existing daemon preserved without restarting)"); err != nil {
				return err
			}
		}
		if res.ServiceActivation.Error != "" {
			if _, err := fmt.Fprintf(w, "  error:           %s\n", res.ServiceActivation.Error); err != nil {
				return err
			}
		}
	}

	if res.EquivalentCommand != "" {
		if _, err := fmt.Fprintf(w, "\nEquivalent non-interactive command:\n  %s\n", res.EquivalentCommand); err != nil {
			return err
		}
	}

	if len(res.Warnings) > 0 {
		if _, err := fmt.Fprintln(w, "\nWarnings:"); err != nil {
			return err
		}
		for _, warn := range res.Warnings {
			if _, err := fmt.Fprintf(w, "  - %s\n", warn); err != nil {
				return err
			}
		}
	}
	return nil
}

func formatHumanDryRun(w io.Writer, res *InstallResult) error {
	if _, err := fmt.Fprintf(w, "Dry-run plan for alchat keystore in %s (no changes applied)\n", res.ConfigDir); err != nil {
		return err
	}
	plan := res.Plan
	if plan == nil {
		return nil
	}
	if _, err := fmt.Fprintf(w, "  authorized_keys:  %s\n", plan.AuthorizedKeysFile); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  conflict_policy:  %s\n", plan.ConflictPolicy); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  will_mutate:      %t\n", plan.WillMutate); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "  needs_passphrase: %t\n", plan.NeedsPassphrase); err != nil {
		return err
	}

	if len(plan.Keys) == 0 {
		if _, err := fmt.Fprintln(w, "\nPlanned harness key actions: none"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "\nPlanned harness key actions (%d):\n", len(plan.Keys)); err != nil {
			return err
		}
		for _, k := range plan.Keys {
			harness := k.Harness
			if harness == "" {
				harness = "-"
			}
			if _, err := fmt.Fprintf(w, "  - %s: %s (existing=%s, harness=%s, rooms=%s)\n",
				k.KeyID, k.Action, k.ExistingStatus, harness, strings.Join(k.AllowedRooms, ",")); err != nil {
				return err
			}
		}
	}

	if len(plan.AuthorizedKeys) > 0 {
		if _, err := fmt.Fprintf(w, "\nPlanned peer public key actions (%d, public-only; zero local private keys):\n", len(plan.AuthorizedKeys)); err != nil {
			return err
		}
		for _, k := range plan.AuthorizedKeys {
			harness := k.Harness
			if harness == "" {
				harness = "-"
			}
			if _, err := fmt.Fprintf(w, "  - %s: %s (existing=%s, harness=%s, rooms=%s)\n",
				k.KeyID, k.Action, k.ExistingStatus, harness, strings.Join(k.AllowedRooms, ",")); err != nil {
				return err
			}
		}
	}

	if len(res.PairingRecipes) > 0 {
		if _, err := fmt.Fprintln(w, "\nCross-host SSH pairing recipes (public keys only; never copy *.key.enc):"); err != nil {
			return err
		}
		for _, r := range res.PairingRecipes {
			if _, err := fmt.Fprintf(w, "  %s\n", r.Command); err != nil {
				return err
			}
		}
	}

	if plan.WorkstationUnlock != nil {
		if _, err := fmt.Fprintf(w, "\nPlanned workstation unlock: %s\n", plan.WorkstationUnlock.Action); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  client_config: %s\n", plan.WorkstationUnlock.ClientConfigFile); err != nil {
			return err
		}
		if plan.WorkstationUnlock.WorkstationUnlockFile != "" {
			if _, err := fmt.Fprintf(w, "  unlock_file:   %s\n", plan.WorkstationUnlock.WorkstationUnlockFile); err != nil {
				return err
			}
		}
		if plan.WorkstationUnlock.CreateCredentialFile {
			if _, err := fmt.Fprintln(w, "  credential:    new exclusive 0600 high-entropy file will be created"); err != nil {
				return err
			}
		}
	}

	if plan.NdxBroker != nil {
		if _, err := fmt.Fprintf(w, "\nPlanned outbound ndx-ip broker: %s\n", plan.NdxBroker.Action); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  config_file: %s\n", plan.NdxBroker.ConfigFile); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "  socket_path: %s\n", plan.NdxBroker.SocketPath); err != nil {
			return err
		}
		if plan.NdxBroker.PreviousSocketPath != "" {
			if _, err := fmt.Fprintf(w, "  previous:    %s\n", plan.NdxBroker.PreviousSocketPath); err != nil {
				return err
			}
		}
		if plan.NdxBroker.Probed && plan.NdxBroker.DeviceID != "" {
			if _, err := fmt.Fprintf(w, "  device_id:   %s (generation=%d, peers=%d)\n",
				plan.NdxBroker.DeviceID, plan.NdxBroker.Generation, plan.NdxBroker.Peers); err != nil {
				return err
			}
		}
	}

	if plan.Skills != nil {
		if plan.Skills.Skipped {
			if _, err := fmt.Fprintln(w, "\nPlanned embedded skills: skipped (--no-skills)"); err != nil {
				return err
			}
		} else if len(plan.Skills.Destinations) > 0 || len(plan.Skills.Unsupported) > 0 {
			if _, err := fmt.Fprintf(w, "\nPlanned embedded skills (%s):\n", shortBundleVersion(plan.Skills.BundleVersion)); err != nil {
				return err
			}
			for _, dest := range plan.Skills.Destinations {
				c := countSkillActions(dest.Skills)
				if _, err := fmt.Fprintf(w, "  - %s (harnesses=%s): install=%d upgrade=%d unchanged=%d preserve=%d\n",
					dest.DestDir, strings.Join(dest.Harnesses, ","), c.installed, c.upgraded, c.unchanged, c.preserved); err != nil {
					return err
				}
			}
			for _, u := range plan.Skills.Unsupported {
				if _, err := fmt.Fprintf(w, "  - %s: unsupported automatic destination (manual install needed)\n", u.Harness); err != nil {
					return err
				}
			}
		}
	}

	if plan.Service != nil && (plan.Service.Action == ServiceActionWrite || plan.Service.Action == ServiceActionPreserve) {
		if plan.Service.Action == ServiceActionPreserve {
			if _, err := fmt.Fprintf(w, "\nPlanned %s service unit (%s): preserve existing\n", plan.Service.Manager, plan.Service.Scope); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "\nPlanned %s service unit (%s):\n", plan.Service.Manager, plan.Service.Scope); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "  unit_path: %s\n", plan.Service.UnitPath); err != nil {
			return err
		}
		if plan.Service.Activate && plan.Service.Activation != nil {
			if _, err := fmt.Fprintf(w, "  activation: %s\n", plan.Service.Activation.Action); err != nil {
				return err
			}
			if plan.Service.Activation.Error != "" {
				if _, err := fmt.Fprintf(w, "  error:      %s\n", plan.Service.Activation.Error); err != nil {
					return err
				}
			}
		}
	}

	if res.EquivalentCommand != "" {
		if _, err := fmt.Fprintf(w, "\nEquivalent non-interactive command:\n  %s\n", res.EquivalentCommand); err != nil {
			return err
		}
	}

	if len(res.Warnings) > 0 {
		if _, err := fmt.Fprintln(w, "\nWarnings:"); err != nil {
			return err
		}
		for _, warn := range res.Warnings {
			if _, err := fmt.Fprintf(w, "  - %s\n", warn); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildUsageSnippet(keyID, configDir string, workstationUnlockEnabled bool) UsageSnippet {
	quotedDir := shellQuote(configDir)
	envExample := fmt.Sprintf("export ALCHAT_KEY=%s ALCHAT_CONFIG_DIR=%s ALCHAT_PASSPHRASE_FILE=/path/to/passphrase", keyID, quotedDir)
	if workstationUnlockEnabled {
		envExample = fmt.Sprintf("export ALCHAT_KEY=%s ALCHAT_CONFIG_DIR=%s", keyID, quotedDir)
	}
	return UsageSnippet{
		KeyID:         keyID,
		ConfigDir:     configDir,
		EnvExample:    envExample,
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

func resolveBatchPassphrase(opts Options, getenv func(string) string, selectedIDs []string, allowPrompt bool, configDir string, allowWorkstationUnlock bool) ([]byte, error) {
	// FR-33 / FR-45 / Control 6e: reject ALCHAT_PASSPHRASE_FD=0 fail-closed in
	// unattended init/install before opening any FD so ordinary stdin can never
	// be accidentally consumed as a passphrase channel. Preserves FD >= 3 and
	// leaves non-init FR-33 client commands untouched.
	if !allowPrompt {
		if fdStr := strings.TrimSpace(getenv(auth.EnvPassphraseFD)); fdStr != "" {
			if fd, parseErr := strconv.Atoi(fdStr); parseErr == nil && fd == 0 {
				return nil, fmt.Errorf("%w: %s=0 is rejected in unattended init/install to prevent reading stdin; pass an inherited FD >= 3, a 0600 %s, or %s",
					auth.ErrInvalidArgument, auth.EnvPassphraseFD, auth.EnvPassphraseFile, auth.EnvPassphrase)
			}
		}
	}

	isTTY := func() bool {
		return allowPrompt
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
	if allowPrompt && opts.PromptTTY != nil {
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
		Getenv:                 getenv,
		OpenFD:                 opts.OpenFD,
		IsTTY:                  isTTY,
		PromptTTY:              promptTTY,
		Prompt:                 firstPrompt,
		ConfigDir:              configDir,
		AllowWorkstationUnlock: allowWorkstationUnlock,
	})
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
