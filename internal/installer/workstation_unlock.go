//go:build unix

package installer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

// WorkstationUnlockStatus summarizes the read-only state of
// <config-dir>/client.json discovered during InspectHost (zero passphrase reads).
type WorkstationUnlockStatus string

const (
	WorkstationUnlockAbsent   WorkstationUnlockStatus = "absent"
	WorkstationUnlockEnrolled WorkstationUnlockStatus = "enrolled"
	WorkstationUnlockUnsafe   WorkstationUnlockStatus = "unsafe"
)

// WorkstationUnlockInventory captures read-only metadata about
// <config-dir>/client.json without reading any credential file contents.
type WorkstationUnlockInventory struct {
	Status                WorkstationUnlockStatus `json:"status"`
	ClientConfigFile      string                  `json:"client_config_file"`
	WorkstationUnlockFile string                  `json:"workstation_unlock_file,omitempty"`
	Reason                string                  `json:"reason,omitempty"`

	err error
}

// WorkstationUnlockAction describes the planned or applied workstation unlock
// operation on <config-dir>/client.json (FR-44).
type WorkstationUnlockAction string

const (
	WorkstationUnlockActionNone            WorkstationUnlockAction = "none"
	WorkstationUnlockActionPreserve        WorkstationUnlockAction = "preserve"
	WorkstationUnlockActionCreateAndEnroll WorkstationUnlockAction = "create_and_enroll"
	WorkstationUnlockActionEnrollExisting  WorkstationUnlockAction = "enroll_existing"
	WorkstationUnlockActionDisable         WorkstationUnlockAction = "disable"
)

// PlannedWorkstationUnlock describes the validated workstation unlock action in
// InstallPlan (zero passphrase bytes).
type PlannedWorkstationUnlock struct {
	Action                WorkstationUnlockAction `json:"action"`
	ClientConfigFile      string                  `json:"client_config_file"`
	WorkstationUnlockFile string                  `json:"workstation_unlock_file,omitempty"`
	CreateCredentialFile  bool                    `json:"create_credential_file,omitempty"`
	VerifiedKeyIDs        []string                `json:"verified_key_ids,omitempty"`
	Reason                string                  `json:"reason,omitempty"`
}

// WorkstationUnlockResult summarizes the applied workstation unlock outcome in
// InstallResult (zero passphrase bytes).
type WorkstationUnlockResult struct {
	Action                WorkstationUnlockAction `json:"action"`
	Enabled               bool                    `json:"enabled"`
	ClientConfigFile      string                  `json:"client_config_file"`
	WorkstationUnlockFile string                  `json:"workstation_unlock_file,omitempty"`
	CredentialCreated     bool                    `json:"credential_created,omitempty"`
	Removed               bool                    `json:"removed,omitempty"`
	VerifiedKeyIDs        []string                `json:"verified_key_ids,omitempty"`
}

func inspectWorkstationUnlockReadOnly(configDir string, configDirExists bool, configDirErr error) *WorkstationUnlockInventory {
	clientPath := auth.ClientConfigPath(configDir)
	if configDirErr != nil {
		return &WorkstationUnlockInventory{
			Status:           WorkstationUnlockUnsafe,
			ClientConfigFile: clientPath,
			Reason:           configDirErr.Error(),
			err:              configDirErr,
		}
	}
	if !configDirExists {
		return &WorkstationUnlockInventory{
			Status:           WorkstationUnlockAbsent,
			ClientConfigFile: clientPath,
		}
	}
	cfg, err := auth.LoadClientConfig(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &WorkstationUnlockInventory{
				Status:           WorkstationUnlockAbsent,
				ClientConfigFile: clientPath,
			}
		}
		return &WorkstationUnlockInventory{
			Status:           WorkstationUnlockUnsafe,
			ClientConfigFile: clientPath,
			Reason:           err.Error(),
			err:              err,
		}
	}
	return &WorkstationUnlockInventory{
		Status:                WorkstationUnlockEnrolled,
		ClientConfigFile:      clientPath,
		WorkstationUnlockFile: cfg.WorkstationUnlockFile,
	}
}

func isReservedKeystoreArtifact(configDir, cleanUnlock string) bool {
	if cleanUnlock == filepath.Clean(auth.ClientConfigPath(configDir)) {
		return true
	}
	if cleanUnlock == filepath.Clean(auth.RegistryPath(configDir)) {
		return true
	}
	keysDir := filepath.Clean(filepath.Join(configDir, auth.KeysSubdir))
	if cleanUnlock == keysDir || strings.HasPrefix(cleanUnlock, keysDir+string(filepath.Separator)) {
		return true
	}
	return false
}

// planWorkstationUnlock validates explicit workstation unlock enrollment or
// disablement intents against HostInventory and the already-planned key actions
// without mutating any files (FR-44, SEC-07).
func planWorkstationUnlock(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) error {
	rawUnlock := strings.TrimSpace(intent.WorkstationUnlockFile)
	disableUnlock := intent.DisableWorkstationUnlock

	if rawUnlock != "" && disableUnlock {
		return fmt.Errorf("%w: conflicting options: --workstation-unlock-file and --disable-workstation-unlock cannot be combined", ErrInvalidOption)
	}

	clientPath := auth.ClientConfigPath(inv.ConfigDir)

	// Branch A: --disable-workstation-unlock
	if disableUnlock {
		exists, err := auth.InspectClientConfigForDisable(inv.ConfigDir)
		if err != nil {
			return err
		}
		if !exists {
			plan.WorkstationUnlock = &PlannedWorkstationUnlock{
				Action:           WorkstationUnlockActionNone,
				ClientConfigFile: clientPath,
				Reason:           "workstation unlock enrollment is already absent",
			}
			return nil
		}
		existingUnlockFile := ""
		if inv.WorkstationUnlock != nil && inv.WorkstationUnlock.Status == WorkstationUnlockEnrolled {
			existingUnlockFile = inv.WorkstationUnlock.WorkstationUnlockFile
		}
		plan.WorkstationUnlock = &PlannedWorkstationUnlock{
			Action:                WorkstationUnlockActionDisable,
			ClientConfigFile:      clientPath,
			WorkstationUnlockFile: existingUnlockFile,
			Reason:                "managed client.json enrollment will be removed while preserving keys and credential file",
		}
		plan.WillMutate = true
		return nil
	}

	// Branch B: neither flag supplied -> preserve existing enrollment (if any);
	// never create client.json by default.
	if rawUnlock == "" {
		if inv.WorkstationUnlock != nil {
			switch inv.WorkstationUnlock.Status {
			case WorkstationUnlockEnrolled:
				plan.WorkstationUnlock = &PlannedWorkstationUnlock{
					Action:                WorkstationUnlockActionPreserve,
					ClientConfigFile:      clientPath,
					WorkstationUnlockFile: inv.WorkstationUnlock.WorkstationUnlockFile,
					Reason:                "existing workstation unlock enrollment preserved unchanged",
				}
			case WorkstationUnlockUnsafe:
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("existing %s is invalid or unsafe (%s); fix permissions/contents or pass --disable-workstation-unlock to remove it", clientPath, inv.WorkstationUnlock.Reason))
			}
		}
		return nil
	}

	// Branch C: explicit --workstation-unlock-file <path>
	cleanUnlock, err := auth.ValidateWorkstationUnlockPath(intent.WorkstationUnlockFile)
	if err != nil {
		return fmt.Errorf("%w: --workstation-unlock-file: %w", ErrInvalidOption, err)
	}
	if isReservedKeystoreArtifact(inv.ConfigDir, cleanUnlock) {
		return fmt.Errorf("%w: --workstation-unlock-file cannot target %s, %s, or %s/", ErrInvalidOption, auth.ClientConfigFile, auth.AuthorizedKeysFile, auth.KeysSubdir)
	}

	// Ensure existing client.json destination (if any) is not a symlink or
	// non-regular file before proceeding.
	if inv.ConfigDirStatus == ConfigDirValid {
		if _, disableInspectErr := auth.InspectClientConfigForDisable(inv.ConfigDir); disableInspectErr != nil {
			return disableInspectErr
		}
	}

	// Identify newly created/replaced keys versus existing active keys that will
	// remain on disk and must decrypt cleanly with the enrolled credential.
	replacingSet := make(map[string]struct{})
	creatingKeys := 0
	for _, pk := range plan.Keys {
		switch pk.Action {
		case KeyActionCreate:
			creatingKeys++
		case KeyActionReplace:
			creatingKeys++
			replacingSet[pk.KeyID] = struct{}{}
		}
	}

	var preservedActiveKeys []string
	for _, rec := range inv.Identities {
		if _, beingReplaced := replacingSet[rec.KeyID]; beingReplaced {
			continue
		}
		if inv.RegistryExists {
			if rec.InRegistry && !rec.Revoked {
				if rec.Status == IdentityStatusUnsafeTarget {
					if rec.err != nil {
						return fmt.Errorf("cannot verify existing key %q for workstation unlock: %w", rec.KeyID, rec.err)
					}
					return fmt.Errorf("%w: existing active key %q is unsafe: %s", auth.ErrInsecurePermissions, rec.KeyID, rec.Diagnostic)
				}
				if rec.KeyFileExists {
					preservedActiveKeys = append(preservedActiveKeys, rec.KeyID)
				}
			}
		} else {
			if rec.Status == IdentityStatusUnsafeTarget {
				if rec.err != nil {
					return fmt.Errorf("cannot verify existing key %q for workstation unlock: %w", rec.KeyID, rec.err)
				}
				return fmt.Errorf("%w: existing key %q is unsafe: %s", auth.ErrInsecurePermissions, rec.KeyID, rec.Diagnostic)
			}
			if rec.KeyFileExists {
				preservedActiveKeys = append(preservedActiveKeys, rec.KeyID)
			}
		}
	}

	if creatingKeys == 0 && len(preservedActiveKeys) == 0 {
		return fmt.Errorf("%w: cannot enroll workstation unlock without at least one active encrypted key in %s", ErrNoHarnessesSelected, inv.ConfigDir)
	}

	_, lstatErr := os.Lstat(cleanUnlock)
	if lstatErr != nil {
		if !errors.Is(lstatErr, os.ErrNotExist) {
			if parentErr := auth.CheckWorkstationUnlockParentSafety(cleanUnlock, false); parentErr != nil {
				return parentErr
			}
			return fmt.Errorf("inspect workstation unlock file: %w", lstatErr)
		}

		// Credential file does not exist yet.
		if parentErr := auth.CheckWorkstationUnlockParentSafety(cleanUnlock, len(preservedActiveKeys) == 0); parentErr != nil {
			return parentErr
		}
		if len(preservedActiveKeys) > 0 {
			return fmt.Errorf("%w: workstation unlock file does not exist; existing encrypted key(s) (%s) require an existing 0600 credential file containing their passphrase",
				os.ErrNotExist, strings.Join(preservedActiveKeys, ", "))
		}

		// Fresh install (or --force replacing all keys): installer will create an
		// exclusive high-entropy random 0600 credential file and encrypt the new
		// keys with it.
		plan.WorkstationUnlock = &PlannedWorkstationUnlock{
			Action:                WorkstationUnlockActionCreateAndEnroll,
			ClientConfigFile:      clientPath,
			WorkstationUnlockFile: cleanUnlock,
			CreateCredentialFile:  true,
			Reason:                "new exclusive 0600 workstation credential file will be generated and enrolled in client.json",
		}
		plan.NeedsPassphrase = false
		plan.WillMutate = true
		return nil
	}

	// Credential file already exists: strictly validate it (FD O_NOFOLLOW, 0600,
	// current eUID, safe parent, non-empty trimmed passphrase) and verify it
	// decrypts every preserved existing active key without mutating anything.
	pass, err := auth.ReadWorkstationUnlockFile(cleanUnlock)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)

	if len(preservedActiveKeys) > 0 {
		if err := auth.VerifyPassphraseForKeys(inv.ConfigDir, preservedActiveKeys, pass); err != nil {
			return err
		}
	}

	plan.WorkstationUnlock = &PlannedWorkstationUnlock{
		Action:                WorkstationUnlockActionEnrollExisting,
		ClientConfigFile:      clientPath,
		WorkstationUnlockFile: cleanUnlock,
		CreateCredentialFile:  false,
		VerifiedKeyIDs:        append([]string(nil), preservedActiveKeys...),
		Reason:                "existing 0600 workstation credential file validated and will be enrolled in client.json",
	}
	plan.NeedsPassphrase = false
	plan.WillMutate = true
	return nil
}
