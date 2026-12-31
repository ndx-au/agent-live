//go:build unix

package installer

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

// KeyActionAuthorizePub records a planned public-key-only authorization in
// authorized_keys.json (zero local private key or *.key.enc generation, FR-53).
const KeyActionAuthorizePub KeyPlanAction = "authorize_pub"

// PlannedAuthorizedKey describes one validated peer public key to be added,
// preserved, or replaced in authorized_keys.json without creating any local
// encrypted keyfile (FR-53).
type PlannedAuthorizedKey struct {
	KeyID          string         `json:"key_id"`
	Harness        string         `json:"harness,omitempty"`
	Action         KeyPlanAction  `json:"action"`
	ExistingStatus IdentityStatus `json:"existing_status"`
	PublicKeyB64   string         `json:"public_key_b64"`
	Fingerprint    string         `json:"fingerprint"`
	AllowedRooms   []string       `json:"allowed_rooms"`
	Revoked        bool           `json:"revoked,omitempty"`
	Reason         string         `json:"reason,omitempty"`
}

// AuthorizedPeerKey summarizes one peer public key authorized or preserved in
// authorized_keys.json during ApplyPlan (public metadata only; zero private keys).
type AuthorizedPeerKey struct {
	KeyID        string        `json:"key_id"`
	Harness      string        `json:"harness,omitempty"`
	Action       KeyPlanAction `json:"action"`
	PublicKeyB64 string        `json:"public_key_b64"`
	Fingerprint  string        `json:"fingerprint"`
	CreatedAt    string        `json:"created_at,omitempty"`
	AllowedRooms []string      `json:"allowed_rooms"`
}

// PairingRecipe holds a secret-free 1-line command for sharing a host's public
// key with a remote peer over SSH without transmitting private keys (FR-53).
type PairingRecipe struct {
	KeyID   string `json:"key_id"`
	Command string `json:"command"`
}

// ParseAuthorizeKeySpec parses a single `--authorize-key` or `--peer-key`
// value into a validated public-only AuthorizedKey. Accepted forms:
//   - `@<path>` or file path to exported public-key JSON (regular non-symlink file)
//   - inline JSON object (e.g. `alchat key export-pub --json` output)
//   - `<key_id>=<public_key_b64>`
//
// When overrideRooms is non-empty (explicit `--rooms`), it overrides the
// entry's allowed_rooms and re-validates room globs.
func ParseAuthorizeKeySpec(raw string, overrideRooms []string) (auth.AuthorizedKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return auth.AuthorizedKey{}, fmt.Errorf("%w: --authorize-key / --peer-key value must be non-empty", ErrInvalidOption)
	}
	if auth.ContainsPrivateKeyMaterial([]byte(trimmed)) {
		return auth.AuthorizedKey{}, fmt.Errorf("%w: refusing PEM private key material in public-key specification", auth.ErrInvalidArgument)
	}

	var (
		entry auth.AuthorizedKey
		err   error
	)

	switch {
	case strings.HasPrefix(trimmed, "@"):
		filePath := strings.TrimSpace(trimmed[1:])
		if filePath == "" {
			return auth.AuthorizedKey{}, fmt.Errorf("%w: public-key file path after '@' must be non-empty", ErrInvalidOption)
		}
		data, readErr := auth.ReadPublicKeyFile(filePath, auth.MaxPublicKeyPayloadBytes)
		if readErr != nil {
			return auth.AuthorizedKey{}, readErr
		}
		entry, err = auth.ParsePublicKeyJSON(data)
		if err != nil {
			return auth.AuthorizedKey{}, err
		}

	case strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
		entry, err = auth.ParsePublicKeyJSON([]byte(trimmed))
		if err != nil {
			return auth.AuthorizedKey{}, err
		}

	case isInlineKeyEqualsSpec(trimmed):
		idx := strings.IndexByte(trimmed, '=')
		id := strings.TrimSpace(trimmed[:idx])
		pubB64 := strings.TrimSpace(trimmed[idx+1:])
		entry, err = auth.ParsePublicKeyBytes(id, "", pubB64, overrideRooms)
		if err != nil {
			return auth.AuthorizedKey{}, err
		}

	default:
		data, readErr := auth.ReadPublicKeyFile(trimmed, auth.MaxPublicKeyPayloadBytes)
		if readErr != nil {
			return auth.AuthorizedKey{}, readErr
		}
		entry, err = auth.ParsePublicKeyJSON(data)
		if err != nil {
			return auth.AuthorizedKey{}, err
		}
	}

	if len(overrideRooms) > 0 {
		validatedRooms, roomErr := validateRoomGlobs(overrideRooms)
		if roomErr != nil {
			return auth.AuthorizedKey{}, roomErr
		}
		entry.AllowedRooms = validatedRooms
		if err := entry.Validate(); err != nil {
			return auth.AuthorizedKey{}, err
		}
	}
	return entry, nil
}

func isInlineKeyEqualsSpec(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return false
	}
	idx := strings.IndexByte(s, '=')
	return idx > 0 && idx < len(s)-1
}

func parseAuthorizeKeySpecs(authorizeSpecs, peerSpecs, explicitRooms []string) ([]auth.AuthorizedKey, error) {
	if len(authorizeSpecs) == 0 && len(peerSpecs) == 0 {
		return nil, nil
	}
	var overrideRooms []string
	if len(explicitRooms) > 0 {
		var err error
		overrideRooms, err = validateRoomGlobs(explicitRooms)
		if err != nil {
			return nil, err
		}
	}

	combined := make([]string, 0, len(authorizeSpecs)+len(peerSpecs))
	combined = append(combined, authorizeSpecs...)
	combined = append(combined, peerSpecs...)

	byID := make(map[string]int, len(combined))
	out := make([]auth.AuthorizedKey, 0, len(combined))

	for _, raw := range combined {
		entry, err := ParseAuthorizeKeySpec(raw, overrideRooms)
		if err != nil {
			return nil, err
		}
		if prevIdx, exists := byID[entry.KeyID]; exists {
			prev := out[prevIdx]
			if !sameAuthorizedKeyPolicy(prev, entry) {
				return nil, fmt.Errorf("%w: conflicting duplicate --authorize-key / --peer-key entries for key_id %q", ErrInvalidOption, entry.KeyID)
			}
			continue
		}
		byID[entry.KeyID] = len(out)
		out = append(out, entry)
	}
	return out, nil
}

func sameAuthorizedKeyPolicy(a, b auth.AuthorizedKey) bool {
	if a.KeyID != b.KeyID || a.PublicKeyB64 != b.PublicKeyB64 {
		return false
	}
	if b.Harness != "" && a.Harness != "" && a.Harness != b.Harness {
		return false
	}
	return equalNormalizedSlices(canonicalizeRooms(a.AllowedRooms), canonicalizeRooms(b.AllowedRooms))
}

func matchesExistingRegistryEntry(existing, incoming auth.AuthorizedKey) bool {
	if existing.Revoked {
		return false
	}
	if existing.PublicKeyB64 != incoming.PublicKeyB64 {
		return false
	}
	if incoming.Harness != "" && incoming.Harness != existing.Harness {
		return false
	}
	return equalNormalizedSlices(canonicalizeRooms(existing.AllowedRooms), canonicalizeRooms(incoming.AllowedRooms))
}

func canonicalizeRooms(rooms []string) []string {
	if len(rooms) == 0 {
		return []string{}
	}
	cp := append([]string(nil), rooms...)
	sort.Strings(cp)
	out := cp[:0]
	for _, r := range cp {
		if len(out) == 0 || out[len(out)-1] != r {
			out = append(out, r)
		}
	}
	return out
}

func equalNormalizedSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func planAuthorizedKeys(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) (int, error) {
	if len(intent.AuthorizeKeys) == 0 {
		return 0, nil
	}

	targetSet := make(map[string]struct{}, len(intent.Targets))
	for _, t := range intent.Targets {
		targetSet[strings.TrimSpace(t.KeyID)] = struct{}{}
	}

	policy := plan.ConflictPolicy
	activeDelta := 0
	seen := make(map[string]struct{}, len(intent.AuthorizeKeys))
	planned := make([]PlannedAuthorizedKey, 0, len(intent.AuthorizeKeys))

	for _, ak := range intent.AuthorizeKeys {
		if err := ak.Validate(); err != nil {
			return 0, err
		}
		if ak.Revoked {
			return 0, fmt.Errorf("%w: refusing to authorize revoked public key %q", auth.ErrKeyRevoked, ak.KeyID)
		}
		if _, dup := seen[ak.KeyID]; dup {
			continue
		}
		seen[ak.KeyID] = struct{}{}

		if _, conflictLocal := targetSet[ak.KeyID]; conflictLocal {
			return 0, fmt.Errorf("%w: key_id %q cannot both be generated locally (--harnesses) and imported as a peer public key (--authorize-key / --peer-key)", ErrInvalidOption, ak.KeyID)
		}

		pub, err := ak.PublicKeyBytes()
		if err != nil {
			return 0, err
		}
		pubB64 := base64.StdEncoding.EncodeToString(pub)
		fp := auth.Fingerprint(pub)
		rooms := append([]string(nil), ak.AllowedRooms...)
		if len(rooms) == 0 {
			rooms = []string{"*"}
		}

		rec := inv.Classify(ak.KeyID)
		switch rec.Status {
		case IdentityStatusUnsafeTarget:
			if rec.err != nil {
				return 0, rec.err
			}
			return 0, fmt.Errorf("%w: unsafe key target %q: %s", auth.ErrInsecurePermissions, ak.KeyID, rec.Diagnostic)

		case IdentityStatusNew:
			planned = append(planned, PlannedAuthorizedKey{
				KeyID:          ak.KeyID,
				Harness:        ak.Harness,
				Action:         KeyActionAuthorizePub,
				ExistingStatus: IdentityStatusNew,
				PublicKeyB64:   pubB64,
				Fingerprint:    fp,
				AllowedRooms:   rooms,
				Reason:         "peer public key will be registered in authorized_keys.json (no local private key)",
			})
			plan.WillMutate = true
			activeDelta++

		case IdentityStatusRevoked:
			if policy != ConflictForce {
				return 0, fmt.Errorf("%w: key %q is revoked in %s (refusing silent un-revocation; pass --force to replace)", auth.ErrKeyRevoked, ak.KeyID, inv.AuthorizedKeysFile)
			}
			planned = append(planned, PlannedAuthorizedKey{
				KeyID:          ak.KeyID,
				Harness:        ak.Harness,
				Action:         KeyActionReplace,
				ExistingStatus: IdentityStatusRevoked,
				PublicKeyB64:   pubB64,
				Fingerprint:    fp,
				AllowedRooms:   rooms,
				Revoked:        true,
				Reason:         "revoked entry will be replaced with peer public key (--force)",
			})
			plan.WillMutate = true
			activeDelta++

		case IdentityStatusMissingKeyFile, IdentityStatusHealthyExisting:
			var existing auth.AuthorizedKey
			if inv.registry != nil {
				existing, _ = inv.registry.Get(ak.KeyID)
			}
			akNorm := ak
			akNorm.PublicKeyB64 = pubB64
			akNorm.Fingerprint = fp
			akNorm.AllowedRooms = rooms
			same := matchesExistingRegistryEntry(existing, akNorm)

			switch policy {
			case ConflictFailClosed:
				if same {
					return 0, fmt.Errorf("%w: key %q already exists in %s (pass --keep-existing to preserve or --force to overwrite)", ErrKeyAlreadyExists, ak.KeyID, inv.AuthorizedKeysFile)
				}
				return 0, fmt.Errorf("%w: key %q already exists in %s with a different public key or policy (pass --force to overwrite)", ErrKeyAlreadyExists, ak.KeyID, inv.AuthorizedKeysFile)

			case ConflictKeepExisting:
				if !same {
					return 0, fmt.Errorf("%w: key %q already exists in %s with a different public key or policy (refusing silent overwrite under --keep-existing; pass --force to overwrite)", ErrKeyAlreadyExists, ak.KeyID, inv.AuthorizedKeysFile)
				}
				planned = append(planned, PlannedAuthorizedKey{
					KeyID:          existing.KeyID,
					Harness:        existing.Harness,
					Action:         KeyActionPreserve,
					ExistingStatus: rec.Status,
					PublicKeyB64:   existing.PublicKeyB64,
					Fingerprint:    existing.Fingerprint,
					AllowedRooms:   append([]string(nil), existing.AllowedRooms...),
					Reason:         "existing matching public key preserved unchanged (--keep-existing)",
				})

			case ConflictForce:
				planned = append(planned, PlannedAuthorizedKey{
					KeyID:          ak.KeyID,
					Harness:        ak.Harness,
					Action:         KeyActionReplace,
					ExistingStatus: rec.Status,
					PublicKeyB64:   pubB64,
					Fingerprint:    fp,
					AllowedRooms:   rooms,
					Reason:         "existing entry will be replaced with peer public key (--force)",
				})
				plan.WillMutate = true
			}

		case IdentityStatusOrphanKeyFile:
			if policy != ConflictForce {
				return 0, fmt.Errorf("%w: encrypted keyfile %q exists for %q without an entry in %s (pass --force to authorize)", ErrKeyAlreadyExists, rec.KeyFile, ak.KeyID, inv.AuthorizedKeysFile)
			}
			planned = append(planned, PlannedAuthorizedKey{
				KeyID:          ak.KeyID,
				Harness:        ak.Harness,
				Action:         KeyActionReplace,
				ExistingStatus: IdentityStatusOrphanKeyFile,
				PublicKeyB64:   pubB64,
				Fingerprint:    fp,
				AllowedRooms:   rooms,
				Reason:         "peer public key will be registered alongside existing orphan keyfile (--force)",
			})
			plan.WillMutate = true
			activeDelta++
		}
	}

	plan.AuthorizedKeys = planned
	return activeDelta, nil
}

func buildPairingRecipes(plan *InstallPlan, res *InstallResult) []PairingRecipe {
	if plan == nil || res == nil {
		return nil
	}
	var defaultCfgDir string
	if plan.inventory != nil {
		inv := plan.inventory
		defaultCfgDir, _ = auth.ResolveConfigDir("", func(k string) string {
			if k == auth.EnvXDGConfigHome {
				return inv.Platform.xdgConfigHome
			}
			return ""
		}, func() (string, error) {
			if inv.Platform.HomeDir == "" {
				return "", fmt.Errorf("no home dir")
			}
			return inv.Platform.HomeDir, nil
		})
	}
	needsConfigEnv := defaultCfgDir != "" && plan.ConfigDir != "" && filepath.Clean(plan.ConfigDir) != filepath.Clean(defaultCfgDir)

	seen := make(map[string]struct{})
	var recipes []PairingRecipe
	addKey := func(keyID string) {
		if keyID == "" {
			return
		}
		if _, dup := seen[keyID]; dup {
			return
		}
		seen[keyID] = struct{}{}
		cmd := fmt.Sprintf("alchat key export-pub --name %s --json | ssh <ssh-target> alchat key import-pub --stdin", keyID)
		if needsConfigEnv {
			cmd = fmt.Sprintf("ALCHAT_CONFIG_DIR=%s %s", shellQuote(plan.ConfigDir), cmd)
		}
		recipes = append(recipes, PairingRecipe{
			KeyID:   keyID,
			Command: cmd,
		})
	}

	for _, p := range res.Provisioned {
		addKey(p.KeyID)
	}
	for _, p := range res.Preserved {
		if !p.Revoked && p.Status == IdentityStatusHealthyExisting {
			addKey(p.KeyID)
		}
	}
	if len(res.AuthorizedKeys) > 0 || plan.Topology == TopologyCrossHost {
		if plan.inventory != nil {
			for _, rec := range plan.inventory.Identities {
				if !rec.Revoked && rec.Status == IdentityStatusHealthyExisting {
					addKey(rec.KeyID)
				}
			}
		}
	}
	if plan.DryRun {
		for _, pk := range plan.Keys {
			if !pk.Revoked && pk.Action != KeyActionPreserveRevoked {
				addKey(pk.KeyID)
			}
		}
	}

	return recipes
}
