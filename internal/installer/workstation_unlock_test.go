//go:build unix

package installer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ndx-au/agent-live/internal/auth"
)

func TestWorkstationUnlockFreshDryRunAndApply(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")

	baseOpts := func(cfgDir string) Options {
		return Options{
			Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"},
			ConfigDir:      cfgDir,
			NonInteractive: true,
			LookupEnv:      func(string) (string, bool) { return "", false },
			HomeDir:        func() (string, error) { return fakeHome, nil },
			GOOS:           "linux",
		}
	}

	// 1. Default strict mode (no --workstation-unlock-file) NEVER creates client.json.
	strictDir := filepath.Join(root, "strict-cfg")
	strictPass := "SYNTH_STRICT_DEFAULT_112233"
	strictPassFile := writePassphraseFile(t, root, "strict.pass", strictPass, 0o600)
	optsStrict := baseOpts(strictDir)
	optsStrict.Harnesses = []string{"codex"}
	optsStrict.LookupEnv = func(k string) (string, bool) {
		if k == auth.EnvPassphraseFile {
			return strictPassFile, true
		}
		return "", false
	}
	strictRes, err := Run(optsStrict)
	if err != nil {
		t.Fatalf("strict Run: %v", err)
	}
	if strictRes.WorkstationUnlock != nil {
		t.Fatalf("strict mode must not populate WorkstationUnlock, got %+v", strictRes.WorkstationUnlock)
	}
	if _, statErr := os.Lstat(auth.ClientConfigPath(strictDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("strict mode must not create client.json: %v", statErr)
	}

	// 2. Fresh --dry-run with --workstation-unlock-file validates everything with ZERO writes and ZERO passphrase env!
	freshDir := filepath.Join(root, "fresh-cfg")
	freshCred := filepath.Join(freshDir, "workstation.pass")
	optsDry := baseOpts(freshDir)
	optsDry.Harnesses = []string{"claude-code", "codex"}
	optsDry.WorkstationUnlockFile = freshCred
	optsDry.DryRun = true
	optsDry.Stdin = errReader{t: t}
	dryRes, err := Run(optsDry)
	if err != nil {
		t.Fatalf("fresh --dry-run: %v", err)
	}
	if dryRes.Status != "planned" || !dryRes.DryRun || dryRes.Plan == nil || dryRes.Plan.WorkstationUnlock == nil {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.Plan.WorkstationUnlock.Action != WorkstationUnlockActionCreateAndEnroll || !dryRes.Plan.WorkstationUnlock.CreateCredentialFile || dryRes.Plan.NeedsPassphrase {
		t.Fatalf("unexpected dry-run workstation unlock plan: %+v", dryRes.Plan.WorkstationUnlock)
	}
	var dryHuman bytes.Buffer
	if err := FormatHuman(&dryHuman, dryRes); err != nil {
		t.Fatalf("FormatHuman(dry): %v", err)
	}
	if !strings.Contains(dryHuman.String(), "Planned workstation unlock: create_and_enroll") {
		t.Fatalf("dry-run human output missing planned workstation unlock:\n%s", dryHuman.String())
	}
	if _, statErr := os.Lstat(freshDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run created configDir %s", freshDir)
	}
	if _, statErr := os.Lstat(freshCred); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run created credential file %s", freshCred)
	}

	// 3. Fresh apply creates exclusive 0600 random credential file + encrypted keys + 0600 client.json.
	optsFresh := baseOpts(freshDir)
	optsFresh.Harnesses = []string{"claude-code", "codex"}
	optsFresh.WorkstationUnlockFile = freshCred
	optsFresh.Stdin = errReader{t: t}
	freshRes, err := Run(optsFresh)
	if err != nil {
		t.Fatalf("fresh apply: %v", err)
	}
	if freshRes.WorkstationUnlock == nil || !freshRes.WorkstationUnlock.Enabled || !freshRes.WorkstationUnlock.CredentialCreated || freshRes.WorkstationUnlock.Action != WorkstationUnlockActionCreateAndEnroll {
		t.Fatalf("unexpected fresh WorkstationUnlock result: %+v", freshRes.WorkstationUnlock)
	}

	credPass, err := auth.ReadWorkstationUnlockFile(freshCred)
	if err != nil {
		t.Fatalf("ReadWorkstationUnlockFile(freshCred): %v", err)
	}
	if fi, err := os.Stat(freshCred); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("freshCred mode = %v (err=%v), want 0600", fi, err)
	}
	if fi, err := os.Stat(auth.ClientConfigPath(freshDir)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("client.json mode = %v (err=%v), want 0600", fi, err)
	}

	// Verify both newly provisioned keys decrypt cleanly with the generated credential,
	// and JSON + human outputs contain ZERO secret bytes!
	var jsonBuf, humanBuf bytes.Buffer
	_ = FormatJSON(&jsonBuf, freshRes)
	_ = FormatHuman(&humanBuf, freshRes)
	if !strings.Contains(humanBuf.String(), "same-OS-user opt-in") {
		t.Fatalf("human output missing SEC-07 custody note:\n%s", humanBuf.String())
	}
	for _, id := range []string{"claude-code", "codex"} {
		kp, err := auth.LoadEncryptedKey(freshDir, id, credPass)
		if err != nil {
			t.Fatalf("LoadEncryptedKey(%s): %v", id, err)
		}
		assertNoSecretLeak(t, "fresh JSON", jsonBuf.String(), string(credPass), kp.PrivateKey.Seed())
		assertNoSecretLeak(t, "fresh human", humanBuf.String(), string(credPass), kp.PrivateKey.Seed())
	}

	// 4. Fresh apply with a PRE-EXISTING 0600 credential file uses it without overwriting.
	preDir := filepath.Join(root, "pre-cfg")
	prePass := "SYNTH_PREEXISTING_CRED_887766"
	preCred := writePassphraseFile(t, root, "pre.pass", prePass, 0o600)
	optsPre := baseOpts(preDir)
	optsPre.Harnesses = []string{"codex"}
	optsPre.WorkstationUnlockFile = preCred
	preRes, err := Run(optsPre)
	if err != nil {
		t.Fatalf("fresh with pre-existing cred: %v", err)
	}
	if preRes.WorkstationUnlock == nil || preRes.WorkstationUnlock.CredentialCreated || preRes.WorkstationUnlock.Action != WorkstationUnlockActionEnrollExisting {
		t.Fatalf("expected enroll_existing without overwriting cred, got %+v", preRes.WorkstationUnlock)
	}
	rawPre, _ := os.ReadFile(preCred)
	if string(rawPre) != prePass+"\n" {
		t.Fatalf("pre-existing credential file was modified!")
	}
	if _, err := auth.LoadEncryptedKey(preDir, "codex", []byte(prePass)); err != nil {
		t.Fatalf("key was not encrypted with pre-existing cred: %v", err)
	}
}

func TestWorkstationUnlockExistingAlphaCompatibilityKeepExistingAndDisable(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	createFakeExecutable(t, fakeBin, "claude")
	createFakeExecutable(t, fakeBin, "codex")
	createFakeExecutable(t, fakeBin, "pi")

	cfgDir := filepath.Join(root, "alpha-cfg")
	alphaPass := "SYNTH_ALPHA_EXISTING_PASS_443322"
	alphaPassFile := writePassphraseFile(t, root, "alpha.pass", alphaPass, 0o600)
	wrongPassFile := writePassphraseFile(t, root, "wrong.pass", "SYNTH_WRONG_PASS_000000", 0o600)

	// Seed existing Alpha installation: claude-code (custom ACL) + codex (revoked).
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AllowedRooms:   []string{"proj-*", "team-a"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return alphaPassFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed claude-code: %v", err)
	}
	if _, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		Harnesses:      []string{"codex"},
		AllowedRooms:   []string{"sec-*"},
		NonInteractive: true,
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return alphaPassFile, true
			}
			return "", false
		},
		HomeDir: func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("seed codex: %v", err)
	}
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Revoke("codex"); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
		t.Fatal(err)
	}

	origKeyHash := hashTree(t, filepath.Join(cfgDir, auth.KeysSubdir))
	origRegBytes, _ := os.ReadFile(auth.RegistryPath(cfgDir))
	origBeforeEnroll := hashTree(t, cfgDir)

	// 1. Wrong passphrase credential fails closed (both --dry-run and apply) with ZERO disk changes!
	for _, dry := range []bool{true, false} {
		_, err := Run(Options{
			Scanner:               Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
			ConfigDir:             cfgDir,
			NonInteractive:        true,
			DryRun:                dry,
			WorkstationUnlockFile: wrongPassFile,
			Stdin:                 errReader{t: t},
			LookupEnv:             func(string) (string, bool) { return "", false },
			HomeDir:               func() (string, error) { return fakeHome, nil },
		})
		if !errors.Is(err, auth.ErrDecryptionFailed) {
			t.Fatalf("wrong passphrase (dry=%v) got %v, want ErrDecryptionFailed", dry, err)
		}
		if !reflect.DeepEqual(origBeforeEnroll, hashTree(t, cfgDir)) {
			t.Fatalf("failed enrollment (dry=%v) mutated keystore!", dry)
		}
	}

	// 2. Non-existent credential file on existing Alpha keystore fails closed (never generates mismatched secret!).
	missingCred := filepath.Join(root, "does-not-exist.pass")
	if _, err := Run(Options{
		Scanner:               Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:             cfgDir,
		NonInteractive:        true,
		WorkstationUnlockFile: missingCred,
		Stdin:                 errReader{t: t},
		LookupEnv:             func(string) (string, bool) { return "", false },
		HomeDir:               func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing cred on existing keystore got %v, want os.ErrNotExist", err)
	}
	if _, statErr := os.Lstat(missingCred); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed enrollment must not create missing cred file")
	}

	// 3. Matching existing credential enrolls cleanly via zero-harness maintenance without altering keys or ACLs/revocations!
	enrollRes, err := Run(Options{
		Scanner:               Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:             cfgDir,
		NonInteractive:        true,
		WorkstationUnlockFile: alphaPassFile,
		Stdin:                 errReader{t: t},
		LookupEnv:             func(string) (string, bool) { return "", false },
		HomeDir:               func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("existing Alpha enrollment failed: %v", err)
	}
	if enrollRes.WorkstationUnlock == nil || !enrollRes.WorkstationUnlock.Enabled || enrollRes.WorkstationUnlock.Action != WorkstationUnlockActionEnrollExisting {
		t.Fatalf("unexpected enrollRes: %+v", enrollRes.WorkstationUnlock)
	}
	if !reflect.DeepEqual(enrollRes.WorkstationUnlock.VerifiedKeyIDs, []string{"claude-code"}) {
		t.Fatalf("VerifiedKeyIDs = %v, want [claude-code]", enrollRes.WorkstationUnlock.VerifiedKeyIDs)
	}
	if !reflect.DeepEqual(origKeyHash, hashTree(t, filepath.Join(cfgDir, auth.KeysSubdir))) {
		t.Fatalf("existing Alpha enrollment altered keys/!")
	}
	afterRegBytes, _ := os.ReadFile(auth.RegistryPath(cfgDir))
	if !bytes.Equal(origRegBytes, afterRegBytes) {
		t.Fatalf("existing Alpha enrollment altered authorized_keys.json!")
	}

	// 4. Subsequent failed re-enrollment preserves prior working client.json byte-for-byte!
	origClientBytes, _ := os.ReadFile(auth.ClientConfigPath(cfgDir))
	if _, err := Run(Options{
		Scanner:               Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:             cfgDir,
		NonInteractive:        true,
		WorkstationUnlockFile: wrongPassFile,
		Stdin:                 errReader{t: t},
		LookupEnv:             func(string) (string, bool) { return "", false },
		HomeDir:               func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("failed re-enrollment got %v, want ErrDecryptionFailed", err)
	}
	afterClientBytes, _ := os.ReadFile(auth.ClientConfigPath(cfgDir))
	if !bytes.Equal(origClientBytes, afterClientBytes) {
		t.Fatalf("failed re-enrollment altered prior working client.json!")
	}

	// 5. Additive --keep-existing --all-detected (with ZERO env passphrases) preserves
	// client.json, preserves claude-code & revoked codex, and adds pi encrypted with
	// the enrolled workstation credential!
	addRes, err := Run(Options{
		Scanner:        Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:      cfgDir,
		AllDetected:    true,
		KeepExisting:   true,
		NonInteractive: true,
		Stdin:          errReader{t: t},
		LookupEnv:      func(string) (string, bool) { return "", false },
		HomeDir:        func() (string, error) { return fakeHome, nil },
	})
	if err != nil {
		t.Fatalf("additive --keep-existing with enrolled client.json failed: %v", err)
	}
	if len(addRes.Provisioned) != 1 || addRes.Provisioned[0].KeyID != "pi" {
		t.Fatalf("expected only pi provisioned, got %+v", addRes.Provisioned)
	}
	if addRes.WorkstationUnlock == nil || addRes.WorkstationUnlock.Action != WorkstationUnlockActionPreserve || !addRes.WorkstationUnlock.Enabled {
		t.Fatalf("expected preserved workstation unlock, got %+v", addRes.WorkstationUnlock)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "pi", []byte(alphaPass)); err != nil {
		t.Fatalf("newly added pi key cannot be decrypted with enrolled credential: %v", err)
	}

	// 6. --disable-workstation-unlock (--dry-run first, then apply, then idempotent rerun)
	// removes ONLY client.json while preserving keys, registry, and alpha.pass on disk!
	preDisableHash := hashTree(t, cfgDir)
	dryDis, err := Run(Options{
		Scanner:                  Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:                cfgDir,
		NonInteractive:           true,
		DryRun:                   true,
		DisableWorkstationUnlock: true,
		Stdin:                    errReader{t: t},
		LookupEnv:                func(string) (string, bool) { return "", false },
		HomeDir:                  func() (string, error) { return fakeHome, nil },
	})
	if err != nil || dryDis.Plan == nil || dryDis.Plan.WorkstationUnlock == nil || dryDis.Plan.WorkstationUnlock.Action != WorkstationUnlockActionDisable {
		t.Fatalf("disable --dry-run unexpected: res=%+v err=%v", dryDis, err)
	}
	if !reflect.DeepEqual(preDisableHash, hashTree(t, cfgDir)) {
		t.Fatalf("disable --dry-run mutated disk!")
	}

	disRes, err := Run(Options{
		Scanner:                  Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:                cfgDir,
		NonInteractive:           true,
		DisableWorkstationUnlock: true,
		Stdin:                    errReader{t: t},
		LookupEnv:                func(string) (string, bool) { return "", false },
		HomeDir:                  func() (string, error) { return fakeHome, nil },
	})
	if err != nil || disRes.WorkstationUnlock == nil || !disRes.WorkstationUnlock.Removed || disRes.WorkstationUnlock.Enabled {
		t.Fatalf("disable apply unexpected: res=%+v err=%v", disRes, err)
	}
	if _, statErr := os.Lstat(auth.ClientConfigPath(cfgDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("client.json still exists after disable: %v", statErr)
	}
	// Credential file and keys remain intact on disk.
	if raw, err := os.ReadFile(alphaPassFile); err != nil || string(raw) != alphaPass+"\n" {
		t.Fatalf("disable altered or deleted credential file on disk: err=%v", err)
	}
	if _, err := auth.LoadEncryptedKey(cfgDir, "claude-code", []byte(alphaPass)); err != nil {
		t.Fatalf("disable damaged claude-code key: %v", err)
	}
	// Second disable is idempotent no-op.
	disRes2, err := Run(Options{
		Scanner:                  Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}},
		ConfigDir:                cfgDir,
		NonInteractive:           true,
		DisableWorkstationUnlock: true,
		Stdin:                    errReader{t: t},
		LookupEnv:                func(string) (string, bool) { return "", false },
		HomeDir:                  func() (string, error) { return fakeHome, nil },
	})
	if err != nil || disRes2.WorkstationUnlock == nil || disRes2.WorkstationUnlock.Removed || disRes2.WorkstationUnlock.Action != WorkstationUnlockActionNone {
		t.Fatalf("second disable unexpected: res=%+v err=%v", disRes2, err)
	}

	// 7. Fail-closed conflict & validation checks.
	if _, err := Run(Options{
		ConfigDir:                cfgDir,
		NonInteractive:           true,
		WorkstationUnlockFile:    alphaPassFile,
		DisableWorkstationUnlock: true,
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("conflicting unlock flags got %v, want ErrInvalidOption", err)
	}
	if _, err := Run(Options{
		ConfigDir:             cfgDir,
		NonInteractive:        true,
		WorkstationUnlockFile: "relative/workstation.pass",
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("relative --workstation-unlock-file got %v, want ErrInvalidOption", err)
	}
	if _, err := Run(Options{
		ConfigDir:             filepath.Join(root, "empty-cfg"),
		NonInteractive:        true,
		WorkstationUnlockFile: alphaPassFile,
	}); !errors.Is(err, ErrNoHarnessesSelected) {
		t.Fatalf("zero-key enrollment got %v, want ErrNoHarnessesSelected", err)
	}
	if _, err := Run(Options{
		ConfigDir:             cfgDir,
		NonInteractive:        true,
		WorkstationUnlockFile: auth.ClientConfigPath(cfgDir),
	}); !errors.Is(err, ErrInvalidOption) {
		t.Fatalf("reserved client.json target got %v, want ErrInvalidOption", err)
	}
}
