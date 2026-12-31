//go:build unix

package installer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

func TestAuthorizeKeySpecAndInstallerPipeline(t *testing.T) {
	root := t.TempDir()
	fakeHome := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	// Create fake claude binary so --all-detected or skills work cleanly when tested.
	claudeBin := filepath.Join(fakeBin, "claude")
	if err := os.WriteFile(claudeBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	peer1KP, err := auth.GenerateKeyPair("hostb-codex", now)
	if err != nil {
		t.Fatal(err)
	}
	peer2KP, err := auth.GenerateKeyPair("hostc-pi", now)
	if err != nil {
		t.Fatal(err)
	}

	peer1JSONBytes, err := json.Marshal(auth.PublicKeyExport{
		Status:       "ok",
		KeyID:        "hostb-codex",
		Harness:      "codex",
		PublicKeyB64: base64.StdEncoding.EncodeToString(peer1KP.PublicKey),
		Fingerprint:  peer1KP.Fingerprint,
		CreatedAt:    now.Format(auth.KeyTimestampFormat),
		AllowedRooms: []string{"proj-*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer1File := filepath.Join(root, "hostb-codex.json")
	if err := os.WriteFile(peer1File, peer1JSONBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	peer2Inline := "hostc-pi=" + base64.StdEncoding.EncodeToString(peer2KP.PublicKey)

	cfgDir := filepath.Join(root, "cfg")
	scanner := Scanner{HomeDir: fakeHome, HomeDirExplicit: true, PathDirs: []string{fakeBin}, GOOS: "linux"}

	// 1. --dry-run with --authorize-key and --peer-key:
	//    zero mutations, NeedsPassphrase == false, Plan.AuthorizedKeys populated.
	dryRes, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AuthorizeKeys:  []string{peer1File},
		PeerKeys:       []string{peer2Inline},
		NonInteractive: true,
		DryRun:         true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatal("dry-run must not prompt for passphrase")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("dry-run authorize-key failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Status != "planned" || dryRes.Plan == nil {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.Plan.NeedsPassphrase || !dryRes.Plan.WillMutate || len(dryRes.Plan.AuthorizedKeys) != 2 {
		t.Fatalf("unexpected dry-run plan: %+v", dryRes.Plan)
	}
	if _, statErr := os.Lstat(cfgDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run must not create configDir %s", cfgDir)
	}

	// 2. Apply standalone --authorize-key + --peer-key with ZERO passphrase env/TTY:
	//    must succeed, write 0600 authorized_keys.json in 0700 cfgDir, create ZERO *.key.enc!
	res, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AuthorizeKeys:  []string{"@" + peer1File},
		PeerKeys:       []string{peer2Inline},
		NonInteractive: true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		LookupEnv:      func(string) (string, bool) { return "", false },
		PromptTTY: func(string) ([]byte, error) {
			t.Fatal("peer public-key authorization must never prompt for passphrase")
			return nil, nil
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("authorize-key Run failed: %v", err)
	}
	if len(res.Provisioned) != 0 || len(res.AuthorizedKeys) != 2 {
		t.Fatalf("unexpected provisioned/authorized counts: prov=%d auth=%d", len(res.Provisioned), len(res.AuthorizedKeys))
	}
	if _, statErr := os.Lstat(filepath.Join(cfgDir, auth.KeysSubdir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("keys/ directory must not be created for peer-only import (err=%v)", statErr)
	}
	reg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if k1, ok := reg.Get("hostb-codex"); !ok || k1.Revoked || len(k1.AllowedRooms) != 1 || k1.AllowedRooms[0] != "proj-*" {
		t.Fatalf("unexpected hostb-codex in registry: ok=%v k1=%+v", ok, k1)
	}
	if k2, ok := reg.Get("hostc-pi"); !ok || k2.Revoked || len(k2.AllowedRooms) != 1 || k2.AllowedRooms[0] != "*" {
		t.Fatalf("unexpected hostc-pi in registry: ok=%v k2=%+v", ok, k2)
	}

	// 3. Provision a local harness alongside --keep-existing + same peer key:
	//    preserves both peer keys, provisions claude-code, emits secret-free pairing recipes!
	passFile := filepath.Join(root, "local.pass")
	if err := os.WriteFile(passFile, []byte("SYNTH_INST_PASS_5566\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		Harnesses:      []string{"claude-code"},
		AuthorizeKeys:  []string{string(peer1JSONBytes)},
		KeepExisting:   true,
		NonInteractive: true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFile {
				return passFile, true
			}
			return "", false
		},
		GOOS: "linux",
	})
	if err != nil {
		t.Fatalf("Run local + --keep-existing authorize-key failed: %v", err)
	}
	if len(res2.Provisioned) != 1 || res2.Provisioned[0].KeyID != "claude-code" {
		t.Fatalf("expected claude-code provisioned, got %+v", res2.Provisioned)
	}
	if len(res2.AuthorizedKeys) != 1 || res2.AuthorizedKeys[0].Action != KeyActionPreserve {
		t.Fatalf("expected hostb-codex preserved, got %+v", res2.AuthorizedKeys)
	}
	if len(res2.PairingRecipes) == 0 || !strings.Contains(res2.PairingRecipes[0].Command, "alchat key export-pub --name claude-code --json | ssh <ssh-target> alchat key import-pub --stdin") {
		t.Fatalf("expected 1-line pairing recipe for claude-code, got %+v", res2.PairingRecipes)
	}

	var humanOut bytes.Buffer
	if err := FormatHuman(&humanOut, res2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(humanOut.String(), "alchat key export-pub --name claude-code --json | ssh <ssh-target> alchat key import-pub --stdin") {
		t.Fatalf("FormatHuman missing 1-line pairing recipe:\n%s", humanOut.String())
	}

	// 4. Known-Bad Control 6e in installer:
	//    conflicting key, revoked key, malformed JSON, symlinked file, and
	//    private-key/encrypted-keystore payloads all fail closed without mutating registry.
	hashBefore6e := func() string {
		r, err := auth.LoadRegistry(cfgDir)
		if err != nil {
			t.Fatal(err)
		}
		return r.PolicyHash()
	}()

	conflictKP, _ := auth.GenerateKeyPair("hostb-codex", now)
	conflictSpec := "hostb-codex=" + base64.StdEncoding.EncodeToString(conflictKP.PublicKey)
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		PeerKeys:       []string{conflictSpec},
		KeepExisting:   true,
		NonInteractive: true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("6e: expected ErrKeyAlreadyExists on conflicting peer key even with --keep-existing, got %v", err)
	}

	// Revoke hostc-pi and verify --authorize-key refuses silent un-revocation even with --keep-existing.
	regRev, _ := auth.LoadRegistry(cfgDir)
	_ = regRev.Revoke("hostc-pi")
	if _, err := auth.SaveRegistry(cfgDir, regRev); err != nil {
		t.Fatal(err)
	}
	hashAfterRev := regRev.PolicyHash()

	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		AuthorizeKeys:  []string{peer2Inline},
		KeepExisting:   true,
		NonInteractive: true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); !errors.Is(err, auth.ErrKeyRevoked) {
		t.Fatalf("6e: expected ErrKeyRevoked on revoked peer key, got %v", err)
	}

	// Encrypted local keyfile and PEM private key rejected fail-closed.
	localEncFile := filepath.Join(cfgDir, auth.KeysSubdir, "claude-code.key.enc")
	symFile := filepath.Join(root, "sym.json")
	if err := os.Symlink(peer1File, symFile); err != nil {
		t.Fatal(err)
	}
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"

	for _, badSpec := range []string{
		localEncFile,
		symFile,
		`{"key_id":"bad","public_key_b64":"not-b64"}`,
		`{"key_id":"newpeer","public_key_b64":"` + base64.StdEncoding.EncodeToString(peer2KP.PublicKey) + `","private_key":"secret"}`,
		`{"key_id":"newpeer","public_key_b64":"` + base64.StdEncoding.EncodeToString(peer2KP.PublicKey) + `","seed":"secret"}`,
		`{"key_id":"newpeer","public_key_b64":"` + base64.StdEncoding.EncodeToString(peer2KP.PublicKey) + `","ciphertext":"a","salt":"b","nonce":"c"}`,
		pemHeader,
	} {
		if _, err := Run(Options{
			Scanner:        scanner,
			ConfigDir:      cfgDir,
			AuthorizeKeys:  []string{badSpec},
			NonInteractive: true,
			NoSkills:       true,
			HomeDir:        func() (string, error) { return fakeHome, nil },
		}); err == nil {
			t.Fatalf("6e: expected badSpec %q to fail closed", badSpec)
		}
	}
	if r, _ := auth.LoadRegistry(cfgDir); r.PolicyHash() != hashAfterRev && r.PolicyHash() != hashBefore6e {
		t.Fatal("6e: authorized_keys.json mutated after rejected Run")
	} else if r.PolicyHash() != hashAfterRev {
		t.Fatal("6e: authorized_keys.json mutated after revoked check")
	}

	// Verify --force explicitly replaces revoked hostc-pi with new key.
	if _, err := Run(Options{
		Scanner:        scanner,
		ConfigDir:      cfgDir,
		PeerKeys:       []string{peer2Inline},
		Force:          true,
		NonInteractive: true,
		NoSkills:       true,
		HomeDir:        func() (string, error) { return fakeHome, nil },
	}); err != nil {
		t.Fatalf("expected --force to replace revoked hostc-pi, got %v", err)
	}
	regFinal, _ := auth.LoadRegistry(cfgDir)
	if k2, ok := regFinal.Get("hostc-pi"); !ok || k2.Revoked {
		t.Fatalf("expected hostc-pi active after --force, got ok=%v k2=%+v", ok, k2)
	}
}
