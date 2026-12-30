//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ndx-au/agent-live/internal/auth"
)

func TestWorkstationUnlockPassphraseAndNonConsumption(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	passMain := "SYNTH_CLI_UNLOCK_PASS_112233"
	reg := auth.NewRegistry()
	provisionTestKey(t, cfgDir, "codex", "codex", passMain, reg)

	credPath := filepath.Join(dir, "sentinel-workstation-cred-5566.pass")
	if err := os.WriteFile(credPath, []byte(passMain+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(credPath, 0o600)
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: credPath}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	nonTTYIO := func(env map[string]string) IO {
		f := false
		return IO{
			Stdin:      strings.NewReader(""),
			Stdout:     &bytes.Buffer{},
			Stderr:     &bytes.Buffer{},
			LookupEnv:  envLookup(env),
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &f,
		}
	}

	// 1. Existing-key unlock resolves via client.json with UnlockSourceWorkstationUnlockFile.
	kp, src, err := UnlockKeyWithConfigDirs(cfgDir, cfgDir, "codex", nonTTYIO(nil))
	if err != nil || src != UnlockSourceWorkstationUnlockFile || kp.KeyID != "codex" {
		t.Fatalf("UnlockKeyWithConfigDirs = (%v, %q, %v)", kp, src, err)
	}
	ZeroBytes(kp.PrivateKey)

	// 2. ClassifyUnlockSource reports workstation_unlock_file when steps 1-3 are unset.
	if got := ClassifyUnlockSource(cfgDir, false, nonTTYIO(nil)); got != UnlockSourceWorkstationUnlockFile {
		t.Fatalf("ClassifyUnlockSource = %q, want workstation_unlock_file", got)
	}
	if got := ClassifyUnlockSource(cfgDir, false, nonTTYIO(map[string]string{auth.EnvPassphrase: "override"})); got != UnlockSourceEnv {
		t.Fatalf("ClassifyUnlockSource(env) = %q, want env", got)
	}

	// 3. Invalid higher-priority ALCHAT_PASSPHRASE_FILE fails closed without falling back to client.json.
	if _, _, err := UnlockKeyWithConfigDirs(cfgDir, cfgDir, "codex", nonTTYIO(map[string]string{
		auth.EnvPassphraseFile: filepath.Join(dir, "missing.pass"),
	})); err == nil {
		t.Fatalf("expected invalid ALCHAT_PASSPHRASE_FILE to fail closed despite valid client.json")
	}

	// 4. Wrong ALCHAT_PASSPHRASE fails closed without falling back to client.json.
	if _, _, err := UnlockKeyWithConfigDirs(cfgDir, cfgDir, "codex", nonTTYIO(map[string]string{
		auth.EnvPassphrase: "wrong-passphrase",
	})); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("wrong ALCHAT_PASSPHRASE got %v, want ErrDecryptionFailed", err)
	}

	// 5. Strict key generation (`alchat key gen`) NEVER silently consumes client.json.
	code, _, errOut := runP09CLI(RunKey, nil, "gen", "--name", "pi", "--config-dir", cfgDir)
	if code != 1 || !strings.Contains(errOut, "passphrase required") {
		t.Fatalf("key gen must fail closed without consuming client.json: code=%d err=%q", code, errOut)
	}

	// 6. Replacement passphrase (`alchat key passwd`) unlocks existing key via client.json,
	// then FAILS CLOSED on missing ALCHAT_NEW_PASSPHRASE* without mutating the keyfile!
	keyPath, _ := auth.KeyFilePath(cfgDir, "codex")
	origKeyBytes, _ := os.ReadFile(keyPath)
	code, _, errOut = runP09CLI(RunKey, nil, "passwd", "--name", "codex", "--config-dir", cfgDir)
	if code != 1 || !strings.Contains(errOut, "ALCHAT_NEW_PASSPHRASE") {
		t.Fatalf("key passwd new passphrase must fail closed without consuming client.json: code=%d err=%q", code, errOut)
	}
	afterKeyBytes, _ := os.ReadFile(keyPath)
	if !bytes.Equal(origKeyBytes, afterKeyBytes) {
		t.Fatalf("failed key passwd modified keyfile")
	}

	// Supplying ALCHAT_NEW_PASSPHRASE succeeds (old unlocked via client.json, new from env).
	newPass := "SYNTH_NEW_ROTATED_PASS_778899"
	code, _, errOut = runP09CLI(RunKey, map[string]string{EnvNewPassphrase: newPass}, "passwd", "--name", "codex", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("key passwd with ALCHAT_NEW_PASSPHRASE failed (%d): %s", code, errOut)
	}
	// Old client.json passphrase now fails decryption cleanly (no silent credential rotation).
	if _, _, err := UnlockKeyWithConfigDirs(cfgDir, cfgDir, "codex", nonTTYIO(nil)); !errors.Is(err, auth.ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed after key passwd rotation, got %v", err)
	}
}

func TestClientConfigProvenanceIsolationAndStatusUnlockSource(t *testing.T) {
	passCodex := "SYNTH_STATUS_UNLOCK_PASS_334455"
	cfgDir, sockPath, _ := setupP09AuthServer(t, map[string]string{
		"codex": passCodex,
	})
	baseDir := filepath.Dir(cfgDir)

	// 1. Live RunStatus with enrolled client.json reports unlock_source="workstation_unlock_file"
	// with ZERO disclosure of passphrase bytes or credential file paths (FR-42, SEC-07).
	credPath := filepath.Join(baseDir, "super-secret-workstation-path-8811.pass")
	if err := os.WriteFile(credPath, []byte(passCodex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(credPath, 0o600)
	if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: credPath}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	codexOnlyEnv := map[string]string{"CODEX_THREAD_ID": "raw-thread-sentinel-9922"}
	code, stJSON, stErr := runP09CLI(RunStatus, codexOnlyEnv, "--config-dir", cfgDir, "--socket", sockPath, "--json")
	if code != 0 {
		t.Fatalf("RunStatus --json failed (%d): %s", code, stErr)
	}
	var st statusOutputJSON
	if err := json.Unmarshal([]byte(stJSON), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v\n%s", err, stJSON)
	}
	if st.Client == nil || st.Client.UnlockSource != UnlockSourceWorkstationUnlockFile || st.Client.KeyID != "codex" || st.Client.KeySource != KeySourceRuntime {
		t.Fatalf("unexpected client diagnostics: %+v", st.Client)
	}
	for _, forbidden := range []string{passCodex, credPath, "super-secret-workstation-path-8811", "raw-thread-sentinel-9922"} {
		if strings.Contains(stJSON, forbidden) || strings.Contains(stErr, forbidden) {
			t.Fatalf("SEC-07 violation in status --json: leaked %q", forbidden)
		}
	}

	code, stHuman, stHumanErr := runP09CLI(RunStatus, codexOnlyEnv, "--config-dir", cfgDir, "--socket", sockPath, "--human")
	if code != 0 {
		t.Fatalf("RunStatus --human failed (%d): %s", code, stHumanErr)
	}
	if !strings.Contains(stHuman, "unlock=workstation_unlock_file") {
		t.Fatalf("status --human missing unlock=workstation_unlock_file:\n%s", stHuman)
	}
	for _, forbidden := range []string{passCodex, credPath, "super-secret-workstation-path-8811", "raw-thread-sentinel-9922"} {
		if strings.Contains(stHuman, forbidden) || strings.Contains(stHumanErr, forbidden) {
			t.Fatalf("SEC-07 violation in status --human: leaked %q", forbidden)
		}
	}

	// 2. Provenance isolation: arbitrary --config or ALCHAT_CONFIG containing
	// workstation_unlock_file MUST be rejected fail-closed!
	otherDir := filepath.Join(baseDir, "other")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badCfgPath := filepath.Join(otherDir, "bad-config.json")
	if err := os.WriteFile(badCfgPath, []byte(`{"workstation_unlock_file":"`+credPath+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parse := func(args []string, env map[string]string) (resolvedClientConfig, error) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		var v clientFlagValues
		registerClientFlags(fs, &v, true)
		if err := fs.Parse(args); err != nil {
			return resolvedClientConfig{}, err
		}
		setFlags := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
		nonTTY := false
		return resolveClientConfig(v, setFlags, IO{
			LookupEnv: envLookup(env),
			HomeDir:   func() (string, error) { return baseDir, nil },
			IsWSL2:    func() bool { return false },
			StdoutTTY: &nonTTY,
		})
	}
	if _, err := parse([]string{"--config", badCfgPath}, nil); err == nil || !strings.Contains(err.Error(), "workstation_unlock_file") {
		t.Fatalf("--config with workstation_unlock_file must fail closed, got %v", err)
	}
	if _, err := parse(nil, map[string]string{"ALCHAT_CONFIG": badCfgPath}); err == nil || !strings.Contains(err.Error(), "workstation_unlock_file") {
		t.Fatalf("ALCHAT_CONFIG with workstation_unlock_file must fail closed, got %v", err)
	}

	// 3. Provenance isolation: --config /tmp/other/config.json or ALCHAT_CONFIG
	// with {"config_dir": "/tmp/other"} and /tmp/other/client.json MUST NEVER
	// resolve client.json from /tmp/other!
	strictHome := filepath.Join(baseDir, "strict-home")
	strictCfg := filepath.Join(strictHome, ".config", "alchat")
	if err := os.MkdirAll(strictCfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SaveClientConfig(otherDir, &auth.ClientConfig{WorkstationUnlockFile: credPath}); err != nil {
		t.Fatal(err)
	}
	redirectCfgPath := filepath.Join(otherDir, "redirect-config.json")
	if err := os.WriteFile(redirectCfgPath, []byte(`{"config_dir":"`+otherDir+`","socket":"`+sockPath+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var v clientFlagValues
	registerClientFlags(fs, &v, true)
	if err := fs.Parse([]string{"--config", redirectCfgPath}); err != nil {
		t.Fatal(err)
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	nonTTY := false
	resolved, err := resolveClientConfig(v, setFlags, IO{
		LookupEnv: envLookup(nil),
		HomeDir:   func() (string, error) { return strictHome, nil },
		IsWSL2:    func() bool { return false },
		StdoutTTY: &nonTTY,
	})
	if err != nil {
		t.Fatalf("resolveClientConfig(redirect): %v", err)
	}
	if resolved.unlockConfigDir != strictCfg {
		t.Fatalf("unlockConfigDir = %q, want isolated managed dir %q (must NEVER use --config dir %q)", resolved.unlockConfigDir, strictCfg, otherDir)
	}
}

func TestCLIErrorNonDisclosureForMissingAndInvalidCredentialFiles(t *testing.T) {
	passCodex := "SYNTH_SEC07_CLI_PASS_778899"
	cfgDir, sockPath, _ := setupP09AuthServer(t, map[string]string{
		"codex": passCodex,
	})
	baseDir := filepath.Dir(cfgDir)

	sentinelMissingPath := "/sentinel/secret-cred-path.pass"
	sentinelLeafPath := filepath.Join(baseDir, "sentinel-missing-leaf-cred.pass")
	bad0644Path := filepath.Join(baseDir, "sentinel-bad0644-cred.pass")
	if err := os.WriteFile(bad0644Path, []byte(passCodex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(bad0644Path, 0o644)

	assertCleanFailure := func(t *testing.T, label, credPath, wantChannel string, code int, out, errOut string) {
		t.Helper()
		if code != 1 {
			t.Fatalf("%s: expected exit 1, got %d (out=%q err=%q)", label, code, out, errOut)
		}
		if !strings.Contains(errOut, wantChannel) {
			t.Fatalf("%s: expected stderr to name channel %q, got %q", label, wantChannel, errOut)
		}
		combined := out + "\n" + errOut
		for _, forbidden := range []string{credPath, filepath.Base(credPath), passCodex} {
			if forbidden != "" && strings.Contains(combined, forbidden) {
				t.Fatalf("%s FR-42/SEC-07 VIOLATION: leaked %q in stdout/stderr:\nout=%q\nerr=%q", label, forbidden, out, errOut)
			}
		}
	}

	// 1. Missing and 0644 ALCHAT_PASSPHRASE_FILE on RunStatus (--json, --human) and RunSay.
	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing_sentinel", sentinelMissingPath},
		{"missing_leaf", sentinelLeafPath},
		{"mode_0644", bad0644Path},
	} {
		env := map[string]string{
			"CODEX_THREAD_ID":      "synth-sec07-thread",
			auth.EnvPassphraseFile: tc.path,
		}
		code, out, errOut := runP09CLI(RunStatus, env, "--config-dir", cfgDir, "--socket", sockPath, "--json")
		assertCleanFailure(t, "status_json/file/"+tc.name, tc.path, auth.EnvPassphraseFile, code, out, errOut)

		code, out, errOut = runP09CLI(RunStatus, env, "--config-dir", cfgDir, "--socket", sockPath, "--human")
		assertCleanFailure(t, "status_human/file/"+tc.name, tc.path, auth.EnvPassphraseFile, code, out, errOut)

		code, out, errOut = runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--room", "sec07", "blocked")
		assertCleanFailure(t, "say/file/"+tc.name, tc.path, auth.EnvPassphraseFile, code, out, errOut)
	}

	// 2. ALCHAT_NEW_PASSPHRASE_FILE preserves os.ErrNotExist & zero path disclosure.
	_, newErr := ResolveNewPassphrase(IO{
		LookupEnv:  envLookup(map[string]string{EnvNewPassphraseFile: sentinelMissingPath}),
		IsStdinTTY: func() bool { return false },
	}, "codex")
	if !errors.Is(newErr, os.ErrNotExist) {
		t.Fatalf("ResolveNewPassphrase missing file got %v, want os.ErrNotExist", newErr)
	}
	if !strings.Contains(newErr.Error(), EnvNewPassphraseFile) ||
		strings.Contains(newErr.Error(), sentinelMissingPath) ||
		strings.Contains(newErr.Error(), filepath.Base(sentinelMissingPath)) {
		t.Fatalf("FR-42/SEC-07 violation on ALCHAT_NEW_PASSPHRASE_FILE: %q", newErr.Error())
	}

	// 3. Enrolled missing / 0644 workstation_unlock_file on RunStatus (--json, --human) and RunSay.
	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing_sentinel", sentinelMissingPath},
		{"missing_leaf", sentinelLeafPath},
		{"mode_0644", bad0644Path},
	} {
		if _, err := auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: tc.path}); err != nil {
			t.Fatalf("SaveClientConfig(%s): %v", tc.name, err)
		}
		env := map[string]string{"CODEX_THREAD_ID": "synth-sec07-workstation"}

		code, out, errOut := runP09CLI(RunStatus, env, "--config-dir", cfgDir, "--socket", sockPath, "--json")
		assertCleanFailure(t, "status_json/workstation/"+tc.name, tc.path, "workstation_unlock_file", code, out, errOut)

		code, out, errOut = runP09CLI(RunStatus, env, "--config-dir", cfgDir, "--socket", sockPath, "--human")
		assertCleanFailure(t, "status_human/workstation/"+tc.name, tc.path, "workstation_unlock_file", code, out, errOut)

		code, out, errOut = runP09CLI(RunSay, env, "--config-dir", cfgDir, "--socket", sockPath, "--room", "sec07", "blocked")
		assertCleanFailure(t, "say/workstation/"+tc.name, tc.path, "workstation_unlock_file", code, out, errOut)
	}
}
