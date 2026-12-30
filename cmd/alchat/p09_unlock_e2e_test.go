//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/installer"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func scrubP09UnlockEnv(homeDir, pathDir string, extra ...string) []string {
	base := scrubP09Env()
	out := make([]string, 0, len(base)+len(extra)+2)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "HOME" || k == "PATH" || k == "XDG_CONFIG_HOME" {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "HOME="+homeDir, "PATH="+pathDir)
	return append(out, extra...)
}

// TestP09S04RealBinaryWorkstationUnlockLifecycleAndControl6c exercises the full
// FR-33 / FR-34 / FR-42 (unlock_source) / FR-44 / SEC-07 / OPS-02 lifecycle and
// Known-Bad Control 6c against the compiled `alchat` binary.
func TestP09S04RealBinaryWorkstationUnlockLifecycleAndControl6c(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")
	writeSyntheticExec(t, fakeBin, "pi")

	// =========================================================================
	// Part 1: Strict default creates NO client.json; unattended calls fail closed.
	// =========================================================================
	strictCfg := filepath.Join(dir, "strict-cfg")
	strictSock := filepath.Join(dir, "s1.sock")
	strictPass := "SYNTH_E2E_STRICT_PASS_112233"
	strictPassFile := writePassFile(t, dir, "strict.pass", strictPass, 0o600)

	code, _, errOut := runP09Binary(t, bin,
		scrubP09UnlockEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE_FILE="+strictPassFile),
		nil,
		"init", "--non-interactive", "--harnesses", "codex", "--rooms", "proj-*,general", "--config-dir", strictCfg,
	)
	if code != 0 {
		t.Fatalf("strict init failed (%d): %s", code, errOut)
	}
	if _, statErr := os.Lstat(auth.ClientConfigPath(strictCfg)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("strict init must not create client.json: %v", statErr)
	}

	strictDaemon, _, strictDone := startDaemon(t, bin, strictCfg, strictSock)
	t.Cleanup(func() {
		if strictDaemon.Process != nil {
			_ = strictDaemon.Process.Signal(syscall.SIGTERM)
			select {
			case <-strictDone:
			case <-time.After(3 * time.Second):
				_ = strictDaemon.Process.Signal(syscall.SIGKILL)
				<-strictDone
			}
		}
	})

	// Unattended status & say without passphrase env MUST fail closed with ErrPassphraseRequired.
	noPassCodexEnv := scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-strict-thread-1")
	for _, args := range [][]string{
		{"status", "--config-dir", strictCfg, "--socket", strictSock, "--json"},
		{"say", "--config-dir", strictCfg, "--socket", strictSock, "--room", "general", "blocked-strict"},
	} {
		code, _, errOut = runP09Binary(t, bin, noPassCodexEnv, nil, args...)
		if code != 1 || !strings.Contains(errOut, "passphrase required") {
			t.Fatalf("strict default %v expected ErrPassphraseRequired, got code=%d err=%q", args[0], code, errOut)
		}
	}

	// =========================================================================
	// Part 2: Fresh enrollment with --workstation-unlock-file (dry-run + apply)
	// creates exclusive random 0600 credential + 0600 client.json and enables
	// zero-copy-paste status + say with zero path/secret leakage.
	// =========================================================================
	freshCfg := filepath.Join(dir, "fresh-cfg")
	freshCred := filepath.Join(dir, "sentinel-fresh-unlock-7744.pass")
	freshSock := filepath.Join(dir, "s2.sock")

	// --dry-run validates cleanly with zero disk writes.
	code, dryOut, dryErr := runP09Binary(t, bin,
		scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--dry-run", "--harnesses", "codex", "--workstation-unlock-file", freshCred, "--config-dir", freshCfg, "--json",
	)
	if code != 0 {
		t.Fatalf("fresh --dry-run failed (%d): %s", code, dryErr)
	}
	var dryRes installer.InstallResult
	if err := json.Unmarshal([]byte(dryOut), &dryRes); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, dryOut)
	}
	if dryRes.Plan == nil || dryRes.Plan.WorkstationUnlock == nil || dryRes.Plan.WorkstationUnlock.Action != installer.WorkstationUnlockActionCreateAndEnroll {
		t.Fatalf("unexpected dry-run workstation unlock plan: %+v", dryRes.Plan)
	}
	if _, statErr := os.Lstat(freshCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run created freshCfg")
	}
	if _, statErr := os.Lstat(freshCred); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--dry-run created freshCred")
	}

	// Apply fresh enrollment via `alchat install` alias (zero passphrase env required).
	code, freshOut, freshErr := runP09Binary(t, bin,
		scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"install", "--non-interactive", "--harnesses", "codex", "--workstation-unlock-file", freshCred, "--config-dir", freshCfg, "--json",
	)
	if code != 0 {
		t.Fatalf("fresh install with --workstation-unlock-file failed (%d): %s", code, freshErr)
	}
	freshSecretBytes, err := auth.ReadWorkstationUnlockFile(freshCred)
	if err != nil {
		t.Fatalf("ReadWorkstationUnlockFile(freshCred): %v", err)
	}
	freshSecret := string(freshSecretBytes)
	assertNoSecretLeakInBytes(t, "fresh install stdout", []byte(freshOut), freshSecret, nil)
	assertNoSecretLeakInBytes(t, "fresh install stderr", []byte(freshErr), freshSecret, nil)

	if fi, err := os.Stat(freshCred); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("freshCred mode = %v (err=%v), want 0600", fi, err)
	}
	if fi, err := os.Stat(auth.ClientConfigPath(freshCfg)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("client.json mode = %v (err=%v), want 0600", fi, err)
	}

	freshDaemon, _, freshDone := startDaemon(t, bin, freshCfg, freshSock)
	t.Cleanup(func() {
		if freshDaemon.Process != nil {
			_ = freshDaemon.Process.Signal(syscall.SIGTERM)
			select {
			case <-freshDone:
			case <-time.After(3 * time.Second):
				_ = freshDaemon.Process.Signal(syscall.SIGKILL)
				<-freshDone
			}
		}
	})

	// Zero-copy-paste status (--json and --human) and say with ZERO ALCHAT_PASSPHRASE_*!
	freshCodexEnv := scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-fresh-thread-9911")
	code, stOut, stErr := runP09Binary(t, bin, freshCodexEnv, nil,
		"status", "--config-dir", freshCfg, "--socket", freshSock, "--json")
	if code != 0 {
		t.Fatalf("zero-copy-paste status --json failed (%d): %s", code, stErr)
	}
	if !strings.Contains(stOut, `"unlock_source":"workstation_unlock_file"`) ||
		!strings.Contains(stOut, `"auth_required":true`) ||
		!strings.Contains(stOut, `"key_id":"codex"`) {
		t.Fatalf("unexpected zero-copy-paste status --json:\n%s", stOut)
	}
	for _, forbidden := range []string{freshSecret, freshCred, "sentinel-fresh-unlock-7744", "synth-fresh-thread-9911"} {
		if strings.Contains(stOut, forbidden) || strings.Contains(stErr, forbidden) {
			t.Fatalf("SEC-07 violation in status --json: leaked %q", forbidden)
		}
	}

	code, stHumanOut, stHumanErr := runP09Binary(t, bin, freshCodexEnv, nil,
		"status", "--config-dir", freshCfg, "--socket", freshSock, "--human")
	if code != 0 {
		t.Fatalf("zero-copy-paste status --human failed (%d): %s", code, stHumanErr)
	}
	if !strings.Contains(stHumanOut, "unlock=workstation_unlock_file") {
		t.Fatalf("status --human missing unlock=workstation_unlock_file:\n%s", stHumanOut)
	}
	for _, forbidden := range []string{freshSecret, freshCred, "sentinel-fresh-unlock-7744"} {
		if strings.Contains(stHumanOut, forbidden) || strings.Contains(stHumanErr, forbidden) {
			t.Fatalf("SEC-07 violation in status --human: leaked %q", forbidden)
		}
	}

	code, sayOut, sayErr := runP09Binary(t, bin, freshCodexEnv, nil,
		"say", "--config-dir", freshCfg, "--socket", freshSock, "--room", "general", "hello zero copy paste")
	if code != 0 {
		t.Fatalf("zero-copy-paste say failed (%d): %s", code, sayErr)
	}
	if !strings.Contains(sayOut, `"key_id":"codex"`) || !strings.Contains(sayOut, `"from":"codex"`) {
		t.Fatalf("unexpected zero-copy-paste say output:\n%s", sayOut)
	}

	// =========================================================================
	// Part 3: Existing Alpha enrollment, --keep-existing preservation, key gen &
	// key passwd non-consumption, and --disable-workstation-unlock.
	// =========================================================================
	origStrictKey, _ := os.ReadFile(filepath.Join(strictCfg, "keys", "codex.key.enc"))
	origStrictReg, _ := os.ReadFile(auth.RegistryPath(strictCfg))

	// Incompatible credential file fails closed leaving strictCfg untouched.
	wrongCred := writePassFile(t, dir, "wrong.pass", "SYNTH_WRONG_ALPHA_PASS_000", 0o600)
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--non-interactive", "--workstation-unlock-file", wrongCred, "--config-dir", strictCfg)
	if code != 1 {
		t.Fatalf("incompatible existing-key enrollment expected exit 1, got %d", code)
	}
	assertNoSecretLeakInBytes(t, "incompatible err", []byte(errOut), "SYNTH_WRONG_ALPHA_PASS_000", nil)
	if _, statErr := os.Lstat(auth.ClientConfigPath(strictCfg)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed enrollment must not write client.json")
	}

	// Valid existing Alpha credential enrolls cleanly without altering keys or authorized_keys.json!
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--non-interactive", "--workstation-unlock-file", strictPassFile, "--config-dir", strictCfg)
	if code != 0 {
		t.Fatalf("existing Alpha enrollment failed (%d): %s", code, errOut)
	}
	afterStrictKey, _ := os.ReadFile(filepath.Join(strictCfg, "keys", "codex.key.enc"))
	afterStrictReg, _ := os.ReadFile(auth.RegistryPath(strictCfg))
	if !bytes.Equal(origStrictKey, afterStrictKey) || !bytes.Equal(origStrictReg, afterStrictReg) {
		t.Fatalf("existing Alpha enrollment modified keyfile or authorized_keys.json!")
	}

	// Zero-copy-paste status on the enrolled Alpha daemon succeeds!
	code, alphaSt, alphaStErr := runP09Binary(t, bin, noPassCodexEnv, nil,
		"status", "--config-dir", strictCfg, "--socket", strictSock, "--json")
	if code != 0 || !strings.Contains(alphaSt, `"unlock_source":"workstation_unlock_file"`) {
		t.Fatalf("enrolled Alpha status failed (%d): out=%s err=%s", code, alphaSt, alphaStErr)
	}

	// Subsequent failed re-enrollment preserves prior working client.json byte-for-byte!
	origClientJSON, _ := os.ReadFile(auth.ClientConfigPath(strictCfg))
	code, _, _ = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--non-interactive", "--workstation-unlock-file", wrongCred, "--config-dir", strictCfg)
	if code != 1 {
		t.Fatalf("failed re-enrollment expected exit 1, got %d", code)
	}
	afterClientJSON, _ := os.ReadFile(auth.ClientConfigPath(strictCfg))
	if !bytes.Equal(origClientJSON, afterClientJSON) {
		t.Fatalf("failed re-enrollment altered prior working client.json!")
	}

	// --keep-existing preserves enrollment and adds claude-code without env passphrase.
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--non-interactive", "--keep-existing", "--harnesses", "codex,claude-code", "--config-dir", strictCfg)
	if code != 0 {
		t.Fatalf("--keep-existing additive with enrolled client.json failed (%d): %s", code, errOut)
	}
	if _, err := auth.LoadEncryptedKey(strictCfg, "claude-code", []byte(strictPass)); err != nil {
		t.Fatalf("additive claude-code key not encrypted with enrolled credential: %v", err)
	}

	// Strict key gen and key passwd replacement passphrase MUST NOT consume client.json.
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"key", "gen", "--name", "pi", "--config-dir", strictCfg)
	if code != 1 || !strings.Contains(errOut, "passphrase required") {
		t.Fatalf("key gen must not consume client.json: code=%d err=%q", code, errOut)
	}
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"key", "passwd", "--name", "codex", "--config-dir", strictCfg)
	if code != 1 || !strings.Contains(errOut, "ALCHAT_NEW_PASSPHRASE") {
		t.Fatalf("key passwd replacement must not consume client.json: code=%d err=%q", code, errOut)
	}
	afterPasswdKey, _ := os.ReadFile(filepath.Join(strictCfg, "keys", "codex.key.enc"))
	if !bytes.Equal(origStrictKey, afterPasswdKey) {
		t.Fatalf("failed key passwd mutated codex keyfile!")
	}

	// --disable-workstation-unlock removes client.json, preserves keys & credential file,
	// and restores strict fail-closed behavior!
	code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
		"init", "--non-interactive", "--disable-workstation-unlock", "--config-dir", strictCfg)
	if code != 0 {
		t.Fatalf("--disable-workstation-unlock failed (%d): %s", code, errOut)
	}
	if _, statErr := os.Lstat(auth.ClientConfigPath(strictCfg)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("client.json still exists after --disable-workstation-unlock")
	}
	if raw, err := os.ReadFile(strictPassFile); err != nil || string(raw) != strictPass+"\n" {
		t.Fatalf("--disable-workstation-unlock altered or deleted credential file on disk")
	}
	code, _, errOut = runP09Binary(t, bin, noPassCodexEnv, nil,
		"status", "--config-dir", strictCfg, "--socket", strictSock, "--json")
	if code != 1 || !strings.Contains(errOut, "passphrase required") {
		t.Fatalf("post-disable unattended status expected ErrPassphraseRequired, got code=%d err=%q", code, errOut)
	}

	// =========================================================================
	// Part 4: Known-Bad Control 6c — Complete Credential, Schema, Precedence &
	// Provenance Fail-Closed Matrix (zero secret leakage).
	// =========================================================================
	t.Run("control_6c_fail_closed_matrix", func(t *testing.T) {
		// 6c.1: Invalid higher-priority ALCHAT_PASSPHRASE_FILE (0644 and missing)
		// and wrong ALCHAT_PASSPHRASE MUST fail closed WITHOUT falling back to valid client.json,
		// and NEVER disclose credential paths or secret bytes on stdout or stderr!
		bad0644Pass := writePassFile(t, dir, "bad0644-hi.pass", "SYNTH_HI_0644_SECRET", 0o644)
		missingSentinelPass := "/sentinel/secret-cred-path.pass"
		for _, tc := range []struct {
			name           string
			extra          []string
			secret         string
			forbiddenPaths []string
		}{
			{"missing_passphrase_file", []string{"ALCHAT_PASSPHRASE_FILE=" + missingSentinelPass}, "", []string{missingSentinelPass, "secret-cred-path.pass", "/sentinel"}},
			{"0644_passphrase_file", []string{"ALCHAT_PASSPHRASE_FILE=" + bad0644Pass}, "SYNTH_HI_0644_SECRET", []string{bad0644Pass, "bad0644-hi.pass"}},
			{"wrong_env_passphrase", []string{"ALCHAT_PASSPHRASE=SYNTH_WRONG_ENV_SECRET"}, "SYNTH_WRONG_ENV_SECRET", nil},
			{"bad_fd_number", []string{"ALCHAT_PASSPHRASE_FD=notanint"}, "", nil},
		} {
			env := scrubP09UnlockEnv(fakeHome, fakeBin, append([]string{"CODEX_THREAD_ID=synth-6c-hi"}, tc.extra...)...)
			for _, cmd := range []struct {
				label string
				args  []string
			}{
				{"status_json", []string{"status", "--config-dir", freshCfg, "--socket", freshSock, "--json"}},
				{"status_human", []string{"status", "--config-dir", freshCfg, "--socket", freshSock, "--human"}},
				{"say", []string{"say", "--config-dir", freshCfg, "--socket", freshSock, "--room", "general", "must-not-post"}},
			} {
				code, out, errOut := runP09Binary(t, bin, env, nil, cmd.args...)
				if code != 1 {
					t.Fatalf("6c.1 %s/%s: expected exit 1 without falling back to client.json, got %d (out=%q err=%q)", tc.name, cmd.label, code, out, errOut)
				}
				combined := out + "\n" + errOut
				assertNoSecretLeakInBytes(t, "6c.1/"+tc.name+"/"+cmd.label, []byte(combined), tc.secret, nil)
				assertNoSecretLeakInBytes(t, "6c.1/"+tc.name+"/"+cmd.label, []byte(combined), freshSecret, nil)
				for _, fp := range tc.forbiddenPaths {
					if strings.Contains(combined, fp) {
						t.Fatalf("6c.1 %s/%s FR-42/SEC-07 VIOLATION: leaked credential path %q:\nout=%q\nerr=%q", tc.name, cmd.label, fp, out, errOut)
					}
				}
			}
		}

		// 6c.2: 0644 credential file, symlink credential file, symlink parent dir,
		// missing credential file, wrong passphrase in credential file.
		c6Cfg := filepath.Join(dir, "c6-cfg")
		code, _, errOut := runP09Binary(t, bin,
			scrubP09UnlockEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE="+strictPass), nil,
			"key", "gen", "--config-dir", c6Cfg, "--name", "codex", "--harness", "codex")
		if code != 0 {
			t.Fatalf("seed c6Cfg: %s", errOut)
		}
		c6Sock := filepath.Join(dir, "c6.sock")
		c6Daemon, _, c6Done := startDaemon(t, bin, c6Cfg, c6Sock)
		t.Cleanup(func() {
			if c6Daemon.Process != nil {
				_ = c6Daemon.Process.Signal(syscall.SIGTERM)
				select {
				case <-c6Done:
				case <-time.After(3 * time.Second):
					_ = c6Daemon.Process.Signal(syscall.SIGKILL)
					<-c6Done
				}
			}
		})

		c6Env := scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-c6-thread")
		badCred0644 := writePassFile(t, dir, "c6-0644.pass", strictPass, 0o644)
		symCred := filepath.Join(dir, "c6-sym.pass")
		if err := os.Symlink(strictPassFile, symCred); err != nil {
			t.Fatal(err)
		}
		symParentDir := filepath.Join(dir, "c6-symparent")
		realSub := filepath.Join(dir, "c6-realsub")
		if err := os.Mkdir(realSub, 0o700); err != nil {
			t.Fatal(err)
		}
		writePassFile(t, realSub, "cred.pass", strictPass, 0o600)
		if err := os.Symlink(realSub, symParentDir); err != nil {
			t.Fatal(err)
		}

		missingLeafCred := filepath.Join(dir, "missing-c6-secret.pass")
		missingParentCred := "/sentinel/missing-workstation-secret.pass"
		clientMutations := []struct {
			name           string
			setup          func()
			forbiddenPaths []string
		}{
			{"0644_cred_file", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: badCred0644})
			}, []string{badCred0644, "c6-0644.pass"}},
			{"symlink_cred_file", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: symCred})
			}, []string{symCred, "c6-sym.pass", strictPassFile}},
			{"symlink_parent_cred", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: filepath.Join(symParentDir, "cred.pass")})
			}, []string{symParentDir, "c6-symparent", "cred.pass"}},
			{"missing_cred_file", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: missingLeafCred})
			}, []string{missingLeafCred, "missing-c6-secret.pass"}},
			{"missing_cred_parent_dir", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: missingParentCred})
			}, []string{missingParentCred, "missing-workstation-secret.pass", "/sentinel"}},
			{"wrong_pass_cred_file", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: wrongCred})
			}, []string{wrongCred, "wrong.pass"}},
			{"relative_path_in_client_json", func() {
				_ = os.WriteFile(auth.ClientConfigPath(c6Cfg), []byte(`{"workstation_unlock_file":"relative/cred.pass"}`+"\n"), 0o600)
				_ = os.Chmod(auth.ClientConfigPath(c6Cfg), 0o600)
			}, []string{"relative/cred.pass"}},
			{"unknown_field_in_client_json", func() {
				_ = os.WriteFile(auth.ClientConfigPath(c6Cfg), []byte(`{"workstation_unlock_file":"`+strictPassFile+`","unknown_key":1}`+"\n"), 0o600)
				_ = os.Chmod(auth.ClientConfigPath(c6Cfg), 0o600)
			}, []string{strictPassFile, filepath.Base(strictPassFile)}},
			{"0644_client_json", func() {
				_, _ = auth.SaveClientConfig(c6Cfg, &auth.ClientConfig{WorkstationUnlockFile: strictPassFile})
				_ = os.Chmod(auth.ClientConfigPath(c6Cfg), 0o644)
			}, []string{strictPassFile, filepath.Base(strictPassFile)}},
			{"symlink_client_json", func() {
				otherClient := filepath.Join(dir, "other-client.json")
				_ = os.WriteFile(otherClient, []byte(`{"workstation_unlock_file":"`+strictPassFile+`"}`+"\n"), 0o600)
				_ = os.Chmod(otherClient, 0o600)
				_ = os.Remove(auth.ClientConfigPath(c6Cfg))
				_ = os.Symlink(otherClient, auth.ClientConfigPath(c6Cfg))
			}, []string{strictPassFile, filepath.Base(strictPassFile), "other-client.json"}},
		}
		for _, tc := range clientMutations {
			t.Run(tc.name, func(t *testing.T) {
				_ = os.Remove(auth.ClientConfigPath(c6Cfg))
				tc.setup()
				for _, cmd := range []struct {
					label string
					args  []string
				}{
					{"status_json", []string{"status", "--config-dir", c6Cfg, "--socket", c6Sock, "--json"}},
					{"status_human", []string{"status", "--config-dir", c6Cfg, "--socket", c6Sock, "--human"}},
					{"say", []string{"say", "--config-dir", c6Cfg, "--socket", c6Sock, "--room", "c6", "must-not-post"}},
				} {
					code, out, errOut := runP09Binary(t, bin, c6Env, nil, cmd.args...)
					if code != 1 {
						t.Fatalf("6c.2 %s/%s: expected exit 1, got %d (out=%q err=%q)", tc.name, cmd.label, code, out, errOut)
					}
					combined := out + "\n" + errOut
					assertNoSecretLeakInBytes(t, "6c.2/"+tc.name+"/"+cmd.label, []byte(combined), strictPass, nil)
					for _, fp := range tc.forbiddenPaths {
						if strings.Contains(combined, fp) {
							t.Fatalf("6c.2 %s/%s FR-42/SEC-07 VIOLATION: leaked credential path %q:\nout=%q\nerr=%q", tc.name, cmd.label, fp, out, errOut)
						}
					}
				}
			})
		}

		// 6c.3: Provenance isolation — --config /tmp/other/config.json and
		// ALCHAT_CONFIG=/tmp/other/config.json MUST reject workstation_unlock_file
		// AND MUST NEVER resolve /tmp/other/client.json (even if config.json sets config_dir)!
		otherDir := filepath.Join(dir, "other-prov")
		if err := os.Mkdir(otherDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Copy keys + authorized_keys into otherDir AND enroll otherDir/client.json.
		if _, err := auth.SaveClientConfig(otherDir, &auth.ClientConfig{WorkstationUnlockFile: strictPassFile}); err != nil {
			t.Fatal(err)
		}
		cfgWithUnlock := filepath.Join(otherDir, "with-unlock.json")
		_ = os.WriteFile(cfgWithUnlock, []byte(`{"socket":"`+strictSock+`","workstation_unlock_file":"`+strictPassFile+`"}`+"\n"), 0o600)

		cfgRedirect := filepath.Join(otherDir, "redirect.json")
		_ = os.WriteFile(cfgRedirect, []byte(`{"socket":"`+strictSock+`","config_dir":"`+strictCfg+`"}`+"\n"), 0o600)

		// Also create a second redirect config pointing config_dir to otherDir (which has client.json!),
		// copying strictCfg's key into otherDir while strictHome has NO client.json.
		if err := os.MkdirAll(filepath.Join(otherDir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(otherDir, "keys", "codex.key.enc"), origStrictKey, 0o600)
		_ = os.WriteFile(auth.RegistryPath(otherDir), origStrictReg, 0o600)
		cfgRedirectToOther := filepath.Join(otherDir, "redirect-other.json")
		_ = os.WriteFile(cfgRedirectToOther, []byte(`{"socket":"`+strictSock+`","config_dir":"`+otherDir+`"}`+"\n"), 0o600)

		isoHome := filepath.Join(dir, "iso-home")
		if err := os.MkdirAll(filepath.Join(isoHome, ".config", "alchat"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Case A: workstation_unlock_file inside --config or ALCHAT_CONFIG -> rejected!
		for _, tc := range []struct {
			name string
			env  []string
			args []string
		}{
			{"flag_config_with_unlock_field", scrubP09UnlockEnv(isoHome, fakeBin, "CODEX_THREAD_ID=t1"),
				[]string{"status", "--config", cfgWithUnlock, "--config-dir", strictCfg, "--json"}},
			{"env_config_with_unlock_field", scrubP09UnlockEnv(isoHome, fakeBin, "CODEX_THREAD_ID=t1", "ALCHAT_CONFIG="+cfgWithUnlock),
				[]string{"status", "--config-dir", strictCfg, "--json"}},
			// Case B: --config / ALCHAT_CONFIG pointing to otherDir (which has valid client.json!)
			// while managed ~/.config/alchat has NO client.json -> MUST fail closed with ErrPassphraseRequired!
			{"flag_config_redirect_never_loads_other_client_json", scrubP09UnlockEnv(isoHome, fakeBin, "CODEX_THREAD_ID=t1"),
				[]string{"status", "--config", cfgRedirectToOther, "--json"}},
			{"env_config_redirect_never_loads_other_client_json", scrubP09UnlockEnv(isoHome, fakeBin, "CODEX_THREAD_ID=t1", "ALCHAT_CONFIG="+cfgRedirectToOther),
				[]string{"status", "--json"}},
			// Case C: --config sitting beside /tmp/other/client.json without setting config_dir.
			{"flag_config_adjacent_client_json_ignored", scrubP09UnlockEnv(isoHome, fakeBin, "CODEX_THREAD_ID=t1"),
				[]string{"status", "--config", cfgRedirect, "--json"}},
		} {
			code, out, errOut := runP09Binary(t, bin, tc.env, nil, tc.args...)
			if code != 1 {
				t.Fatalf("6c.3 %s: expected fail closed exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
			assertNoSecretLeakInBytes(t, "6c.3/"+tc.name, []byte(out+errOut), strictPass, nil)
		}

		// 6c.4: Conflicting installer flags and relative --workstation-unlock-file fail closed.
		for _, args := range [][]string{
			{"init", "--non-interactive", "--workstation-unlock-file", strictPassFile, "--disable-workstation-unlock", "--config-dir", strictCfg},
			{"init", "--non-interactive", "--workstation-unlock-file", "relative/cred.pass", "--config-dir", strictCfg},
			{"init", "--non-interactive", "--workstation-unlock-file", "", "--config-dir", strictCfg},
		} {
			code, _, _ := runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil, args...)
			if code != 1 {
				t.Fatalf("6c.4 %v expected exit 1, got %d", args, code)
			}
		}
	})
}

// TestP09S04Control6dDaemonIsolationAndSameUIDCustody implements Known-Bad
// Control 6d (daemon structural isolation from client.json and
// workstation_unlock_file) plus the SEC-07 / ADR 0002 synthetic same-UID
// custody demonstration against the compiled `alchat` binary.
func TestP09S04Control6dDaemonIsolationAndSameUIDCustody(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	fakeHome := filepath.Join(dir, "home")
	fakeBin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}

	// =========================================================================
	// Part 1: Alpha config.json DisallowUnknownFields rejects workstation_unlock_file
	// on BOTH config.LoadServeConfig and compiled `alchat serve --config`.
	// =========================================================================
	t.Run("alpha_config_json_rejects_workstation_unlock_file", func(t *testing.T) {
		badServeCfg := filepath.Join(dir, "bad-serve-config.json")
		if err := os.WriteFile(badServeCfg, []byte(`{"workstation_unlock_file":"/tmp/never.pass"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.LoadServeConfig([]string{"--config", badServeCfg}, config.LoadOptions{
			LookupEnv: func(string) (string, bool) { return "", false },
			HomeDir:   func() (string, error) { return fakeHome, nil },
		}); err == nil || !strings.Contains(err.Error(), "workstation_unlock_file") {
			t.Fatalf("config.LoadServeConfig expected unknown field error, got %v", err)
		}

		code, _, errOut := runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
			"serve", "--config", badServeCfg)
		if code != 1 || !strings.Contains(errOut, "workstation_unlock_file") {
			t.Fatalf("alchat serve --config expected exit 1 rejecting workstation_unlock_file, got code=%d err=%q", code, errOut)
		}
	})

	// =========================================================================
	// Part 2: Static AST isolation check confirming daemon source files contain
	// ZERO references to client.json or workstation unlock helpers.
	// =========================================================================
	t.Run("static_daemon_source_isolation", func(t *testing.T) {
		forbiddenTokens := []string{
			"ClientConfigFile",
			"ClientConfig",
			"LoadClientConfig",
			"ReadWorkstationUnlockFile",
			"SaveClientConfig",
			"DisableWorkstationUnlock",
			"WorkstationUnlockFile",
			"client.json",
			"workstation_unlock_file",
		}
		daemonFiles := []string{
			"serve.go",
			filepath.Join("..", "..", "internal", "config", "config.go"),
			filepath.Join("..", "..", "internal", "auth", "registry.go"),
			filepath.Join("..", "..", "internal", "auth", "signing.go"),
		}
		fset := token.NewFileSet()
		for _, rel := range daemonFiles {
			f, err := parser.ParseFile(fset, rel, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", rel, err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					for _, tok := range forbiddenTokens {
						if x.Name == tok {
							t.Errorf("daemon isolation violation in %s: identifier %q", rel, tok)
						}
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						for _, tok := range forbiddenTokens {
							if strings.Contains(x.Value, tok) {
								t.Errorf("daemon isolation violation in %s: string literal %s matches %q", rel, x.Value, tok)
							}
						}
					}
				}
				return true
			})
		}
	})

	// =========================================================================
	// Part 3: Live compiled-binary access-instrumented daemon isolation controls
	// (malformed JSON, 0000 perms, 0000 credential dir, mkfifo open-trap, plus
	// optional Linux strace syscall verification).
	// =========================================================================
	passVal := "SYNTH_6D_DAEMON_ISO_PASS_556677"
	explicitPassFile := writePassFile(t, dir, "explicit-client.pass", passVal, 0o600)

	exerciseDaemonIsolation := func(t *testing.T, name string, trapSetup func(cfgDir string)) {
		t.Helper()
		t.Run("daemon_trap/"+name, func(t *testing.T) {
			cfgDir := filepath.Join(dir, "d6-"+name)
			sock := filepath.Join(dir, "d6-"+name+".sock")
			code, _, errOut := runP09Binary(t, bin,
				scrubP09UnlockEnv(fakeHome, fakeBin, "ALCHAT_PASSPHRASE="+passVal), nil,
				"key", "gen", "--config-dir", cfgDir, "--name", "codex", "--harness", "codex")
			if code != 0 {
				t.Fatalf("key gen failed (%d): %s", code, errOut)
			}
			// Seed a valid config.json alongside the trapped client.json to confirm
			// alchat serve loads config.json cleanly without touching client.json.
			if err := os.WriteFile(filepath.Join(cfgDir, config.DefaultConfigFileName), []byte(`{"log_level":"info"}`+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			trapSetup(cfgDir)
			t.Cleanup(func() {
				// Restore owner rwx/rw permissions (including on 0000 dirs where
				// filepath.Walk reports err != nil) so TempDir cleanup always succeeds.
				_ = filepath.Walk(cfgDir, func(p string, info os.FileInfo, err error) error {
					if info == nil {
						var lerr error
						info, lerr = os.Lstat(p)
						if lerr != nil {
							return nil
						}
					}
					if info.IsDir() {
						_ = os.Chmod(p, 0o700)
					} else if info.Mode().IsRegular() {
						_ = os.Chmod(p, 0o600)
					}
					return nil
				})
			})

			serveCmd, _, serveDone := startDaemon(t, bin, cfgDir, sock)
			daemonStopped := false
			t.Cleanup(func() {
				if !daemonStopped && serveCmd.Process != nil {
					_ = serveCmd.Process.Signal(syscall.SIGTERM)
					select {
					case <-serveDone:
					case <-time.After(3 * time.Second):
						_ = serveCmd.Process.Signal(syscall.SIGKILL)
						<-serveDone
					}
					daemonStopped = true
				}
			})

			// Authenticated traffic via explicit ALCHAT_PASSPHRASE_FILE succeeds cleanly!
			authEnv := scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-6d", "ALCHAT_PASSPHRASE_FILE="+explicitPassFile)
			code, stOut, stErr := runP09Binary(t, bin, authEnv, nil,
				"status", "--config-dir", cfgDir, "--socket", sock, "--json")
			if code != 0 || !strings.Contains(stOut, `"registry_generation":1`) {
				t.Fatalf("authenticated status failed (%d): out=%s err=%s", code, stOut, stErr)
			}
			code, _, sayErr := runP09Binary(t, bin, authEnv, nil,
				"say", "--config-dir", cfgDir, "--socket", sock, "--room", "iso", "daemon-ok-"+name)
			if code != 0 {
				t.Fatalf("authenticated say failed (%d): %s", code, sayErr)
			}

			// Trigger SIGHUP reload on daemon -> authorized_keys.json reloads cleanly without touching client.json!
			if err := serveCmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatalf("SIGHUP daemon: %v", err)
			}
			reloaded := false
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				code, st2, _ := runP09Binary(t, bin, authEnv, nil,
					"status", "--config-dir", cfgDir, "--socket", sock, "--json")
				if code == 0 && strings.Contains(st2, `"registry_generation":2`) {
					reloaded = true
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !reloaded {
				t.Fatalf("daemon SIGHUP reload did not advance registry_generation to 2")
			}

			// Client relying on the malformed/trapped client.json MUST fail closed promptly (no hang)!
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			clientCmd := exec.CommandContext(ctx, bin, "status", "--config-dir", cfgDir, "--socket", sock, "--json")
			clientCmd.Env = scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-6d-client")
			clientOut, clientErr := clientCmd.CombinedOutput()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("client hung on trapped client.json (%s)!", name)
			}
			if clientErr == nil {
				t.Fatalf("client relying on trapped client.json (%s) expected exit 1, got success:\n%s", name, string(clientOut))
			}

			// Graceful shutdown completes cleanly.
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			select {
			case waitErr := <-serveDone:
				daemonStopped = true
				if waitErr != nil {
					t.Fatalf("daemon exited with error on SIGTERM: %v", waitErr)
				}
			case <-time.After(3 * time.Second):
				_ = serveCmd.Process.Signal(syscall.SIGKILL)
				<-serveDone
				daemonStopped = true
				t.Fatalf("daemon did not shut down cleanly on SIGTERM")
			}
		})
	}

	exerciseDaemonIsolation(t, "malformed_json_client", func(cfgDir string) {
		_ = os.WriteFile(auth.ClientConfigPath(cfgDir), []byte("{malformed-json!!!"), 0o600)
		_ = os.Chmod(auth.ClientConfigPath(cfgDir), 0o600)
	})

	exerciseDaemonIsolation(t, "mode_0000_client_and_cred", func(cfgDir string) {
		cred := filepath.Join(cfgDir, "trapped-cred.pass")
		_ = os.WriteFile(cred, []byte(passVal+"\n"), 0o600)
		_ = os.Chmod(cred, 0o000)
		_ = os.WriteFile(auth.ClientConfigPath(cfgDir), []byte(`{"workstation_unlock_file":"`+cred+`"}`+"\n"), 0o600)
		_ = os.Chmod(auth.ClientConfigPath(cfgDir), 0o000)
	})

	exerciseDaemonIsolation(t, "mode_0000_cred_parent_dir", func(cfgDir string) {
		trapDir := filepath.Join(cfgDir, "trap-cred-dir")
		_ = os.Mkdir(trapDir, 0o700)
		cred := filepath.Join(trapDir, "cred.pass")
		_ = os.WriteFile(cred, []byte(passVal+"\n"), 0o600)
		_, _ = auth.SaveClientConfig(cfgDir, &auth.ClientConfig{WorkstationUnlockFile: cred})
		_ = os.Chmod(trapDir, 0o000)
	})

	exerciseDaemonIsolation(t, "mkfifo_open_trap", func(cfgDir string) {
		fifoClient := auth.ClientConfigPath(cfgDir)
		if err := unix.Mkfifo(fifoClient, 0o600); err != nil {
			t.Fatalf("mkfifo client.json: %v", err)
		}
		fifoCred := filepath.Join(cfgDir, "workstation.pass")
		if err := unix.Mkfifo(fifoCred, 0o600); err != nil {
			t.Fatalf("mkfifo workstation.pass: %v", err)
		}
	})

	// Optional Linux strace verification (when strace is present on PATH):
	// verifies at the kernel syscall level that `alchat serve` opens
	// authorized_keys.json (positive control) and performs ZERO file syscalls on
	// client.json or workstation_unlock_file across startup, RPC, SIGHUP, SIGTERM.
	if runtime.GOOS == "linux" {
		if straceBin, err := exec.LookPath("strace"); err == nil {
			t.Run("linux_strace_zero_daemon_syscalls", func(t *testing.T) {
				cfgDir := filepath.Join(dir, "d6-strace")
				sock := filepath.Join(dir, "d6-strace.sock")
				cred := filepath.Join(cfgDir, "monitored-workstation.pass")
				code, _, errOut := runP09Binary(t, bin,
					scrubP09UnlockEnv(fakeHome, fakeBin), nil,
					"init", "--non-interactive", "--harnesses", "codex", "--workstation-unlock-file", cred, "--config-dir", cfgDir)
				if code != 0 {
					t.Fatalf("init strace fixture failed (%d): %s", code, errOut)
				}
				traceLog := filepath.Join(dir, "serve.strace")
				sc := exec.Command(straceBin, "-f", "-e", "trace=file", "-o", traceLog,
					bin, "serve", "--config-dir", cfgDir, "--socket", sock, "--log-format", "json")
				sc.Env = scrubP09UnlockEnv(fakeHome, fakeBin)
				if err := sc.Start(); err != nil {
					t.Fatalf("start strace serve: %v", err)
				}
				done := make(chan error, 1)
				go func() { done <- sc.Wait() }()
				waitForServing(t, sock, 5*time.Second)

				// Run authenticated status via explicit ALCHAT_PASSPHRASE_FILE (using cred copy outside cfgDir).
				credCopyPass, _ := auth.ReadWorkstationUnlockFile(cred)
				extPass := writePassFile(t, dir, "ext-strace.pass", string(credCopyPass), 0o600)
				authEnv := scrubP09UnlockEnv(fakeHome, fakeBin, "CODEX_THREAD_ID=synth-strace", "ALCHAT_PASSPHRASE_FILE="+extPass)
				if code, _, e := runP09Binary(t, bin, authEnv, nil, "status", "--config-dir", cfgDir, "--socket", sock, "--json"); code != 0 {
					t.Fatalf("strace status failed (%d): %s", code, e)
				}
				// Stop straced daemon cleanly.
				_ = sc.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					_ = sc.Process.Signal(syscall.SIGKILL)
					<-done
				}

				traceBytes, readErr := os.ReadFile(traceLog)
				if readErr != nil {
					t.Fatalf("read strace log: %v", readErr)
				}
				traceStr := string(traceBytes)
				if !strings.Contains(traceStr, auth.AuthorizedKeysFile) {
					t.Skipf("strace did not capture child file syscalls in this environment (ptrace restricted): %s", traceStr)
				}
				if strings.Contains(traceStr, auth.ClientConfigFile) || strings.Contains(traceStr, "monitored-workstation.pass") {
					t.Fatalf("Control 6d VIOLATION: alchat serve issued file syscall touching client.json or workstation_unlock_file!\n%s", traceStr)
				}
			})
		}
	}

	// =========================================================================
	// Part 4: Deterministic Synthetic Same-UID Custody Demo (SEC-07 / ADR 0002).
	// =========================================================================
	t.Run("synthetic_same_uid_custody_demo", func(t *testing.T) {
		custodyCfg := filepath.Join(dir, "custody-cfg")
		custodyCred := filepath.Join(custodyCfg, "workstation.pass")
		custodySock := filepath.Join(dir, "custody.sock")

		code, _, errOut := runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
			"init", "--non-interactive", "--harnesses", "codex", "--workstation-unlock-file", custodyCred, "--config-dir", custodyCfg)
		if code != 0 {
			t.Fatalf("init custody fixture failed (%d): %s", code, errOut)
		}

		custodyDaemon, _, custodyDone := startDaemon(t, bin, custodyCfg, custodySock)
		t.Cleanup(func() {
			if custodyDaemon.Process != nil {
				_ = custodyDaemon.Process.Signal(syscall.SIGTERM)
				select {
				case <-custodyDone:
				case <-time.After(3 * time.Second):
					_ = custodyDaemon.Process.Signal(syscall.SIGKILL)
					<-custodyDone
				}
			}
		})

		// 4a. An unauthenticated same-UID client lacking credential access MUST fail
		// closed with Unauthenticated (--auth=required remains mandatory regardless
		// of workstation unlock posture!).
		cc, err := grpcserver.DialUnix(custodySock, nil)
		if err != nil {
			t.Fatalf("DialUnix unsigned: %v", err)
		}
		defer cc.Close()
		client := agentlivev1.NewChatServiceClient(cc)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, rpcErr := client.Status(ctx, &agentlivev1.StatusRequest{}); status.Code(rpcErr) != codes.Unauthenticated {
			t.Fatalf("unauthenticated socket client got %v (code=%v), want Unauthenticated", rpcErr, status.Code(rpcErr))
		}
		code, _, errOut = runP09Binary(t, bin, scrubP09UnlockEnv(fakeHome, fakeBin), nil,
			"status", "--config-dir", custodyCfg, "--socket", custodySock, "--insecure-no-auth", "--json")
		if code != 1 {
			t.Fatalf("--insecure-no-auth CLI client against enrolled daemon expected exit 1, got %d (%s)", code, errOut)
		}

		// 4b. Honest SEC-07 / ADR 0002 same-UID custody boundary: a simulated sibling
		// process executing under the SAME OS user UID with standard filesystem read
		// access can read the 0600 client.json and 0600 workstation credential file
		// and decrypt the encrypted keyfile. This confirms the documented boundary
		// honestly without overclaiming kernel-level same-UID isolation.
		cfg, err := auth.LoadClientConfig(custodyCfg)
		if err != nil {
			t.Fatalf("same-UID sibling LoadClientConfig: %v", err)
		}
		siblingPass, err := auth.ReadWorkstationUnlockFile(cfg.WorkstationUnlockFile)
		if err != nil {
			t.Fatalf("same-UID sibling ReadWorkstationUnlockFile: %v", err)
		}
		kp, err := auth.LoadEncryptedKey(custodyCfg, "codex", siblingPass)
		if err != nil {
			t.Fatalf("same-UID sibling LoadEncryptedKey: %v", err)
		}
		if kp.KeyID != "codex" || len(kp.PublicKey) == 0 {
			t.Fatalf("unexpected unlocked keypair in same-UID custody demo: %+v", kp)
		}
		// Keep reflect imported cleanly if needed across subtests.
		if !reflect.DeepEqual(cfg.WorkstationUnlockFile, custodyCred) {
			t.Fatalf("enrolled path mismatch: got %q want %q", cfg.WorkstationUnlockFile, custodyCred)
		}
	})
}
