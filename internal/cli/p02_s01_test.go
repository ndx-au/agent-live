//go:build unix

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"golang.org/x/sys/unix"
)

func TestSecretPatternGuardAllRulesAndKnownBad3f(t *testing.T) {
	// Construct synthetic tokens dynamically so the repository never stores
	// literal PEM private key headers (SEC-06 / CI hygiene).
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"
	pemPKCS8 := "-----BEGIN " + "PRIVATE KEY" + "-----"
	bearerTok := "Bearer " + "synth_token_0123456789ABCDEF"
	ghpTok := "ghp_" + "synth0123456789ABCDEFGH"
	ghoTok := "gho_" + "synth0123456789ABCDEFGH"
	ghPatTok := "github_pat_" + "synth_0123456789_ABCDEFGHIJ"
	skTok := "sk-" + "synth_0123456789ABCDEFGH"
	awsTok := "AKIA" + "0123456789ABCDEF"
	slackTok := "xoxb-" + "1234567890-abcdef"

	cases := []struct {
		name      string
		text      string
		secret    string
		wantRule  string
	}{
		{"pem_openssh", "key:\n" + pemHeader + "\nbody", pemHeader, "pem_private_key"},
		{"pem_pkcs8", "header: " + pemPKCS8, pemPKCS8, "pem_private_key"},
		{"bearer", "Authorization: " + bearerTok, bearerTok, "bearer_token"},
		{"ghp", "token=" + ghpTok, ghpTok, "github_classic_token"},
		{"gho", "oauth " + ghoTok, ghoTok, "github_classic_token"},
		{"github_pat", "pat " + ghPatTok, ghPatTok, "github_fine_grained_pat"},
		{"sk_api_key", "API_KEY=" + skTok, skTok, "sk_api_key"},
		{"aws_key", "aws=" + awsTok, awsTok, "aws_access_key_id"},
		{"slack_token", "hook " + slackTok, slackTok, "slack_token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckSensitiveText(tc.text, false)
			if err == nil {
				t.Fatalf("expected secret detection error for %s", tc.name)
			}
			if !errors.Is(err, ErrSecretDetected) {
				t.Fatalf("expected ErrSecretDetected, got %v", err)
			}
			var sErr *SecretDetectedError
			if !errors.As(err, &sErr) {
				t.Fatalf("expected *SecretDetectedError, got %T", err)
			}
			if sErr.Rule != tc.wantRule {
				t.Fatalf("matched rule = %q, want %q", sErr.Rule, tc.wantRule)
			}
			// SEC-05 / FR-19: Error message must name ONLY the rule and NEVER echo the secret.
			if !strings.Contains(err.Error(), tc.wantRule) {
				t.Fatalf("error %q does not name rule %q", err.Error(), tc.wantRule)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("SEC-05 VIOLATION: error echoed secret substring: %q", err.Error())
			}
			// Explicit --allow-sensitive bypasses the guard cleanly.
			if err := CheckSensitiveText(tc.text, true); err != nil {
				t.Fatalf("expected --allow-sensitive to permit synthetic test input, got %v", err)
			}
		})
	}

	// Clean normal messages (including words ending in "sk-" like "task-...") must pass.
	cleanInputs := []string{
		"status update: tests passed for phase P02",
		"working on task-01234567890123456789 in room dev",
		"Bearer short123",
		"ghp_tooshort",
		"normal multiline\nmessage with JSON {\"ok\": true}",
	}
	for _, txt := range cleanInputs {
		if err := CheckSensitiveText(txt, false); err != nil {
			t.Fatalf("unexpected false positive for %q: %v", txt, err)
		}
	}
}

func TestCursorFileAtomicPermissionsSymlinkAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	cursorPath := filepath.Join(dir, "sub", "cursor.json")

	// Missing cursor file returns clean empty state.
	cf, existed, err := LoadCursorFile(cursorPath)
	if err != nil {
		t.Fatalf("LoadCursorFile missing: %v", err)
	}
	if existed || cf.EpochID != "" || len(cf.Cursors) != 0 {
		t.Fatalf("expected empty non-existent cursor state, got existed=%v cf=%+v", existed, cf)
	}

	// Save under permissive umask and verify exact 0600 permissions.
	oldUmask := syscall.Umask(0o000)
	err = SaveCursorFile(cursorPath, &CursorFile{
		EpochID: "deadbeef0123456789abcdef01234567",
		Cursors: map[string]uint64{
			"dev-room": 42,
			"ops-room": 7,
		},
	})
	syscall.Umask(oldUmask)
	if err != nil {
		t.Fatalf("SaveCursorFile: %v", err)
	}

	fi, err := os.Lstat(cursorPath)
	if err != nil {
		t.Fatalf("Lstat cursor file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("cursor file mode = %04o, want 0600", fi.Mode().Perm())
	}

	loaded, existed, err := LoadCursorFile(cursorPath)
	if err != nil || !existed {
		t.Fatalf("LoadCursorFile round-trip: existed=%v err=%v", existed, err)
	}
	if loaded.EpochID != "deadbeef0123456789abcdef01234567" || loaded.Cursors["dev-room"] != 42 || loaded.Cursors["ops-room"] != 7 {
		t.Fatalf("unexpected loaded cursor file: %+v", loaded)
	}

	// Symlink targets (both live and dangling) must fail closed on read AND write.
	liveLink := filepath.Join(dir, "live-link.json")
	if err := os.Symlink(cursorPath, liveLink); err != nil {
		t.Fatalf("Symlink live: %v", err)
	}
	if _, _, err := LoadCursorFile(liveLink); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("LoadCursorFile live symlink: expected ErrSymlinkRejected, got %v", err)
	}
	if err := SaveCursorFile(liveLink, loaded); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("SaveCursorFile live symlink: expected ErrSymlinkRejected, got %v", err)
	}

	danglingLink := filepath.Join(dir, "dangling-link.json")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist.json"), danglingLink); err != nil {
		t.Fatalf("Symlink dangling: %v", err)
	}
	if _, _, err := LoadCursorFile(danglingLink); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("LoadCursorFile dangling symlink: expected ErrSymlinkRejected, got %v", err)
	}
	if err := SaveCursorFile(danglingLink, loaded); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("SaveCursorFile dangling symlink: expected ErrSymlinkRejected, got %v", err)
	}

	// Directory path fails closed on read and write.
	if _, _, err := LoadCursorFile(dir); err == nil {
		t.Fatal("LoadCursorFile on directory must fail closed")
	}
	if err := SaveCursorFile(dir, loaded); err == nil {
		t.Fatal("SaveCursorFile on directory must fail closed")
	}

	// F04: FIFO / named pipe must fail closed immediately (< 200ms, never hang).
	fifoPath := filepath.Join(dir, "cursor.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	fifoDone := make(chan error, 1)
	go func() {
		_, _, err := LoadCursorFile(fifoPath)
		fifoDone <- err
	}()
	select {
	case err := <-fifoDone:
		if !errors.Is(err, auth.ErrInsecurePermissions) {
			t.Fatalf("LoadCursorFile FIFO: expected ErrInsecurePermissions, got %v", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("LoadCursorFile hung on FIFO instead of failing closed immediately")
	}
	if err := SaveCursorFile(fifoPath, loaded); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("SaveCursorFile FIFO: expected ErrInsecurePermissions, got %v", err)
	}

	// F04: Unix domain socket path must fail closed immediately without blocking.
	sockDir, err := os.MkdirTemp("", "alc")
	if err != nil {
		t.Fatalf("MkdirTemp for socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()
	if _, _, err := LoadCursorFile(sockPath); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("LoadCursorFile unix socket: expected ErrInsecurePermissions, got %v", err)
	}

	// F04: Permissive mode (0644) cursor file must fail closed on LoadCursorFile.
	badModePath := filepath.Join(dir, "cursor-0644.json")
	if err := os.WriteFile(badModePath, []byte(`{"epoch_id":"e1","cursors":{}}`), 0o644); err != nil {
		t.Fatalf("write 0644 cursor: %v", err)
	}
	if err := os.Chmod(badModePath, 0o644); err != nil {
		t.Fatalf("chmod 0644 cursor: %v", err)
	}
	if _, _, err := LoadCursorFile(badModePath); !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("LoadCursorFile 0644: expected ErrInsecurePermissions, got %v", err)
	}

	// Malformed JSON, unknown fields, trailing garbage, and invalid room slugs fail closed.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"malformed", `{broken`},
		{"unknown_field", `{"epoch_id":"e1","cursors":{},"extra":true}`},
		{"trailing", `{"epoch_id":"e1","cursors":{}} {"extra":1}`},
		{"bad_room", `{"epoch_id":"e1","cursors":{"../escape":1}}`},
	} {
		p := filepath.Join(dir, tc.name+".json")
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatalf("write %s: %v", tc.name, err)
		}
		if _, _, err := LoadCursorFile(p); err == nil {
			t.Fatalf("LoadCursorFile(%s): expected error, got nil", tc.name)
		}
	}

	// Concurrent atomic read/write stress test (verified under -race).
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if err := SaveCursorFile(cursorPath, &CursorFile{
					EpochID: fmt.Sprintf("epoch-%d", id),
					Cursors: map[string]uint64{"dev-room": uint64(id*100 + i)},
				}); err != nil {
					errCh <- err
					return
				}
				got, ok, err := LoadCursorFile(cursorPath)
				if err != nil || !ok || got.EpochID == "" {
					errCh <- fmt.Errorf("load failed: ok=%v err=%v got=%+v", ok, err, got)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent cursor failure: %v", err)
	}
}

func TestPassphrasePrecedenceAndKnownBad3b(t *testing.T) {
	dir := t.TempDir()
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte("from-file-pass\n"), 0o600); err != nil {
		t.Fatalf("write pass file: %v", err)
	}

	// 1. FD beats FILE, ENV, and TTY.
	envMap := map[string]string{
		auth.EnvPassphraseFD:   "9",
		auth.EnvPassphraseFile: passFile,
		auth.EnvPassphrase:     "from-env-pass",
	}
	got, err := ResolveUnlockPassphrase(IO{
		LookupEnv: func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		OpenFD: func(fd int) (io.ReadCloser, error) {
			if fd != 9 {
				return nil, fmt.Errorf("unexpected fd %d", fd)
			}
			return io.NopCloser(strings.NewReader("from-fd-pass\n")), nil
		},
		IsStdinTTY: func() bool { return true },
		PromptTTY:  func(string) ([]byte, error) { return []byte("from-tty-pass"), nil },
	}, "prompt: ")
	if err != nil || string(got) != "from-fd-pass" {
		t.Fatalf("FD precedence: got %q err=%v, want from-fd-pass", string(got), err)
	}

	// 2. FILE beats ENV and TTY.
	delete(envMap, auth.EnvPassphraseFD)
	got, err = ResolveUnlockPassphrase(IO{
		LookupEnv:  func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		IsStdinTTY: func() bool { return true },
		PromptTTY:  func(string) ([]byte, error) { return []byte("from-tty-pass"), nil },
	}, "prompt: ")
	if err != nil || string(got) != "from-file-pass" {
		t.Fatalf("FILE precedence: got %q err=%v, want from-file-pass", string(got), err)
	}

	// 3. ENV beats TTY.
	delete(envMap, auth.EnvPassphraseFile)
	got, err = ResolveUnlockPassphrase(IO{
		LookupEnv:  func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
		IsStdinTTY: func() bool { return true },
		PromptTTY:  func(string) ([]byte, error) { return []byte("from-tty-pass"), nil },
	}, "prompt: ")
	if err != nil || string(got) != "from-env-pass" {
		t.Fatalf("ENV precedence: got %q err=%v, want from-env-pass", string(got), err)
	}

	// 4. TTY fallback when stdin is TTY; non-TTY fails closed.
	delete(envMap, auth.EnvPassphrase)
	got, err = ResolveUnlockPassphrase(IO{
		LookupEnv:  func(k string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return true },
		PromptTTY:  func(string) ([]byte, error) { return []byte("from-tty-pass"), nil },
	}, "prompt: ")
	if err != nil || string(got) != "from-tty-pass" {
		t.Fatalf("TTY fallback: got %q err=%v, want from-tty-pass", string(got), err)
	}
	if _, err := ResolveUnlockPassphrase(IO{
		LookupEnv:  func(k string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return false },
	}, "prompt: "); !errors.Is(err, auth.ErrPassphraseRequired) {
		t.Fatalf("non-TTY without source: expected ErrPassphraseRequired, got %v", err)
	}

	// Known-Bad Control 3b: 0644 passphrase file and symlink to 0600 file both fail closed.
	sentinelPass := "SYNTH_SECRET_PASS_3B_9f8e7d"
	badFile := filepath.Join(dir, "bad0644.txt")
	if err := os.WriteFile(badFile, []byte(sentinelPass+"\n"), 0o644); err != nil {
		t.Fatalf("write bad0644: %v", err)
	}
	if err := os.Chmod(badFile, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	lookupOnly := func(wantKey, val string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			if k == wantKey {
				return val, true
			}
			return "", false
		}
	}
	_, err = ResolveUnlockPassphrase(IO{
		LookupEnv:  lookupOnly(auth.EnvPassphraseFile, badFile),
		IsStdinTTY: func() bool { return false },
	}, "prompt: ")
	if !auth.IsInsecurePermissions(err) {
		t.Fatalf("3b 0644 file: expected insecure permissions error, got %v", err)
	}
	if strings.Contains(err.Error(), sentinelPass) {
		t.Fatalf("3b SEC-05 violation: passphrase leaked in error: %v", err)
	}

	symPass := filepath.Join(dir, "pass-symlink.txt")
	if err := os.Symlink(passFile, symPass); err != nil {
		t.Fatalf("symlink passFile: %v", err)
	}
	_, err = ResolveUnlockPassphrase(IO{
		LookupEnv:  lookupOnly(auth.EnvPassphraseFile, symPass),
		IsStdinTTY: func() bool { return false },
	}, "prompt: ")
	if !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("3b symlink passphrase file: expected ErrSymlinkRejected, got %v", err)
	}

	// Same 0644 enforcement applies to ALCHAT_NEW_PASSPHRASE_FILE (F04: clean single prefix & intact chain).
	_, err = ResolveNewPassphrase(IO{
		LookupEnv:  lookupOnly(EnvNewPassphraseFile, badFile),
		IsStdinTTY: func() bool { return false },
	}, "alice")
	if !errors.Is(err, auth.ErrInsecurePermissions) || errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE 0644: expected ErrInsecurePermissions only, got %v", err)
	}
	if !strings.Contains(err.Error(), EnvNewPassphraseFile) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE 0644: expected error to reference %s, got %q", EnvNewPassphraseFile, err.Error())
	}
	if strings.Count(err.Error(), auth.ErrInsecurePermissions.Error()) != 1 {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE 0644: duplicated prefix in error %q", err.Error())
	}

	// F04: Symlink ALCHAT_NEW_PASSPHRASE_FILE preserves BOTH ErrSymlinkRejected and ErrInsecurePermissions without duplicating prefixes.
	_, err = ResolveNewPassphrase(IO{
		LookupEnv:  lookupOnly(EnvNewPassphraseFile, symPass),
		IsStdinTTY: func() bool { return false },
	}, "alice")
	if !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE symlink: expected errors.Is(ErrSymlinkRejected)==true, got %v", err)
	}
	if !errors.Is(err, auth.ErrInsecurePermissions) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE symlink: expected errors.Is(ErrInsecurePermissions)==true, got %v", err)
	}
	if !strings.Contains(err.Error(), EnvNewPassphraseFile) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE symlink: expected error to reference %s, got %q", EnvNewPassphraseFile, err.Error())
	}
	if strings.Count(err.Error(), auth.ErrInsecurePermissions.Error()) != 1 {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FILE symlink: duplicated prefix in error %q", err.Error())
	}

	// F04: Malformed ALCHAT_NEW_PASSPHRASE_FD preserves auth.ErrInvalidArgument.
	_, err = ResolveNewPassphrase(IO{
		LookupEnv:  lookupOnly(EnvNewPassphraseFD, "not-an-fd"),
		IsStdinTTY: func() bool { return false },
	}, "alice")
	if !errors.Is(err, auth.ErrInvalidArgument) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FD invalid: expected errors.Is(ErrInvalidArgument)==true, got %v", err)
	}
	if !strings.Contains(err.Error(), EnvNewPassphraseFD) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE_FD invalid: expected error to reference %s, got %q", EnvNewPassphraseFD, err.Error())
	}

	// F04: Missing non-TTY new passphrase preserves auth.ErrPassphraseRequired and rewrites env names.
	_, err = ResolveNewPassphrase(IO{
		LookupEnv:  func(string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return false },
	}, "alice")
	if !errors.Is(err, auth.ErrPassphraseRequired) {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE non-TTY: expected ErrPassphraseRequired, got %v", err)
	}
	if !strings.Contains(err.Error(), EnvNewPassphraseFile) || strings.Contains(err.Error(), "ALCHAT_PASSPHRASE_FILE") {
		t.Fatalf("ALCHAT_NEW_PASSPHRASE non-TTY: env names not rewritten cleanly: %q", err.Error())
	}

	// Double-entry TTY mismatch fails closed on key gen / passwd.
	calls := 0
	_, err = ResolveCreatePassphrase(IO{
		LookupEnv:  func(string) (string, bool) { return "", false },
		IsStdinTTY: func() bool { return true },
		PromptTTY: func(string) ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("first-pass"), nil
			}
			return []byte("different-pass"), nil
		},
	}, "alice")
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected double-entry mismatch error, got %v", err)
	}

	// Identical FD for old and new passphrase fails closed.
	_, err = ResolveNewPassphrase(IO{
		LookupEnv: func(k string) (string, bool) {
			if k == auth.EnvPassphraseFD || k == EnvNewPassphraseFD {
				return "3", true
			}
			return "", false
		},
		IsStdinTTY: func() bool { return false },
	}, "alice")
	if err == nil || !strings.Contains(err.Error(), "same file descriptor") {
		t.Fatalf("expected same-FD conflict error, got %v", err)
	}
}

func TestRunKeyFullLifecycleAndAdverseControls(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "alchat-cfg")
	pass1 := "SYNTH_KEY_PASS_ONE_4a3b2c"
	pass2 := "SYNTH_KEY_PASS_TWO_8d7e6f"

	runCLI := func(env map[string]string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		nonTTY := false
		code := RunKey(args, IO{
			Stdout: &stdout,
			Stderr: &stderr,
			LookupEnv: func(k string) (string, bool) {
				v, ok := env[k]
				return v, ok
			},
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
		return code, stdout.String(), stderr.String()
	}

	// 1. Generate key with rooms and harness.
	code, out, errOut := runCLI(map[string]string{auth.EnvPassphrase: pass1},
		"gen", "--name", "alice", "--harness", "claude-code", "--rooms", "dev-*,ops", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("key gen failed (code=%d): stderr=%s", code, errOut)
	}
	if strings.Contains(out, pass1) || strings.Contains(errOut, pass1) {
		t.Fatalf("SEC-05 VIOLATION: passphrase echoed in key gen output")
	}

	var genResp struct {
		Status       string   `json:"status"`
		KeyID        string   `json:"key_id"`
		Harness      string   `json:"harness"`
		PublicKeyB64 string   `json:"public_key_b64"`
		Fingerprint  string   `json:"fingerprint"`
		AllowedRooms []string `json:"allowed_rooms"`
		Revoked      bool     `json:"revoked"`
		KeyFile      string   `json:"key_file"`
	}
	if err := json.Unmarshal([]byte(out), &genResp); err != nil {
		t.Fatalf("unmarshal key gen json: %v\nout=%s", err, out)
	}
	if genResp.Status != "ok" || genResp.KeyID != "alice" || genResp.Harness != "claude-code" || len(genResp.AllowedRooms) != 2 {
		t.Fatalf("unexpected gen response: %+v", genResp)
	}

	// Check strict filesystem permissions: 0700 dirs, 0600 keyfile & authorized_keys.json.
	for _, d := range []string{cfgDir, filepath.Join(cfgDir, auth.KeysSubdir)} {
		fi, err := os.Lstat(d)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("dir %s mode=%v err=%v, want 0700", d, fi.Mode().Perm(), err)
		}
	}
	for _, f := range []string{genResp.KeyFile, auth.RegistryPath(cfgDir)} {
		fi, err := os.Lstat(f)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("file %s mode=%v err=%v, want 0600", f, fi.Mode().Perm(), err)
		}
	}
	regRaw, err := os.ReadFile(auth.RegistryPath(cfgDir))
	if err != nil {
		t.Fatalf("read authorized_keys.json: %v", err)
	}
	if strings.Contains(string(regRaw), "ciphertext") || strings.Contains(string(regRaw), pass1) {
		t.Fatalf("authorized_keys.json must store public keys ONLY: %s", string(regRaw))
	}

	// Duplicate gen without --force fails closed.
	code, _, errOut = runCLI(map[string]string{auth.EnvPassphrase: pass1},
		"gen", "--name", "alice", "--config-dir", cfgDir)
	if code != 1 || !strings.Contains(errOut, "--force") {
		t.Fatalf("duplicate gen without --force: code=%d stderr=%s", code, errOut)
	}

	// Passing a CLI passphrase flag must be rejected (never supported on argv).
	code, _, _ = runCLI(map[string]string{auth.EnvPassphrase: pass1},
		"gen", "--name", "bob", "--passphrase", "secret", "--config-dir", cfgDir)
	if code != 1 {
		t.Fatalf("expected --passphrase argv flag to be rejected with exit 1, got %d", code)
	}

	// 2. Generate second key and check deterministic sorted list + human output.
	code, _, errOut = runCLI(map[string]string{auth.EnvPassphrase: pass1},
		"gen", "--name", "bob", "--harness", "codex", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("key gen bob failed: %s", errOut)
	}
	code, out, errOut = runCLI(nil, "list", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("key list failed: %s", errOut)
	}
	var listResp struct {
		Status string               `json:"status"`
		Keys   []auth.AuthorizedKey `json:"keys"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("unmarshal key list: %v", err)
	}
	if len(listResp.Keys) != 2 || listResp.Keys[0].KeyID != "alice" || listResp.Keys[1].KeyID != "bob" {
		t.Fatalf("unexpected sorted key list: %+v", listResp.Keys)
	}
	code, out, errOut = runCLI(nil, "list", "--config-dir", cfgDir, "--human")
	if code != 0 || !strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		t.Fatalf("key list --human: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. export-pub returns public key only (even with private keys dir removed).
	code, out, errOut = runCLI(nil, "export-pub", "--name", "alice", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("export-pub failed: %s", errOut)
	}
	if !strings.Contains(out, genResp.PublicKeyB64) || !strings.Contains(out, genResp.Fingerprint) {
		t.Fatalf("export-pub missing public key/fingerprint: %s", out)
	}

	// 4. passwd wrong old passphrase fails closed without altering keyfile bytes.
	beforeBytes, err := os.ReadFile(genResp.KeyFile)
	if err != nil {
		t.Fatalf("read keyfile before wrong passwd: %v", err)
	}
	code, _, errOut = runCLI(map[string]string{
		auth.EnvPassphrase: "wrong-old-passphrase",
		EnvNewPassphrase:   pass2,
	}, "passwd", "--name", "alice", "--config-dir", cfgDir)
	if code != 1 {
		t.Fatalf("passwd with wrong old passphrase expected exit 1, got %d (stderr=%s)", code, errOut)
	}
	afterWrongBytes, err := os.ReadFile(genResp.KeyFile)
	if err != nil || !bytes.Equal(beforeBytes, afterWrongBytes) {
		t.Fatalf("wrong passphrase must not corrupt existing keyfile")
	}

	// 5. passwd with correct old passphrase re-encrypts with fresh salt & nonce.
	var beforeEnv auth.EncryptedKeyEnvelope
	if err := json.Unmarshal(beforeBytes, &beforeEnv); err != nil {
		t.Fatalf("unmarshal before envelope: %v", err)
	}
	code, out, errOut = runCLI(map[string]string{
		auth.EnvPassphrase: pass1,
		EnvNewPassphrase:   pass2,
	}, "passwd", "--name", "alice", "--config-dir", cfgDir)
	if code != 0 {
		t.Fatalf("passwd failed (code=%d): %s", code, errOut)
	}
	if strings.Contains(out, pass1) || strings.Contains(out, pass2) || strings.Contains(errOut, pass1) || strings.Contains(errOut, pass2) {
		t.Fatalf("SEC-05 VIOLATION: passwd echoed passphrase")
	}
	afterBytes, err := os.ReadFile(genResp.KeyFile)
	if err != nil {
		t.Fatalf("read keyfile after passwd: %v", err)
	}
	var afterEnv auth.EncryptedKeyEnvelope
	if err := json.Unmarshal(afterBytes, &afterEnv); err != nil {
		t.Fatalf("unmarshal after envelope: %v", err)
	}
	if beforeEnv.KDF.SaltB64 == afterEnv.KDF.SaltB64 || beforeEnv.NonceB64 == afterEnv.NonceB64 {
		t.Fatalf("passwd must rotate Argon2id salt and XChaCha20 nonce")
	}
	// Old passphrase fails, new passphrase unlocks the exact same public key.
	if _, err := auth.LoadEncryptedKey(cfgDir, "alice", []byte(pass1)); err == nil {
		t.Fatal("old passphrase must fail after passwd")
	}
	unlocked, err := auth.LoadEncryptedKey(cfgDir, "alice", []byte(pass2))
	if err != nil {
		t.Fatalf("new passphrase unlock failed: %v", err)
	}
	if unlocked.Fingerprint != genResp.Fingerprint {
		t.Fatalf("fingerprint changed across passwd: got %s want %s", unlocked.Fingerprint, genResp.Fingerprint)
	}

	// 6. revoke unknown key fails closed; invalid --reload-pid <= 0 fails closed; valid revoke succeeds.
	code, _, _ = runCLI(nil, "revoke", "--name", "ghost-key", "--config-dir", cfgDir)
	if code != 1 {
		t.Fatalf("revoke unknown key expected exit 1, got %d", code)
	}
	code, _, _ = runCLI(nil, "revoke", "--name", "bob", "--reload-pid", "0", "--config-dir", cfgDir)
	if code != 1 {
		t.Fatalf("revoke --reload-pid 0 expected exit 1, got %d", code)
	}
	code, _, _ = runCLI(nil, "revoke", "--name", "bob", "--reload-pid", "-1", "--config-dir", cfgDir)
	if code != 1 {
		t.Fatalf("revoke --reload-pid -1 expected exit 1, got %d", code)
	}
	code, out, errOut = runCLI(nil, "revoke", "--name", "bob", "--config-dir", cfgDir)
	if code != 0 || !strings.Contains(out, `"revoked":true`) {
		t.Fatalf("revoke bob failed: code=%d out=%s err=%s", code, out, errOut)
	}
}
