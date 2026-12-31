//go:build unix

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
)

func TestKeyImportPubRoundTripAndKnownBadControl6e(t *testing.T) {
	dir, err := os.MkdirTemp("", "alchat-imp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfgA := filepath.Join(dir, "cfgA")
	cfgB := filepath.Join(dir, "cfgB")

	passA := "SYNTH_IMPORT_PASS_A_1122"
	passB := "SYNTH_IMPORT_PASS_B_3344"

	runCLI := func(stdin string, extraEnv map[string]string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		var inBuf bytes.Buffer
		inBuf.WriteString(stdin)
		code := RunKey(args, IO{
			Stdin:  &inBuf,
			Stdout: &stdout,
			Stderr: &stderr,
			LookupEnv: func(k string) (string, bool) {
				if extraEnv != nil {
					v, ok := extraEnv[k]
					return v, ok
				}
				return "", false
			},
		})
		return code, stdout.String(), stderr.String()
	}

	// Provision alice on Host A and bob on Host B.
	if code, _, errOut := runCLI("", map[string]string{auth.EnvPassphrase: passA},
		"gen", "--name", "alice", "--harness", "claude-code", "--config-dir", cfgA, "--json"); code != 0 {
		t.Fatalf("key gen alice failed (%d): %s", code, errOut)
	}
	if code, _, errOut := runCLI("", map[string]string{auth.EnvPassphrase: passB},
		"gen", "--name", "bob", "--harness", "codex", "--rooms", "proj-*", "--config-dir", cfgB, "--json"); code != 0 {
		t.Fatalf("key gen bob failed (%d): %s", code, errOut)
	}

	// Export bob public JSON from Host B.
	code, bobExportJSON, errOut := runCLI("", nil, "export-pub", "--name", "bob", "--config-dir", cfgB, "--json")
	if code != 0 {
		t.Fatalf("export-pub bob failed (%d): %s", code, errOut)
	}

	regPathA := auth.RegistryPath(cfgA)
	beforeReg, err := auth.LoadRegistry(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	initialHash := beforeReg.PolicyHash()

	// 1. Known-Bad Control 6e: malformed, invalid key/pubkey, symlink --file,
	// unsafe configDir, private-key/encrypted-keystore payloads MUST fail closed
	// with exit 1 and ZERO authorized_keys.json mutation.
	bobEncRaw, err := os.ReadFile(filepath.Join(cfgB, auth.KeysSubdir, "bob.key.enc"))
	if err != nil {
		t.Fatal(err)
	}
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"

	pubFileValid := filepath.Join(dir, "bob-pub.json")
	if err := os.WriteFile(pubFileValid, []byte(bobExportJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	pubSymlink := filepath.Join(dir, "bob-pub-link.json")
	if err := os.Symlink(pubFileValid, pubSymlink); err != nil {
		t.Fatal(err)
	}

	var exported struct {
		PublicKeyB64 string `json:"public_key_b64"`
	}
	if err := json.Unmarshal([]byte(bobExportJSON), &exported); err != nil {
		t.Fatal(err)
	}

	badCases := []struct {
		name    string
		stdin   string
		args    []string
		wantSub string
	}{
		{"missing_source", "", []string{"import-pub", "--name", "bob", "--config-dir", cfgA}, "required"},
		{"conflicting_stdin_file", bobExportJSON, []string{"import-pub", "--stdin", "--file", pubFileValid, "--config-dir", cfgA}, "cannot be combined"},
		{"conflicting_stdin_pubkey", bobExportJSON, []string{"import-pub", "--stdin", "--pub-key", exported.PublicKeyB64, "--config-dir", cfgA}, "cannot be combined"},
		{"conflicting_name_key_id", "", []string{"import-pub", "--file", pubFileValid, "--name", "bob", "--key-id", "other", "--config-dir", cfgA}, "must match"},
		{"malformed_json_stdin", `{"key_id":"bob"`, []string{"import-pub", "--stdin", "--config-dir", cfgA}, "invalid"},
		{"invalid_key_id_flag", "", []string{"import-pub", "--name", "../bad", "--pub-key", exported.PublicKeyB64, "--config-dir", cfgA}, "invalid key_id"},
		{"bad_base64_pubkey", "", []string{"import-pub", "--key-id", "bob", "--pub-key", "not-base64!", "--config-dir", cfgA}, "malformed"},
		{"short_pubkey", "", []string{"import-pub", "--key-id", "bob", "--pub-key", base64.StdEncoding.EncodeToString([]byte("short")), "--config-dir", cfgA}, "malformed"},
		{"symlink_file", "", []string{"import-pub", "--file", pubSymlink, "--config-dir", cfgA}, "symlink"},
		{"encrypted_keyfile_stdin", string(bobEncRaw), []string{"import-pub", "--stdin", "--config-dir", cfgA}, "refusing private-key or encrypted-keystore field"},
		{"private_key_field_stdin", `{"key_id":"bob","public_key_b64":"` + exported.PublicKeyB64 + `","private_key":"secret"}`, []string{"import-pub", "--stdin", "--config-dir", cfgA}, "private_key"},
		{"seed_field_stdin", `{"key_id":"bob","public_key_b64":"` + exported.PublicKeyB64 + `","seed":"secret"}`, []string{"import-pub", "--stdin", "--config-dir", cfgA}, "seed"},
		{"salt_nonce_ciphertext_stdin", `{"key_id":"bob","public_key_b64":"` + exported.PublicKeyB64 + `","ciphertext":"a","salt":"b","nonce":"c"}`, []string{"import-pub", "--stdin", "--config-dir", cfgA}, "refusing"},
		{"pem_header_stdin", pemHeader + "\nAAAA\n", []string{"import-pub", "--stdin", "--config-dir", cfgA}, "PEM private key"},
		{"pem_header_pubkey_flag", "", []string{"import-pub", "--name", "bob", "--pub-key", pemHeader, "--config-dir", cfgA}, "PEM private key"},
		{"wait_applied_without_reload_pid", bobExportJSON, []string{"import-pub", "--stdin", "--wait-applied", "--key", "alice", "--config-dir", cfgA}, "--reload-pid"},
	}

	for _, tc := range badCases {
		t.Run("6e/"+tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(tc.stdin, nil, tc.args...)
			if code != 1 {
				t.Fatalf("%s: expected exit 1, got %d (out=%s err=%s)", tc.name, code, out, errOut)
			}
			if tc.wantSub != "" && !strings.Contains(strings.ToLower(errOut), strings.ToLower(tc.wantSub)) {
				t.Fatalf("%s: stderr %q missing %q", tc.name, errOut, tc.wantSub)
			}
			regNow, lErr := auth.LoadRegistry(cfgA)
			if lErr != nil {
				t.Fatalf("LoadRegistry after %s: %v", tc.name, lErr)
			}
			if regNow.PolicyHash() != initialHash {
				t.Fatalf("%s mutated authorized_keys.json!", tc.name)
			}
		})
	}

	// Unsafe 0755 configDir fails closed.
	unsafeCfg := filepath.Join(dir, "unsafeCfg")
	if err := os.Mkdir(unsafeCfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeCfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(bobExportJSON, nil, "import-pub", "--stdin", "--config-dir", unsafeCfg); code != 1 || !strings.Contains(errOut, "mode") {
		t.Fatalf("expected 0755 configDir to fail closed: code=%d err=%s", code, errOut)
	}

	// 2. Successful round-trip via `--stdin` into Host A.
	code, impOut, errOut := runCLI(bobExportJSON, nil, "import-pub", "--stdin", "--config-dir", cfgA, "--json")
	if code != 0 {
		t.Fatalf("import-pub --stdin failed (%d): %s", code, errOut)
	}
	var impResp keyImportPubOutputJSON
	if err := json.Unmarshal([]byte(impOut), &impResp); err != nil {
		t.Fatalf("unmarshal import-pub JSON: %v\n%s", err, impOut)
	}
	if impResp.Status != "ok" || impResp.KeyID != "bob" || !impResp.DiskUpdated || impResp.Unchanged || impResp.PublicKeyB64 != exported.PublicKeyB64 {
		t.Fatalf("unexpected import-pub response: %+v", impResp)
	}
	if _, statErr := os.Lstat(filepath.Join(cfgA, auth.KeysSubdir, "bob.key.enc")); !os.IsNotExist(statErr) {
		t.Fatalf("import-pub must NEVER create local private keyfile bob.key.enc (err=%v)", statErr)
	}
	if fi, statErr := os.Lstat(regPathA); statErr != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys.json mode = %v (err=%v), want 0600", fi, statErr)
	}

	// 3. Idempotent re-import returns unchanged=true, disk_updated=false.
	code, idemOut, errOut := runCLI("", nil, "import-pub", "--file", pubFileValid, "--config-dir", cfgA, "--json")
	if code != 0 {
		t.Fatalf("idempotent import-pub --file failed (%d): %s", code, errOut)
	}
	var idemResp keyImportPubOutputJSON
	if err := json.Unmarshal([]byte(idemOut), &idemResp); err != nil {
		t.Fatal(err)
	}
	if !idemResp.Unchanged || idemResp.DiskUpdated {
		t.Fatalf("expected unchanged=true disk_updated=false, got: %+v", idemResp)
	}

	// 4. Control 6e duplicate conflicting public key & revoked entry fail closed without --force.
	otherKP, err := auth.GenerateKeyPair("bob", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	otherPubB64 := base64.StdEncoding.EncodeToString(otherKP.PublicKey)
	hashBeforeDup := func() string {
		r, err := auth.LoadRegistry(cfgA)
		if err != nil {
			t.Fatal(err)
		}
		return r.PolicyHash()
	}()
	if code, _, errOut := runCLI("", nil, "import-pub", "--name", "bob", "--pub-key", otherPubB64, "--config-dir", cfgA); code != 1 || !strings.Contains(errOut, "different public key") {
		t.Fatalf("expected conflicting key to fail closed: code=%d err=%s", code, errOut)
	}
	if r, _ := auth.LoadRegistry(cfgA); r.PolicyHash() != hashBeforeDup {
		t.Fatal("conflicting import-pub mutated authorized_keys.json")
	}

	// Revoke bob on Host A, then verify import-pub refuses silent un-revocation.
	if code, _, errOut := runCLI("", nil, "revoke", "--name", "bob", "--config-dir", cfgA); code != 0 {
		t.Fatalf("revoke bob failed (%d): %s", code, errOut)
	}
	hashRevoked := func() string {
		r, err := auth.LoadRegistry(cfgA)
		if err != nil {
			t.Fatal(err)
		}
		return r.PolicyHash()
	}()
	if code, _, errOut := runCLI(bobExportJSON, nil, "import-pub", "--stdin", "--config-dir", cfgA); code != 1 || !strings.Contains(errOut, "revoked") {
		t.Fatalf("expected revoked import-pub without --force to fail closed: code=%d err=%s", code, errOut)
	}
	if r, _ := auth.LoadRegistry(cfgA); r.PolicyHash() != hashRevoked {
		t.Fatal("revoked import-pub mutated authorized_keys.json")
	}

	// Explicit --force overwrites revoked entry with new key & rooms.
	if code, out, errOut := runCLI("", nil, "import-pub", "--key-id", "bob", "--pub-key", otherPubB64, "--harness", "codex", "--rooms", "ops-*", "--force", "--config-dir", cfgA, "--human"); code != 0 {
		t.Fatalf("import-pub --force failed (%d): out=%s err=%s", code, out, errOut)
	} else if !strings.Contains(out, "Imported public key bob") || !strings.Contains(out, "ops-*") {
		t.Fatalf("unexpected --human output:\n%s", out)
	}

	// 5. `--reload-pid --wait-applied` SIGHUP hash verification against live in-process server.
	verifier, err := auth.NewVerifierFromDir(cfgA, auth.VerifierConfig{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := hub.New(hub.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "imp.sock")
	ln, err := uds.Listen(uds.ListenOptions{SocketPath: sockPath})
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	srv, err := grpcserver.New(grpcserver.Config{
		Hub:       h,
		Verifier:  verifier,
		Version:   "0.1.0-beta.1",
		Endpoints: []string{"unix://" + sockPath},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("grpcserver.New: %v", err)
	}
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-srvDone
	})

	sighupCh := make(chan os.Signal, 4)
	signal.Notify(sighupCh, syscall.SIGHUP)
	stopReload := make(chan struct{})
	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		for {
			select {
			case <-sighupCh:
				_ = verifier.Reload()
			case <-stopReload:
				return
			}
		}
	}()
	t.Cleanup(func() {
		signal.Stop(sighupCh)
		close(stopReload)
		<-reloadDone
	})

	kpC, err := auth.GenerateKeyPair("charlie", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	charliePubB64 := base64.StdEncoding.EncodeToString(ed25519.PublicKey(kpC.PublicKey))
	code, waitOut, errOut := runCLI("", map[string]string{auth.EnvPassphrase: passA},
		"import-pub", "--name", "charlie", "--pub-key", charliePubB64, "--rooms", "general",
		"--config-dir", cfgA, "--socket", sockPath, "--key", "alice",
		"--reload-pid", strconv.Itoa(os.Getpid()), "--wait-applied", "--wait-timeout", "2s", "--json")
	if code != 0 {
		t.Fatalf("import-pub --wait-applied failed (%d): out=%s err=%s", code, waitOut, errOut)
	}
	var waitResp keyImportPubOutputJSON
	if err := json.Unmarshal([]byte(waitOut), &waitResp); err != nil {
		t.Fatalf("unmarshal --wait-applied JSON: %v\n%s", err, waitOut)
	}
	if waitResp.Status != "ok" || !waitResp.DiskUpdated || !waitResp.ReloadSignaled || !waitResp.WaitApplied || !waitResp.Applied {
		t.Fatalf("unexpected --wait-applied response: %+v", waitResp)
	}
	if waitResp.ObservedHash != waitResp.ExpectedHash || waitResp.RegistryGeneration != 2 || waitResp.RegistryLoadedAt == "" {
		t.Fatalf("unexpected hash/gen in --wait-applied: %+v", waitResp)
	}
}
