package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
)

func TestFR53RealBinaryExportImportPubWaitAppliedAndInitPairing(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)

	homeA := filepath.Join(dir, "homeA")
	homeB := filepath.Join(dir, "homeB")
	cfgA := filepath.Join(dir, "cfgA")
	cfgB := filepath.Join(dir, "cfgB")
	fakeBin := filepath.Join(dir, "bin")
	sockA := filepath.Join(dir, "a.sock")

	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")

	passA := "SYNTH_FR53_HOSTA_PASS_1122"
	passB := "SYNTH_FR53_HOSTB_PASS_3344"
	passFileA := filepath.Join(dir, "passA.txt")
	passFileB := filepath.Join(dir, "passB.txt")
	if err := os.WriteFile(passFileA, []byte(passA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passFileB, []byte(passB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize Host A with claude-code and Host B with codex.
	initA := exec.Command(bin, "init", "--non-interactive", "--harnesses", "claude-code", "--no-skills", "--config-dir", cfgA, "--json")
	initA.Env = makeIsolatedEnv(homeA, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFileA)
	if out, err := initA.CombinedOutput(); err != nil {
		t.Fatalf("init Host A failed: %v\n%s", err, string(out))
	}

	initB := exec.Command(bin, "init", "--non-interactive", "--harnesses", "codex", "--no-skills", "--config-dir", cfgB, "--json")
	initB.Env = makeIsolatedEnv(homeB, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFileB)
	if out, err := initB.CombinedOutput(); err != nil {
		t.Fatalf("init Host B failed: %v\n%s", err, string(out))
	}

	// 2. Start live authenticated `alchat serve` on Host A.
	stderrBuf := &lockedBuffer{}
	serveCmd := exec.Command(bin, "serve", "--config-dir", cfgA, "--socket", sockA, "--log-format", "json")
	serveCmd.Stderr = stderrBuf
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start serve Host A: %v", err)
	}
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			_ = serveCmd.Wait()
		}
	})
	waitForServing(t, sockA, 5*time.Second)

	// 3. Export Host B's codex public key via `alchat key export-pub --json` and
	//    pipe it directly into Host A's `alchat key import-pub --stdin --reload-pid <pid> --wait-applied`.
	expCmd := exec.Command(bin, "key", "export-pub", "--name", "codex", "--config-dir", cfgB, "--json")
	expOut, err := expCmd.Output()
	if err != nil {
		t.Fatalf("export-pub Host B codex failed: %v", err)
	}

	impCmd := exec.Command(bin, "key", "import-pub", "--stdin",
		"--config-dir", cfgA, "--socket", sockA, "--key", "claude-code",
		"--reload-pid", strconv.Itoa(serveCmd.Process.Pid), "--wait-applied", "--wait-timeout", "3s", "--json")
	impCmd.Env = makeIsolatedEnv(homeA, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFileA)
	impCmd.Stdin = bytes.NewReader(expOut)
	var impStdout, impStderr bytes.Buffer
	impCmd.Stdout = &impStdout
	impCmd.Stderr = &impStderr
	if err := impCmd.Run(); err != nil {
		t.Fatalf("import-pub --stdin --wait-applied failed: %v\nstdout:\n%s\nstderr:\n%s", err, impStdout.String(), impStderr.String())
	}

	var impResp struct {
		Status             string `json:"status"`
		KeyID              string `json:"key_id"`
		DiskUpdated        bool   `json:"disk_updated"`
		ReloadSignaled     bool   `json:"reload_signaled"`
		WaitApplied        bool   `json:"wait_applied"`
		Applied            bool   `json:"applied"`
		ExpectedHash       string `json:"expected_registry_hash"`
		ObservedHash       string `json:"observed_registry_hash"`
		RegistryGeneration uint64 `json:"registry_generation"`
	}
	if err := json.Unmarshal(impStdout.Bytes(), &impResp); err != nil {
		t.Fatalf("parse import-pub JSON: %v\n%s", err, impStdout.String())
	}
	if impResp.Status != "ok" || impResp.KeyID != "codex" || !impResp.DiskUpdated || !impResp.ReloadSignaled || !impResp.WaitApplied || !impResp.Applied {
		t.Fatalf("unexpected import-pub --wait-applied JSON: %+v", impResp)
	}
	if impResp.ObservedHash != impResp.ExpectedHash || impResp.RegistryGeneration != 2 {
		t.Fatalf("unexpected hash/generation after import-pub: %+v", impResp)
	}
	// Confirm Host A has ZERO private keyfile for codex!
	if _, statErr := os.Lstat(filepath.Join(cfgA, auth.KeysSubdir, "codex.key.enc")); !os.IsNotExist(statErr) {
		t.Fatalf("Host A must NOT have codex.key.enc (err=%v)", statErr)
	}

	// 4. Authenticate directly against Host A's live daemon using Host B's private
	//    key (`ALCHAT_CONFIG_DIR=cfgB --key codex --socket sockA`)!
	sayB := exec.Command(bin, "say", "--socket", sockA, "--config-dir", cfgB, "--key", "codex",
		"--room", "pairing", "--from", "remote-codex", "--json", "hello from host B")
	sayB.Env = makeIsolatedEnv(homeB, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFileB)
	sayBOut, err := sayB.CombinedOutput()
	if err != nil {
		t.Fatalf("authenticated say from Host B key failed: %v\n%s", err, string(sayBOut))
	}

	readA := exec.Command(bin, "read", "--socket", sockA, "--config-dir", cfgA, "--key", "claude-code",
		"--room", "pairing", "--since", "0", "--human")
	readA.Env = makeIsolatedEnv(homeA, fakeBin, "ALCHAT_PASSPHRASE_FILE="+passFileA)
	readAOut, err := readA.CombinedOutput()
	if err != nil {
		t.Fatalf("Host A read failed: %v\n%s", err, string(readAOut))
	}
	if !strings.Contains(string(readAOut), "remote-codex [key:codex]: hello from host B") {
		t.Fatalf("expected [key:codex] origin attribution in Host A read:\n%s", string(readAOut))
	}

	// 5. Real-binary `alchat init --authorize-key` / `--peer-key` E2E:
	//    authorize claude-code from Host A onto Host B without creating claude-code.key.enc on Host B.
	expACmd := exec.Command(bin, "key", "export-pub", "--name", "claude-code", "--config-dir", cfgA, "--json")
	expAOut, err := expACmd.Output()
	if err != nil {
		t.Fatalf("export-pub Host A claude-code failed: %v", err)
	}
	expAFile := filepath.Join(dir, "hosta-claude.json")
	if err := os.WriteFile(expAFile, expAOut, 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry-run first: zero mutation and zero passphrase needed.
	dryInit := exec.Command(bin, "init", "--non-interactive", "--dry-run", "--no-skills",
		"--authorize-key", expAFile, "--config-dir", cfgB, "--json")
	dryInit.Env = makeIsolatedEnv(homeB, fakeBin)
	dryInitOut, err := dryInit.CombinedOutput()
	if err != nil {
		t.Fatalf("init --dry-run --authorize-key failed: %v\n%s", err, string(dryInitOut))
	}
	if !strings.Contains(string(dryInitOut), `"needs_passphrase":false`) || !strings.Contains(string(dryInitOut), `"authorize_pub"`) {
		t.Fatalf("unexpected init --dry-run --authorize-key output:\n%s", string(dryInitOut))
	}

	// Apply on Host B with ZERO passphrase env!
	applyInit := exec.Command(bin, "init", "--non-interactive", "--no-skills",
		"--authorize-key", expAFile, "--config-dir", cfgB, "--human")
	applyInit.Env = makeIsolatedEnv(homeB, fakeBin)
	applyInitOut, err := applyInit.CombinedOutput()
	if err != nil {
		t.Fatalf("init --authorize-key failed: %v\n%s", err, string(applyInitOut))
	}
	if !strings.Contains(string(applyInitOut), "Authorized 1 peer public key(s)") ||
		!strings.Contains(string(applyInitOut), "alchat key export-pub --name codex --json | ssh <ssh-target> alchat key import-pub --stdin") {
		t.Fatalf("init --human missing authorized summary or 1-line pairing recipe:\n%s", string(applyInitOut))
	}
	if _, statErr := os.Lstat(filepath.Join(cfgB, auth.KeysSubdir, "claude-code.key.enc")); !os.IsNotExist(statErr) {
		t.Fatalf("Host B must NOT have claude-code.key.enc (err=%v)", statErr)
	}

	// 6. Known-Bad Control 6e on real binary:
	//    conflicting key, encrypted keyfile, PEM private key, symlinked file, and malformed JSON
	//    all exit 1 and never mutate authorized_keys.json or echo secrets.
	regB, err := auth.LoadRegistry(cfgB)
	if err != nil {
		t.Fatal(err)
	}
	hashB := regB.PolicyHash()

	symBad := filepath.Join(dir, "sym-hosta.json")
	if err := os.Symlink(expAFile, symBad); err != nil {
		t.Fatal(err)
	}
	kpAlt, _ := auth.GenerateKeyPair("claude-code", time.Now().UTC())
	altPubB64 := base64.StdEncoding.EncodeToString(kpAlt.PublicKey)
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----"

	kbc6e := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"import_pub_symlink", "", []string{"key", "import-pub", "--file", symBad, "--config-dir", cfgB}},
		{"import_pub_enc_keyfile", "", []string{"key", "import-pub", "--file", filepath.Join(cfgA, auth.KeysSubdir, "claude-code.key.enc"), "--config-dir", cfgB}},
		{"import_pub_conflict_dup", "", []string{"key", "import-pub", "--name", "claude-code", "--pub-key", altPubB64, "--config-dir", cfgB}},
		{"import_pub_private_key_json", `{"key_id":"newpeer","public_key_b64":"` + altPubB64 + `","private_key":"SYNTH_SECRET_NO_ECHO"}`, []string{"key", "import-pub", "--stdin", "--config-dir", cfgB}},
		{"import_pub_pem_stdin", pemHeader + "\nAAAA\n", []string{"key", "import-pub", "--stdin", "--config-dir", cfgB}},
		{"init_authorize_symlink", "", []string{"init", "--non-interactive", "--no-skills", "--authorize-key", symBad, "--config-dir", cfgB}},
		{"init_peer_key_conflict", "", []string{"init", "--non-interactive", "--no-skills", "--keep-existing", "--peer-key", "claude-code=" + altPubB64, "--config-dir", cfgB}},
		{"init_authorize_enc_keyfile", "", []string{"init", "--non-interactive", "--no-skills", "--authorize-key", filepath.Join(cfgA, auth.KeysSubdir, "claude-code.key.enc"), "--config-dir", cfgB}},
		{"init_peer_key_seed_json", "", []string{"init", "--non-interactive", "--no-skills", "--peer-key", `{"key_id":"newpeer","public_key_b64":"` + altPubB64 + `","seed":"SYNTH_SECRET_NO_ECHO"}`, "--config-dir", cfgB}},
	}
	for _, tc := range kbc6e {
		cmd := exec.Command(bin, tc.args...)
		cmd.Env = makeIsolatedEnv(homeB, fakeBin)
		if tc.stdin != "" {
			cmd.Stdin = strings.NewReader(tc.stdin)
		}
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("Control 6e (%s): expected exit 1, got exit 0:\n%s", tc.name, string(out))
		}
		if strings.Contains(string(out), "SYNTH_SECRET_NO_ECHO") {
			t.Fatalf("SEC-05 VIOLATION in Control 6e (%s): echoed secret:\n%s", tc.name, string(out))
		}
		regAfter, lErr := auth.LoadRegistry(cfgB)
		if lErr != nil {
			t.Fatal(lErr)
		}
		if regAfter.PolicyHash() != hashB {
			t.Fatalf("Control 6e (%s) mutated authorized_keys.json!", tc.name)
		}
	}
}
