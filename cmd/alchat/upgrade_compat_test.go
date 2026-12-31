package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/cli"
)

func buildVersionedAlchat(t *testing.T, outPath, version string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-X main.Version="+version, "-o", outPath, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOMAXPROCS=2")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s (%s): %v\n%s", outPath, version, err, out)
	}
}

func atomicReplaceFile(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o755); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatalf("rename %s -> %s: %v", tmp, dst, err)
	}
}

func readFileBytesStrict(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func TestLiveUpgradeRollbackAndKnownBadControl6c(t *testing.T) {
	dir := shortTestDir(t)
	buildDir := t.TempDir()

	betaSrcBin := filepath.Join(buildDir, "alchat-beta")
	gaSrcBin := filepath.Join(buildDir, "alchat-ga")
	buildVersionedAlchat(t, betaSrcBin, "v0.1.0-beta.1")
	buildVersionedAlchat(t, gaSrcBin, "v0.1.0-rc.0-test")

	homeDir := filepath.Join(dir, "home")
	cfgDir := filepath.Join(dir, "cfg")
	binDir := filepath.Join(dir, "bin")
	fakeBin := filepath.Join(dir, "fake-harnesses")
	sockPath := filepath.Join(dir, "live.sock")
	for _, d := range []string{homeDir, cfgDir, binDir, fakeBin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	writeSyntheticExec(t, fakeBin, "claude")
	writeSyntheticExec(t, fakeBin, "codex")

	liveBin := filepath.Join(binDir, "alchat")
	atomicReplaceFile(t, betaSrcBin, liveBin)

	pass := "SYNTH_COMPAT_6C_PASSPHRASE_4455"
	passFile := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(passFile, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wsFile := filepath.Join(dir, "ws.pass")
	if err := os.WriteFile(wsFile, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := makeIsolatedEnv(homeDir, binDir+":"+fakeBin,
		auth.EnvPassphraseFile+"="+passFile,
	)

	// 1. Initialize Beta host with claude-code + codex, embedded skills, and workstation unlock.
	initBeta := exec.Command(liveBin, "init", "--non-interactive", "--all-detected",
		"--workstation-unlock-file", wsFile, "--config-dir", cfgDir, "--json")
	initBeta.Env = env
	if out, err := initBeta.CombinedOutput(); err != nil {
		t.Fatalf("beta init failed: %v\n%s", err, out)
	}

	cfgJSONPath := filepath.Join(cfgDir, "config.json")
	cfgJSONSeed := []byte("{\"max_rooms\": 64}\n")
	if err := os.WriteFile(cfgJSONPath, cfgJSONSeed, 0o600); err != nil {
		t.Fatal(err)
	}

	// Locally modify one managed skill file (manifest hash drift).
	editedSkillPath := filepath.Join(homeDir, ".claude", "skills", "al-chat-ops", "SKILL.md")
	editedMarker := "\n# LOCAL_SKILL_EDIT_KEEP\n"
	origSkillBytes := readFileBytesStrict(t, editedSkillPath)
	if err := os.WriteFile(editedSkillPath, append(origSkillBytes, []byte(editedMarker)...), 0o600); err != nil {
		t.Fatal(err)
	}
	editedSkillBytes := readFileBytesStrict(t, editedSkillPath)

	authKeysBefore := readFileBytesStrict(t, filepath.Join(cfgDir, auth.AuthorizedKeysFile))
	claudeKeyBefore := readFileBytesStrict(t, filepath.Join(cfgDir, auth.KeysSubdir, "claude-code.key.enc"))
	clientJSONBefore := readFileBytesStrict(t, filepath.Join(cfgDir, auth.ClientConfigFile))

	// 2. Start live v0.1.0-beta.1 daemon.
	var activeServe *exec.Cmd
	startDaemon := func() *exec.Cmd {
		cmd := exec.Command(liveBin, "serve", "--config-dir", cfgDir, "--socket", sockPath, "--log-format", "json")
		cmd.Env = makeIsolatedEnv(homeDir, binDir)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start daemon: %v", err)
		}
		waitForServing(t, sockPath, 5*time.Second)
		activeServe = cmd
		return cmd
	}
	stopDaemon := func(cmd *exec.Cmd) {
		if cmd == nil || cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		if activeServe == cmd {
			activeServe = nil
		}
	}
	t.Cleanup(func() {
		stopDaemon(activeServe)
	})

	betaServe := startDaemon()
	betaPID := betaServe.Process.Pid

	// Post buffered messages and establish a workspace --cursor-file on epoch1.
	for _, msg := range []string{"beta-msg-1", "beta-msg-2"} {
		say := exec.Command(liveBin, "say", "--config-dir", cfgDir, "--socket", sockPath,
			"--key", "claude-code", "--room", "upgrade-room", "--json", msg)
		say.Env = makeIsolatedEnv(homeDir, binDir)
		if out, err := say.CombinedOutput(); err != nil {
			t.Fatalf("beta say %q failed: %v\n%s", msg, err, out)
		}
	}

	cursorPath := filepath.Join(dir, "observer.cursor.json")
	wait1 := exec.Command(liveBin, "wait", "--config-dir", cfgDir, "--socket", sockPath,
		"--key", "codex", "--room", "upgrade-room", "--cursor-file", cursorPath,
		"--since", "0", "--timeout", "1s", "--json")
	wait1.Env = makeIsolatedEnv(homeDir, binDir)
	wait1Out, err := wait1.CombinedOutput()
	if err != nil {
		t.Fatalf("beta wait1 failed: %v\n%s", err, wait1Out)
	}
	var wait1Resp struct {
		Status   string `json:"status"`
		EpochID  string `json:"epoch_id"`
		Messages []struct {
			Seq  uint64 `json:"seq"`
			Text string `json:"text"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(wait1Out, &wait1Resp); err != nil {
		t.Fatalf("unmarshal wait1: %v\n%s", err, wait1Out)
	}
	if wait1Resp.Status != "ok" || len(wait1Resp.Messages) != 2 || wait1Resp.EpochID == "" {
		t.Fatalf("unexpected wait1Resp: %+v", wait1Resp)
	}
	epoch1 := wait1Resp.EpochID
	cursorBeforeRestart := readFileBytesStrict(t, cursorPath)

	// 3. Upgrade binary to GA candidate WITHOUT restarting the live Beta daemon,
	//    and reconcile embedded skills (`--skills-only`).
	atomicReplaceFile(t, gaSrcBin, liveBin)

	skillsCmd := exec.Command(liveBin, "init", "--non-interactive", "--skills-only", "--json")
	skillsCmd.Env = makeIsolatedEnv(homeDir, binDir)
	skillsOut, err := skillsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GA init --skills-only failed: %v\n%s", err, skillsOut)
	}
	if !strings.Contains(string(skillsOut), "preserved_modified") {
		t.Fatalf("expected preserved_modified in skills-only output:\n%s", skillsOut)
	}

	// Verify locally edited skill file & ~/.config/alchat/ state preserved verbatim.
	if !bytes.Equal(readFileBytesStrict(t, editedSkillPath), editedSkillBytes) {
		t.Fatalf("locally modified skill file was overwritten during upgrade")
	}
	if !bytes.Equal(readFileBytesStrict(t, filepath.Join(cfgDir, auth.AuthorizedKeysFile)), authKeysBefore) {
		t.Fatalf("authorized_keys.json changed during upgrade")
	}
	if !bytes.Equal(readFileBytesStrict(t, filepath.Join(cfgDir, auth.KeysSubdir, "claude-code.key.enc")), claudeKeyBefore) {
		t.Fatalf("claude-code.key.enc changed during upgrade")
	}
	if !bytes.Equal(readFileBytesStrict(t, filepath.Join(cfgDir, auth.ClientConfigFile)), clientJSONBefore) {
		t.Fatalf("client.json changed during upgrade")
	}
	if !bytes.Equal(readFileBytesStrict(t, cfgJSONPath), cfgJSONSeed) {
		t.Fatalf("config.json changed during upgrade")
	}

	// Verify active Beta daemon PID, epoch_id, and buffered room messages stayed intact.
	if err := syscall.Kill(betaPID, 0); err != nil {
		t.Fatalf("Beta daemon PID %d died across binary upgrade: %v", betaPID, err)
	}
	statusCmd := exec.Command(liveBin, "status", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json")
	statusCmd.Env = makeIsolatedEnv(homeDir, binDir)
	statusOut, err := statusCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GA CLI status against Beta daemon failed: %v\n%s", err, statusOut)
	}
	var stResp struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		EpochID string `json:"epoch_id"`
	}
	if err := json.Unmarshal(statusOut, &stResp); err != nil {
		t.Fatalf("unmarshal status: %v\n%s", err, statusOut)
	}
	if stResp.Version != "v0.1.0-beta.1" || stResp.EpochID != epoch1 {
		t.Fatalf("expected live Beta daemon version=v0.1.0-beta.1 epoch=%s, got %+v", epoch1, stResp)
	}

	readCmd := exec.Command(liveBin, "read", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "upgrade-room", "--since", "0", "--json")
	readCmd.Env = makeIsolatedEnv(homeDir, binDir)
	readOut, err := readCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GA CLI read against Beta daemon failed: %v\n%s", err, readOut)
	}
	if !strings.Contains(string(readOut), "beta-msg-1") || !strings.Contains(string(readOut), "beta-msg-2") {
		t.Fatalf("buffered messages missing after binary upgrade:\n%s", readOut)
	}

	// `alchat doctor --json` MUST surface CLI/daemon version drift cleanly (`status: "fail"`, exit 1).
	docDriftCmd := exec.Command(liveBin, "doctor", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json")
	docDriftCmd.Env = makeIsolatedEnv(homeDir, binDir)
	docDriftOut, err := docDriftCmd.CombinedOutput()
	driftExit, ok := err.(*exec.ExitError)
	if !ok || driftExit.ExitCode() != 1 {
		t.Fatalf("expected doctor exit 1 during version drift, got err=%v\n%s", err, docDriftOut)
	}
	var docDrift cli.DoctorOutput
	if err := json.Unmarshal(docDriftOut, &docDrift); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\n%s", err, docDriftOut)
	}
	if docDrift.CLIVersion != "v0.1.0-rc.0-test" || docDrift.Status != "fail" {
		t.Fatalf("unexpected docDrift envelope: %+v", docDrift)
	}
	var driftCheck cli.DoctorCheck
	for _, c := range docDrift.Checks {
		if c.ID == "cli_daemon_version_drift" {
			driftCheck = c
			break
		}
	}
	if driftCheck.Status != cli.DoctorFail ||
		!strings.Contains(driftCheck.Summary+driftCheck.Detail, "v0.1.0-beta.1") ||
		!strings.Contains(driftCheck.Summary+driftCheck.Detail, "v0.1.0-rc.0-test") {
		t.Fatalf("unexpected cli_daemon_version_drift check: %+v", driftCheck)
	}

	// Known-Bad Control 6c pre-restart check: cursor still matches epoch1 -> exit 0.
	preRestartRead := exec.Command(liveBin, "read", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "upgrade-room", "--cursor-file", cursorPath, "--json")
	preRestartRead.Env = makeIsolatedEnv(homeDir, binDir)
	if out, err := preRestartRead.CombinedOutput(); err != nil {
		t.Fatalf("pre-restart cursor read should exit 0 (same epoch), got %v\n%s", err, out)
	}

	// 4. Controlled daemon restart onto GA binary -> rotates epoch_id cleanly and triggers exit 3 reset on stale cursor.
	stopDaemon(betaServe)
	gaServe := startDaemon()

	staleWait := exec.Command(liveBin, "wait", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex",
		"--room", "upgrade-room", "--cursor-file", cursorPath, "--timeout", "1s", "--json")
	staleWait.Env = makeIsolatedEnv(homeDir, binDir)
	staleWaitOut, staleErr := staleWait.CombinedOutput()
	exitErr, ok := staleErr.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 3 {
		t.Fatalf("expected exit 3 on stale post-restart cursor, got err=%v\n%s", staleErr, staleWaitOut)
	}
	var resetResp struct {
		Status      string `json:"status"`
		EpochID     string `json:"epoch_id"`
		CursorReset bool   `json:"cursor_reset"`
	}
	if err := json.Unmarshal(staleWaitOut, &resetResp); err != nil {
		t.Fatalf("unmarshal staleWait: %v\n%s", err, staleWaitOut)
	}
	if resetResp.Status != "reset" || !resetResp.CursorReset || resetResp.EpochID == "" || resetResp.EpochID == epoch1 {
		t.Fatalf("unexpected resetResp: %+v (epoch1=%s)", resetResp, epoch1)
	}
	if !bytes.Equal(readFileBytesStrict(t, cursorPath), cursorBeforeRestart) {
		t.Fatalf("cursor file must remain untouched on reset")
	}

	// Doctor version drift clears after controlled restart.
	docAlignedCmd := exec.Command(liveBin, "doctor", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json")
	docAlignedCmd.Env = makeIsolatedEnv(homeDir, binDir)
	docAlignedOut, err := docAlignedCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("doctor after restart failed: %v\n%s", err, docAlignedOut)
	}
	var docAligned cli.DoctorOutput
	if err := json.Unmarshal(docAlignedOut, &docAligned); err != nil {
		t.Fatalf("unmarshal aligned doctor: %v", err)
	}
	for _, c := range docAligned.Checks {
		if c.ID == "cli_daemon_version_drift" && c.Status != cli.DoctorPass {
			t.Fatalf("expected cli_daemon_version_drift pass after restart, got %+v", c)
		}
	}

	// 5. Binary rollback to v0.1.0-beta.1 succeeds cleanly against existing state.
	atomicReplaceFile(t, betaSrcBin, liveBin)

	verCmd := exec.Command(liveBin, "version")
	if verOut, err := verCmd.Output(); err != nil || strings.TrimSpace(string(verOut)) != "alchat v0.1.0-beta.1" {
		t.Fatalf("rollback version = %q err=%v", string(verOut), err)
	}
	rbSay := exec.Command(liveBin, "say", "--config-dir", cfgDir, "--socket", sockPath, "--key", "claude-code",
		"--room", "upgrade-room", "--json", "rollback-ok")
	rbSay.Env = makeIsolatedEnv(homeDir, binDir)
	if out, err := rbSay.CombinedOutput(); err != nil {
		t.Fatalf("rollback Beta CLI say against GA daemon failed: %v\n%s", err, out)
	}

	stopDaemon(gaServe)
	rbServe := startDaemon()
	rbStatus := exec.Command(liveBin, "status", "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json")
	rbStatus.Env = makeIsolatedEnv(homeDir, binDir)
	rbStatusOut, err := rbStatus.CombinedOutput()
	if err != nil {
		t.Fatalf("rollback daemon status failed: %v\n%s", err, rbStatusOut)
	}
	if !strings.Contains(string(rbStatusOut), `"version":"v0.1.0-beta.1"`) {
		t.Fatalf("unexpected rollback daemon status:\n%s", rbStatusOut)
	}
	stopDaemon(rbServe)
}
