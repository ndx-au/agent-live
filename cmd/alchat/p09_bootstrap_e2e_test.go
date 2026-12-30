//go:build unix

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/cli"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/installer"
	"github.com/ndx-au/agent-live/internal/skills"
)

// buildStaticAlchatBinaryInto compiles a standalone CGO_ENABLED=0 alchat
// binary directly into dstPath (an isolated directory outside the repository
// checkout whose cleanup is owned by the test), even when `go test -race`
// runs with CGO enabled.
func buildStaticAlchatBinaryInto(t *testing.T, dstPath string) string {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", dstPath, ".")
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CGO_ENABLED=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "CGO_ENABLED=0")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CGO_ENABLED=0 go build failed: %v\n%s", err, string(out))
	}
	return dstPath
}

// cleanRoomHarnessEnv returns a strictly hermetic environment with ZERO
// ALCHAT_* variables, ZERO XDG_* variables, and ZERO ambient harness markers,
// containing only HOME, PATH, safe OS basics, and explicit caller extras.
func cleanRoomHarnessEnv(homeDir, pathDir string, extra ...string) []string {
	env := []string{
		"HOME=" + homeDir,
		"PATH=" + pathDir,
	}
	for _, k := range []string{"TMPDIR", "TMP", "TEMP", "USER", "LANG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, extra...)
	return env
}

func assertZeroAlchatEnvVars(t *testing.T, label string, env []string) {
	t.Helper()
	for _, kv := range env {
		if strings.HasPrefix(kv, "ALCHAT_") {
			t.Fatalf("%s must contain zero ALCHAT_* env vars, found %q", label, kv)
		}
	}
}

func writeConfigJSONFile(t *testing.T, cfgDir string, payload map[string]any) string {
	t.Helper()
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("marshal config.json: %v", err)
	}
	raw = append(raw, '\n')
	p := filepath.Join(cfgDir, config.DefaultConfigFileName)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatalf("chmod %s: %v", p, err)
	}
	return p
}

// startCleanRoomDaemon starts a detached alchat serve daemon relying solely on
// $HOME/.config/alchat/config.json and authorized_keys.json (zero --socket or
// --config-dir CLI flags, zero ALCHAT_* env vars).
func startCleanRoomDaemon(t *testing.T, binPath, workDir, homeDir, pathDir, expectedSock string) (*exec.Cmd, *lockedBuffer, chan error) {
	t.Helper()
	env := cleanRoomHarnessEnv(homeDir, pathDir)
	assertZeroAlchatEnvVars(t, "daemon env", env)
	cmd := exec.Command(binPath, "serve", "--log-format", "json", "--log-level", "debug", "--drain-timeout", "2s")
	cmd.Dir = workDir
	cmd.Env = env
	stderrBuf := &lockedBuffer{}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start clean-room alchat serve: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Signal(syscall.SIGKILL)
				<-done
			}
		}
	})
	waitForServing(t, expectedSock, 5*time.Second)
	return cmd, stderrBuf, done
}

func runDetachedBinary(t *testing.T, binPath, workDir string, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Dir = workDir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("exec %s %v failed unexpectedly: %v", binPath, args, err)
	return -1, stdout.String(), stderr.String()
}

func assertInstalledEmbeddedSkillsClean(t *testing.T, skillsDir string) {
	t.Helper()
	for _, skillName := range skills.CanonicalNames() {
		skillPath := filepath.Join(skillsDir, skillName, "SKILL.md")
		data, err := os.ReadFile(skillPath)
		if err != nil {
			t.Fatalf("missing canonical skill %s at %s: %v", skillName, skillPath, err)
		}
		if !strings.Contains(string(data), "name: "+skillName) {
			t.Fatalf("skill %s missing frontmatter name", skillPath)
		}
	}
	if _, statErr := os.Lstat(filepath.Join(skillsDir, skills.LegacySkillDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("clean-room embedded install must not create legacy %s/ directory: %v", skills.LegacySkillDir, statErr)
	}
	manifestPath := filepath.Join(skillsDir, skills.ManifestFilename)
	fi, err := os.Stat(manifestPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("manifest %s mode=%v err=%v, want 0600", manifestPath, fi, err)
	}
}

func sha256File(t *testing.T, p string) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return sha256.Sum256(raw)
}

// checkParentRoutingSkillGate validates that an installed harness skills
// directory routes parent/main agents to al-chat-orchestrator FIRST, marks
// al-chat-liaison as delegated-only, and does NOT expose a legacy liaison-first
// alchat/SKILL.md redirect (Known-Bad Control 6f).
func checkParentRoutingSkillGate(skillsDir string) error {
	for _, name := range skills.CanonicalNames() {
		p := filepath.Join(skillsDir, name, "SKILL.md")
		raw, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("missing canonical skill %s: %w", name, err)
		}
		text := string(raw)
		if !strings.Contains(text, "name: "+name) {
			return fmt.Errorf("canonical skill %s missing YAML frontmatter name", name)
		}
	}

	orchRaw, err := os.ReadFile(filepath.Join(skillsDir, "al-chat-orchestrator", "SKILL.md"))
	if err != nil {
		return err
	}
	orchText := string(orchRaw)
	if !strings.Contains(orchText, "START HERE") || !strings.Contains(orchText, "alchat status") {
		return errors.New("al-chat-orchestrator missing START HERE parent routing or pre-delegation alchat status guidance")
	}

	liaisonRaw, err := os.ReadFile(filepath.Join(skillsDir, "al-chat-liaison", "SKILL.md"))
	if err != nil {
		return err
	}
	liaisonLower := strings.ToLower(string(liaisonRaw))
	if !strings.Contains(liaisonLower, "delegated sub-agent only") || !strings.Contains(liaisonLower, "al-chat-orchestrator") {
		return errors.New("al-chat-liaison missing delegated-only guard pointing parent agents to al-chat-orchestrator")
	}

	// If a legacy alchat/SKILL.md is present, fail closed if it redirects
	// liaison-first (or if it is any legacy stub shadowing canonical routing).
	legacyPath := filepath.Join(skillsDir, skills.LegacySkillDir, "SKILL.md")
	if legacyRaw, err := os.ReadFile(legacyPath); err == nil {
		legacyText := string(legacyRaw)
		orchIdx := strings.Index(legacyText, "al-chat-orchestrator")
		liaisonIdx := strings.Index(legacyText, "al-chat-liaison")
		if orchIdx == -1 || liaisonIdx == -1 || liaisonIdx < orchIdx {
			return fmt.Errorf("parent-routing regression: legacy %s routes to al-chat-liaison before al-chat-orchestrator", legacyPath)
		}
		return fmt.Errorf("legacy %s skill directory present alongside canonical 5-skill bundle", skills.LegacySkillDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read legacy skill %s: %w", legacyPath, err)
	}

	return nil
}

// TestP09S06ScenarioAFreshWorkstationZeroCopyPasteBootstrap verifies OPS-06
// fresh workstation zero-copy-paste bootstrap using both the guided interactive
// TTY wizard and a standalone CGO_ENABLED=0 binary copied outside the repo.
func TestP09S06ScenarioAFreshWorkstationZeroCopyPasteBootstrap(t *testing.T) {
	// Part 1: Guided interactive TTY wizard enrolling codex + antigravity with
	// embedded 5-skill bundle + opt-in workstation unlock, verified end-to-end
	// against a real daemon with a fresh zero-ALCHAT_* second harness subprocess.
	t.Run("guided_tty_wizard_and_fresh_second_harness", func(t *testing.T) {
		isoRoot := shortTestDir(t)
		binDir := filepath.Join(isoRoot, "bin")
		homeDir := filepath.Join(isoRoot, "home")
		workDir := filepath.Join(isoRoot, "work")
		for _, d := range []string{binDir, homeDir, workDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		standaloneBin := buildStaticAlchatBinaryInto(t, filepath.Join(binDir, "alchat"))

		// Detect 3 harnesses (codex, antigravity, cursor) and enroll ONLY codex + antigravity.
		writeSyntheticExec(t, binDir, "codex")
		writeSyntheticExec(t, binDir, "agy")
		writeSyntheticExec(t, binDir, "cursor")

		var wizOut, wizErr bytes.Buffer
		stdoutTTY := true
		// Guided 5-response fresh-host wizard:
		// 1: local-only topology
		// codex,antigravity: enroll codex + antigravity (skip cursor)
		// 2: opt-in workstation convenience unlock (creates 0600 workstation.pass + client.json)
		// 3: skip OS service installation
		// y: apply plan
		code := runInit("init", nil, cli.IO{
			Stdin:  strings.NewReader("1\ncodex,antigravity\n2\n3\ny\n"),
			Stdout: &wizOut,
			Stderr: &wizErr,
			LookupEnv: func(k string) (string, bool) {
				if k == "PATH" {
					return binDir, true
				}
				return "", false
			},
			HomeDir:    func() (string, error) { return homeDir, nil },
			IsStdinTTY: func() bool { return true },
			StdoutTTY:  &stdoutTTY,
			PromptTTY: func(string) ([]byte, error) {
				t.Fatal("workstation convenience unlock on fresh host must generate random credential without TTY passphrase prompt")
				return nil, nil
			},
		})
		if code != 0 {
			t.Fatalf("guided TTY wizard exited %d\nstdout:\n%s\nstderr:\n%s", code, wizOut.String(), wizErr.String())
		}
		if !strings.Contains(wizOut.String(), "Equivalent CLI:") || !strings.Contains(wizOut.String(), "--workstation-unlock-file") {
			t.Fatalf("guided TTY wizard output missing equivalent CLI / workstation unlock summary:\n%s", wizOut.String())
		}

		cfgDir := filepath.Join(homeDir, ".config", "alchat")
		credPath := filepath.Join(cfgDir, "workstation.pass")
		secretBytes, err := auth.ReadWorkstationUnlockFile(credPath)
		if err != nil {
			t.Fatalf("ReadWorkstationUnlockFile(%s): %v", credPath, err)
		}
		secretVal := string(secretBytes)
		assertNoSecretLeakInBytes(t, "wizard stdout", wizOut.Bytes(), secretVal, nil)
		assertNoSecretLeakInBytes(t, "wizard stderr", wizErr.Bytes(), secretVal, nil)

		// Verify enrolled harnesses + unselected cursor excluded + embedded skills installed.
		reg, err := auth.LoadRegistry(cfgDir)
		if err != nil {
			t.Fatalf("LoadRegistry: %v", err)
		}
		if _, ok := reg.Get("codex"); !ok {
			t.Fatal("expected codex in authorized_keys.json")
		}
		if _, ok := reg.Get("antigravity"); !ok {
			t.Fatal("expected antigravity in authorized_keys.json")
		}
		if _, ok := reg.Get("cursor"); ok {
			t.Fatal("unselected cursor must NOT appear in authorized_keys.json")
		}
		assertInstalledEmbeddedSkillsClean(t, filepath.Join(homeDir, ".agents", "skills"))
		assertInstalledEmbeddedSkillsClean(t, filepath.Join(homeDir, ".gemini", "antigravity-cli", "skills"))

		// Start real detached alchat serve relying ONLY on <config-dir>/config.json & authorized_keys.json.
		sockPath := filepath.Join(isoRoot, "w.sock")
		writeConfigJSONFile(t, cfgDir, map[string]any{"socket": sockPath})
		_, daemonLogs, _ := startCleanRoomDaemon(t, standaloneBin, workDir, homeDir, binDir, sockPath)

		// Fresh second harness subprocess (codex) with ZERO ALCHAT_* env vars.
		codexMarker := "synth-ops06-wiz-codex-thread-101"
		codexEnv := cleanRoomHarnessEnv(homeDir, binDir, "CODEX_THREAD_ID="+codexMarker)
		assertZeroAlchatEnvVars(t, "fresh codex env", codexEnv)

		// Pre-delegation alchat status --json (zero CLI override flags!).
		stCode, stOut, stErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv, "status", "--json")
		if stCode != 0 {
			t.Fatalf("wizard fresh codex status --json failed (%d): %s", stCode, stErr)
		}
		var st struct {
			Status       string `json:"status"`
			AuthRequired bool   `json:"auth_required"`
			AuthMode     string `json:"auth_mode"`
			RegistryGen  uint64 `json:"registry_generation"`
			RegistryHash string `json:"registry_hash"`
			Client       struct {
				KeyID        string `json:"key_id"`
				KeySource    string `json:"key_source"`
				From         string `json:"from"`
				FromSource   string `json:"from_source"`
				UnlockSource string `json:"unlock_source"`
			} `json:"client"`
		}
		if err := json.Unmarshal([]byte(stOut), &st); err != nil {
			t.Fatalf("unmarshal status JSON: %v\n%s", err, stOut)
		}
		if st.Status != "ok" || !st.AuthRequired || st.AuthMode != "ed25519" || st.RegistryGen < 1 || st.RegistryHash == "" {
			t.Fatalf("unexpected server status: %+v", st)
		}
		if st.Client.KeyID != "codex" || st.Client.KeySource != "runtime" ||
			st.Client.From != "codex" || st.Client.FromSource != "key_id" ||
			st.Client.UnlockSource != "workstation_unlock_file" {
			t.Fatalf("unexpected client status diagnostics: %+v", st.Client)
		}
		for _, forbidden := range []string{secretVal, credPath, filepath.Base(credPath), codexMarker} {
			if strings.Contains(stOut, forbidden) || strings.Contains(stErr, forbidden) {
				t.Fatalf("SEC-07 violation in status --json: leaked %q", forbidden)
			}
		}

		// status --human check (zero secret/path/marker leakage).
		hCode, hOut, hErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv, "status", "--human")
		if hCode != 0 {
			t.Fatalf("wizard fresh codex status --human failed (%d): %s", hCode, hErr)
		}
		wantHuman := "client (local selection): key_id=codex (source=runtime) from=codex (source=key_id) unlock=workstation_unlock_file"
		if !strings.Contains(hOut, wantHuman) {
			t.Fatalf("status --human missing %q:\n%s", wantHuman, hOut)
		}
		for _, forbidden := range []string{secretVal, credPath, filepath.Base(credPath), codexMarker} {
			if strings.Contains(hOut, forbidden) || strings.Contains(hErr, forbidden) {
				t.Fatalf("SEC-07 violation in status --human: leaked %q", forbidden)
			}
		}

		// Full authenticated say, ask (live reply from antigravity), wait, watch, who, leave — ZERO ALCHAT_* env vars!
		bodySentinel := "SYNTH_OPS06_MSG_SENTINEL_192837"
		code, sayOut, sayErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"say", "--room", "ops06-room", bodySentinel)
		if code != 0 {
			t.Fatalf("fresh codex say failed (%d): %s", code, sayErr)
		}
		var sayResp struct {
			Message struct {
				Seq    uint64 `json:"seq"`
				From   string `json:"from"`
				Origin struct {
					KeyID string `json:"key_id"`
				} `json:"origin"`
			} `json:"message"`
		}
		if err := json.Unmarshal([]byte(sayOut), &sayResp); err != nil {
			t.Fatalf("unmarshal say: %v\n%s", err, sayOut)
		}
		if sayResp.Message.Seq != 1 || sayResp.Message.From != "codex" || sayResp.Message.Origin.KeyID != "codex" {
			t.Fatalf("unexpected say response: %+v", sayResp)
		}

		// Verify --human output displays [key:codex] origin badge on read and who.
		code, readHuman, readErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"read", "--room", "ops06-room", "--since", "0", "--human")
		if code != 0 || !strings.Contains(readHuman, "[key:codex]") {
			t.Fatalf("read --human missing [key:codex]: code=%d out=%q err=%q", code, readHuman, readErr)
		}
		code, whoHuman, whoErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"who", "--room", "ops06-room", "--human")
		if code != 0 || !strings.Contains(whoHuman, "[key:codex]") {
			t.Fatalf("who --human missing [key:codex]: code=%d out=%q err=%q", code, whoHuman, whoErr)
		}

		// Live `ask` from codex answered by fresh zero-ALCHAT_* antigravity subprocess.
		agyEnv := cleanRoomHarnessEnv(homeDir, binDir,
			"ANTIGRAVITY_CONVERSATION_ID=synth-ops06-agy-conv-202",
			"ANTIGRAVITY_AGENT=1",
		)
		assertZeroAlchatEnvVars(t, "fresh antigravity env", agyEnv)

		codexCursor := filepath.Join(workDir, "codex-cursor.json")
		type procRes struct {
			code   int
			stdout string
			stderr string
		}
		askCh := make(chan procRes, 1)
		go func() {
			c, o, e := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
				"ask", "--room", "ops06-room", "--cursor-file", codexCursor, "--timeout", "10s",
				"can antigravity confirm readiness?")
			askCh <- procRes{code: c, stdout: o, stderr: e}
		}()

		// Wait deterministically until codex's ask message (seq 2) lands and codex is listening.
		waiterReady := false
		readyDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(readyDeadline) {
			c, o, _ := runDetachedBinary(t, standaloneBin, workDir, agyEnv, "status", "--json")
			if c == 0 && strings.Contains(o, `"active_waiters":1`) {
				waiterReady = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !waiterReady {
			t.Fatal("timed out waiting for fresh codex ask waiter to register")
		}

		code, agySayOut, agySayErr := runDetachedBinary(t, standaloneBin, workDir, agyEnv,
			"say", "--room", "ops06-room", "--to", "codex", "antigravity confirmed ready")
		if code != 0 || !strings.Contains(agySayOut, `"key_id":"antigravity"`) {
			t.Fatalf("fresh antigravity reply failed (%d): out=%s err=%s", code, agySayOut, agySayErr)
		}

		select {
		case ar := <-askCh:
			if ar.code != 0 {
				t.Fatalf("fresh codex ask failed (%d): out=%s err=%s", ar.code, ar.stdout, ar.stderr)
			}
			var askResp struct {
				Status string `json:"status"`
				Posted struct {
					Seq uint64 `json:"seq"`
				} `json:"posted"`
				Messages []struct {
					From   string `json:"from"`
					Text   string `json:"text"`
					Origin struct {
						KeyID string `json:"key_id"`
					} `json:"origin"`
				} `json:"messages"`
			}
			if err := json.Unmarshal([]byte(ar.stdout), &askResp); err != nil {
				t.Fatalf("unmarshal ask: %v\n%s", err, ar.stdout)
			}
			if askResp.Status != "ok" || askResp.Posted.Seq != 2 || len(askResp.Messages) != 1 ||
				askResp.Messages[0].From != "antigravity" || askResp.Messages[0].Origin.KeyID != "antigravity" {
				t.Fatalf("unexpected ask response: %+v", askResp)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for fresh codex ask response")
		}

		// Fresh codex `wait` picks up antigravity's follow-up message cleanly.
		code, _, agyErr2 := runDetachedBinary(t, standaloneBin, workDir, agyEnv,
			"say", "--room", "ops06-room", "follow-up from antigravity")
		if code != 0 {
			t.Fatalf("antigravity follow-up failed (%d): %s", code, agyErr2)
		}
		code, waitOut, waitErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"wait", "--room", "ops06-room", "--cursor-file", codexCursor, "--exclude-self", "--timeout", "3s")
		if code != 0 || !strings.Contains(waitOut, `"follow-up from antigravity"`) || !strings.Contains(waitOut, `"key_id":"antigravity"`) {
			t.Fatalf("fresh codex wait failed (%d): out=%s err=%s", code, waitOut, waitErr)
		}

		// Fresh codex `watch` streams NDJSON with immutable origins and exits cleanly on SIGINT.
		wCmd := exec.Command(standaloneBin, "watch", "--room", "ops06-room", "--since", "0")
		wCmd.Dir = workDir
		wCmd.Env = codexEnv
		wStdout, err := wCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("watch StdoutPipe: %v", err)
		}
		var wStderr bytes.Buffer
		wCmd.Stderr = &wStderr
		if err := wCmd.Start(); err != nil {
			t.Fatalf("start watch: %v", err)
		}
		linesCh := make(chan string, 8)
		go func() {
			sc := bufio.NewScanner(wStdout)
			for sc.Scan() {
				linesCh <- sc.Text()
			}
			close(linesCh)
		}()
		var gotLines []string
		watchDeadline := time.After(5 * time.Second)
		for len(gotLines) < 4 {
			select {
			case line, ok := <-linesCh:
				if !ok {
					t.Fatalf("watch closed early after %d lines: stderr=%s", len(gotLines), wStderr.String())
				}
				gotLines = append(gotLines, line)
			case <-watchDeadline:
				_ = wCmd.Process.Signal(syscall.SIGKILL)
				t.Fatalf("watch timed out after %d lines: stderr=%s", len(gotLines), wStderr.String())
			}
		}
		_ = wCmd.Process.Signal(syscall.SIGINT)
		if err := wCmd.Wait(); err != nil {
			t.Fatalf("watch did not exit cleanly on SIGINT: %v (stderr=%s)", err, wStderr.String())
		}
		joinedWatch := strings.Join(gotLines, "\n")
		if !strings.Contains(joinedWatch, `"key_id":"codex"`) || !strings.Contains(joinedWatch, `"key_id":"antigravity"`) {
			t.Fatalf("watch NDJSON missing expected origin.key_id values:\n%s", joinedWatch)
		}

		// Refresh active working presence via say, then exercise clean leave with zero ALCHAT_* env vars.
		// (watch already drops listening presence cleanly when terminated by SIGINT.)
		code, _, wrapErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"say", "--room", "ops06-room", "--kind", "status", "wrapping up ops06 session")
		if code != 0 {
			t.Fatalf("fresh codex wrap-up say failed (%d): %s", code, wrapErr)
		}
		code, leaveOut, leaveErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"leave", "--room", "ops06-room")
		if code != 0 || !strings.Contains(leaveOut, `"from":"codex"`) || !strings.Contains(leaveOut, `"removed":true`) {
			t.Fatalf("fresh codex leave failed (%d): out=%s err=%s", code, leaveOut, leaveErr)
		}

		// SEC-05 / SEC-07 audit on daemon logs: zero secrets and zero message bodies.
		logs := daemonLogs.String()
		for _, forbidden := range []string{secretVal, bodySentinel, "antigravity confirmed ready"} {
			if strings.Contains(logs, forbidden) {
				t.Fatalf("SEC-05/SEC-07 VIOLATION: daemon log leaked %q", forbidden)
			}
		}
	})

	// Part 2: Detached static CGO_ENABLED=0 binary offline scripted equivalent
	// (`alchat init --non-interactive --harnesses codex,opencode --workstation-unlock-file ...`)
	// with zero repository checkout access.
	t.Run("detached_static_binary_offline_scripted_bootstrap", func(t *testing.T) {
		isoRoot := shortTestDir(t)
		binDir := filepath.Join(isoRoot, "bin")
		homeDir := filepath.Join(isoRoot, "home")
		workDir := filepath.Join(isoRoot, "work")
		for _, d := range []string{binDir, homeDir, workDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		standaloneBin := buildStaticAlchatBinaryInto(t, filepath.Join(binDir, "alchat"))

		cfgDir := filepath.Join(homeDir, ".config", "alchat")
		credPath := filepath.Join(cfgDir, "workstation.pass")
		initEnv := cleanRoomHarnessEnv(homeDir, binDir)
		assertZeroAlchatEnvVars(t, "detached init env", initEnv)

		code, initOut, initErr := runDetachedBinary(t, standaloneBin, workDir, initEnv,
			"init", "--non-interactive",
			"--harnesses", "codex,opencode",
			"--workstation-unlock-file", credPath,
			"--json",
		)
		if code != 0 {
			t.Fatalf("detached offline init failed (%d): out=%s err=%s", code, initOut, initErr)
		}
		var res installer.InstallResult
		if err := json.Unmarshal([]byte(initOut), &res); err != nil {
			t.Fatalf("unmarshal init JSON: %v\n%s", err, initOut)
		}
		if res.Status != "ok" || len(res.Provisioned) != 2 || res.Skills == nil || !res.Skills.Changed || res.WorkstationUnlock == nil {
			t.Fatalf("unexpected detached init result: %+v", res)
		}

		assertInstalledEmbeddedSkillsClean(t, filepath.Join(homeDir, ".agents", "skills"))
		assertInstalledEmbeddedSkillsClean(t, filepath.Join(homeDir, ".config", "opencode", "skills"))

		sockPath := filepath.Join(isoRoot, "d.sock")
		writeConfigJSONFile(t, cfgDir, map[string]any{"socket": sockPath})
		startCleanRoomDaemon(t, standaloneBin, workDir, homeDir, binDir, sockPath)

		openCodeEnv := cleanRoomHarnessEnv(homeDir, binDir, "OPENCODE=1", "OPENCODE_CLIENT=synth-ops06-oc-303")
		assertZeroAlchatEnvVars(t, "fresh opencode env", openCodeEnv)

		code, stOut, stErr := runDetachedBinary(t, standaloneBin, workDir, openCodeEnv, "status", "--json")
		if code != 0 ||
			!strings.Contains(stOut, `"key_id":"opencode"`) ||
			!strings.Contains(stOut, `"key_source":"runtime"`) ||
			!strings.Contains(stOut, `"from":"opencode"`) ||
			!strings.Contains(stOut, `"from_source":"key_id"`) ||
			!strings.Contains(stOut, `"unlock_source":"workstation_unlock_file"`) {
			t.Fatalf("detached opencode status failed (%d): out=%s err=%s", code, stOut, stErr)
		}
		if strings.Contains(stOut, "synth-ops06-oc-303") || strings.Contains(stOut, credPath) {
			t.Fatalf("SEC-07 violation in opencode status: %s", stOut)
		}
	})
}

// TestP09S06ScenarioBHandleRenameContinuityAndAntiSpoofing verifies FR-46
// cross-origin active-handle anti-spoofing and the canonical al-chat-liaison
// handle-rename continuity flow (who -> leave -> preserved cursor -> status
// announce -> skip own prior-handle echo -> peer origin.key_id continuity ->
// persisted new handle across subsequent turns) with zero ALCHAT_* env vars.
func TestP09S06ScenarioBHandleRenameContinuityAndAntiSpoofing(t *testing.T) {
	isoRoot := shortTestDir(t)
	binDir := filepath.Join(isoRoot, "bin")
	homeDir := filepath.Join(isoRoot, "home")
	workDir := filepath.Join(isoRoot, "work")
	for _, d := range []string{binDir, homeDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	standaloneBin := buildStaticAlchatBinaryInto(t, filepath.Join(binDir, "alchat"))

	cfgDir := filepath.Join(homeDir, ".config", "alchat")
	credPath := filepath.Join(cfgDir, "workstation.pass")
	code, _, initErr := runDetachedBinary(t, standaloneBin, workDir, cleanRoomHarnessEnv(homeDir, binDir),
		"init", "--non-interactive", "--harnesses", "codex,antigravity", "--workstation-unlock-file", credPath, "--json")
	if code != 0 {
		t.Fatalf("init failed (%d): %s", code, initErr)
	}

	sockPath := filepath.Join(isoRoot, "b.sock")
	writeConfigJSONFile(t, cfgDir, map[string]any{"socket": sockPath})
	startCleanRoomDaemon(t, standaloneBin, workDir, homeDir, binDir, sockPath)

	peerAEnv := cleanRoomHarnessEnv(homeDir, binDir, "CODEX_THREAD_ID=synth-rename-codex-1")
	peerBEnv := cleanRoomHarnessEnv(homeDir, binDir, "ANTIGRAVITY_CONVERSATION_ID=synth-rename-agy-1", "ANTIGRAVITY_AGENT=1")
	assertZeroAlchatEnvVars(t, "peerA env", peerAEnv)
	assertZeroAlchatEnvVars(t, "peerB env", peerBEnv)

	curA := filepath.Join(workDir, "cursor-peer-a.json")
	curB := filepath.Join(workDir, "cursor-peer-b.json")
	const room = "ops06-room"

	// 1. Peer A (codex) joins with explicit user-assigned handle alpha-one and initializes cursor.
	code, aSay1, aErr1 := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"say", "--room", room, "--from", "alpha-one", "--kind", "chat", "alpha-one joined")
	if code != 0 || !strings.Contains(aSay1, `"from":"alpha-one"`) || !strings.Contains(aSay1, `"key_id":"codex"`) {
		t.Fatalf("peerA initial say failed (%d): out=%s err=%s", code, aSay1, aErr1)
	}
	code, _, readAErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"read", "--room", room, "--tail", "10", "--cursor-file", curA)
	if code != 0 {
		t.Fatalf("peerA initial read failed (%d): %s", code, readAErr)
	}

	// 2. FR-46 Anti-Spoofing: Peer B (antigravity) MUST fail closed (exit 1 / PermissionDenied)
	// attempting to say, wait, or leave as active handle alpha-one held by codex.
	for _, spoofArgs := range [][]string{
		{"say", "--room", room, "--from", "alpha-one", "spoofed post"},
		{"wait", "--room", room, "--from", "alpha-one", "--timeout", "100ms"},
		{"leave", "--room", room, "--from", "alpha-one"},
	} {
		sCode, sOut, sErr := runDetachedBinary(t, standaloneBin, workDir, peerBEnv, spoofArgs...)
		if sCode != 1 {
			t.Fatalf("FR-46 anti-spoofing %s expected exit 1, got %d (out=%q err=%q)", spoofArgs[0], sCode, sOut, sErr)
		}
		if !strings.Contains(sErr, "PermissionDenied") && !strings.Contains(strings.ToLower(sErr), "already held") && !strings.Contains(strings.ToLower(sErr), "active") {
			t.Fatalf("FR-46 anti-spoofing %s missing permission/handle conflict error: %q", spoofArgs[0], sErr)
		}
	}

	// Peer B joins cleanly under beta-two and captures alpha-one's verified origin.key_id.
	code, bSay1, bErr1 := runDetachedBinary(t, standaloneBin, workDir, peerBEnv,
		"say", "--room", room, "--from", "beta-two", "--to", "alpha-one", "hello alpha-one from beta-two")
	if code != 0 || !strings.Contains(bSay1, `"key_id":"antigravity"`) {
		t.Fatalf("peerB initial say failed (%d): out=%s err=%s", code, bSay1, bErr1)
	}
	code, bRead1, bReadErr1 := runDetachedBinary(t, standaloneBin, workDir, peerBEnv,
		"read", "--room", room, "--since", "0", "--cursor-file", curB)
	if code != 0 {
		t.Fatalf("peerB initial read failed (%d): %s", code, bReadErr1)
	}
	var bInitMsgs struct {
		Messages []struct {
			From   string `json:"from"`
			Origin struct {
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(bRead1), &bInitMsgs); err != nil {
		t.Fatalf("unmarshal peerB initial read: %v", err)
	}
	var alphaOrigKeyID string
	for _, m := range bInitMsgs.Messages {
		if m.From == "alpha-one" {
			alphaOrigKeyID = m.Origin.KeyID
		}
		if m.From == "alpha-one" && m.Origin.KeyID != "codex" {
			t.Fatalf("FR-46 violation: spoofed message landed under alpha-one: %+v", m)
		}
	}
	if alphaOrigKeyID != "codex" {
		t.Fatalf("expected alpha-one initial origin.key_id=codex, got %q", alphaOrigKeyID)
	}

	// Peer A posts one final unread message under alpha-one BEFORE leaving (cursor curA
	// stays behind it, exercising the al-chat-liaison "ignore own prior-handle echo" rule!).
	code, _, aErrPre := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"say", "--room", room, "--from", "alpha-one", "final note before rename")
	if code != 0 {
		t.Fatalf("peerA pre-rename say failed (%d): %s", code, aErrPre)
	}

	// 3. Canonical al-chat-liaison handle rename protocol:
	// Step 3a: Collision check via `alchat who`.
	code, whoOut, whoErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv, "who", "--room", room)
	if code != 0 {
		t.Fatalf("who failed (%d): %s", code, whoErr)
	}
	if !strings.Contains(whoOut, `"from":"alpha-one"`) || !strings.Contains(whoOut, `"from":"beta-two"`) || strings.Contains(whoOut, `"from":"alpha-renamed"`) {
		t.Fatalf("unexpected who state before rename:\n%s", whoOut)
	}
	// Attempting to collide with Peer B's active handle beta-two fails closed!
	colCode, _, _ := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"say", "--room", room, "--from", "beta-two", "collision must fail")
	if colCode != 1 {
		t.Fatalf("collision with peerB active handle beta-two expected exit 1, got %d", colCode)
	}

	// Step 3b: Release old handle alpha-one cleanly.
	code, leaveOld, leaveOldErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"leave", "--room", room, "--from", "alpha-one")
	if code != 0 || !strings.Contains(leaveOld, `"from":"alpha-one"`) || !strings.Contains(leaveOld, `"removed":true`) {
		t.Fatalf("leave alpha-one failed (%d): out=%s err=%s", code, leaveOld, leaveOldErr)
	}
	code, whoAfterLeave, _ := runDetachedBinary(t, standaloneBin, workDir, peerAEnv, "who", "--room", room)
	if code != 0 || strings.Contains(whoAfterLeave, `"from":"alpha-one"`) {
		t.Fatalf("alpha-one still present in who after leave:\n%s", whoAfterLeave)
	}

	// Step 3c: Verify preserved --cursor-file is intact before rejoining under new handle.
	cfBefore, existed, err := cli.LoadCursorFile(curA)
	if err != nil || !existed || cfBefore.Cursors[room] != 1 {
		t.Fatalf("preserved cursor curA mismatch: existed=%v cf=%+v err=%v", existed, cfBefore, err)
	}

	// Step 3d: Announce rename under new handle alpha-renamed (kind: status) with identical origin.key_id.
	code, renameSay, renameErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"say", "--room", room, "--from", "alpha-renamed", "--kind", "status",
		"Renamed handle from alpha-one to alpha-renamed.")
	if code != 0 {
		t.Fatalf("rename status say failed (%d): %s", code, renameErr)
	}
	var renameResp struct {
		Message struct {
			Seq    uint64 `json:"seq"`
			From   string `json:"from"`
			Kind   string `json:"kind"`
			Origin struct {
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(renameSay), &renameResp); err != nil {
		t.Fatalf("unmarshal rename say: %v\n%s", err, renameSay)
	}
	if renameResp.Message.From != "alpha-renamed" || renameResp.Message.Kind != "status" || renameResp.Message.Origin.KeyID != alphaOrigKeyID {
		t.Fatalf("rename message identity mismatch: %+v (want origin.key_id=%q)", renameResp, alphaOrigKeyID)
	}

	// Step 3e: First post-rename wait with preserved curA + --exclude-self:
	// alpha-renamed's own rename status is excluded, while the unread prior-handle
	// message from alpha-one (origin.key_id=="codex") IS delivered so liaison logic
	// filters own prior-handle echo via (origin.key_id == "codex" && from == "alpha-one")!
	code, firstWaitOut, firstWaitErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"wait", "--room", room, "--from", "alpha-renamed", "--cursor-file", curA, "--exclude-self", "--timeout", "2s")
	if code != 0 {
		t.Fatalf("first post-rename wait failed (%d): %s", code, firstWaitErr)
	}
	var firstWait struct {
		Status   string `json:"status"`
		Messages []struct {
			From   string `json:"from"`
			Text   string `json:"text"`
			Origin struct {
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(firstWaitOut), &firstWait); err != nil {
		t.Fatalf("unmarshal first post-rename wait: %v\n%s", err, firstWaitOut)
	}
	if firstWait.Status != "ok" {
		t.Fatalf("expected ok on first post-rename wait, got %+v", firstWait)
	}
	sawPriorOwnEcho := false
	sawPeerMsg := false
	for _, m := range firstWait.Messages {
		if m.From == "alpha-renamed" {
			t.Fatalf("--exclude-self failed to filter current handle alpha-renamed: %+v", m)
		}
		if m.From == "alpha-one" && m.Origin.KeyID == "codex" {
			// Liaison ignores own prior-handle echo rather than replying to itself.
			sawPriorOwnEcho = true
			continue
		}
		if m.From == "beta-two" && m.Origin.KeyID == "antigravity" {
			sawPeerMsg = true
		}
	}
	if !sawPriorOwnEcho || !sawPeerMsg {
		t.Fatalf("expected both own prior-handle echo (filterable via origin.key_id) and peerB message; got %+v", firstWait.Messages)
	}

	// Step 3f: Peer B receives the rename notice, verifies immutable origin.key_id == alphaOrigKeyID,
	// and replies specifically to --to alpha-renamed.
	code, bWaitOut, bWaitErr := runDetachedBinary(t, standaloneBin, workDir, peerBEnv,
		"wait", "--room", room, "--from", "beta-two", "--cursor-file", curB, "--exclude-self", "--timeout", "2s")
	if code != 0 {
		t.Fatalf("peerB wait for rename notice failed (%d): %s", code, bWaitErr)
	}
	var bWait struct {
		Status   string `json:"status"`
		Messages []struct {
			From   string `json:"from"`
			Kind   string `json:"kind"`
			Origin struct {
				KeyID string `json:"key_id"`
			} `json:"origin"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(bWaitOut), &bWait); err != nil {
		t.Fatalf("unmarshal peerB wait: %v\n%s", err, bWaitOut)
	}
	verifiedRenameOrigin := false
	for _, m := range bWait.Messages {
		if m.From == "alpha-renamed" && m.Kind == "status" && m.Origin.KeyID == alphaOrigKeyID {
			verifiedRenameOrigin = true
		}
	}
	if !verifiedRenameOrigin {
		t.Fatalf("peerB did not observe verified rename from alpha-renamed with origin.key_id=%q: %+v", alphaOrigKeyID, bWait)
	}

	code, _, bReplyErr := runDetachedBinary(t, standaloneBin, workDir, peerBEnv,
		"say", "--room", room, "--from", "beta-two", "--to", "alpha-renamed", "reply addressed to alpha-renamed")
	if code != 0 {
		t.Fatalf("peerB reply to alpha-renamed failed (%d): %s", code, bReplyErr)
	}

	// Step 3g: Peer A receives Peer B's reply targeted at alpha-renamed and persists
	// alpha-renamed across subsequent turns, with --human showing [key:codex].
	code, aWaitReply, aWaitReplyErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"wait", "--room", room, "--from", "alpha-renamed", "--cursor-file", curA,
		"--exclude-self", "--only-to", "alpha-renamed", "--timeout", "2s")
	if code != 0 || !strings.Contains(aWaitReply, `"reply addressed to alpha-renamed"`) {
		t.Fatalf("peerA wait for reply to alpha-renamed failed (%d): out=%s err=%s", code, aWaitReply, aWaitReplyErr)
	}

	code, aFollowUp, aFollowErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"say", "--room", room, "--from", "alpha-renamed", "--to", "beta-two", "subsequent turn preserving alpha-renamed")
	if code != 0 || !strings.Contains(aFollowUp, `"from":"alpha-renamed"`) || !strings.Contains(aFollowUp, `"key_id":"codex"`) {
		t.Fatalf("peerA subsequent turn failed (%d): out=%s err=%s", code, aFollowUp, aFollowErr)
	}

	code, whoHumanFinal, whoHumanErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"who", "--room", room, "--human")
	if code != 0 || !strings.Contains(whoHumanFinal, "alpha-renamed") || !strings.Contains(whoHumanFinal, "[key:codex]") || strings.Contains(whoHumanFinal, "alpha-one") {
		t.Fatalf("final who --human mismatch: code=%d out=%q err=%q", code, whoHumanFinal, whoHumanErr)
	}

	// Clean final departure under alpha-renamed.
	code, leaveNew, leaveNewErr := runDetachedBinary(t, standaloneBin, workDir, peerAEnv,
		"leave", "--room", room, "--from", "alpha-renamed")
	if code != 0 || !strings.Contains(leaveNew, `"from":"alpha-renamed"`) || !strings.Contains(leaveNew, `"removed":true`) {
		t.Fatalf("final leave alpha-renamed failed (%d): out=%s err=%s", code, leaveNew, leaveNewErr)
	}
}

// TestP09S06ScenarioCExistingAlphaInstallationUpgrade verifies OPS-06 upgrade
// from a realistic v0.1.0-alpha.1 installation via --skills-only and
// --keep-existing + --workstation-unlock-file, proving 100% preservation of
// existing keys, custom room ACLs, revoked keys, config.json, legacy alchat/
// dir, locally modified skills, and Alpha-format cursor files.
func TestP09S06ScenarioCExistingAlphaInstallationUpgrade(t *testing.T) {
	isoRoot := shortTestDir(t)
	binDir := filepath.Join(isoRoot, "bin")
	homeDir := filepath.Join(isoRoot, "home")
	workDir := filepath.Join(isoRoot, "work")
	for _, d := range []string{binDir, homeDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	standaloneBin := buildStaticAlchatBinaryInto(t, filepath.Join(binDir, "alchat"))

	cfgDir := filepath.Join(homeDir, ".config", "alchat")
	sockPath := filepath.Join(isoRoot, "a.sock")
	alphaPass := "SYNTH_ALPHA_UPGRADE_PASS_738291"
	alphaPassFile := writePassFile(t, isoRoot, "alpha-existing.pass", alphaPass, 0o600)

	// 1. Seed realistic v0.1.0-alpha.1 installation:
	// - claude-code active key with custom proj-*,general ACL
	// - retired-key revoked in authorized_keys.json
	// - custom config.json (socket + max_rooms=16)
	// - legacy deprecated ~/.claude/skills/alchat/SKILL.md
	// - unmanaged customized ~/.claude/skills/al-chat-ops/SKILL.md
	seedEnv := cleanRoomHarnessEnv(homeDir, binDir, "ALCHAT_PASSPHRASE_FILE="+alphaPassFile)
	if code, _, errOut := runDetachedBinary(t, standaloneBin, workDir, seedEnv,
		"key", "gen", "--name", "claude-code", "--harness", "claude-code", "--rooms", "proj-*,general"); code != 0 {
		t.Fatalf("seed Alpha claude-code key failed (%d): %s", code, errOut)
	}
	if code, _, errOut := runDetachedBinary(t, standaloneBin, workDir, seedEnv,
		"key", "gen", "--name", "retired-key", "--harness", "cursor", "--rooms", "*"); code != 0 {
		t.Fatalf("seed Alpha retired-key failed (%d): %s", code, errOut)
	}
	if code, _, errOut := runDetachedBinary(t, standaloneBin, workDir, seedEnv,
		"key", "revoke", "--name", "retired-key"); code != 0 {
		t.Fatalf("revoke Alpha retired-key failed (%d): %s", code, errOut)
	}
	cfgJSONPath := writeConfigJSONFile(t, cfgDir, map[string]any{
		"socket":    sockPath,
		"max_rooms": 16,
		"log_level": "info",
	})

	claudeSkillsDir := filepath.Join(homeDir, ".claude", "skills")
	legacySkillPath := filepath.Join(claudeSkillsDir, skills.LegacySkillDir, "SKILL.md")
	customOpsPath := filepath.Join(claudeSkillsDir, "al-chat-ops", "SKILL.md")
	for _, f := range []struct {
		path    string
		content string
	}{
		{legacySkillPath, "---\nname: alchat\ndescription: \"Legacy Alpha skill stub\"\n---\n# Legacy Alpha skill\n"},
		{customOpsPath, "# Operator custom al-chat-ops notes preserved on upgrade\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origClaudeKeyHash := sha256File(t, filepath.Join(cfgDir, "keys", "claude-code.key.enc"))
	origCfgJSONHash := sha256File(t, cfgJSONPath)
	origLegacyHash := sha256File(t, legacySkillPath)
	origCustomOpsHash := sha256File(t, customOpsPath)
	origReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry before upgrade: %v", err)
	}
	origClaudeRec, ok := origReg.Get("claude-code")
	if !ok {
		t.Fatal("missing seeded claude-code in registry")
	}

	// 2. Upgrade Step 1: `alchat init --non-interactive --skills-only` (zero passphrase env).
	noPassEnv := cleanRoomHarnessEnv(homeDir, binDir)
	assertZeroAlchatEnvVars(t, "upgrade step1 env", noPassEnv)

	code, soOut, soErr := runDetachedBinary(t, standaloneBin, workDir, noPassEnv,
		"init", "--non-interactive", "--skills-only", "--harnesses", "claude-code", "--json")
	if code != 0 {
		t.Fatalf("Alpha --skills-only failed (%d): out=%s err=%s", code, soOut, soErr)
	}
	var soRes installer.InstallResult
	if err := json.Unmarshal([]byte(soOut), &soRes); err != nil {
		t.Fatalf("unmarshal --skills-only JSON: %v\n%s", err, soOut)
	}
	if soRes.Skills == nil || !soRes.Skills.SkillsOnly || len(soRes.Skills.Destinations) != 1 || !soRes.Skills.Destinations[0].LegacyDetected {
		t.Fatalf("expected skills_only=true and legacy_detected=true: %+v", soRes.Skills)
	}
	if _, statErr := os.Lstat(auth.ClientConfigPath(cfgDir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("--skills-only must not create client.json: %v", statErr)
	}
	if sha256File(t, legacySkillPath) != origLegacyHash || sha256File(t, customOpsPath) != origCustomOpsHash {
		t.Fatal("--skills-only overwrote legacy alchat/ or unmanaged custom al-chat-ops skill!")
	}
	soWarns := strings.Join(soRes.Warnings, "\n")
	if !strings.Contains(soWarns, "legacy") || !strings.Contains(soWarns, "al-chat-ops") {
		t.Fatalf("--skills-only missing expected legacy/conflict warnings: %v", soRes.Warnings)
	}

	// Locally modify one newly managed skill file (`al-chat-wargame`) before Step 2
	// so Step 2 proves BOTH preserved_conflict AND preserved_modified handling!
	managedWargamePath := filepath.Join(claudeSkillsDir, "al-chat-wargame", "SKILL.md")
	customWargameContent := []byte("# Operator locally modified managed al-chat-wargame skill\n")
	if err := os.WriteFile(managedWargamePath, customWargameContent, 0o600); err != nil {
		t.Fatal(err)
	}
	origManagedWargameHash := sha256File(t, managedWargamePath)

	// 3. Upgrade Step 2: `alchat init --non-interactive --keep-existing --harnesses codex --workstation-unlock-file <alphaPassFile>`
	// (plus claude-code skills re-reconciliation).
	code, upOut, upErr := runDetachedBinary(t, standaloneBin, workDir, noPassEnv,
		"init", "--non-interactive", "--keep-existing",
		"--harnesses", "claude-code,codex",
		"--workstation-unlock-file", alphaPassFile,
		"--json")
	if code != 0 {
		t.Fatalf("Alpha --keep-existing + unlock enrollment failed (%d): out=%s err=%s", code, upOut, upErr)
	}
	assertNoSecretLeakInBytes(t, "upgrade stdout", []byte(upOut), alphaPass, nil)
	assertNoSecretLeakInBytes(t, "upgrade stderr", []byte(upErr), alphaPass, nil)

	var upRes installer.InstallResult
	if err := json.Unmarshal([]byte(upOut), &upRes); err != nil {
		t.Fatalf("unmarshal upgrade JSON: %v\n%s", err, upOut)
	}
	upWarns := strings.Join(upRes.Warnings, "\n")
	if !strings.Contains(upWarns, "legacy") || !strings.Contains(upWarns, "al-chat-wargame") {
		t.Fatalf("upgrade missing legacy or modified-managed warnings: %v", upRes.Warnings)
	}

	// Verify 100% preservation of Alpha keys, custom ACLs, revocations, config.json, legacy & modified skills.
	if sha256File(t, filepath.Join(cfgDir, "keys", "claude-code.key.enc")) != origClaudeKeyHash {
		t.Fatal("Alpha claude-code.key.enc was altered during upgrade!")
	}
	if sha256File(t, cfgJSONPath) != origCfgJSONHash {
		t.Fatal("Alpha config.json was altered during upgrade!")
	}
	if sha256File(t, legacySkillPath) != origLegacyHash {
		t.Fatal("Alpha legacy alchat/SKILL.md was altered or deleted during upgrade!")
	}
	if sha256File(t, customOpsPath) != origCustomOpsHash {
		t.Fatal("Alpha unmanaged custom al-chat-ops/SKILL.md was altered during upgrade!")
	}
	if sha256File(t, managedWargamePath) != origManagedWargameHash {
		t.Fatal("locally modified managed al-chat-wargame/SKILL.md was altered during upgrade!")
	}

	afterReg, err := auth.LoadRegistry(cfgDir)
	if err != nil {
		t.Fatalf("LoadRegistry after upgrade: %v", err)
	}
	afterClaude, ok := afterReg.Get("claude-code")
	if !ok || afterClaude.Revoked || afterClaude.PublicKeyB64 != origClaudeRec.PublicKeyB64 ||
		strings.Join(afterClaude.AllowedRooms, ",") != "proj-*,general" {
		t.Fatalf("Alpha claude-code registry record altered: got %+v, want pub=%s rooms=proj-*,general", afterClaude, origClaudeRec.PublicKeyB64)
	}
	afterRetired, ok := afterReg.Get("retired-key")
	if !ok || !afterRetired.Revoked {
		t.Fatalf("Alpha revoked retired-key was lost or un-revoked: %+v", afterRetired)
	}
	afterCodex, ok := afterReg.Get("codex")
	if !ok || afterCodex.Revoked {
		t.Fatalf("newly enrolled codex missing or revoked: %+v", afterCodex)
	}
	assertInstalledEmbeddedSkillsClean(t, filepath.Join(homeDir, ".agents", "skills"))
	if fi, err := os.Stat(auth.ClientConfigPath(cfgDir)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("upgraded client.json mode=%v err=%v, want 0600", fi, err)
	}

	// 4. Start daemon using ONLY preserved Alpha config.json & upgraded authorized_keys.json
	// and prove immediate zero-ALCHAT_* operation for BOTH codex and preserved claude-code,
	// custom ACL enforcement, revoked-key rejection, and Alpha cursor-file compatibility.
	startCleanRoomDaemon(t, standaloneBin, workDir, homeDir, binDir, sockPath)

	codexEnv := cleanRoomHarnessEnv(homeDir, binDir, "CODEX_THREAD_ID=synth-alpha-upg-codex")
	claudeEnv := cleanRoomHarnessEnv(homeDir, binDir, "CLAUDECODE=1")
	assertZeroAlchatEnvVars(t, "upgraded codex env", codexEnv)
	assertZeroAlchatEnvVars(t, "upgraded claude env", claudeEnv)

	code, stCodex, errCodex := runDetachedBinary(t, standaloneBin, workDir, codexEnv, "status", "--json")
	if code != 0 || !strings.Contains(stCodex, `"key_id":"codex"`) || !strings.Contains(stCodex, `"unlock_source":"workstation_unlock_file"`) {
		t.Fatalf("upgraded codex zero-ALCHAT_* status failed (%d): out=%s err=%s", code, stCodex, errCodex)
	}
	var stInfo struct {
		EpochID string `json:"epoch_id"`
	}
	if err := json.Unmarshal([]byte(stCodex), &stInfo); err != nil || stInfo.EpochID == "" {
		t.Fatalf("parse daemon epoch_id from status: %v\n%s", err, stCodex)
	}

	code, stClaude, errClaude := runDetachedBinary(t, standaloneBin, workDir, claudeEnv, "status", "--json")
	if code != 0 || !strings.Contains(stClaude, `"key_id":"claude-code"`) || !strings.Contains(stClaude, `"unlock_source":"workstation_unlock_file"`) {
		t.Fatalf("upgraded claude-code zero-ALCHAT_* status failed (%d): out=%s err=%s", code, stClaude, errClaude)
	}

	// Verify preserved custom proj-* ACL on claude-code (allowed on proj-alpha, denied on secret-room).
	code, _, sayErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
		"say", "--room", "proj-alpha", "msg-1-from-codex")
	if code != 0 {
		t.Fatalf("codex say to proj-alpha failed (%d): %s", code, sayErr)
	}
	code, _, claudeOkErr := runDetachedBinary(t, standaloneBin, workDir, claudeEnv,
		"say", "--room", "proj-alpha", "msg-2-from-claude")
	if code != 0 {
		t.Fatalf("claude-code say to allowed proj-alpha failed (%d): %s", code, claudeOkErr)
	}
	code, _, claudeDenyErr := runDetachedBinary(t, standaloneBin, workDir, claudeEnv,
		"say", "--room", "forbidden-room", "must-be-denied")
	if code != 1 {
		t.Fatalf("claude-code say to forbidden-room expected exit 1 (preserved proj-* ACL), got %d (%s)", code, claudeDenyErr)
	}

	// Revoked Alpha key remains rejected fail-closed.
	code, _, _ = runDetachedBinary(t, standaloneBin, workDir, noPassEnv,
		"status", "--key", "retired-key", "--json")
	if code != 1 {
		t.Fatalf("revoked retired-key expected exit 1, got %d", code)
	}

	// Alpha-format --cursor-file compatibility:
	// (a) Matching-epoch Alpha cursor file reads seq 2 cleanly and advances to 2.
	alphaCur := filepath.Join(workDir, "alpha-cursor-live.json")
	alphaCurPayload := fmt.Sprintf("{\"epoch_id\":%q,\"cursors\":{\"proj-alpha\":1}}\n", stInfo.EpochID)
	if err := os.WriteFile(alphaCur, []byte(alphaCurPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(alphaCur, 0o600)
	code, waitAlphaOut, waitAlphaErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
		"wait", "--room", "proj-alpha", "--cursor-file", alphaCur, "--exclude-self", "--timeout", "2s")
	if code != 0 || !strings.Contains(waitAlphaOut, `"msg-2-from-claude"`) {
		t.Fatalf("Alpha cursor wait failed (%d): out=%s err=%s", code, waitAlphaOut, waitAlphaErr)
	}
	advancedCur, existed, err := cli.LoadCursorFile(alphaCur)
	if err != nil || !existed || advancedCur.Cursors["proj-alpha"] != 2 {
		t.Fatalf("Alpha cursor did not advance cleanly to 2: existed=%v cf=%+v err=%v", existed, advancedCur, err)
	}

	// (b) Stale-epoch Alpha cursor file fails closed with exit 3 and zero file mutation.
	staleAlphaCur := filepath.Join(workDir, "alpha-cursor-stale.json")
	if err := os.WriteFile(staleAlphaCur, []byte("{\"epoch_id\":\"v0.1.0-alpha.1-stale-epoch\",\"cursors\":{\"proj-alpha\":1}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(staleAlphaCur, 0o600)
	staleHashBefore := sha256File(t, staleAlphaCur)
	code, staleOut, _ := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
		"wait", "--room", "proj-alpha", "--cursor-file", staleAlphaCur, "--timeout", "2s")
	if code != 3 || !strings.Contains(staleOut, `"status":"reset"`) {
		t.Fatalf("stale Alpha cursor expected exit 3 reset, got code=%d out=%s", code, staleOut)
	}
	if sha256File(t, staleAlphaCur) != staleHashBefore {
		t.Fatal("stale Alpha cursor file was mutated on reset!")
	}
}

// TestP09S06ScenarioDKnownBadControl6f implements Known-Bad Control 6f:
//  1. Removing <config-dir>/client.json deterministically breaks the zero-ALCHAT_*
//     fresh-second-harness bootstrap gate fail-closed (exit 1, zero fallback, zero path disclosure).
//  2. Reintroducing the legacy liaison-first alchat/SKILL.md redirect pattern
//     deterministically fails the parent-routing skill discovery gate.
func TestP09S06ScenarioDKnownBadControl6f(t *testing.T) {
	isoRoot := shortTestDir(t)
	binDir := filepath.Join(isoRoot, "bin")
	homeDir := filepath.Join(isoRoot, "home")
	workDir := filepath.Join(isoRoot, "work")
	for _, d := range []string{binDir, homeDir, workDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	standaloneBin := buildStaticAlchatBinaryInto(t, filepath.Join(binDir, "alchat"))

	cfgDir := filepath.Join(homeDir, ".config", "alchat")
	credPath := filepath.Join(cfgDir, "sentinel-6f-workstation.pass")
	code, _, initErr := runDetachedBinary(t, standaloneBin, workDir, cleanRoomHarnessEnv(homeDir, binDir),
		"init", "--non-interactive", "--harnesses", "codex", "--workstation-unlock-file", credPath, "--json")
	if code != 0 {
		t.Fatalf("6f setup init failed (%d): %s", code, initErr)
	}
	secretBytes, err := auth.ReadWorkstationUnlockFile(credPath)
	if err != nil {
		t.Fatalf("read 6f credential: %v", err)
	}
	secretVal := string(secretBytes)

	sockPath := filepath.Join(isoRoot, "f.sock")
	writeConfigJSONFile(t, cfgDir, map[string]any{"socket": sockPath})
	startCleanRoomDaemon(t, standaloneBin, workDir, homeDir, binDir, sockPath)

	codexEnv := cleanRoomHarnessEnv(homeDir, binDir, "CODEX_THREAD_ID=synth-kbc6f-codex")
	assertZeroAlchatEnvVars(t, "6f codex env", codexEnv)

	// =========================================================================
	// Control 6f Part 1: Removing <config-dir>/client.json breaks zero-ALCHAT_*
	// fresh-second-harness unlock deterministically.
	// =========================================================================
	t.Run("remove_client_json_breaks_fresh_harness_fail_closed", func(t *testing.T) {
		// Positive baseline with client.json present.
		code, stOut, stErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv, "status", "--json")
		if code != 0 || !strings.Contains(stOut, `"unlock_source":"workstation_unlock_file"`) {
			t.Fatalf("6f baseline status failed (%d): out=%s err=%s", code, stOut, stErr)
		}
		code, _, sayErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv,
			"say", "--room", "kbc6f", "baseline-ok")
		if code != 0 {
			t.Fatalf("6f baseline say failed (%d): %s", code, sayErr)
		}

		// Inject known-bad fault: remove <config-dir>/client.json (leaving credPath intact on disk).
		if err := os.Remove(auth.ClientConfigPath(cfgDir)); err != nil {
			t.Fatalf("remove client.json: %v", err)
		}
		if _, err := os.Stat(credPath); err != nil {
			t.Fatalf("expected credential file to remain on disk: %v", err)
		}

		// Verify deterministic fail-closed failure with zero fallback and zero path/secret disclosure.
		for _, tc := range []struct {
			label string
			args  []string
		}{
			{"status_json", []string{"status", "--json"}},
			{"status_human", []string{"status", "--human"}},
			{"say", []string{"say", "--room", "kbc6f", "must-not-post-after-remove"}},
		} {
			fCode, fOut, fErr := runDetachedBinary(t, standaloneBin, workDir, codexEnv, tc.args...)
			if fCode != 1 {
				t.Fatalf("6f %s expected exit 1 after removing client.json, got %d (out=%q err=%q)", tc.label, fCode, fOut, fErr)
			}
			if !strings.Contains(strings.ToLower(fErr), "passphrase required") {
				t.Fatalf("6f %s expected ErrPassphraseRequired diagnostic, got stderr=%q", tc.label, fErr)
			}
			combined := fOut + "\n" + fErr
			for _, forbidden := range []string{secretVal, credPath, filepath.Base(credPath), "synth-kbc6f-codex"} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("6f %s SEC-07 violation: leaked %q:\nout=%q\nerr=%q", tc.label, forbidden, fOut, fErr)
				}
			}
		}

		// Confirm zero messages were posted after client.json removal.
		explicitEnv := cleanRoomHarnessEnv(homeDir, binDir,
			"CODEX_THREAD_ID=synth-kbc6f-codex",
			"ALCHAT_PASSPHRASE_FILE="+credPath,
		)
		code, readOut, readErr := runDetachedBinary(t, standaloneBin, workDir, explicitEnv,
			"read", "--room", "kbc6f", "--since", "0")
		if code != 0 {
			t.Fatalf("6f audit read failed (%d): %s", code, readErr)
		}
		if !strings.Contains(readOut, `"baseline-ok"`) || strings.Contains(readOut, `"must-not-post-after-remove"`) {
			t.Fatalf("6f violation: unexpected room contents after client.json removal:\n%s", readOut)
		}
	})

	// =========================================================================
	// Control 6f Part 2: Reintroducing legacy liaison-first alchat/SKILL.md
	// deterministically fails the parent-routing skill discovery gate.
	// =========================================================================
	t.Run("legacy_liaison_first_skill_breaks_parent_routing_gate", func(t *testing.T) {
		codexSkillsDir := filepath.Join(homeDir, ".agents", "skills")

		// Positive baseline: clean embedded 5-skill install passes parent-routing gate.
		if err := checkParentRoutingSkillGate(codexSkillsDir); err != nil {
			t.Fatalf("6f baseline parent-routing gate unexpectedly failed: %v", err)
		}

		// Inject known-bad fault: reintroduce historical liaison-first legacy alchat/SKILL.md.
		legacyDir := filepath.Join(codexSkillsDir, skills.LegacySkillDir)
		if err := os.MkdirAll(legacyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		liaisonFirstLegacy := strings.Join([]string{
			"---",
			"name: alchat",
			"description: \"Legacy entry point redirecting to the portable al-chat-* skillset (al-chat-liaison, al-chat-orchestrator, al-chat-setup, al-chat-ops) for coordinating AI agents over alchat (agent-live).\"",
			"---",
			"",
			"# alchat Legacy Redirect",
			"Start with al-chat-liaison to join rooms, or al-chat-orchestrator if delegating.",
			"",
		}, "\n")
		legacyPath := filepath.Join(legacyDir, "SKILL.md")
		if err := os.WriteFile(legacyPath, []byte(liaisonFirstLegacy), 0o600); err != nil {
			t.Fatal(err)
		}

		// Parent-routing gate MUST fail deterministically citing the liaison-first regression.
		gateErr := checkParentRoutingSkillGate(codexSkillsDir)
		if gateErr == nil {
			t.Fatal("6f violation: parent-routing gate passed despite reintroduced liaison-first legacy alchat/SKILL.md")
		}
		if !strings.Contains(gateErr.Error(), "al-chat-liaison before al-chat-orchestrator") {
			t.Fatalf("6f unexpected gate error (expected liaison-first diagnostic): %v", gateErr)
		}

		// Detached `alchat init --skills-only` also flags legacy_detected=true + warning without auto-deleting.
		code, soOut, soErr := runDetachedBinary(t, standaloneBin, workDir, cleanRoomHarnessEnv(homeDir, binDir),
			"init", "--non-interactive", "--skills-only", "--harnesses", "codex", "--json")
		if code != 0 {
			t.Fatalf("6f --skills-only check failed (%d): out=%s err=%s", code, soOut, soErr)
		}
		var soRes installer.InstallResult
		if err := json.Unmarshal([]byte(soOut), &soRes); err != nil {
			t.Fatalf("unmarshal 6f --skills-only JSON: %v", err)
		}
		if soRes.Skills == nil || len(soRes.Skills.Destinations) != 1 || !soRes.Skills.Destinations[0].LegacyDetected {
			t.Fatalf("6f expected legacy_detected=true, got %+v", soRes.Skills)
		}
		if !strings.Contains(strings.Join(soRes.Warnings, "\n"), "legacy") {
			t.Fatalf("6f expected legacy warning, got %v", soRes.Warnings)
		}
		if _, err := os.Stat(legacyPath); err != nil {
			t.Fatalf("6f --skills-only must never auto-delete legacy skill: %v", err)
		}
	})
}
