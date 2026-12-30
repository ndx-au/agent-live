//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/agent-live/internal/cli"
)

// scrubP09Env returns a clean copy of os.Environ() with all ALCHAT_* and
// qualified/non-runtime harness marker environment variables removed so
// real-binary E2E subprocesses are hermetic regardless of which parent harness
// executes `go test`.
func scrubP09Env(extra ...string) []string {
	dropExact := map[string]bool{
		"HERMES_HOME":                   true,
		"CODEX_HOME":                    true,
		"CLAUDE_CONFIG_DIR":             true,
		"ANTIGRAVITY_APP_DATA_DIR":      true,
		"PI_CODING_AGENT_DIR":           true,
		"OPENCODE_CONFIG":               true,
		"OPENCODE_CONFIG_DIR":           true,
		"CURSOR_CLI_BLOCK_CURSOR_AGENT": true,
		"AI_AGENT":                      true,
	}
	for _, m := range cli.QualifiedRuntimeHarnessMarkers() {
		dropExact[m.EnvVar] = true
	}

	out := make([]string, 0, len(os.Environ())+len(extra))
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "ALCHAT_") || dropExact[k] {
			continue
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func runP09Binary(t *testing.T, bin string, env []string, extraFiles []*os.File, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	if len(extraFiles) > 0 {
		cmd.ExtraFiles = extraFiles
	}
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
	t.Fatalf("exec %v failed unexpectedly: %v", args, err)
	return -1, stdout.String(), stderr.String()
}

// TestP09S02RealBinaryRuntimeIdentityDefaultFromAndControl6a exercises FR-16,
// FR-42, SEC-07, OPS-02, P09 Exit Gate 1, and Known-Bad Control 6a against the
// compiled `alchat` binary across all 7 qualified standalone harness markers.
func TestP09S02RealBinaryRuntimeIdentityDefaultFromAndControl6a(t *testing.T) {
	bin := buildAlchatBinary(t)
	dir := shortTestDir(t)
	cfgDir := filepath.Join(dir, "cfg")
	sock := filepath.Join(dir, "p09.sock")

	// Provision all 7 canonical standard harness keys with distinct passphrases
	// for codex vs antigravity so non-probing on credential failure is proven E2E.
	passShared := "SYNTH_P09_SHARED_PASS_102938"
	passAgy := "SYNTH_P09_AGY_UNIQUE_PASS_564738"

	harnesses := []struct {
		keyID      string
		markerEnv  []string
		rawSecrets []string
		pass       string
	}{
		{
			keyID:      "claude-code",
			markerEnv:  []string{"CLAUDECODE=1", "CLAUDE_CODE_ENTRYPOINT=synth-claude-entry-111"},
			rawSecrets: []string{"synth-claude-entry-111"},
			pass:       passShared,
		},
		{
			keyID:      "codex",
			markerEnv:  []string{"CODEX_THREAD_ID=synth-codex-thread-222"},
			rawSecrets: []string{"synth-codex-thread-222"},
			pass:       passShared,
		},
		{
			keyID:      "antigravity",
			markerEnv:  []string{"ANTIGRAVITY_CONVERSATION_ID=synth-agy-conv-333", "ANTIGRAVITY_AGENT=1", "ANTIGRAVITY_TRAJECTORY_ID=synth-agy-traj-333"},
			rawSecrets: []string{"synth-agy-conv-333", "synth-agy-traj-333"},
			pass:       passAgy,
		},
		{
			keyID:      "pi",
			markerEnv:  []string{"PI_CODING_AGENT=true", "PI_SESSION_ID=synth-pi-sess-444"},
			rawSecrets: []string{"synth-pi-sess-444"},
			pass:       passShared,
		},
		{
			keyID:      "hermes",
			markerEnv:  []string{"HERMES_SESSION_ID=synth-hermes-sess-555", "HERMES_SESSION_KEY=synth-hermes-key-555"},
			rawSecrets: []string{"synth-hermes-sess-555", "synth-hermes-key-555"},
			pass:       passShared,
		},
		{
			keyID:      "opencode",
			markerEnv:  []string{"OPENCODE=1", "OPENCODE_CLIENT=synth-opencode-client-666"},
			rawSecrets: []string{"synth-opencode-client-666"},
			pass:       passShared,
		},
		{
			keyID:      "cursor",
			markerEnv:  []string{"CURSOR_AGENT=1", "CURSOR_TRACE_ID=synth-cursor-trace-777"},
			rawSecrets: []string{"synth-cursor-trace-777"},
			pass:       passShared,
		},
	}

	for _, h := range harnesses {
		env := scrubP09Env("ALCHAT_PASSPHRASE=" + h.pass)
		code, _, errOut := runP09Binary(t, bin, env, nil,
			"key", "gen", "--config-dir", cfgDir, "--name", h.keyID, "--harness", h.keyID)
		if code != 0 {
			t.Fatalf("key gen %s failed (%d): %s", h.keyID, code, errOut)
		}
	}

	serveCmd, _, serveDone := startDaemon(t, bin, cfgDir, sock)
	t.Cleanup(func() {
		if serveCmd.Process != nil {
			_ = serveCmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-serveDone:
			case <-time.After(3 * time.Second):
				_ = serveCmd.Process.Signal(syscall.SIGKILL)
				<-serveDone
			}
		}
	})

	// =========================================================================
	// Part 1: Standalone subprocesses for ALL 7 harnesses with ZERO ALCHAT_KEY
	// and ZERO ALCHAT_FROM exports resolve key_id + default --from automatically.
	// =========================================================================
	passFileShared := writePassFile(t, dir, "sentinel-cred-shared.txt", passShared, 0o600)
	passFileAgy := writePassFile(t, dir, "sentinel-cred-agy.txt", passAgy, 0o600)

	for _, h := range harnesses {
		h := h
		t.Run("standalone_"+h.keyID, func(t *testing.T) {
			pFile := passFileShared
			if h.keyID == "antigravity" {
				pFile = passFileAgy
			}
			extra := append([]string{"ALCHAT_PASSPHRASE_FILE=" + pFile}, h.markerEnv...)
			env := scrubP09Env(extra...)
			room := "room-" + h.keyID

			// 1a. alchat status --json: key_source=runtime, from_source=key_id, unlock_source=file, zero secrets/paths/markers.
			code, out, errOut := runP09Binary(t, bin, env, nil,
				"status", "--config-dir", cfgDir, "--socket", sock, "--json")
			if code != 0 {
				t.Fatalf("status --json failed (%d): %s", code, errOut)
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
			if err := json.Unmarshal([]byte(out), &st); err != nil {
				t.Fatalf("unmarshal status JSON: %v\n%s", err, out)
			}
			if st.Status != "ok" || !st.AuthRequired || st.AuthMode != "ed25519" || st.RegistryGen < 1 || st.RegistryHash == "" {
				t.Fatalf("unexpected server status: %+v", st)
			}
			if st.Client.KeyID != h.keyID || st.Client.KeySource != "runtime" ||
				st.Client.From != h.keyID || st.Client.FromSource != "key_id" || st.Client.UnlockSource != "file" {
				t.Fatalf("unexpected client status diagnostics: %+v", st.Client)
			}
			forbidden := append([]string{h.pass, pFile, filepath.Base(pFile)}, h.rawSecrets...)
			for _, f := range forbidden {
				if strings.Contains(out, f) || strings.Contains(errOut, f) {
					t.Fatalf("SEC-05/SEC-07 VIOLATION: status --json leaked %q:\nout=%s\nerr=%s", f, out, errOut)
				}
			}

			// 1b. alchat status --human: distinct client section, zero secrets/paths/markers.
			code, hOut, hErr := runP09Binary(t, bin, env, nil,
				"status", "--config-dir", cfgDir, "--socket", sock, "--human")
			if code != 0 {
				t.Fatalf("status --human failed (%d): %s", code, hErr)
			}
			wantLine := "client (local selection): key_id=" + h.keyID + " (source=runtime) from=" + h.keyID + " (source=key_id) unlock=file"
			if !strings.Contains(hOut, wantLine) {
				t.Fatalf("status --human missing %q:\n%s", wantLine, hOut)
			}
			for _, f := range forbidden {
				if strings.Contains(hOut, f) || strings.Contains(hErr, f) {
					t.Fatalf("SEC-05/SEC-07 VIOLATION: status --human leaked %q:\nout=%s\nerr=%s", f, hOut, hErr)
				}
			}

			// 1c. say without --key or --from posts with from=keyID and origin.key_id=keyID.
			code, sayOut, sayErr := runP09Binary(t, bin, env, nil,
				"say", "--config-dir", cfgDir, "--socket", sock, "--room", room, "hello-"+h.keyID)
			if code != 0 {
				t.Fatalf("say failed (%d): %s", code, sayErr)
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
			if sayResp.Message.Seq != 1 || sayResp.Message.From != h.keyID || sayResp.Message.Origin.KeyID != h.keyID {
				t.Fatalf("say mismatch: %+v", sayResp)
			}

			// 1d. ask without --key or --from posts seq 2 with zero self-echo.
			code, askOut, askErr := runP09Binary(t, bin, env, nil,
				"ask", "--config-dir", cfgDir, "--socket", sock, "--room", room, "--timeout", "100ms", "ask-"+h.keyID)
			if code != 0 {
				t.Fatalf("ask failed (%d): %s", code, askErr)
			}
			var askResp struct {
				Status   string `json:"status"`
				Messages []any  `json:"messages"`
				Posted   struct {
					Seq     uint64 `json:"seq"`
					Message struct {
						From string `json:"from"`
					} `json:"message"`
				} `json:"posted"`
			}
			if err := json.Unmarshal([]byte(askOut), &askResp); err != nil {
				t.Fatalf("unmarshal ask: %v\n%s", err, askOut)
			}
			if askResp.Status != "timeout" || len(askResp.Messages) != 0 || askResp.Posted.Seq != 2 || askResp.Posted.Message.From != h.keyID {
				t.Fatalf("ask mismatch: %+v", askResp)
			}

			// 1e. wait without --key or --from reads seq 1..2 cleanly.
			code, waitOut, waitErr := runP09Binary(t, bin, env, nil,
				"wait", "--config-dir", cfgDir, "--socket", sock, "--room", room, "--since", "0", "--timeout", "100ms")
			if code != 0 {
				t.Fatalf("wait failed (%d): %s", code, waitErr)
			}
			var waitResp struct {
				Status   string `json:"status"`
				Messages []struct {
					Seq uint64 `json:"seq"`
				} `json:"messages"`
			}
			if err := json.Unmarshal([]byte(waitOut), &waitResp); err != nil {
				t.Fatalf("unmarshal wait: %v\n%s", err, waitOut)
			}
			if waitResp.Status != "ok" || len(waitResp.Messages) != 2 {
				t.Fatalf("wait mismatch: %+v", waitResp)
			}

			// 1f. leave without --key or --from clears presence for default key_id handle.
			code, leaveOut, leaveErr := runP09Binary(t, bin, env, nil,
				"leave", "--config-dir", cfgDir, "--socket", sock, "--room", room)
			if code != 0 {
				t.Fatalf("leave failed (%d): %s", code, leaveErr)
			}
			var leaveResp struct {
				From    string `json:"from"`
				Removed bool   `json:"removed"`
			}
			if err := json.Unmarshal([]byte(leaveOut), &leaveResp); err != nil {
				t.Fatalf("unmarshal leave: %v\n%s", err, leaveOut)
			}
			if leaveResp.From != h.keyID || !leaveResp.Removed {
				t.Fatalf("leave mismatch: %+v", leaveResp)
			}
		})
	}

	// =========================================================================
	// Part 2: Watch without --key/--from + Concurrent Distinct Handles +
	// ALCHAT_PASSPHRASE_FD unlock_source="fd" + Explicit Override Precedence.
	// =========================================================================
	t.Run("watch_concurrent_handles_fd_and_overrides", func(t *testing.T) {
		codexEnv := scrubP09Env("CODEX_THREAD_ID=synth-codex-multi", "ALCHAT_PASSPHRASE_FILE="+passFileShared)

		// Concurrent liaisons sharing runtime key_id="codex" with distinct --from handles.
		code, out1, err1 := runP09Binary(t, bin, codexEnv, nil,
			"say", "--config-dir", cfgDir, "--socket", sock, "--room", "multi", "--from", "codex-reviewer", "msg-from-reviewer")
		if code != 0 {
			t.Fatalf("say codex-reviewer failed (%d): %s", code, err1)
		}
		code, out2, err2 := runP09Binary(t, bin, codexEnv, nil,
			"say", "--config-dir", cfgDir, "--socket", sock, "--room", "multi", "--from", "codex-builder", "msg-from-builder")
		if code != 0 {
			t.Fatalf("say codex-builder failed (%d): %s", code, err2)
		}
		if !strings.Contains(out1, `"from":"codex-reviewer"`) || !strings.Contains(out1, `"key_id":"codex"`) {
			t.Fatalf("codex-reviewer attribution mismatch: %s", out1)
		}
		if !strings.Contains(out2, `"from":"codex-builder"`) || !strings.Contains(out2, `"key_id":"codex"`) {
			t.Fatalf("codex-builder attribution mismatch: %s", out2)
		}

		// Real-binary `watch` without --key or --from streams both lines and exits cleanly on SIGINT.
		wCmd := exec.Command(bin, "watch", "--config-dir", cfgDir, "--socket", sock, "--room", "multi", "--since", "0")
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
		linesCh := make(chan string, 4)
		go func() {
			sc := bufio.NewScanner(wStdout)
			for sc.Scan() {
				linesCh <- sc.Text()
			}
			close(linesCh)
		}()
		var gotLines []string
		deadline := time.After(5 * time.Second)
		for len(gotLines) < 2 {
			select {
			case line, ok := <-linesCh:
				if !ok {
					t.Fatalf("watch stdout closed early (%d lines); stderr=%s", len(gotLines), wStderr.String())
				}
				gotLines = append(gotLines, line)
			case <-deadline:
				_ = wCmd.Process.Signal(syscall.SIGKILL)
				t.Fatalf("timed out waiting for watch lines; stderr=%s", wStderr.String())
			}
		}
		_ = wCmd.Process.Signal(syscall.SIGINT)
		if err := wCmd.Wait(); err != nil {
			t.Fatalf("watch did not exit cleanly after SIGINT: %v (stderr=%s)", err, wStderr.String())
		}
		if !strings.Contains(gotLines[0], `"msg-from-reviewer"`) || !strings.Contains(gotLines[1], `"msg-from-builder"`) {
			t.Fatalf("unexpected watch lines: %v", gotLines)
		}

		// ALCHAT_PASSPHRASE_FD -> unlock_source="fd" (with zero passphrase leakage).
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		if _, err := pw.WriteString(passShared + "\n"); err != nil {
			t.Fatalf("write pipe: %v", err)
		}
		_ = pw.Close()
		defer pr.Close()

		fdEnv := scrubP09Env("CODEX_THREAD_ID=synth-fd-marker-999", "ALCHAT_PASSPHRASE_FD=3")
		code, fdOut, fdErr := runP09Binary(t, bin, fdEnv, []*os.File{pr},
			"status", "--config-dir", cfgDir, "--socket", sock, "--json")
		if code != 0 {
			t.Fatalf("status via FD failed (%d): %s", code, fdErr)
		}
		if !strings.Contains(fdOut, `"unlock_source":"fd"`) || !strings.Contains(fdOut, `"key_source":"runtime"`) {
			t.Fatalf("expected unlock_source=fd and key_source=runtime, got: %s", fdOut)
		}
		if strings.Contains(fdOut, passShared) || strings.Contains(fdOut, "synth-fd-marker-999") {
			t.Fatalf("SEC-05/SEC-07 VIOLATION: FD status leaked secret/marker: %s", fdOut)
		}

		// Explicit --key & ALCHAT_KEY overrides win over runtime markers.
		overrideEnv := scrubP09Env(
			"CODEX_THREAD_ID=synth-codex-override",
			"ALCHAT_KEY=antigravity",
			"ALCHAT_FROM=agy-env-handle",
			"ALCHAT_PASSPHRASE="+passAgy,
		)
		code, ovOut, ovErr := runP09Binary(t, bin, overrideEnv, nil,
			"status", "--config-dir", cfgDir, "--socket", sock, "--json")
		if code != 0 {
			t.Fatalf("ALCHAT_KEY override status failed (%d): %s", code, ovErr)
		}
		if !strings.Contains(ovOut, `"key_id":"antigravity"`) || !strings.Contains(ovOut, `"key_source":"env"`) ||
			!strings.Contains(ovOut, `"from":"agy-env-handle"`) || !strings.Contains(ovOut, `"from_source":"env"`) ||
			!strings.Contains(ovOut, `"unlock_source":"env"`) {
			t.Fatalf("unexpected ALCHAT_KEY override status: %s", ovOut)
		}
		if strings.Contains(ovOut, passAgy) || strings.Contains(ovOut, "synth-codex-override") {
			t.Fatalf("SEC-05/SEC-07 VIOLATION: override status leaked secret/marker: %s", ovOut)
		}
	})

	// =========================================================================
	// Part 3: Known-Bad Control 6a — Ambiguity, Unsupported/Installed-Only,
	// Empty Handles/Peer, Unprovisioned Explicit Key, Non-Probing, Insecure/Broker.
	// =========================================================================
	t.Run("control_6a_fail_closed_matrix", func(t *testing.T) {
		// 6a.1: Simultaneous Codex + Antigravity markers -> fail closed on BOTH status and say
		// (even in a keystore containing ONLY codex, so antigravity is NOT silently discarded!).
		codexOnlyDir := filepath.Join(dir, "codex-only-cfg")
		if code, _, e := runP09Binary(t, bin, scrubP09Env("ALCHAT_PASSPHRASE="+passShared), nil,
			"key", "gen", "--config-dir", codexOnlyDir, "--name", "codex", "--harness", "codex"); code != 0 {
			t.Fatalf("key gen codex-only failed (%d): %s", code, e)
		}
		nestedEnv := scrubP09Env(
			"CODEX_THREAD_ID=RAW_NESTED_CODEX_8811",
			"ANTIGRAVITY_CONVERSATION_ID=RAW_NESTED_AGY_9922",
			"ANTIGRAVITY_AGENT=1",
			"ALCHAT_PASSPHRASE_FILE="+passFileShared,
		)
		for _, tc := range []struct {
			name   string
			cfgDir string
			args   []string
		}{
			{"status_both_provisioned", cfgDir, []string{"status", "--config-dir", cfgDir, "--socket", sock, "--json"}},
			{"say_both_provisioned", cfgDir, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "must-not-post"}},
			{"status_only_codex_provisioned", codexOnlyDir, []string{"status", "--config-dir", codexOnlyDir, "--socket", sock, "--json"}},
		} {
			code, out, errOut := runP09Binary(t, bin, nestedEnv, nil, tc.args...)
			if code != 1 {
				t.Fatalf("6a.1 %s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
			if !strings.Contains(errOut, "ambiguous runtime harness identity") {
				t.Fatalf("6a.1 %s: missing ambiguity diagnostic: %q", tc.name, errOut)
			}
			for _, secret := range []string{"RAW_NESTED_CODEX_8811", "RAW_NESTED_AGY_9922", passShared, passFileShared} {
				if strings.Contains(out, secret) || strings.Contains(errOut, secret) {
					t.Fatalf("6a.1 %s SEC-07 VIOLATION: leaked %q", tc.name, secret)
				}
			}
		}
		// Adding explicit --key codex resolves ambiguity cleanly.
		code, okOut, okErr := runP09Binary(t, bin, nestedEnv, nil,
			"status", "--config-dir", cfgDir, "--socket", sock, "--key", "codex", "--json")
		if code != 0 || !strings.Contains(okOut, `"key_source":"flag"`) {
			t.Fatalf("6a.1 explicit --key codex recovery failed (%d): out=%q err=%q", code, okOut, okErr)
		}

		// 6a.2: Unsupported marker AND installed-only binaries/config dirs/HERMES_HOME
		// with single key in keystore -> MUST fail closed!
		fakeHome := filepath.Join(dir, "fake-home")
		fakeBin := filepath.Join(dir, "fake-bin")
		for _, d := range []string{
			filepath.Join(fakeHome, ".codex"),
			filepath.Join(fakeHome, ".hermes"),
			filepath.Join(fakeHome, ".claude"),
			fakeBin,
		} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}
		writeSyntheticExec(t, fakeBin, "codex")
		writeSyntheticExec(t, fakeBin, "hermes")
		installedOnlyEnv := scrubP09Env(
			"HOME="+fakeHome,
			"PATH="+fakeBin+":"+os.Getenv("PATH"),
			"HERMES_HOME="+filepath.Join(fakeHome, ".hermes"),
			"CODEX_HOME="+filepath.Join(fakeHome, ".codex"),
			"UNKNOWN_HARNESS_MARKER=unsupported-999",
			"ALCHAT_PASSPHRASE_FILE="+passFileShared,
		)
		code, _, errOut := runP09Binary(t, bin, installedOnlyEnv, nil,
			"status", "--config-dir", codexOnlyDir, "--socket", sock, "--json")
		if code != 1 {
			t.Fatalf("6a.2 installed-only / unsupported marker expected exit 1, got %d (err=%q)", code, errOut)
		}

		// 6a.3: Explicit --from "", ALCHAT_FROM="", --peer "", --key "", ALCHAT_KEY="",
		// and unprovisioned --key missing-key (even with valid CODEX_THREAD_ID present) -> fail closed!
		validCodexEnv := scrubP09Env("CODEX_THREAD_ID=synth-codex-valid", "ALCHAT_PASSPHRASE_FILE="+passFileShared)
		for _, tc := range []struct {
			name string
			env  []string
			args []string
		}{
			{"empty_from_flag", validCodexEnv, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--from", "", "blocked"}},
			{"space_from_flag", validCodexEnv, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--from", "   ", "blocked"}},
			{"empty_env_from", append(append([]string(nil), validCodexEnv...), "ALCHAT_FROM="), []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "blocked"}},
			{"empty_peer_flag", validCodexEnv, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--peer", "", "blocked"}},
			{"empty_key_flag", validCodexEnv, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--key", "", "blocked"}},
			{"empty_env_key", append(append([]string(nil), validCodexEnv...), "ALCHAT_KEY="), []string{"status", "--config-dir", cfgDir, "--socket", sock, "--json"}},
			{"missing_explicit_key", validCodexEnv, []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--key", "missing-key", "blocked"}},
			{"missing_env_key", append(append([]string(nil), validCodexEnv...), "ALCHAT_KEY=missing-key"), []string{"status", "--config-dir", cfgDir, "--socket", sock, "--json"}},
		} {
			code, out, errOut := runP09Binary(t, bin, tc.env, nil, tc.args...)
			if code != 1 {
				t.Fatalf("6a.3 %s: expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
		}

		// 6a.4: Two keys with different passphrases — wrong passphrase for selected key
		// MUST fail closed and NEVER probe the second key (antigravity)!
		wrongPassEnv := scrubP09Env(
			"CODEX_THREAD_ID=synth-codex-wrong-pass",
			"ALCHAT_PASSPHRASE="+passAgy, // decrypts antigravity, NOT codex!
		)
		code, out, errOut := runP09Binary(t, bin, wrongPassEnv, nil,
			"status", "--config-dir", cfgDir, "--socket", sock, "--json")
		if code != 1 || !strings.Contains(errOut, `unlock key "codex"`) {
			t.Fatalf("6a.4 wrong passphrase must fail closed on codex without probing antigravity: code=%d out=%q err=%q", code, out, errOut)
		}
		if strings.Contains(out, passAgy) || strings.Contains(errOut, passAgy) {
			t.Fatalf("6a.4 SEC-05 VIOLATION: echoed passphrase")
		}

		// 6a.5: --insecure-no-auth and --direct-broker MUST continue to require explicit --from
		// even when CODEX_THREAD_ID and provisioned codex key exist!
		insecSock := filepath.Join(dir, "insec.sock")
		insecCmd, _, insecDone := startDaemon(t, bin, cfgDir, insecSock, "--insecure-no-auth")
		t.Cleanup(func() {
			if insecCmd.Process != nil {
				_ = insecCmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-insecDone:
				case <-time.After(3 * time.Second):
					_ = insecCmd.Process.Signal(syscall.SIGKILL)
					<-insecDone
				}
			}
		})
		code, _, errOut = runP09Binary(t, bin, validCodexEnv, nil,
			"say", "--config-dir", cfgDir, "--socket", insecSock, "--insecure-no-auth", "--room", "kbc6a", "must-require-from")
		if code != 1 || !strings.Contains(errOut, "--from") {
			t.Fatalf("6a.5 --insecure-no-auth without --from expected exit 1, got %d (err=%q)", code, errOut)
		}
		// Verify --insecure-no-auth status reports key_source=none, from_source=none, unlock_source=none.
		code, insecStOut, insecStErr := runP09Binary(t, bin, validCodexEnv, nil,
			"status", "--config-dir", cfgDir, "--socket", insecSock, "--insecure-no-auth", "--json")
		if code != 0 {
			t.Fatalf("6a.5 insecure status failed (%d): %s", code, insecStErr)
		}
		if !strings.Contains(insecStOut, `"key_source":"none"`) || !strings.Contains(insecStOut, `"from_source":"none"`) || !strings.Contains(insecStOut, `"unlock_source":"none"`) {
			t.Fatalf("6a.5 insecure status expected none/none/none client diagnostics: %s", insecStOut)
		}

		// --direct-broker without --from fails closed pre-dial (even with CODEX_THREAD_ID and --key codex).
		code, _, errOut = runP09Binary(t, bin, validCodexEnv, nil,
			"say", "--config-dir", cfgDir, "--peer", "remote", "--direct-broker", filepath.Join(dir, "unused-brk.sock"), "--key", "codex", "--room", "kbc6a", "must-require-from")
		if code != 1 || !strings.Contains(errOut, "--from (or ALCHAT_FROM) is required") {
			t.Fatalf("6a.5 --direct-broker without --from expected exit 1 requiring --from, got %d (err=%q)", code, errOut)
		}

		// 6a.6: FR-42 Defect B — clean env (no runtime marker, no --key/ALCHAT_KEY,
		// no --from/ALCHAT_FROM) across say, ask, wait, watch, and leave fails
		// closed with actionable --key / ALCHAT_KEY + default --from guidance,
		// NOT merely "--from (or ALCHAT_FROM) is required".
		cleanEnv := scrubP09Env("ALCHAT_PASSPHRASE_FILE=" + passFileShared)
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"say", []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "must-not-post"}},
			{"ask", []string{"ask", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--timeout", "100ms", "must-not-post"}},
			{"wait", []string{"wait", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--timeout", "100ms"}},
			{"watch", []string{"watch", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a"}},
			{"leave", []string{"leave", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a"}},
		} {
			code, out, errOut := runP09Binary(t, bin, cleanEnv, nil, tc.args...)
			if code != 1 {
				t.Fatalf("6a.6 clean env %s expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
			for _, want := range []string{"--key", "ALCHAT_KEY", "default --from"} {
				if !strings.Contains(errOut, want) {
					t.Fatalf("6a.6 clean env %s stderr missing %q: %q", tc.name, want, errOut)
				}
			}
			if strings.Contains(errOut, "--from (or ALCHAT_FROM) is required") {
				t.Fatalf("6a.6 clean env %s emitted misleading --from-only error: %q", tc.name, errOut)
			}
		}
		// Explicit empty --from "" and ALCHAT_FROM="" still fail closed immediately in clean env.
		code, _, errOut = runP09Binary(t, bin, cleanEnv, nil,
			"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--from", "", "blocked")
		if code != 1 || !strings.Contains(errOut, "--from must be non-empty") {
			t.Fatalf("6a.6 clean env explicit empty --from expected '--from must be non-empty', got code=%d err=%q", code, errOut)
		}
		code, _, errOut = runP09Binary(t, bin, append(append([]string(nil), cleanEnv...), "ALCHAT_FROM="), nil,
			"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "blocked")
		if code != 1 || !strings.Contains(errOut, "ALCHAT_FROM must be non-empty") {
			t.Fatalf("6a.6 clean env explicit empty ALCHAT_FROM expected 'ALCHAT_FROM must be non-empty', got code=%d err=%q", code, errOut)
		}

		// 6a.7: FR-42 / SEC-07 Defect A — missing ALCHAT_PASSPHRASE_FILE emits
		// ZERO bytes of the credential path on stdout or stderr for status (--json, --human) and say!
		sentinelMissingPass := "/sentinel/secret-cred-path.pass"
		missingPassEnv := scrubP09Env(
			"CODEX_THREAD_ID=synth-codex-missing-pass",
			"ALCHAT_PASSPHRASE_FILE="+sentinelMissingPass,
		)
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"status_json", []string{"status", "--config-dir", cfgDir, "--socket", sock, "--json"}},
			{"status_human", []string{"status", "--config-dir", cfgDir, "--socket", sock, "--human"}},
			{"say", []string{"say", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "must-not-post"}},
		} {
			code, out, errOut := runP09Binary(t, bin, missingPassEnv, nil, tc.args...)
			if code != 1 {
				t.Fatalf("6a.7 %s expected exit 1, got %d (out=%q err=%q)", tc.name, code, out, errOut)
			}
			if !strings.Contains(errOut, "ALCHAT_PASSPHRASE_FILE") {
				t.Fatalf("6a.7 %s expected channel name ALCHAT_PASSPHRASE_FILE in stderr: %q", tc.name, errOut)
			}
			combined := out + "\n" + errOut
			for _, forbidden := range []string{sentinelMissingPass, "secret-cred-path.pass", "/sentinel"} {
				if strings.Contains(combined, forbidden) {
					t.Fatalf("6a.7 %s FR-42/SEC-07 VIOLATION: leaked %q:\nout=%q\nerr=%q", tc.name, forbidden, out, errOut)
				}
			}
		}

		// Confirm zero rejected messages ever landed in room kbc6a.
		code, readOut, readErr := runP09Binary(t, bin, validCodexEnv, nil,
			"read", "--config-dir", cfgDir, "--socket", sock, "--room", "kbc6a", "--since", "0")
		if code != 0 {
			t.Fatalf("read kbc6a failed (%d): %s", code, readErr)
		}
		if !strings.Contains(readOut, `"messages":[]`) {
			t.Fatalf("Control 6a VIOLATION: rejected command posted to kbc6a: %s", readOut)
		}
	})
}
