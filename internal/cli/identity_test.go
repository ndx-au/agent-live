//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/grpcserver"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func envLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if m == nil {
			return "", false
		}
		v, ok := m[k]
		return v, ok
	}
}

func provisionTestKey(t *testing.T, cfgDir, keyID, harness, pass string, reg *auth.Registry) *auth.KeyPair {
	t.Helper()
	now := time.Now().UTC()
	kp, err := auth.GenerateKeyPair(keyID, now)
	if err != nil {
		t.Fatalf("GenerateKeyPair(%s): %v", keyID, err)
	}
	if _, err := auth.SaveEncryptedKey(cfgDir, kp, []byte(pass)); err != nil {
		t.Fatalf("SaveEncryptedKey(%s): %v", keyID, err)
	}
	if reg != nil {
		if _, err := reg.Add(keyID, harness, kp.PublicKey, []string{"*"}, now); err != nil {
			t.Fatalf("reg.Add(%s): %v", keyID, err)
		}
		if _, err := auth.SaveRegistry(cfgDir, reg); err != nil {
			t.Fatalf("SaveRegistry: %v", err)
		}
	}
	return kp
}

func setupP09AuthServer(t *testing.T, keySpecs map[string]string) (cfgDir, sockPath string, h *hub.Hub) {
	t.Helper()
	dir, err := os.MkdirTemp("", "alcp09id")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	cfgDir = filepath.Join(dir, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	sockPath = filepath.Join(dir, "live.sock")

	reg := auth.NewRegistry()
	for keyID, pass := range keySpecs {
		provisionTestKey(t, cfgDir, keyID, keyID, pass, reg)
	}

	verifier, err := auth.NewVerifierFromDir(cfgDir, auth.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewVerifierFromDir: %v", err)
	}
	h, err = hub.New(hub.Config{})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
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
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})
	return cfgDir, sockPath, h
}

func runP09CLI(fn func([]string, IO) int, env map[string]string, args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	nonTTY := false
	code := fn(args, IO{
		Stdin:      strings.NewReader(""),
		Stdout:     &out,
		Stderr:     &errBuf,
		LookupEnv:  envLookup(env),
		IsStdinTTY: func() bool { return false },
		StdoutTTY:  &nonTTY,
	})
	return code, out.String(), errBuf.String()
}

func TestDetectRuntimeHarnessCandidatesAndCollapsing(t *testing.T) {
	// 1. Every qualified marker resolves to its canonical harness key_id.
	singleCases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"claude_code_flag", map[string]string{"CLAUDECODE": "1"}, "claude-code"},
		{"claude_code_true", map[string]string{"CLAUDECODE": "true"}, "claude-code"},
		{"claude_code_entrypoint", map[string]string{"CLAUDE_CODE_ENTRYPOINT": "cli"}, "claude-code"},
		{"codex_thread", map[string]string{"CODEX_THREAD_ID": "thread-01"}, "codex"},
		{"codex_sandbox", map[string]string{"CODEX_SANDBOX": "landlock"}, "codex"},
		{"antigravity_conv", map[string]string{"ANTIGRAVITY_CONVERSATION_ID": "conv-01"}, "antigravity"},
		{"antigravity_agent", map[string]string{"ANTIGRAVITY_AGENT": "1"}, "antigravity"},
		{"antigravity_traj", map[string]string{"ANTIGRAVITY_TRAJECTORY_ID": "traj-01"}, "antigravity"},
		{"pi_agent", map[string]string{"PI_CODING_AGENT": "true"}, "pi"},
		{"pi_session", map[string]string{"PI_SESSION_ID": "pi-sess-01"}, "pi"},
		{"hermes_session_id", map[string]string{"HERMES_SESSION_ID": "hs-01"}, "hermes"},
		{"hermes_session_key", map[string]string{"HERMES_SESSION_KEY": "hk-01"}, "hermes"},
		{"opencode_flag", map[string]string{"OPENCODE": "1"}, "opencode"},
		{"opencode_client", map[string]string{"OPENCODE_CLIENT": "cli"}, "opencode"},
		{"cursor_agent", map[string]string{"CURSOR_AGENT": "1"}, "cursor"},
		{"cursor_trace", map[string]string{"CURSOR_TRACE_ID": "trace-01"}, "cursor"},
	}
	for _, tc := range singleCases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectRuntimeHarnessCandidates(envLookup(tc.env))
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("DetectRuntimeHarnessCandidates(%v) = %v, want [%s]", tc.env, got, tc.want)
			}
		})
	}

	// 2. Multiple markers for the SAME canonical harness collapse to 1 candidate.
	sameHarnessCases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "antigravity_all_three",
			env: map[string]string{
				"ANTIGRAVITY_CONVERSATION_ID": "conv-xyz",
				"ANTIGRAVITY_AGENT":           "1",
				"ANTIGRAVITY_TRAJECTORY_ID":   "traj-xyz",
			},
			want: "antigravity",
		},
		{
			name: "codex_thread_and_sandbox",
			env: map[string]string{
				"CODEX_THREAD_ID": "t-1",
				"CODEX_SANDBOX":   "seatbelt",
			},
			want: "codex",
		},
		{
			name: "claude_both",
			env: map[string]string{
				"CLAUDECODE":             "1",
				"CLAUDE_CODE_ENTRYPOINT": "cli",
			},
			want: "claude-code",
		},
		{
			name: "pi_both",
			env: map[string]string{
				"PI_CODING_AGENT": "true",
				"PI_SESSION_ID":   "sess-9",
			},
			want: "pi",
		},
		{
			name: "hermes_both",
			env: map[string]string{
				"HERMES_SESSION_ID":  "hs-1",
				"HERMES_SESSION_KEY": "hk-1",
			},
			want: "hermes",
		},
		{
			name: "opencode_both",
			env: map[string]string{
				"OPENCODE":        "1",
				"OPENCODE_CLIENT": "acp",
			},
			want: "opencode",
		},
		{
			name: "cursor_both",
			env: map[string]string{
				"CURSOR_AGENT":    "1",
				"CURSOR_TRACE_ID": "tr-1",
			},
			want: "cursor",
		},
	}
	for _, tc := range sameHarnessCases {
		t.Run("collapse_"+tc.name, func(t *testing.T) {
			got := DetectRuntimeHarnessCandidates(envLookup(tc.env))
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("collapse(%v) = %v, want [%s]", tc.env, got, tc.want)
			}
		})
	}

	// 3. Falsy, empty, whitespace, unsupported, and config-dir markers MUST NOT match.
	nonMatchingCases := []struct {
		name string
		env  map[string]string
	}{
		{"empty_env", nil},
		{"falsy_claudecode_0", map[string]string{"CLAUDECODE": "0"}},
		{"falsy_claudecode_false", map[string]string{"CLAUDECODE": "false"}},
		{"falsy_antigravity_agent_0", map[string]string{"ANTIGRAVITY_AGENT": "0"}},
		{"falsy_pi_agent_false", map[string]string{"PI_CODING_AGENT": "false"}},
		{"falsy_opencode_off", map[string]string{"OPENCODE": "off"}},
		{"falsy_cursor_no", map[string]string{"CURSOR_AGENT": "no"}},
		{"falsy_codex_sandbox_none", map[string]string{"CODEX_SANDBOX": "none"}},
		{"whitespace_codex_thread", map[string]string{"CODEX_THREAD_ID": "   \t  "}},
		{"config_dir_hermes_home", map[string]string{"HERMES_HOME": "/tmp/hermes-home"}},
		{"config_dir_codex_home", map[string]string{"CODEX_HOME": "/tmp/codex-home"}},
		{"config_dir_claude", map[string]string{"CLAUDE_CONFIG_DIR": "/tmp/claude-cfg"}},
		{"config_dir_antigravity", map[string]string{"ANTIGRAVITY_APP_DATA_DIR": "/tmp/agy-data"}},
		{"config_dir_pi", map[string]string{"PI_CODING_AGENT_DIR": "/tmp/pi-dir"}},
		{"config_dir_opencode", map[string]string{"OPENCODE_CONFIG_DIR": "/tmp/oc-dir"}},
		{"cursor_block_flag", map[string]string{"CURSOR_CLI_BLOCK_CURSOR_AGENT": "true"}},
		{"unsupported_marker", map[string]string{"UNKNOWN_HARNESS_RUNTIME_ID": "synth-123", "AI_AGENT": "custom"}},
	}
	for _, tc := range nonMatchingCases {
		t.Run("ignore_"+tc.name, func(t *testing.T) {
			if got := DetectRuntimeHarnessCandidates(envLookup(tc.env)); len(got) != 0 {
				t.Fatalf("expected zero candidates for %s (%v), got %v", tc.name, tc.env, got)
			}
		})
	}

	// 4. Nested / contradictory markers from distinct harnesses produce sorted multiple candidates.
	mixed := DetectRuntimeHarnessCandidates(envLookup(map[string]string{
		"CODEX_THREAD_ID":             "thread-nested-999",
		"ANTIGRAVITY_CONVERSATION_ID": "conv-outer-888",
		"ANTIGRAVITY_AGENT":           "1",
	}))
	if len(mixed) != 2 || mixed[0] != "antigravity" || mixed[1] != "codex" {
		t.Fatalf("expected [antigravity codex], got %v", mixed)
	}
}

func TestResolveRuntimeHarnessKeyFailClosedControls(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	reg := auth.NewRegistry()
	provisionTestKey(t, cfgDir, "codex", "codex", "SYNTH_PASS_CODEX", reg)

	// 1. Single provisioned runtime marker resolves cleanly.
	keyID, err := ResolveRuntimeHarnessKey(cfgDir, envLookup(map[string]string{
		"CODEX_THREAD_ID": "thread-sentinel-111",
	}))
	if err != nil || keyID != "codex" {
		t.Fatalf("ResolveRuntimeHarnessKey(codex) = (%q, %v), want (\"codex\", nil)", keyID, err)
	}

	// 2. Control 6a: Ambiguous Codex + Antigravity markers MUST fail closed EVEN
	// when ONLY codex is provisioned and antigravity lacks a local key!
	rawCodexSentinel := "RAW_CODEX_THREAD_SECRET_9911"
	rawAgySentinel := "RAW_AGY_CONV_SECRET_8822"
	keyID, err = ResolveRuntimeHarnessKey(cfgDir, envLookup(map[string]string{
		"CODEX_THREAD_ID":             rawCodexSentinel,
		"ANTIGRAVITY_CONVERSATION_ID": rawAgySentinel,
	}))
	if !errors.Is(err, ErrAmbiguousRuntimeIdentity) || keyID != "" {
		t.Fatalf("expected ErrAmbiguousRuntimeIdentity, got keyID=%q err=%v", keyID, err)
	}
	if !strings.Contains(err.Error(), "antigravity") || !strings.Contains(err.Error(), "codex") {
		t.Fatalf("ambiguity error missing conflicting canonical harness names: %v", err)
	}
	if strings.Contains(err.Error(), rawCodexSentinel) || strings.Contains(err.Error(), rawAgySentinel) {
		t.Fatalf("SEC-07 VIOLATION: ambiguity error leaked raw env value: %v", err)
	}

	// 3. Single unprovisioned runtime marker fails closed with ErrRuntimeIdentityNotProvisioned
	// (never falls back to the sole provisioned "codex" key!).
	keyID, err = ResolveRuntimeHarnessKey(cfgDir, envLookup(map[string]string{
		"CLAUDECODE": "1",
	}))
	if !errors.Is(err, ErrRuntimeIdentityNotProvisioned) || keyID != "" {
		t.Fatalf("expected ErrRuntimeIdentityNotProvisioned for claude-code, got keyID=%q err=%v", keyID, err)
	}

	// 4. Absent runtime marker returns ("", nil) even when ONLY one key ("codex")
	// exists in keystore AND HERMES_HOME is set.
	keyID, err = ResolveRuntimeHarnessKey(cfgDir, envLookup(map[string]string{
		"HERMES_HOME": "/tmp/hermes",
		"CODEX_HOME":  "/tmp/codex",
	}))
	if err != nil || keyID != "" {
		t.Fatalf("expected (\"\", nil) without runtime markers, got (%q, %v)", keyID, err)
	}

	// 5. Keyfile exists on disk, but is NOT registered in authorized_keys.json -> fails closed.
	provisionTestKey(t, cfgDir, "hermes", "hermes", "SYNTH_PASS_HERMES", nil) // skips reg
	keyID, err = ResolveRuntimeHarnessKey(cfgDir, envLookup(map[string]string{
		"HERMES_SESSION_ID": "hs-unreg",
	}))
	if !errors.Is(err, ErrRuntimeIdentityNotProvisioned) || keyID != "" {
		t.Fatalf("expected ErrRuntimeIdentityNotProvisioned for unregistered keyfile, got (%q, %v)", keyID, err)
	}

	// 6. Symlinked keyfile fails closed with ErrSymlinkRejected.
	symDir := filepath.Join(t.TempDir(), "symcfg")
	if err := os.MkdirAll(filepath.Join(symDir, auth.KeysSubdir), 0o700); err != nil {
		t.Fatalf("mkdir symDir: %v", err)
	}
	targetFile := filepath.Join(symDir, "target.enc")
	if err := os.WriteFile(targetFile, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	symKeyPath, _ := auth.KeyFilePath(symDir, "pi")
	if err := os.Symlink(targetFile, symKeyPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ResolveRuntimeHarnessKey(symDir, envLookup(map[string]string{"PI_CODING_AGENT": "true"})); !errors.Is(err, auth.ErrSymlinkRejected) {
		t.Fatalf("expected ErrSymlinkRejected for symlinked keyfile, got %v", err)
	}

	// 7. Client-only keystore (keys/codex.key.enc without authorized_keys.json) resolves cleanly.
	clientOnlyDir := filepath.Join(t.TempDir(), "clientonly")
	if err := os.Mkdir(clientOnlyDir, 0o700); err != nil {
		t.Fatalf("mkdir clientOnlyDir: %v", err)
	}
	provisionTestKey(t, clientOnlyDir, "codex", "codex", "SYNTH_PASS_CLIENTONLY", nil)
	keyID, err = ResolveRuntimeHarnessKey(clientOnlyDir, envLookup(map[string]string{"CODEX_THREAD_ID": "t-clientonly"}))
	if err != nil || keyID != "codex" {
		t.Fatalf("client-only keystore expected (\"codex\", nil), got (%q, %v)", keyID, err)
	}
}

func TestClientConfigIdentityPrecedenceAndNonFallback(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	reg := auth.NewRegistry()
	provisionTestKey(t, cfgDir, "codex", "codex", "SYNTH_PASS_C", reg)
	provisionTestKey(t, cfgDir, "antigravity", "antigravity", "SYNTH_PASS_A", reg)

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
			HomeDir:   func() (string, error) { return dir, nil },
			IsWSL2:    func() bool { return false },
			StdoutTTY: &nonTTY,
		})
	}

	// Precedence 1: Explicit --key wins over ALCHAT_KEY and runtime marker (even ambiguous markers).
	c, err := parse([]string{"--config-dir", cfgDir, "--key", "codex"}, map[string]string{
		"ALCHAT_KEY":                  "antigravity",
		"CODEX_THREAD_ID":             "t1",
		"ANTIGRAVITY_CONVERSATION_ID": "c1",
	})
	if err != nil || c.keyID != "codex" || c.keySource != KeySourceFlag || c.keyResolveErr != nil {
		t.Fatalf("precedence 1 (--key): got %+v err=%v", c, err)
	}

	// Precedence 2: ALCHAT_KEY wins over runtime marker (even ambiguous markers).
	c, err = parse([]string{"--config-dir", cfgDir}, map[string]string{
		"ALCHAT_KEY":                  "antigravity",
		"CODEX_THREAD_ID":             "t1",
		"ANTIGRAVITY_CONVERSATION_ID": "c1",
	})
	if err != nil || c.keyID != "antigravity" || c.keySource != KeySourceEnv || c.keyResolveErr != nil {
		t.Fatalf("precedence 2 (ALCHAT_KEY): got %+v err=%v", c, err)
	}

	// Precedence 3: Single qualified runtime marker resolves when --key & ALCHAT_KEY omitted.
	c, err = parse([]string{"--config-dir", cfgDir}, map[string]string{
		"CODEX_THREAD_ID": "t1",
	})
	if err != nil || c.keyID != "codex" || c.keySource != KeySourceRuntime || c.keyResolveErr != nil {
		t.Fatalf("precedence 3 (runtime): got %+v err=%v", c, err)
	}

	// Explicit invalid --key or ALCHAT_KEY MUST fail closed and NEVER fall back to runtime marker!
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"empty_flag_key", []string{"--config-dir", cfgDir, "--key", ""}, map[string]string{"CODEX_THREAD_ID": "t1"}},
		{"space_flag_key", []string{"--config-dir", cfgDir, "--key", "   "}, map[string]string{"CODEX_THREAD_ID": "t1"}},
		{"invalid_flag_key_syntax", []string{"--config-dir", cfgDir, "--key", "BAD/KEY"}, map[string]string{"CODEX_THREAD_ID": "t1"}},
		{"empty_env_key", []string{"--config-dir", cfgDir}, map[string]string{"ALCHAT_KEY": "", "CODEX_THREAD_ID": "t1"}},
		{"space_env_key", []string{"--config-dir", cfgDir}, map[string]string{"ALCHAT_KEY": "  ", "CODEX_THREAD_ID": "t1"}},
		{"invalid_env_key_syntax", []string{"--config-dir", cfgDir}, map[string]string{"ALCHAT_KEY": "../escape", "CODEX_THREAD_ID": "t1"}},
	} {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if got, err := parse(tc.args, tc.env); err == nil {
				t.Fatalf("%s: expected fail closed, got %+v", tc.name, got)
			}
		})
	}

	// Runtime identity inference MUST be disabled under --insecure-no-auth and --direct-broker.
	c, err = parse([]string{"--config-dir", cfgDir, "--insecure-no-auth"}, map[string]string{
		"CODEX_THREAD_ID":             "t1",
		"ANTIGRAVITY_CONVERSATION_ID": "c1",
	})
	if err != nil || !c.insecureNoAuth || c.keyID != "" || c.keySource != KeySourceNone || c.keyResolveErr != nil {
		t.Fatalf("--insecure-no-auth must disable runtime inference, got %+v err=%v", c, err)
	}

	c, err = parse([]string{"--config-dir", cfgDir, "--peer", "remote", "--direct-broker", "/tmp/alchat-p09-brk.sock"}, map[string]string{
		"CODEX_THREAD_ID":             "t1",
		"ANTIGRAVITY_CONVERSATION_ID": "c1",
	})
	if err != nil || c.directBroker == "" || c.keyID != "" || c.keySource != KeySourceNone || c.keyResolveErr != nil {
		t.Fatalf("--direct-broker must disable runtime inference, got %+v err=%v", c, err)
	}

	// Layer 3 --insecure-no-auth overrides Layer 2 ALCHAT_KEY and clears keyID/keySource.
	c, err = parse([]string{"--config-dir", cfgDir, "--insecure-no-auth"}, map[string]string{
		"ALCHAT_KEY": "codex",
	})
	if err != nil || !c.insecureNoAuth || c.keyID != "" || c.keySource != KeySourceNone {
		t.Fatalf("--insecure-no-auth over ALCHAT_KEY must clear keyID/keySource, got %+v err=%v", c, err)
	}
}

func TestResolveFromHandlePrecedenceAndFailClosed(t *testing.T) {
	authCfg := resolvedClientConfig{keyID: "codex", keySource: KeySourceRuntime}
	insecCfg := resolvedClientConfig{insecureNoAuth: true, keySource: KeySourceNone}
	directCfg := resolvedClientConfig{directBroker: "/tmp/brk.sock", peer: "remote", keyID: "codex", keySource: KeySourceFlag}
	ambigCfg := resolvedClientConfig{
		keySource:     KeySourceNone,
		keyResolveErr: &RuntimeIdentityError{Err: ErrAmbiguousRuntimeIdentity, Candidates: []string{"antigravity", "codex"}},
	}

	// 1. Explicit --from wins over ALCHAT_FROM and key_id.
	h, src, err := resolveFromHandle(true, "codex-reviewer", authCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": "env-handle"})})
	if err != nil || h != "codex-reviewer" || src != FromSourceFlag {
		t.Fatalf("flag precedence: got (%q, %q, %v)", h, src, err)
	}

	// 2. ALCHAT_FROM wins over key_id.
	h, src, err = resolveFromHandle(false, "", authCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": "env-handle"})})
	if err != nil || h != "env-handle" || src != FromSourceEnv {
		t.Fatalf("env precedence: got (%q, %q, %v)", h, src, err)
	}

	// 3. Authenticated local key_id is used when --from and ALCHAT_FROM are absent.
	h, src, err = resolveFromHandle(false, "", authCfg, IO{LookupEnv: envLookup(nil)})
	if err != nil || h != "codex" || src != FromSourceKeyID {
		t.Fatalf("key_id default: got (%q, %q, %v)", h, src, err)
	}

	// 4. Explicit empty --from "" or whitespace MUST fail closed even with ALCHAT_FROM & key_id.
	for _, raw := range []string{"", "   ", "\t"} {
		if _, _, err := resolveFromHandle(true, raw, authCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": "env-h"})}); err == nil {
			t.Fatalf("expected explicit empty --from %q to fail closed", raw)
		}
	}

	// 5. Explicitly set empty ALCHAT_FROM="" MUST fail closed even with authenticated key_id.
	for _, raw := range []string{"", "   "} {
		if _, _, err := resolveFromHandle(false, "", authCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": raw})}); err == nil {
			t.Fatalf("expected explicit empty ALCHAT_FROM=%q to fail closed", raw)
		}
	}

	// 6. Invalid handle grammar fails closed.
	if _, _, err := resolveFromHandle(true, "bad handle!", authCfg, IO{LookupEnv: envLookup(nil)}); err == nil {
		t.Fatal("expected invalid --from handle grammar to fail closed")
	}
	if _, _, err := resolveFromHandle(false, "", authCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": "bad handle!"})}); err == nil {
		t.Fatal("expected invalid ALCHAT_FROM handle grammar to fail closed")
	}

	// 7. --insecure-no-auth and --direct-broker MUST require explicit --from / ALCHAT_FROM.
	if _, _, err := resolveFromHandle(false, "", insecCfg, IO{LookupEnv: envLookup(nil)}); err == nil || !strings.Contains(err.Error(), "--from (or ALCHAT_FROM) is required") {
		t.Fatalf("expected --insecure-no-auth without --from to require --from, got %v", err)
	}
	if _, _, err := resolveFromHandle(false, "", directCfg, IO{LookupEnv: envLookup(nil)}); err == nil || !strings.Contains(err.Error(), "--from (or ALCHAT_FROM) is required") {
		t.Fatalf("expected --direct-broker without --from (even with --key) to require --from, got %v", err)
	}

	// 8. Ambiguous runtime identity surfaces ErrAmbiguousRuntimeIdentity when --from omitted.
	if _, _, err := resolveFromHandle(false, "", ambigCfg, IO{LookupEnv: envLookup(nil)}); !errors.Is(err, ErrAmbiguousRuntimeIdentity) {
		t.Fatalf("expected ErrAmbiguousRuntimeIdentity, got %v", err)
	}

	// 9. FR-42 Defect B: Authenticated local mode with NO key, NO runtime marker,
	// and NO --from/ALCHAT_FROM surfaces ErrMissingAuthKey explaining --key /
	// ALCHAT_KEY key selection (and noting default --from), NOT merely "--from is required"!
	noKeyAuthCfg := resolvedClientConfig{keySource: KeySourceNone}
	_, _, err = resolveFromHandle(false, "", noKeyAuthCfg, IO{LookupEnv: envLookup(nil)})
	if !errors.Is(err, ErrMissingAuthKey) {
		t.Fatalf("clean auth-required missing key+from got %v, want ErrMissingAuthKey", err)
	}
	msg := err.Error()
	for _, want := range []string{"--key", "ALCHAT_KEY", "default --from"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing key+from diagnostic missing %q: %q", want, msg)
		}
	}
	if strings.Contains(msg, "--from (or ALCHAT_FROM) is required") {
		t.Fatalf("clean auth-required missing key+from must not emit misleading --from-only error: %q", msg)
	}

	// Explicit empty --from "" and ALCHAT_FROM="" MUST still fail closed immediately even when key is absent!
	if _, _, err := resolveFromHandle(true, "", noKeyAuthCfg, IO{LookupEnv: envLookup(nil)}); err == nil || !strings.Contains(err.Error(), "--from must be non-empty") {
		t.Fatalf("explicit empty --from with no key expected '--from must be non-empty', got %v", err)
	}
	if _, _, err := resolveFromHandle(false, "", noKeyAuthCfg, IO{LookupEnv: envLookup(map[string]string{"ALCHAT_FROM": ""})}); err == nil || !strings.Contains(err.Error(), "ALCHAT_FROM must be non-empty") {
		t.Fatalf("explicit empty ALCHAT_FROM with no key expected 'ALCHAT_FROM must be non-empty', got %v", err)
	}
}

func TestClassifyUnlockSourcePrecedence(t *testing.T) {
	// Verify UnlockSourceWorkstationUnlockFile contract value for P09-S04.
	if UnlockSourceWorkstationUnlockFile != "workstation_unlock_file" {
		t.Fatalf("UnlockSourceWorkstationUnlockFile = %q, want workstation_unlock_file", UnlockSourceWorkstationUnlockFile)
	}

	cases := []struct {
		name     string
		insecure bool
		env      map[string]string
		tty      bool
		want     UnlockSource
	}{
		{
			name:     "insecure_always_none",
			insecure: true,
			env:      map[string]string{"ALCHAT_PASSPHRASE_FD": "3", "ALCHAT_PASSPHRASE": "p"},
			tty:      true,
			want:     UnlockSourceNone,
		},
		{
			name: "fd_wins_over_file_env_tty",
			env: map[string]string{
				"ALCHAT_PASSPHRASE_FD":   "3",
				"ALCHAT_PASSPHRASE_FILE": "/tmp/pass.txt",
				"ALCHAT_PASSPHRASE":      "secret",
			},
			tty:  true,
			want: UnlockSourceFD,
		},
		{
			name: "file_wins_over_env_tty",
			env: map[string]string{
				"ALCHAT_PASSPHRASE_FD":   "  ",
				"ALCHAT_PASSPHRASE_FILE": "/tmp/pass.txt",
				"ALCHAT_PASSPHRASE":      "secret",
			},
			tty:  true,
			want: UnlockSourceFile,
		},
		{
			name: "env_wins_over_tty",
			env:  map[string]string{"ALCHAT_PASSPHRASE": "secret"},
			tty:  true,
			want: UnlockSourceEnv,
		},
		{
			name: "tty_fallback",
			env:  nil,
			tty:  true,
			want: UnlockSourceTTY,
		},
		{
			name: "none_non_tty",
			env:  nil,
			tty:  false,
			want: UnlockSourceNone,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyUnlockSource("/tmp/unused-cfg", tc.insecure, IO{
				LookupEnv:  envLookup(tc.env),
				IsStdinTTY: func() bool { return tc.tty },
			})
			if got != tc.want {
				t.Fatalf("ClassifyUnlockSource = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestP09S02RuntimeIdentityLiveChatCommandsStatusAndControls(t *testing.T) {
	passCodex := "SYNTH_P09_CODEX_PASS_102938"
	passAgy := "SYNTH_P09_AGY_PASS_564738"
	cfgDir, sockPath, h := setupP09AuthServer(t, map[string]string{
		"codex":       passCodex,
		"antigravity": passAgy,
	})

	credPath := filepath.Join(filepath.Dir(cfgDir), "super-secret-cred-path-9911.pass")
	if err := os.WriteFile(credPath, []byte(passCodex+"\n"), 0o600); err != nil {
		t.Fatalf("write credPath: %v", err)
	}
	rawThreadSentinel := "RAW_CODEX_THREAD_SENTINEL_774422"
	codexFileEnv := map[string]string{
		"CODEX_THREAD_ID":        rawThreadSentinel,
		"ALCHAT_PASSPHRASE_FILE": credPath,
	}

	// 1. alchat status --json & --human with runtime identity + file unlock + zero secret/path/marker leaks.
	code, stJSON, stErr := runP09CLI(RunStatus, codexFileEnv, "--config-dir", cfgDir, "--socket", sockPath, "--json")
	if code != 0 {
		t.Fatalf("status --json failed (%d): %s", code, stErr)
	}
	var st statusOutputJSON
	if err := json.Unmarshal([]byte(stJSON), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v\n%s", err, stJSON)
	}
	if !st.AuthRequired || st.AuthMode != "ed25519" || st.RegistryGeneration != 1 || st.RegistryHash == "" {
		t.Fatalf("unexpected server status fields: %+v", st)
	}
	if st.Client == nil || st.Client.KeyID != "codex" || st.Client.KeySource != KeySourceRuntime ||
		st.Client.From != "codex" || st.Client.FromSource != FromSourceKeyID || st.Client.UnlockSource != UnlockSourceFile {
		t.Fatalf("unexpected status client block: %+v", st.Client)
	}
	for _, forbidden := range []string{passCodex, credPath, "super-secret-cred-path-9911", rawThreadSentinel} {
		if strings.Contains(stJSON, forbidden) || strings.Contains(stErr, forbidden) {
			t.Fatalf("SEC-05/SEC-07 VIOLATION: status --json leaked %q:\nout=%s\nerr=%s", forbidden, stJSON, stErr)
		}
	}

	code, stHuman, stHumanErr := runP09CLI(RunStatus, codexFileEnv, "--config-dir", cfgDir, "--socket", sockPath, "--human")
	if code != 0 {
		t.Fatalf("status --human failed (%d): %s", code, stHumanErr)
	}
	wantClientLine := "  client (local selection): key_id=codex (source=runtime) from=codex (source=key_id) unlock=file"
	if !strings.Contains(stHuman, wantClientLine) {
		t.Fatalf("status --human missing expected client line %q:\n%s", wantClientLine, stHuman)
	}
	for _, forbidden := range []string{passCodex, credPath, "super-secret-cred-path-9911", rawThreadSentinel} {
		if strings.Contains(stHuman, forbidden) || strings.Contains(stHumanErr, forbidden) {
			t.Fatalf("SEC-05/SEC-07 VIOLATION: status --human leaked %q:\nout=%s\nerr=%s", forbidden, stHuman, stHumanErr)
		}
	}

	// Verify status with ALCHAT_FROM + ALCHAT_KEY + ALCHAT_PASSPHRASE reports env/env/env.
	envAll := map[string]string{
		"ALCHAT_KEY":        "antigravity",
		"ALCHAT_FROM":       "agy-liaison",
		"ALCHAT_PASSPHRASE": passAgy,
	}
	code, stEnvJSON, stEnvErr := runP09CLI(RunStatus, envAll, "--config-dir", cfgDir, "--socket", sockPath, "--json")
	if code != 0 {
		t.Fatalf("status env --json failed (%d): %s", code, stEnvErr)
	}
	var stEnv statusOutputJSON
	if err := json.Unmarshal([]byte(stEnvJSON), &stEnv); err != nil {
		t.Fatalf("unmarshal stEnvJSON: %v", err)
	}
	if stEnv.Client == nil || stEnv.Client.KeyID != "antigravity" || stEnv.Client.KeySource != KeySourceEnv ||
		stEnv.Client.From != "agy-liaison" || stEnv.Client.FromSource != FromSourceEnv || stEnv.Client.UnlockSource != UnlockSourceEnv {
		t.Fatalf("unexpected env status client block: %+v", stEnv.Client)
	}

	// Verify status with explicitly empty or invalid ALCHAT_FROM reports from_source=none without echoing raw invalid values.
	badFromEnv := map[string]string{
		"ALCHAT_KEY":        "codex",
		"ALCHAT_FROM":       "bad handle raw sentinel!",
		"ALCHAT_PASSPHRASE": passCodex,
	}
	code, stBadFromJSON, stBadFromErr := runP09CLI(RunStatus, badFromEnv, "--config-dir", cfgDir, "--socket", sockPath, "--json")
	if code != 0 {
		t.Fatalf("status with invalid ALCHAT_FROM failed (%d): %s", code, stBadFromErr)
	}
	var stBadFrom statusOutputJSON
	if err := json.Unmarshal([]byte(stBadFromJSON), &stBadFrom); err != nil {
		t.Fatalf("unmarshal stBadFromJSON: %v", err)
	}
	if stBadFrom.Client == nil || stBadFrom.Client.From != "" || stBadFrom.Client.FromSource != FromSourceNone {
		t.Fatalf("expected from=\"\" from_source=none for invalid ALCHAT_FROM, got %+v", stBadFrom.Client)
	}
	if strings.Contains(stBadFromJSON, "bad handle raw sentinel!") {
		t.Fatalf("SEC-05 VIOLATION: status leaked invalid ALCHAT_FROM value: %s", stBadFromJSON)
	}

	// Verify status unlocked via interactive TTY reports unlock_source=tty without echoing passphrase.
	var ttyOut, ttyErr bytes.Buffer
	nonTTYOut := false
	code = RunStatus([]string{"--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json"}, IO{
		Stdin:      strings.NewReader(""),
		Stdout:     &ttyOut,
		Stderr:     &ttyErr,
		LookupEnv:  envLookup(nil),
		IsStdinTTY: func() bool { return true },
		PromptTTY:  func(string) ([]byte, error) { return []byte(passCodex), nil },
		StdoutTTY:  &nonTTYOut,
	})
	if code != 0 {
		t.Fatalf("status via TTY failed (%d): %s", code, ttyErr.String())
	}
	var stTTY statusOutputJSON
	if err := json.Unmarshal(ttyOut.Bytes(), &stTTY); err != nil {
		t.Fatalf("unmarshal stTTY: %v\n%s", err, ttyOut.String())
	}
	if stTTY.Client == nil || stTTY.Client.KeySource != KeySourceFlag || stTTY.Client.UnlockSource != UnlockSourceTTY {
		t.Fatalf("expected TTY unlock_source=tty, got %+v", stTTY.Client)
	}
	if strings.Contains(ttyOut.String(), passCodex) || strings.Contains(ttyErr.String(), passCodex) {
		t.Fatalf("SEC-05 VIOLATION: TTY status echoed passphrase")
	}

	// 2. say, wait, ask, watch, leave with zero --key/--from flags default cleanly from runtime key_id.
	code, sayOut, sayErr := runP09CLI(RunSay, codexFileEnv,
		"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "hello from default handle")
	if code != 0 {
		t.Fatalf("say default from failed (%d): %s", code, sayErr)
	}
	var sayResp sayOutputJSON
	if err := json.Unmarshal([]byte(sayOut), &sayResp); err != nil {
		t.Fatalf("unmarshal sayOut: %v\n%s", err, sayOut)
	}
	if sayResp.Message == nil || sayResp.Message.From != "codex" || sayResp.Message.Origin == nil || sayResp.Message.Origin.KeyID != "codex" {
		t.Fatalf("say default from/origin mismatch: %+v", sayResp.Message)
	}

	// Concurrent distinct explicit --from handle sharing runtime key_id="codex".
	code, say2Out, say2Err := runP09CLI(RunSay, codexFileEnv,
		"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--from", "codex-reviewer", "review note")
	if code != 0 {
		t.Fatalf("say explicit distinct handle failed (%d): %s", code, say2Err)
	}
	var say2Resp sayOutputJSON
	if err := json.Unmarshal([]byte(say2Out), &say2Resp); err != nil {
		t.Fatalf("unmarshal say2Out: %v", err)
	}
	if say2Resp.Message == nil || say2Resp.Message.From != "codex-reviewer" || say2Resp.Message.Origin == nil || say2Resp.Message.Origin.KeyID != "codex" {
		t.Fatalf("concurrent distinct handle must keep origin.key_id=codex distinct from from=codex-reviewer: %+v", say2Resp.Message)
	}

	// leave without --from clears presence for default "codex" while leaving "codex-reviewer" intact.
	code, leaveOut, leaveErr := runP09CLI(RunLeave, codexFileEnv,
		"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot")
	if code != 0 {
		t.Fatalf("leave default from failed (%d): %s", code, leaveErr)
	}
	var leaveResp leaveOutputJSON
	if err := json.Unmarshal([]byte(leaveOut), &leaveResp); err != nil {
		t.Fatalf("unmarshal leaveOut: %v", err)
	}
	if leaveResp.From != "codex" || !leaveResp.Removed {
		t.Fatalf("expected leave to remove default from=codex, got %+v", leaveResp)
	}

	// wait without --from resolves from="codex" and --exclude-self skips seq 1 (from=codex), returning seq 2 (from=codex-reviewer).
	code, waitOut, waitErr := runP09CLI(RunWait, codexFileEnv,
		"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--since", "0", "--exclude-self", "--timeout", "100ms")
	if code != 0 {
		t.Fatalf("wait default from failed (%d): %s", code, waitErr)
	}
	var waitResp waitOutputJSON
	if err := json.Unmarshal([]byte(waitOut), &waitResp); err != nil {
		t.Fatalf("unmarshal waitOut: %v", err)
	}
	if len(waitResp.Messages) != 1 || waitResp.Messages[0].Seq != 2 || waitResp.Messages[0].From != "codex-reviewer" {
		t.Fatalf("wait --exclude-self with default from=codex expected only seq 2, got %+v", waitResp.Messages)
	}

	// watch without --from streams seq 1..2 and stops cleanly on SIGINT.
	var watchOut, watchErr syncBytesBuffer
	watchDone := make(chan int, 1)
	go func() {
		nonTTY := false
		watchDone <- RunWatch([]string{
			"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--since", "0",
		}, IO{
			Stdin:      strings.NewReader(""),
			Stdout:     &watchOut,
			Stderr:     &watchErr,
			LookupEnv:  envLookup(codexFileEnv),
			IsStdinTTY: func() bool { return false },
			StdoutTTY:  &nonTTY,
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(watchOut.String(), `"review note"`) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
			<-watchDone
			t.Fatalf("watch default from timed out: out=%q err=%q", watchOut.String(), watchErr.String())
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	if wCode := <-watchDone; wCode != 0 {
		t.Fatalf("watch default from expected exit 0 on SIGINT, got %d (err=%q)", wCode, watchErr.String())
	}

	// 3. Control 6a: Wrong passphrase for selected key ("codex") MUST fail closed
	// and NEVER probe the other provisioned key ("antigravity") whose passphrase matches!
	wrongPassEnv := map[string]string{
		"CODEX_THREAD_ID":   "t-non-probe",
		"ALCHAT_PASSPHRASE": passAgy, // valid for antigravity, WRONG for codex!
	}
	code, _, errOut := runP09CLI(RunStatus, wrongPassEnv, "--config-dir", cfgDir, "--socket", sockPath, "--json")
	if code != 1 {
		t.Fatalf("Control 6a wrong passphrase for selected key must fail closed (never probe antigravity), got code=%d err=%s", code, errOut)
	}
	if !strings.Contains(errOut, `unlock key "codex"`) {
		t.Fatalf("expected error specifically naming selected key codex, got: %s", errOut)
	}
	if strings.Contains(errOut, passAgy) {
		t.Fatalf("SEC-05 VIOLATION: stderr echoed passphrase")
	}

	// 4. Control 6a: Ambiguous runtime markers fail closed pre-dial with zero dials!
	var dialCalls atomic.Int64
	origDial := dialChatFn
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		dialCalls.Add(1)
		return origDial(cfg, ioCfg)
	}
	t.Cleanup(func() { dialChatFn = origDial })

	ambigEnv := map[string]string{
		"CODEX_THREAD_ID":             "t-ambig-secret",
		"ANTIGRAVITY_CONVERSATION_ID": "c-ambig-secret",
		"ALCHAT_PASSPHRASE":           passCodex,
	}
	beforeDials := dialCalls.Load()
	code, _, errOut = runP09CLI(RunSay, ambigEnv, "--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "should not send")
	if code != 1 || !strings.Contains(errOut, "ambiguous runtime harness identity") {
		t.Fatalf("Control 6a ambiguous say expected fail closed with ambiguity error, got code=%d err=%q", code, errOut)
	}
	if dialCalls.Load() != beforeDials {
		t.Fatalf("ambiguous say without --from should fail before dialChatFn")
	}
	if strings.Contains(errOut, "t-ambig-secret") || strings.Contains(errOut, "c-ambig-secret") {
		t.Fatalf("SEC-07 VIOLATION: ambiguity stderr leaked raw marker value: %q", errOut)
	}

	// Explicit --key codex overrides ambiguity cleanly.
	code, _, errOut = runP09CLI(RunStatus, ambigEnv, "--config-dir", cfgDir, "--socket", sockPath, "--key", "codex", "--json")
	if code != 0 {
		t.Fatalf("explicit --key codex over ambiguous markers failed (%d): %s", code, errOut)
	}

	// 5. ask partial failure when --from was derived from runtime key_id preserves
	// both --from codex and --key codex in resume_args / resume_hint!
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		realConn, err := origDial(cfg, ioCfg)
		if err != nil {
			return nil, err
		}
		realConn.client = &failWaitChatClient{inner: realConn.client, waitErr: status.Error(codes.PermissionDenied, "c1 wait denied")}
		return realConn, nil
	}
	code, askOut, askErr := runP09CLI(RunAsk, codexFileEnv,
		"--config-dir", cfgDir, "--socket", sockPath, "--room", "ask-partial", "--timeout", "100ms", "partial ask default from")
	dialChatFn = origDial
	if code != 1 {
		t.Fatalf("partial ask expected exit 1, got %d (out=%q err=%q)", code, askOut, askErr)
	}
	var partial askWaitFailedJSON
	if err := json.Unmarshal([]byte(askOut), &partial); err != nil {
		t.Fatalf("unmarshal partial ask: %v\n%s", err, askOut)
	}
	if partial.Status != "posted_but_wait_failed" || partial.Posted == nil || partial.Posted.Message == nil || partial.Posted.Message.From != "codex" {
		t.Fatalf("unexpected partial ask receipt: %+v", partial)
	}
	if !strings.Contains(partial.ResumeHint, "--from codex") || !strings.Contains(partial.ResumeHint, "--key codex") {
		t.Fatalf("partial ask resume_hint missing derived --from codex or --key codex: %q", partial.ResumeHint)
	}

	// 6. FR-42 Defect B: Clean env (no runtime marker, no --key/ALCHAT_KEY, no
	// --from/ALCHAT_FROM) across say, ask, wait, watch, and leave fails closed
	// pre-dial with actionable --key / ALCHAT_KEY + default --from guidance,
	// while explicit empty --from "" and --insecure-no-auth preserve invariants.
	dialChatFn = func(cfg resolvedClientConfig, ioCfg IO) (*chatConn, error) {
		dialCalls.Add(1)
		return origDial(cfg, ioCfg)
	}
	t.Cleanup(func() { dialChatFn = origDial })

	beforeCleanDials := dialCalls.Load()
	for _, tc := range []struct {
		name string
		fn   func([]string, IO) int
		args []string
	}{
		{"say", RunSay, []string{"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "hi"}},
		{"ask", RunAsk, []string{"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--timeout", "100ms", "hi"}},
		{"wait", RunWait, []string{"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--timeout", "100ms"}},
		{"watch", RunWatch, []string{"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot"}},
		{"leave", RunLeave, []string{"--config-dir", cfgDir, "--socket", sockPath, "--room", "boot"}},
	} {
		code, _, errOut := runP09CLI(tc.fn, nil, tc.args...)
		if code != 1 {
			t.Fatalf("clean env %s expected exit 1, got %d (err=%q)", tc.name, code, errOut)
		}
		for _, want := range []string{"--key", "ALCHAT_KEY", "default --from"} {
			if !strings.Contains(errOut, want) {
				t.Fatalf("clean env %s stderr missing %q: %q", tc.name, want, errOut)
			}
		}
		if strings.Contains(errOut, "--from (or ALCHAT_FROM) is required") {
			t.Fatalf("clean env %s emitted misleading --from-only error: %q", tc.name, errOut)
		}
	}
	if dialCalls.Load() != beforeCleanDials {
		t.Fatalf("clean env auth commands without key+from must fail before dialChatFn")
	}

	// Explicit empty --from "" / ALCHAT_FROM="" still fails closed immediately even with clean env.
	code, _, errOut = runP09CLI(RunSay, nil, "--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "--from", "", "hi")
	if code != 1 || !strings.Contains(errOut, "--from must be non-empty") {
		t.Fatalf("clean env explicit empty --from expected '--from must be non-empty', got code=%d err=%q", code, errOut)
	}
	code, _, errOut = runP09CLI(RunSay, map[string]string{"ALCHAT_FROM": ""}, "--config-dir", cfgDir, "--socket", sockPath, "--room", "boot", "hi")
	if code != 1 || !strings.Contains(errOut, "ALCHAT_FROM must be non-empty") {
		t.Fatalf("clean env explicit empty ALCHAT_FROM expected 'ALCHAT_FROM must be non-empty', got code=%d err=%q", code, errOut)
	}

	_ = h
}

type failWaitChatClient struct {
	agentlivev1.ChatServiceClient
	inner   agentlivev1.ChatServiceClient
	waitErr error
}

func (f *failWaitChatClient) Post(ctx context.Context, in *agentlivev1.PostRequest, opts ...grpc.CallOption) (*agentlivev1.PostResponse, error) {
	return f.inner.Post(ctx, in, opts...)
}

func (f *failWaitChatClient) Wait(_ context.Context, _ *agentlivev1.WaitRequest, _ ...grpc.CallOption) (*agentlivev1.WaitResponse, error) {
	return nil, f.waitErr
}
