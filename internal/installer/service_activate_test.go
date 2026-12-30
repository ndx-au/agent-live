package installer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCommand struct {
	Name string
	Args []string
}

func (c recordedCommand) String() string {
	return formatCommand(c.Name, c.Args...)
}

type mockServiceRunner struct {
	mu           sync.Mutex
	lookPathFunc func(file string) (string, error)
	runFunc      func(ctx context.Context, name string, args ...string) (string, string, error)
	lookPaths    []string
	calls        []recordedCommand
}

func (m *mockServiceRunner) LookPath(file string) (string, error) {
	m.mu.Lock()
	m.lookPaths = append(m.lookPaths, file)
	fn := m.lookPathFunc
	m.mu.Unlock()
	if fn != nil {
		return fn(file)
	}
	return "/usr/bin/" + file, nil
}

func (m *mockServiceRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	m.mu.Lock()
	m.calls = append(m.calls, recordedCommand{
		Name: name,
		Args: append([]string(nil), args...),
	})
	fn := m.runFunc
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, name, args...)
	}
	return "", "", nil
}

func (m *mockServiceRunner) recordedCalls() []recordedCommand {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedCommand, len(m.calls))
	copy(out, m.calls)
	return out
}

func (m *mockServiceRunner) recordedLookPaths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.lookPaths))
	copy(out, m.lookPaths)
	return out
}

func assertNoForbiddenCommands(t *testing.T, calls []recordedCommand, forbiddenTokens ...string) {
	t.Helper()
	for _, call := range calls {
		full := strings.ToLower(call.String())
		base := strings.ToLower(filepath.Base(call.Name))
		for _, tok := range forbiddenTokens {
			ltok := strings.ToLower(tok)
			if base == ltok || slices.ContainsFunc(call.Args, func(a string) bool { return strings.ToLower(a) == ltok }) {
				t.Fatalf("forbidden command/subcommand %q invoked in %q", tok, full)
			}
		}
	}
}

func TestValidateActivateServiceRequest(t *testing.T) {
	// Known-bad control: --activate-service without --install-service fails closed.
	if err := ValidateActivateServiceRequest(false, true); err == nil {
		t.Fatal("ValidateActivateServiceRequest(false, true) = nil, want error")
	} else {
		if !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("error = %v, want errors.Is(_, ErrInvalidOption)", err)
		}
		if !strings.Contains(err.Error(), "--activate-service requires --install-service") {
			t.Fatalf("error = %q, want '--activate-service requires --install-service'", err.Error())
		}
	}

	for _, tc := range []struct {
		name     string
		install  bool
		activate bool
	}{
		{name: "both_true", install: true, activate: true},
		{name: "install_only", install: true, activate: false},
		{name: "neither", install: false, activate: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateActivateServiceRequest(tc.install, tc.activate); err != nil {
				t.Fatalf("ValidateActivateServiceRequest(%v, %v) = %v, want nil", tc.install, tc.activate, err)
			}
		})
	}
}

func TestActivateServiceRefusesNonRootSystemScopeWithoutAnyCommand(t *testing.T) {
	cases := []struct {
		name            string
		opts            ServiceActivationOptions
		wantRemediation string
	}{
		{
			name: "linux_system_non_root",
			opts: ServiceActivationOptions{
				OS:          "linux",
				Scope:       "system",
				ServicePath: "/etc/systemd/system/alchat.service",
				EUID:        1000,
			},
			wantRemediation: "sudo systemctl daemon-reload && sudo systemctl enable --now alchat.service",
		},
		{
			name: "linux_system_non_root_dry_run",
			opts: ServiceActivationOptions{
				OS:          "linux",
				Scope:       "system",
				ServicePath: "/etc/systemd/system/alchat.service",
				EUID:        1000,
				DryRun:      true,
			},
			wantRemediation: "sudo systemctl daemon-reload && sudo systemctl enable --now alchat.service",
		},
		{
			name: "linux_system_omitted_euid_fails_closed_via_get_euid",
			opts: ServiceActivationOptions{
				OS:          "linux",
				Scope:       "system",
				ServicePath: "/etc/systemd/system/alchat.service",
				GetEUID:     func() int { return 1000 },
			},
			wantRemediation: "sudo systemctl daemon-reload",
		},
		{
			name: "darwin_system_non_root_with_path",
			opts: ServiceActivationOptions{
				OS:          "darwin",
				Scope:       "system",
				ServicePath: "/Library/LaunchDaemons/io.ndx.alchat.plist",
				EUID:        501,
			},
			wantRemediation: "sudo launchctl bootstrap system /Library/LaunchDaemons/io.ndx.alchat.plist",
		},
		{
			name: "darwin_system_non_root_without_path",
			opts: ServiceActivationOptions{
				OS:    "darwin",
				Scope: "system",
				EUID:  501,
			},
			wantRemediation: "sudo launchctl bootstrap system /Library/LaunchDaemons/io.ndx.alchat.plist",
		},
		{
			name: "openbsd_system_non_root",
			opts: ServiceActivationOptions{
				OS:          "openbsd",
				Scope:       "system",
				ServicePath: "/etc/rc.d/alchat",
				EUID:        1000,
			},
			wantRemediation: "doas rcctl enable alchat && doas rcctl start alchat",
		},
		{
			name: "openbsd_default_scope_non_root_dry_run",
			opts: ServiceActivationOptions{
				OS:          "openbsd",
				ServicePath: "/etc/rc.d/alchat",
				EUID:        1000,
				DryRun:      true,
			},
			wantRemediation: "doas rcctl enable alchat && doas rcctl start alchat",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockServiceRunner{
				lookPathFunc: func(file string) (string, error) {
					t.Fatalf("LookPath(%q) must never be called when privilege is refused", file)
					return "", errors.New("unexpected LookPath")
				},
				runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
					t.Fatalf("Run(%q, %v) must never be called when privilege is refused", name, args)
					return "", "", errors.New("unexpected Run")
				},
			}
			opts := tc.opts
			opts.Runner = runner

			res := ActivateService(context.Background(), opts)
			if !res.Requested || !res.Supported {
				t.Fatalf("expected Requested=true Supported=true, got %+v", res)
			}
			if res.Attempted || res.Active || res.AlreadyRunning || res.Restarted {
				t.Fatalf("expected no activation flags set on refusal, got %+v", res)
			}
			if res.Action != ServiceActivationRefusedPrivilege {
				t.Fatalf("Action = %q, want %q", res.Action, ServiceActivationRefusedPrivilege)
			}
			if len(res.Commands) != 0 {
				t.Fatalf("Commands = %v, want empty on privilege refusal", res.Commands)
			}
			if !strings.Contains(res.Error, tc.wantRemediation) {
				t.Fatalf("Error = %q, want manual remediation containing %q", res.Error, tc.wantRemediation)
			}
			if len(res.Warnings) == 0 {
				t.Fatalf("expected remediation warnings, got none")
			}
			if len(runner.recordedLookPaths()) != 0 || len(runner.recordedCalls()) != 0 {
				t.Fatalf("runner was invoked unexpectedly: lookPaths=%v calls=%v", runner.recordedLookPaths(), runner.recordedCalls())
			}
		})
	}
}

func TestActivateServiceLinuxSystemdFreshStart(t *testing.T) {
	t.Run("user_scope", func(t *testing.T) {
		active := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				if name != "systemctl" {
					t.Fatalf("unexpected binary %q", name)
				}
				cmd := strings.Join(args, " ")
				switch cmd {
				case "--user daemon-reload":
					return "", "", nil
				case "--user is-active --quiet alchat.service":
					if active {
						return "", "", nil
					}
					return "", "", errors.New("exit status 3")
				case "--user enable --now alchat.service":
					active = true
					return "", "", nil
				default:
					t.Fatalf("unexpected systemctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "linux",
			Scope:       "user",
			ServicePath: "/home/test/.config/systemd/user/alchat.service",
			EUID:        1000,
			Runner:      runner,
		})
		if !res.Requested || !res.Supported || !res.Attempted || !res.Active || res.AlreadyRunning || res.Restarted {
			t.Fatalf("unexpected result flags: %+v", res)
		}
		if res.Action != ServiceActivationEnabledAndStarted {
			t.Fatalf("Action = %q, want %q", res.Action, ServiceActivationEnabledAndStarted)
		}
		if res.Error != "" {
			t.Fatalf("Error = %q, want empty", res.Error)
		}
		wantCmds := []string{
			"systemctl --user daemon-reload",
			"systemctl --user is-active --quiet alchat.service",
			"systemctl --user enable --now alchat.service",
			"systemctl --user is-active --quiet alchat.service",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "sudo", "doas", "pkexec", "restart")
	})

	t.Run("system_scope_as_root", func(t *testing.T) {
		active := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "daemon-reload":
					return "", "", nil
				case "is-active --quiet alchat.service":
					if active {
						return "", "", nil
					}
					return "", "", errors.New("exit status 3")
				case "enable --now alchat.service":
					active = true
					return "", "", nil
				default:
					t.Fatalf("unexpected system systemctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "linux",
			Scope:       "system",
			ServicePath: "/etc/systemd/system/alchat.service",
			EUID:        0,
			EUIDSet:     true,
			Runner:      runner,
		})
		if !res.Active || res.Action != ServiceActivationEnabledAndStarted || res.Restarted {
			t.Fatalf("unexpected root system result: %+v", res)
		}
		wantCmds := []string{
			"systemctl daemon-reload",
			"systemctl is-active --quiet alchat.service",
			"systemctl enable --now alchat.service",
			"systemctl is-active --quiet alchat.service",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "sudo", "doas", "pkexec", "restart", "--user")
	})
}

func TestActivateServiceLinuxSystemdAlreadyRunningNeverRestarts(t *testing.T) {
	t.Run("already_active_and_already_enabled", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "--user daemon-reload",
					"--user is-active --quiet alchat.service",
					"--user is-enabled --quiet alchat.service":
					return "", "", nil
				default:
					t.Fatalf("unexpected command on already-active enabled unit: %s %s", name, cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "linux",
			Scope:       "user",
			ServicePath: "/home/test/.config/systemd/user/alchat.service",
			EUID:        1000,
			Runner:      runner,
		})
		if res.Action != ServiceActivationAlreadyActive || !res.AlreadyRunning || !res.Active || res.Restarted {
			t.Fatalf("unexpected already_active result: %+v", res)
		}
		if res.Error != "" {
			t.Fatalf("Error = %q, want empty", res.Error)
		}
		if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "in-memory rooms") {
			t.Fatalf("expected room-preservation warning, got %v", res.Warnings)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "restart", "reload-or-restart", "try-restart", "stop", "--now", "sudo")
	})

	t.Run("already_active_not_enabled_enables_without_restart", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "--user daemon-reload", "--user is-active --quiet alchat.service", "--user enable alchat.service":
					return "", "", nil
				case "--user is-enabled --quiet alchat.service":
					return "disabled\n", "", errors.New("exit status 1")
				default:
					t.Fatalf("unexpected command: %s %s", name, cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:     "linux",
			Scope:  "user",
			EUID:   1000,
			Runner: runner,
		})
		if res.Action != ServiceActivationAlreadyActive || !res.AlreadyRunning || !res.Active || res.Restarted {
			t.Fatalf("unexpected result: %+v", res)
		}
		wantCmds := []string{
			"systemctl --user daemon-reload",
			"systemctl --user is-active --quiet alchat.service",
			"systemctl --user is-enabled --quiet alchat.service",
			"systemctl --user enable alchat.service",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "restart", "stop", "--now", "sudo")
	})

	t.Run("already_active_enable_failure_reports_partial_failure_without_restart", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "--user daemon-reload", "--user is-active --quiet alchat.service":
					return "", "", nil
				case "--user is-enabled --quiet alchat.service":
					return "", "", errors.New("exit status 1")
				case "--user enable alchat.service":
					return "", "Failed to enable unit: permission denied", errors.New("exit status 1")
				default:
					t.Fatalf("unexpected command: %s %s", name, cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:     "linux",
			Scope:  "user",
			EUID:   1000,
			Runner: runner,
		})
		if res.Action != ServiceActivationPartialFailure || !res.AlreadyRunning || !res.Active || res.Restarted || res.Error == "" {
			t.Fatalf("unexpected partial failure result: %+v", res)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "restart", "stop", "--now")
	})
}

func TestActivateServiceLinuxPartialFailurePreservesFilesOnDisk(t *testing.T) {
	dir := t.TempDir()
	unitPath := filepath.Join(dir, "alchat.service")
	unitBytes := []byte("[Unit]\nDescription=test\n")
	if err := os.WriteFile(unitPath, unitBytes, 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}
	beforeTree := hashTree(t, dir)

	cases := []struct {
		name     string
		lookPath func(string) (string, error)
		runFunc  func(ctx context.Context, name string, args ...string) (string, string, error)
		wantErr  string
	}{
		{
			name: "daemon_reload_no_bus_wsl2",
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				return "", "Failed to connect to bus: No medium found\n", errors.New("exit status 1")
			},
			wantErr: "Failed to connect to bus",
		},
		{
			name: "enable_now_fails",
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				switch strings.Join(args, " ") {
				case "--user daemon-reload":
					return "", "", nil
				case "--user is-active --quiet alchat.service":
					return "", "", errors.New("exit status 3")
				case "--user enable --now alchat.service":
					return "", "Failed to connect to bus: Connection refused", errors.New("exit status 1")
				default:
					return "", "", errors.New("unexpected")
				}
			},
			wantErr: "Failed to connect to bus",
		},
		{
			name: "post_start_is_active_fails",
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				switch strings.Join(args, " ") {
				case "--user daemon-reload", "--user enable --now alchat.service":
					return "", "", nil
				case "--user is-active --quiet alchat.service":
					return "failed\n", "", errors.New("exit status 3")
				default:
					return "", "", errors.New("unexpected")
				}
			},
			wantErr: "post-start is-active verification failed",
		},
		{
			name: "systemctl_missing_from_path",
			lookPath: func(file string) (string, error) {
				return "", errors.New("executable file not found in $PATH")
			},
			wantErr: "systemctl not found in PATH",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockServiceRunner{
				lookPathFunc: tc.lookPath,
				runFunc:      tc.runFunc,
			}
			res := ActivateService(context.Background(), ServiceActivationOptions{
				OS:          "linux",
				Scope:       "user",
				ServicePath: unitPath,
				EUID:        1000,
				Runner:      runner,
			})
			if res.Action != ServiceActivationPartialFailure || res.Active || !res.Attempted || res.Restarted {
				t.Fatalf("unexpected partial failure result: %+v", res)
			}
			if !strings.Contains(res.Error, tc.wantErr) {
				t.Fatalf("Error = %q, want substring %q", res.Error, tc.wantErr)
			}
			if !strings.Contains(res.Error, unitPath) {
				t.Fatalf("Error = %q, want preserved unit path %q", res.Error, unitPath)
			}

			afterTree := hashTree(t, dir)
			if len(afterTree) != len(beforeTree) {
				t.Fatalf("disk files changed: before=%v after=%v", beforeTree, afterTree)
			}
			for k, v := range beforeTree {
				if afterTree[k] != v {
					t.Fatalf("file %q mutated during partial activation failure: before=%q after=%q", k, v, afterTree[k])
				}
			}
		})
	}
}

func TestActivateServiceDarwinLaunchd(t *testing.T) {
	const plistPath = "/Users/dev/Library/LaunchAgents/io.ndx.alchat.plist"

	t.Run("fresh_bootstrap_and_verify_normalizes_plist_unit_name", func(t *testing.T) {
		loaded := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				if name != "launchctl" {
					t.Fatalf("unexpected binary %q", name)
				}
				cmd := strings.Join(args, " ")
				switch cmd {
				case "print gui/501/io.ndx.alchat":
					if loaded {
						return "gui/501/io.ndx.alchat = {\n\tstate = running\n}\n", "", nil
					}
					return "", "Could not find service \"io.ndx.alchat\" in domain for user gui: 501", errors.New("exit status 113")
				case "bootstrap gui/501 " + plistPath:
					loaded = true
					return "", "", nil
				default:
					t.Fatalf("unexpected launchctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "darwin",
			Scope:       "user",
			ServicePath: plistPath,
			UnitName:    "io.ndx.alchat.plist", // Matches ServiceInstallResult.UnitName
			EUID:        501,
			Runner:      runner,
		})
		if res.Action != ServiceActivationLoadedAndStarted || !res.Active || res.AlreadyRunning || res.Restarted || !res.Attempted {
			t.Fatalf("unexpected darwin fresh start result: %+v", res)
		}
		wantCmds := []string{
			"launchctl print gui/501/io.ndx.alchat",
			"launchctl bootstrap gui/501 " + plistPath,
			"launchctl print gui/501/io.ndx.alchat",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "bootout", "kickstart", "sudo")
	})

	t.Run("already_loaded_never_calls_bootout_or_kickstart", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				if name != "launchctl" || strings.Join(args, " ") != "print gui/501/io.ndx.alchat" {
					t.Fatalf("unexpected command on already-running launchd service: %s %v", name, args)
				}
				return "gui/501/io.ndx.alchat = {\n\tstate = running\n}\n", "", nil
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "darwin",
			Scope:       "user",
			ServicePath: plistPath,
			EUID:        501,
			Runner:      runner,
		})
		if res.Action != ServiceActivationAlreadyActive || !res.AlreadyRunning || !res.Active || res.Restarted {
			t.Fatalf("unexpected darwin already_active result: %+v", res)
		}
		if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "SIGHUP") {
			t.Fatalf("expected SIGHUP reload guidance warning, got %v", res.Warnings)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "bootout", "kickstart", "bootstrap", "load", "sudo")
	})

	t.Run("legacy_load_fallback_when_bootstrap_unsupported", func(t *testing.T) {
		loaded := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "print gui/501/io.ndx.alchat":
					return "", "Unrecognized subcommand: print", errors.New("exit status 64")
				case "list io.ndx.alchat":
					if loaded {
						return "{\n\t\"Label\" = \"io.ndx.alchat\";\n}\n", "", nil
					}
					return "", "Could not find service", errors.New("exit status 113")
				case "bootstrap gui/501 " + plistPath:
					return "", "Unrecognized subcommand: bootstrap", errors.New("exit status 64")
				case "load -w " + plistPath:
					loaded = true
					return "", "", nil
				default:
					t.Fatalf("unexpected launchctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "darwin",
			Scope:       "user",
			ServicePath: plistPath,
			EUID:        501,
			Runner:      runner,
		})
		if res.Action != ServiceActivationLoadedAndStarted || !res.Active || res.AlreadyRunning || res.Restarted {
			t.Fatalf("unexpected legacy load result: %+v", res)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "bootout", "kickstart", "sudo")
	})

	t.Run("bootstrap_failure_returns_partial_failure_without_legacy_fallback", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "print gui/501/io.ndx.alchat":
					return "", "Could not find service", errors.New("exit status 113")
				case "bootstrap gui/501 " + plistPath:
					return "", "Bootstrap failed: 5: Input/output error", errors.New("exit status 5")
				default:
					t.Fatalf("unexpected launchctl command after bootstrap I/O error: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "darwin",
			Scope:       "user",
			ServicePath: plistPath,
			EUID:        501,
			Runner:      runner,
		})
		if res.Action != ServiceActivationPartialFailure || res.Active || !res.Attempted || res.Restarted {
			t.Fatalf("unexpected bootstrap failure result: %+v", res)
		}
		if !strings.Contains(res.Error, "Bootstrap failed: 5") {
			t.Fatalf("Error = %q, want bootstrap error detail", res.Error)
		}
	})

	t.Run("system_scope_as_root", func(t *testing.T) {
		const sysPlist = "/Library/LaunchDaemons/io.ndx.alchat.plist"
		loaded := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "print system/io.ndx.alchat":
					if loaded {
						return "state = running\n", "", nil
					}
					return "", "Could not find service", errors.New("exit status 113")
				case "bootstrap system " + sysPlist:
					loaded = true
					return "", "", nil
				default:
					t.Fatalf("unexpected system launchctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "darwin",
			Scope:       "system",
			ServicePath: sysPlist,
			EUID:        0,
			EUIDSet:     true,
			Runner:      runner,
		})
		if res.Action != ServiceActivationLoadedAndStarted || !res.Active || res.Restarted {
			t.Fatalf("unexpected darwin system root result: %+v", res)
		}
	})

	t.Run("missing_plist_path_fails_closed", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				t.Fatalf("Run must not be called when ServicePath is missing on darwin")
				return "", "", nil
			},
		}
		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:     "darwin",
			Scope:  "user",
			EUID:   501,
			Runner: runner,
		})
		if res.Action != ServiceActivationPartialFailure || res.Attempted || res.Active {
			t.Fatalf("unexpected missing ServicePath result: %+v", res)
		}
	})
}

func TestActivateServiceOpenBSDRCD(t *testing.T) {
	t.Run("fresh_enable_and_start_as_root", func(t *testing.T) {
		running := false
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				if name != "rcctl" {
					t.Fatalf("unexpected binary %q", name)
				}
				cmd := strings.Join(args, " ")
				switch cmd {
				case "check alchat":
					if running {
						return "alchat(ok)\n", "", nil
					}
					return "alchat(failed)\n", "", errors.New("exit status 1")
				case "enable alchat":
					return "", "", nil
				case "start alchat":
					running = true
					return "alchat(ok)\n", "", nil
				default:
					t.Fatalf("unexpected rcctl args: %q", cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "openbsd",
			Scope:       "system",
			ServicePath: "/etc/rc.d/alchat",
			EUID:        0,
			EUIDSet:     true,
			Runner:      runner,
		})
		if res.Action != ServiceActivationEnabledAndStarted || !res.Active || res.AlreadyRunning || res.Restarted {
			t.Fatalf("unexpected openbsd fresh start result: %+v", res)
		}
		wantCmds := []string{
			"rcctl check alchat",
			"rcctl enable alchat",
			"rcctl start alchat",
			"rcctl check alchat",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "doas", "sudo", "restart")
	})

	t.Run("already_running_enables_without_start_or_restart", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "check alchat", "enable alchat":
					return "alchat(ok)\n", "", nil
				default:
					t.Fatalf("unexpected command on already-running OpenBSD daemon: %s %s", name, cmd)
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "openbsd",
			ServicePath: "/etc/rc.d/alchat",
			EUID:        0,
			EUIDSet:     true,
			Runner:      runner,
		})
		if res.Action != ServiceActivationAlreadyActive || !res.AlreadyRunning || !res.Active || res.Restarted {
			t.Fatalf("unexpected openbsd already_active result: %+v", res)
		}
		wantCmds := []string{
			"rcctl check alchat",
			"rcctl enable alchat",
		}
		if !slices.Equal(res.Commands, wantCmds) {
			t.Fatalf("Commands = %v, want %v", res.Commands, wantCmds)
		}
		assertNoForbiddenCommands(t, runner.recordedCalls(), "doas", "sudo", "start", "restart")
	})

	t.Run("start_failure_returns_partial_failure", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				switch strings.Join(args, " ") {
				case "check alchat":
					return "", "", errors.New("exit status 1")
				case "enable alchat":
					return "", "", nil
				case "start alchat":
					return "alchat(failed)\n", "", errors.New("exit status 1")
				default:
					return "", "", errors.New("unexpected")
				}
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:          "openbsd",
			Scope:       "system",
			ServicePath: "/etc/rc.d/alchat",
			EUID:        0,
			EUIDSet:     true,
			Runner:      runner,
		})
		if res.Action != ServiceActivationPartialFailure || res.Active || !res.Attempted || res.Restarted {
			t.Fatalf("unexpected openbsd start failure result: %+v", res)
		}
		if !strings.Contains(res.Error, "rcctl start alchat failed") {
			t.Fatalf("Error = %q, want rcctl start failure detail", res.Error)
		}
	})

	t.Run("user_scope_unsupported", func(t *testing.T) {
		runner := &mockServiceRunner{
			runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
				t.Fatalf("Run must not be called for OpenBSD user scope")
				return "", "", nil
			},
		}

		res := ActivateService(context.Background(), ServiceActivationOptions{
			OS:     "openbsd",
			Scope:  "user",
			EUID:   1000,
			Runner: runner,
		})
		if res.Supported || res.Attempted || res.Active || res.Action != ServiceActivationUnsupported {
			t.Fatalf("unexpected openbsd user scope result: %+v", res)
		}
	})
}

func TestActivateServiceDryRunExecutesZeroCommands(t *testing.T) {
	cases := []struct {
		name     string
		opts     ServiceActivationOptions
		wantCmds []string
	}{
		{
			name: "linux_user",
			opts: ServiceActivationOptions{
				OS:     "linux",
				Scope:  "user",
				EUID:   1000,
				DryRun: true,
			},
			wantCmds: []string{
				"systemctl --user daemon-reload",
				"systemctl --user is-active --quiet alchat.service",
				"systemctl --user enable --now alchat.service",
			},
		},
		{
			name: "linux_system_root",
			opts: ServiceActivationOptions{
				OS:      "linux",
				Scope:   "system",
				EUID:    0,
				EUIDSet: true,
				DryRun:  true,
			},
			wantCmds: []string{
				"systemctl daemon-reload",
				"systemctl is-active --quiet alchat.service",
				"systemctl enable --now alchat.service",
			},
		},
		{
			name: "darwin_user",
			opts: ServiceActivationOptions{
				OS:          "darwin",
				Scope:       "user",
				ServicePath: "/Users/dev/Library/LaunchAgents/io.ndx.alchat.plist",
				EUID:        501,
				DryRun:      true,
			},
			wantCmds: []string{
				"launchctl print gui/501/io.ndx.alchat",
				"launchctl bootstrap gui/501 /Users/dev/Library/LaunchAgents/io.ndx.alchat.plist",
			},
		},
		{
			name: "openbsd_system_root",
			opts: ServiceActivationOptions{
				OS:          "openbsd",
				Scope:       "system",
				ServicePath: "/etc/rc.d/alchat",
				EUID:        0,
				EUIDSet:     true,
				DryRun:      true,
			},
			wantCmds: []string{
				"rcctl check alchat",
				"rcctl enable alchat",
				"rcctl start alchat",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockServiceRunner{
				lookPathFunc: func(file string) (string, error) {
					t.Fatalf("DryRun must not invoke LookPath(%q)", file)
					return "", errors.New("unexpected LookPath")
				},
				runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
					t.Fatalf("DryRun must not invoke Run(%q, %v)", name, args)
					return "", "", errors.New("unexpected Run")
				},
			}
			opts := tc.opts
			opts.Runner = runner

			res := ActivateService(context.Background(), opts)
			if !res.Requested || !res.Supported || res.Attempted || res.Active || res.AlreadyRunning || res.Restarted {
				t.Fatalf("unexpected dry_run result flags: %+v", res)
			}
			if res.Action != ServiceActivationDryRun {
				t.Fatalf("Action = %q, want %q", res.Action, ServiceActivationDryRun)
			}
			if !slices.Equal(res.Commands, tc.wantCmds) {
				t.Fatalf("Commands = %v, want %v", res.Commands, tc.wantCmds)
			}
			if len(runner.recordedLookPaths()) != 0 || len(runner.recordedCalls()) != 0 {
				t.Fatalf("DryRun invoked runner unexpectedly")
			}
		})
	}
}

func TestActivateServiceUnsupportedAndInvalidInputs(t *testing.T) {
	failRunner := &mockServiceRunner{
		lookPathFunc: func(file string) (string, error) {
			t.Fatalf("unexpected LookPath(%q)", file)
			return "", errors.New("unexpected")
		},
		runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
			t.Fatalf("unexpected Run(%q, %v)", name, args)
			return "", "", errors.New("unexpected")
		},
	}

	for _, tc := range []struct {
		name          string
		opts          ServiceActivationOptions
		wantSupported bool
		wantAction    string
	}{
		{
			name:          "windows_unsupported",
			opts:          ServiceActivationOptions{OS: "windows", Runner: failRunner},
			wantSupported: false,
			wantAction:    ServiceActivationUnsupported,
		},
		{
			name:          "freebsd_unsupported",
			opts:          ServiceActivationOptions{OS: "freebsd", Runner: failRunner},
			wantSupported: false,
			wantAction:    ServiceActivationUnsupported,
		},
		{
			name:          "invalid_scope",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "global", Runner: failRunner},
			wantSupported: false,
			wantAction:    ServiceActivationUnsupported,
		},
		{
			name:          "flag_like_unit_name",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", UnitName: "--evil", EUID: 1000, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
		{
			name:          "path_traversal_unit_name",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", UnitName: "../alchat.service", EUID: 1000, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
		{
			name:          "control_char_unit_name",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", UnitName: "alchat\n.service", EUID: 1000, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
		{
			name:          "relative_service_path",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", ServicePath: "relative/alchat.service", EUID: 1000, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
		{
			name:          "control_char_service_path",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", ServicePath: "/tmp/alchat\x00.service", EUID: 1000, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
		{
			name:          "negative_explicit_euid",
			opts:          ServiceActivationOptions{OS: "linux", Scope: "user", EUID: -1, EUIDSet: true, Runner: failRunner},
			wantSupported: true,
			wantAction:    ServiceActivationPartialFailure,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ActivateService(context.Background(), tc.opts)
			if res.Supported != tc.wantSupported || res.Action != tc.wantAction || res.Attempted || res.Active {
				t.Fatalf("got %+v, want Supported=%v Action=%q Attempted=false Active=false", res, tc.wantSupported, tc.wantAction)
			}
			if res.Error == "" {
				t.Fatalf("expected non-empty error for %s", tc.name)
			}
		})
	}
}

func TestServiceActivationResultJSONAndDiagnosticSanitization(t *testing.T) {
	runner := &mockServiceRunner{
		runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
			return "", "\x1b[31mFailed to connect\x1b[0m\n\tto bus\x07", errors.New("exit status 1")
		},
	}
	res := ActivateService(context.Background(), ServiceActivationOptions{
		OS:     "linux",
		Scope:  "user",
		EUID:   1000,
		Runner: runner,
	})
	if strings.ContainsAny(res.Error, "\x1b\n\r\t\x07") {
		t.Fatalf("Error contains unsanitized control characters: %q", res.Error)
	}
	if !strings.Contains(res.Error, "Failed to connect to bus") {
		t.Fatalf("Error = %q, want cleaned diagnostic text", res.Error)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for _, key := range []string{"requested", "supported", "attempted", "active", "already_running", "restarted", "action", "commands", "error"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("expected JSON key %q in %s", key, string(raw))
		}
	}
}

func TestExecServiceRunnerSafetyTimeoutAndDetachedStdin(t *testing.T) {
	runner := execServiceRunner{
		timeout:   2 * time.Second,
		waitDelay: 500 * time.Millisecond,
	}

	// Defense-in-depth: privilege escalation binaries are rejected before exec.
	for _, bin := range []string{"sudo", "/usr/bin/sudo", "doas", "/usr/bin/doas", "pkexec", "su", "run0"} {
		if _, _, err := runner.Run(context.Background(), bin, "systemctl", "status"); !errors.Is(err, ErrInvalidOption) {
			t.Fatalf("Run(%q) err = %v, want ErrInvalidOption", bin, err)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	t.Run("stdin_is_detached_immediate_eof", func(t *testing.T) {
		stdout, stderr, err := runner.Run(context.Background(), exe, "-test.run=^TestServiceRunnerHelperProcess$", "--", "alchat-service-runner-helper", "read-stdin")
		if err != nil {
			t.Fatalf("helper read-stdin failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "stdin_bytes=0") {
			t.Fatalf("expected detached /dev/null stdin (0 bytes), got stdout=%q", stdout)
		}
	})

	t.Run("bounded_timeout_kills_hung_command", func(t *testing.T) {
		shortRunner := execServiceRunner{
			timeout:   150 * time.Millisecond,
			waitDelay: 200 * time.Millisecond,
		}
		start := time.Now()
		_, _, err := shortRunner.Run(context.Background(), exe, "-test.run=^TestServiceRunnerHelperProcess$", "--", "alchat-service-runner-helper", "sleep")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("hung command took too long to terminate: %s", elapsed)
		}
	})

	t.Run("output_is_bounded", func(t *testing.T) {
		stdout, _, err := runner.Run(context.Background(), exe, "-test.run=^TestServiceRunnerHelperProcess$", "--", "alchat-service-runner-helper", "spam-stdout")
		if err != nil {
			t.Fatalf("helper spam-stdout failed: %v", err)
		}
		if !strings.HasSuffix(stdout, "...(truncated)") {
			t.Fatalf("expected truncated stdout marker, len=%d", len(stdout))
		}
		if len(stdout) > maxServiceCommandOutputBytes+64 {
			t.Fatalf("stdout exceeded bounded limit: len=%d", len(stdout))
		}
	})
}

// TestServiceRunnerHelperProcess is a subprocess helper invoked exclusively by
// TestExecServiceRunnerSafetyTimeoutAndDetachedStdin.
func TestServiceRunnerHelperProcess(t *testing.T) {
	idx := slices.Index(os.Args, "alchat-service-runner-helper")
	if idx < 0 || idx+1 >= len(os.Args) {
		return
	}
	switch os.Args[idx+1] {
	case "read-stdin":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read stdin error: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("stdin_bytes=%d\n", len(data))
		os.Exit(0)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "spam-stdout":
		chunk := strings.Repeat("A", 8192)
		for i := 0; i < 16; i++ {
			_, _ = os.Stdout.WriteString(chunk)
		}
		os.Exit(0)
	}
}

func TestActivateServiceConcurrentRaceSafety(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			switch id % 3 {
			case 0:
				r := &mockServiceRunner{
					runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
						return "", "", nil
					},
				}
				res := ActivateService(context.Background(), ServiceActivationOptions{
					OS:     "linux",
					Scope:  "user",
					EUID:   1000 + id,
					Runner: r,
				})
				if res.Action != ServiceActivationAlreadyActive || res.Restarted {
					t.Errorf("goroutine %d linux unexpected result: %+v", id, res)
				}
			case 1:
				r := &mockServiceRunner{
					runFunc: func(ctx context.Context, name string, args ...string) (string, string, error) {
						return "", "", nil
					},
				}
				res := ActivateService(context.Background(), ServiceActivationOptions{
					OS:          "darwin",
					Scope:       "user",
					ServicePath: "/Users/dev/Library/LaunchAgents/io.ndx.alchat.plist",
					EUID:        500 + id,
					Runner:      r,
				})
				if res.Action != ServiceActivationAlreadyActive || res.Restarted {
					t.Errorf("goroutine %d darwin unexpected result: %+v", id, res)
				}
			case 2:
				res := ActivateService(context.Background(), ServiceActivationOptions{
					OS:     "openbsd",
					Scope:  "system",
					EUID:   1000 + id,
					DryRun: true,
				})
				if res.Action != ServiceActivationRefusedPrivilege {
					t.Errorf("goroutine %d openbsd unexpected result: %+v", id, res)
				}
			}
		}(i)
	}
	wg.Wait()
}
