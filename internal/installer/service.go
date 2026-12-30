package installer

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ndx-au/agent-live/internal/auth"
)

// ServiceScope selects user-level or system-level OS service installation.
type ServiceScope string

const (
	ServiceScopeUser   ServiceScope = "user"
	ServiceScopeSystem ServiceScope = "system"
)

// ServiceInstallRequest carries all validated parameters for rendering and
// writing an OS service definition without mutating live service managers or
// embedding any secrets.
type ServiceInstallRequest struct {
	GOOS       string
	Scope      ServiceScope
	ServiceDir string
	HomeDir    string
	ConfigDir  string
	BinaryPath string
	SocketPath string
	Getenv     func(string) string
}

// ServiceInstallResult summarizes the installed OS service definition and
// follow-up enablement commands for the operator.
type ServiceInstallResult struct {
	Platform  string       `json:"platform"`
	Manager   string       `json:"manager"`
	Scope     ServiceScope `json:"scope"`
	UnitName  string       `json:"unit_name"`
	UnitPath  string       `json:"unit_path"`
	Written   bool         `json:"written"`
	Preserved bool         `json:"preserved,omitempty"`
	NextSteps []string     `json:"next_steps,omitempty"`
}

// ServiceInstaller renders and installs an OS service definition.
// Callers (such as P03-S02 platform packaging) may supply a custom
// ServiceInstaller backed by deploy/ unit templates without modifying this
// package.
type ServiceInstaller interface {
	Install(req ServiceInstallRequest) (*ServiceInstallResult, error)
}

// ServiceInstallerFunc adapts a function to ServiceInstaller.
type ServiceInstallerFunc func(req ServiceInstallRequest) (*ServiceInstallResult, error)

// Install implements ServiceInstaller.
func (f ServiceInstallerFunc) Install(req ServiceInstallRequest) (*ServiceInstallResult, error) {
	return f(req)
}

// ParseServiceScope validates an explicit scope string ("user" or "system") or
// returns the platform default when empty ("system" on OpenBSD, "user" elsewhere).
func ParseServiceScope(raw, goos string) (ServiceScope, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		if strings.ToLower(strings.TrimSpace(goos)) == "openbsd" {
			return ServiceScopeSystem, nil
		}
		return ServiceScopeUser, nil
	}
	switch ServiceScope(trimmed) {
	case ServiceScopeUser:
		return ServiceScopeUser, nil
	case ServiceScopeSystem:
		return ServiceScopeSystem, nil
	default:
		return "", fmt.Errorf("%w: invalid --service-scope %q (expected 'user' or 'system')", ErrInvalidOption, raw)
	}
}

// DefaultServiceInstaller renders hardened cross-platform OS service definitions
// (Linux systemd, macOS launchd, OpenBSD rc.d) and writes them atomically to
// the target service directory without running live service manager commands.
type DefaultServiceInstaller struct{}

// Install renders and writes the OS service unit/plist/rc script for req.GOOS.
func (DefaultServiceInstaller) Install(req ServiceInstallRequest) (*ServiceInstallResult, error) {
	goos := strings.ToLower(strings.TrimSpace(req.GOOS))
	if goos == "" {
		goos = runtime.GOOS
	}
	scope, err := ParseServiceScope(string(req.Scope), goos)
	if err != nil {
		return nil, err
	}

	binPath := strings.TrimSpace(req.BinaryPath)
	if binPath == "" {
		binPath = "/usr/local/bin/alchat"
	}
	cfgDir := strings.TrimSpace(req.ConfigDir)
	if cfgDir == "" {
		return nil, fmt.Errorf("%w: config_dir is required to render service unit", ErrInvalidOption)
	}
	sockPath := strings.TrimSpace(req.SocketPath)

	for _, field := range []struct {
		name string
		val  string
	}{
		{"binary_path", binPath},
		{"config_dir", cfgDir},
		{"socket_path", sockPath},
		{"service_dir", strings.TrimSpace(req.ServiceDir)},
	} {
		if containsControlChars(field.val) {
			return nil, fmt.Errorf("%w: %s contains disallowed control characters", ErrInvalidOption, field.name)
		}
	}

	if !filepath.IsAbs(binPath) {
		return nil, fmt.Errorf("%w: binary_path must be an absolute path: %q", ErrInvalidOption, binPath)
	}
	binPath = filepath.Clean(binPath)

	if !filepath.IsAbs(cfgDir) {
		return nil, fmt.Errorf("%w: config_dir must be an absolute path: %q", ErrInvalidOption, cfgDir)
	}
	cfgDir = filepath.Clean(cfgDir)

	if sockPath != "" {
		if isSystemdSpecifierPath(sockPath) {
			if goos != "linux" {
				return nil, fmt.Errorf("%w: systemd socket_path specifier %q is only supported on linux", ErrInvalidOption, sockPath)
			}
		} else if !filepath.IsAbs(sockPath) {
			return nil, fmt.Errorf("%w: socket_path must be an absolute path: %q", ErrInvalidOption, sockPath)
		} else {
			sockPath = filepath.Clean(sockPath)
		}
	}

	getenv := req.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	var (
		manager   string
		unitName  string
		unitDir   string
		content   []byte
		mode      os.FileMode
		nextSteps []string
	)

	switch goos {
	case "linux":
		manager = "systemd"
		unitName = "alchat.service"
		mode = 0o644
		unitDir, err = resolveLinuxSystemdDir(req.ServiceDir, scope, req.HomeDir, getenv)
		if err != nil {
			return nil, err
		}
		content = renderSystemdUnit(scope, binPath, cfgDir, sockPath)
		if scope == ServiceScopeUser {
			nextSteps = []string{
				"systemctl --user daemon-reload",
				"systemctl --user enable --now alchat.service",
			}
		} else {
			nextSteps = []string{
				"systemctl daemon-reload",
				"systemctl enable --now alchat.service",
			}
		}

	case "darwin":
		manager = "launchd"
		unitName = "io.ndx.alchat.plist"
		mode = 0o644
		unitDir, err = resolveDarwinLaunchdDir(req.ServiceDir, scope, req.HomeDir)
		if err != nil {
			return nil, err
		}
		content, err = renderLaunchdPlist(binPath, cfgDir, sockPath)
		if err != nil {
			return nil, err
		}
		unitPath := filepath.Join(unitDir, unitName)
		if scope == ServiceScopeUser {
			nextSteps = []string{
				fmt.Sprintf("launchctl bootstrap gui/$(id -u) %s", shellQuote(unitPath)),
				"launchctl kickstart -k gui/$(id -u)/io.ndx.alchat",
			}
		} else {
			nextSteps = []string{
				fmt.Sprintf("sudo launchctl bootstrap system %s", shellQuote(unitPath)),
			}
		}

	case "openbsd":
		manager = "rc.d"
		unitName = "alchat"
		mode = 0o755
		unitDir = strings.TrimSpace(req.ServiceDir)
		if unitDir == "" {
			unitDir = "/etc/rc.d"
		} else {
			unitDir, err = filepath.Abs(unitDir)
			if err != nil {
				return nil, fmt.Errorf("resolve service directory %q: %w", req.ServiceDir, err)
			}
		}
		content = renderOpenBSDRCD(scope, binPath, cfgDir, sockPath)
		nextSteps = []string{
			"rcctl enable alchat",
			"rcctl start alchat",
		}

	default:
		return nil, fmt.Errorf("%w: unsupported service platform %q (supported: linux, darwin, openbsd)", ErrUnsupportedPlatform, goos)
	}

	unitPath := filepath.Join(unitDir, unitName)
	if err := writeUnitFileAtomic(unitDir, unitPath, content, mode); err != nil {
		return nil, err
	}

	return &ServiceInstallResult{
		Platform:  goos,
		Manager:   manager,
		Scope:     scope,
		UnitName:  unitName,
		UnitPath:  unitPath,
		Written:   true,
		NextSteps: nextSteps,
	}, nil
}

func resolveLinuxSystemdDir(explicit string, scope ServiceScope, homeDir string, getenv func(string) string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return filepath.Abs(explicit)
	}
	if scope == ServiceScopeSystem {
		return "/etc/systemd/system", nil
	}
	if xdg := strings.TrimSpace(getenv(auth.EnvXDGConfigHome)); xdg != "" {
		return filepath.Abs(filepath.Join(filepath.Clean(xdg), "systemd", "user"))
	}
	if strings.TrimSpace(homeDir) == "" {
		return "", fmt.Errorf("%w: unable to determine home directory for user systemd unit (pass --service-dir)", ErrInvalidOption)
	}
	return filepath.Abs(filepath.Join(filepath.Clean(homeDir), ".config", "systemd", "user"))
}

func resolveDarwinLaunchdDir(explicit string, scope ServiceScope, homeDir string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return filepath.Abs(explicit)
	}
	if scope == ServiceScopeSystem {
		return "/Library/LaunchDaemons", nil
	}
	if strings.TrimSpace(homeDir) == "" {
		return "", fmt.Errorf("%w: unable to determine home directory for LaunchAgent plist (pass --service-dir)", ErrInvalidOption)
	}
	return filepath.Abs(filepath.Join(filepath.Clean(homeDir), "Library", "LaunchAgents"))
}

func renderSystemdUnit(scope ServiceScope, binPath, cfgDir, sockPath string) []byte {
	var execArgs []string
	execArgs = append(execArgs, systemdQuote(binPath), "serve", "--config-dir", systemdQuote(cfgDir))
	if sockPath != "" {
		execArgs = append(execArgs, "--socket", systemdQuoteSocketPath(sockPath))
	} else if scope == ServiceScopeUser {
		execArgs = append(execArgs, "--socket", "%t/alchat/live.sock")
	} else {
		execArgs = append(execArgs, "--socket", "/run/alchat/live.sock")
	}
	execArgs = append(execArgs, "--log-format", "json")

	var b strings.Builder
	b.WriteString("[Unit]\n")
	if scope == ServiceScopeSystem {
		b.WriteString("Description=agent-live (alchat) stateless inter-agent chat daemon\n")
		b.WriteString("Documentation=https://github.com/ndx-au/agent-live\n")
		b.WriteString("After=local-fs.target network.target\n\n")
	} else {
		b.WriteString("Description=agent-live (alchat) stateless inter-agent chat daemon (user)\n")
		b.WriteString("Documentation=https://github.com/ndx-au/agent-live\n")
		b.WriteString("After=default.target\n\n")
	}

	b.WriteString("[Service]\n")
	b.WriteString("Type=notify\n")
	b.WriteString("RuntimeDirectory=alchat\n")
	b.WriteString("RuntimeDirectoryMode=0700\n")
	b.WriteString("UMask=0077\n")
	b.WriteString("ExecStart=" + strings.Join(execArgs, " ") + "\n")
	b.WriteString("ExecReload=/bin/kill -HUP $MAINPID\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=2s\n")
	b.WriteString("TimeoutStopSec=10s\n")
	b.WriteString("NoNewPrivileges=yes\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("PrivateTmp=yes\n")
	if scope == ServiceScopeSystem {
		b.WriteString("PrivateDevices=yes\n")
		b.WriteString("ProtectKernelTunables=yes\n")
		b.WriteString("ProtectKernelModules=yes\n")
		b.WriteString("ProtectKernelLogs=yes\n")
		b.WriteString("ProtectControlGroups=yes\n")
		b.WriteString("RestrictNamespaces=yes\n")
		b.WriteString("RestrictRealtime=yes\n")
		b.WriteString("RestrictSUIDSGID=yes\n")
		b.WriteString("LockPersonality=yes\n")
		b.WriteString("MemoryDenyWriteExecute=yes\n")
	}
	b.WriteString("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n")
	b.WriteString("CapabilityBoundingSet=\n")
	b.WriteString("AmbientCapabilities=\n\n")

	b.WriteString("[Install]\n")
	if scope == ServiceScopeSystem {
		b.WriteString("WantedBy=multi-user.target\n")
	} else {
		b.WriteString("WantedBy=default.target\n")
	}
	return []byte(b.String())
}

func renderLaunchdPlist(binPath, cfgDir, sockPath string) ([]byte, error) {
	args := []string{binPath, "serve", "--config-dir", cfgDir}
	if sockPath != "" {
		args = append(args, "--socket", sockPath)
	}
	args = append(args, "--log-format", "json")

	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
	b.WriteString("<dict>\n")
	b.WriteString("\t<key>Label</key>\n")
	b.WriteString("\t<string>io.ndx.alchat</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n")
	b.WriteString("\t<array>\n")
	for _, arg := range args {
		b.WriteString("\t\t<string>")
		if err := xml.EscapeText(&b, []byte(arg)); err != nil {
			return nil, fmt.Errorf("escape launchd plist arg: %w", err)
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n")
	b.WriteString("\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n")
	b.WriteString("\t<true/>\n")
	b.WriteString("\t<key>ProcessType</key>\n")
	b.WriteString("\t<string>Background</string>\n")
	b.WriteString("\t<key>ThrottleInterval</key>\n")
	b.WriteString("\t<integer>5</integer>\n")
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.Bytes(), nil
}

func renderOpenBSDRCD(scope ServiceScope, binPath, cfgDir, sockPath string) []byte {
	effectiveSock := sockPath
	if effectiveSock == "" && scope == ServiceScopeSystem {
		effectiveSock = "/var/run/alchat/live.sock"
	}
	flags := []string{"serve", "--config-dir", rcFlagArg(cfgDir)}
	if effectiveSock != "" {
		flags = append(flags, "--socket", rcFlagArg(effectiveSock))
	}
	flags = append(flags, "--log-format", "json")

	var b strings.Builder
	b.WriteString("#!/bin/ksh\n\n")
	b.WriteString("# OpenBSD rc.d(8) service script for agent-live (alchat).\n")
	if scope == ServiceScopeUser {
		b.WriteString("# Note: OpenBSD rc.d scripts are system-managed; adjust daemon_user as needed.\n")
	}
	b.WriteString("daemon=" + kshSingleQuote(binPath) + "\n")
	b.WriteString("daemon_flags=" + kshDoubleQuote(strings.Join(flags, " ")) + "\n")
	if scope == ServiceScopeSystem {
		b.WriteString("daemon_user=\"_alchat\"\n")
	}
	b.WriteString("\n. /etc/rc.d/rc.subr\n\n")
	b.WriteString("rc_bg=YES\n")
	b.WriteString("rc_reload=YES\n\n")
	if scope == ServiceScopeSystem && effectiveSock == "/var/run/alchat/live.sock" {
		b.WriteString("rc_pre() {\n")
		b.WriteString("\tinstall -d -o \"${daemon_user}\" -g \"${daemon_user}\" -m 0700 /var/run/alchat\n")
		b.WriteString("}\n\n")
	}
	b.WriteString("rc_cmd $1\n")
	return []byte(b.String())
}

func writeUnitFileAtomic(dir, unitPath string, data []byte, mode os.FileMode) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: service directory %q is a symlink", auth.ErrSymlinkRejected, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: service directory %q is not a directory", ErrInvalidOption, dir)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create service directory %q: %w", dir, err)
		}
	} else {
		return fmt.Errorf("stat service directory %q: %w", dir, err)
	}

	if fi, err := os.Lstat(unitPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: service unit destination %q is a symlink", auth.ErrSymlinkRejected, unitPath)
		}
		if fi.IsDir() || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: service unit destination %q is not a regular file", ErrInvalidOption, unitPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat service unit %q: %w", unitPath, err)
	}

	tmp, err := os.CreateTemp(dir, ".alchat-unit-*")
	if err != nil {
		return fmt.Errorf("create temp service unit in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp service unit: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp service unit: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp service unit: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp service unit: %w", err)
	}
	if err := os.Rename(tmpPath, unitPath); err != nil {
		return fmt.Errorf("install service unit %q: %w", unitPath, err)
	}
	ok = true
	return nil
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isSystemdSpecifierPath reports whether p starts with an explicit systemd
// single-letter path specifier (such as "%t/alchat/live.sock" or
// "%h/.local/alchat/live.sock") and contains no parent-directory ("..")
// traversal segments.
func isSystemdSpecifierPath(p string) bool {
	if len(p) < 4 || p[0] != '%' || p[2] != '/' {
		return false
	}
	c := p[1]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	tail := strings.TrimLeft(p[2:], "/")
	if tail == "" {
		return false
	}
	for _, seg := range strings.Split(tail, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func systemdQuoteSocketPath(s string) string {
	if !isSystemdSpecifierPath(s) {
		return systemdQuote(s)
	}
	prefix := s[:2]
	rest := s[2:]
	needsQuote := strings.ContainsAny(rest, " \t\"'\\$")
	escapedRest := strings.ReplaceAll(rest, "\\", "\\\\")
	escapedRest = strings.ReplaceAll(escapedRest, "\"", "\\\"")
	escapedRest = strings.ReplaceAll(escapedRest, "%", "%%")
	escapedRest = strings.ReplaceAll(escapedRest, "$", "$$")
	combined := prefix + escapedRest
	if needsQuote {
		return "\"" + combined + "\""
	}
	return combined
}

func systemdQuote(s string) string {
	// Quote paths containing whitespace, quotes, backslashes, or percent/dollar specifiers.
	needsQuote := strings.ContainsAny(s, " \t\"'\\$")
	escaped := strings.ReplaceAll(s, "\\", "\\\\")
	escaped = strings.ReplaceAll(escaped, "\"", "\\\"")
	escaped = strings.ReplaceAll(escaped, "%", "%%")
	escaped = strings.ReplaceAll(escaped, "$", "$$")
	if needsQuote {
		return "\"" + escaped + "\""
	}
	return escaped
}

func rcFlagArg(s string) string {
	if isSafeUnquotedArg(s) {
		return s
	}
	// Escape single quotes without backslashes so kshDoubleQuote never alters them.
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func isSafeUnquotedArg(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '+' || c == '@') {
			return false
		}
	}
	return true
}

func kshSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func kshDoubleQuote(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		"\"", "\\\"",
		"$", "\\$",
		"`", "\\`",
	)
	return "\"" + r.Replace(s) + "\""
}
