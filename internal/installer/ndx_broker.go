//go:build unix

package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/config"
	"github.com/ndx-au/agent-live/internal/uds"
	"golang.org/x/sys/unix"
)

const (
	// DefaultNdxBrokerProbeTimeout bounds the live GET /broker/v1/identity
	// availability probe run when --ndx-broker-socket is requested.
	DefaultNdxBrokerProbeTimeout = 3 * time.Second

	maxConfigJSONBytes = 1 << 20 // 1 MiB safety ceiling for config.json reads
	maxConfigJSONDepth = 32
)

// ErrBrokerUnavailable is returned fail-closed when an explicitly requested
// outbound ndx-netd broker socket is missing, inaccessible, non-socket, or
// fails the live GET /broker/v1/identity availability probe (Control 5b).
var ErrBrokerUnavailable = errors.New("ndx-netd broker unavailable")

// NdxBrokerConfigStatus summarizes the read-only status of
// <config-dir>/config.json discovered during InspectHost.
type NdxBrokerConfigStatus string

const (
	NdxBrokerConfigAbsent  NdxBrokerConfigStatus = "absent"
	NdxBrokerConfigPresent NdxBrokerConfigStatus = "present"
	NdxBrokerConfigUnsafe  NdxBrokerConfigStatus = "unsafe"
)

// NdxBrokerInventory captures read-only discovery metadata for outbound
// ndx-netd broker integration (zero filesystem writes, zero network dials).
type NdxBrokerInventory struct {
	ConfigFile        string                `json:"config_file"`
	ConfigStatus      NdxBrokerConfigStatus `json:"config_status"`
	ConfiguredSocket  string                `json:"configured_socket,omitempty"`
	DiscoveredSockets []string              `json:"discovered_sockets,omitempty"`
	Reason            string                `json:"reason,omitempty"`

	err error
}

// NdxBrokerAction describes the planned or applied outbound ndx-netd broker
// configuration operation on <config-dir>/config.json.
type NdxBrokerAction string

const (
	NdxBrokerActionPreserve  NdxBrokerAction = "preserve"
	NdxBrokerActionUnchanged NdxBrokerAction = "unchanged"
	NdxBrokerActionConfigure NdxBrokerAction = "configure"
	NdxBrokerActionUpdate    NdxBrokerAction = "update"
)

// PlannedNdxBroker describes the validated outbound ndx-netd broker plan in
// InstallPlan (public identity summary only; zero secrets).
type PlannedNdxBroker struct {
	Action             NdxBrokerAction `json:"action"`
	ConfigFile         string          `json:"config_file"`
	SocketPath         string          `json:"socket_path"`
	PreviousSocketPath string          `json:"previous_socket_path,omitempty"`
	Probed             bool            `json:"probed,omitempty"`
	DeviceID           string          `json:"device_id,omitempty"`
	Generation         uint64          `json:"generation,omitempty"`
	Peers              int             `json:"peers,omitempty"`
	Preserved          bool            `json:"preserved,omitempty"`
	Reason             string          `json:"reason,omitempty"`
}

// NdxBrokerResult summarizes the applied outbound ndx-netd broker outcome in
// InstallResult (public identity summary only; zero secrets).
type NdxBrokerResult struct {
	Action             NdxBrokerAction `json:"action"`
	ConfigFile         string          `json:"config_file"`
	SocketPath         string          `json:"socket_path"`
	PreviousSocketPath string          `json:"previous_socket_path,omitempty"`
	Probed             bool            `json:"probed,omitempty"`
	DeviceID           string          `json:"device_id,omitempty"`
	Generation         uint64          `json:"generation,omitempty"`
	Peers              int             `json:"peers,omitempty"`
	Written            bool            `json:"written"`
	Preserved          bool            `json:"preserved,omitempty"`
}

// ValidateNdxBrokerSocketPath validates a --ndx-broker-socket path before any
// filesystem access or broker dial. It rejects empty/whitespace-padded paths,
// control or NUL characters, relative paths, raw ".." traversal segments,
// trailing slashes, overlong >= 104-byte sun_path values, and WSL2 /mnt/*
// DrvFs paths.
func ValidateNdxBrokerSocketPath(raw string, isWSL2 func() bool) (string, error) {
	if raw == "" || strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: --ndx-broker-socket must be non-empty", ErrInvalidOption)
	}
	if raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("%w: --ndx-broker-socket must not have leading or trailing whitespace", ErrInvalidOption)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: --ndx-broker-socket contains disallowed control characters", ErrInvalidOption)
		}
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("%w: --ndx-broker-socket must be an absolute path: %q", ErrInvalidOption, raw)
	}
	for _, seg := range strings.Split(filepath.ToSlash(raw), "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: --ndx-broker-socket must not contain '..' traversal segments: %q", ErrInvalidOption, raw)
		}
	}
	if strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("%w: --ndx-broker-socket must point to a Unix domain socket file, not a directory: %q", ErrInvalidOption, raw)
	}
	clean, err := uds.ValidateSocketPath(raw, isWSL2)
	if err != nil {
		return "", fmt.Errorf("%w: --ndx-broker-socket: %w", ErrInvalidOption, err)
	}
	return clean, nil
}

func configFilePath(configDir string) string {
	return filepath.Join(configDir, config.DefaultConfigFileName)
}

func defaultNdxBrokerDiscoveryPaths(xdgRuntimeDir string) []string {
	candidates := []string{
		"/run/ndx-netd/broker.sock",
		"/run/ndx-netd/ip.sock",
	}
	rt := strings.TrimSpace(xdgRuntimeDir)
	if rt != "" && filepath.IsAbs(rt) {
		candidates = append(candidates, filepath.Join(filepath.Clean(rt), "ndx-netd", "broker.sock"))
	}
	return candidates
}

func inspectNdxBrokerReadOnly(configDir string, configDirExists bool, configDirErr error, discoveryPaths []string, xdgRuntimeDir string, isWSL2 func() bool) *NdxBrokerInventory {
	cfgPath := configFilePath(configDir)
	inv := &NdxBrokerInventory{
		ConfigFile:   cfgPath,
		ConfigStatus: NdxBrokerConfigAbsent,
	}

	candidates := discoveryPaths
	if candidates == nil {
		candidates = defaultNdxBrokerDiscoveryPaths(xdgRuntimeDir)
	}
	seenDiscovered := make(map[string]struct{}, len(candidates))
	euid := os.Geteuid()
	for _, raw := range candidates {
		clean, err := ValidateNdxBrokerSocketPath(strings.TrimSpace(raw), isWSL2)
		if err != nil {
			continue
		}
		if _, dup := seenDiscovered[clean]; dup {
			continue
		}
		if err := validateBrokerSocketFile(clean, euid); err != nil {
			continue
		}
		seenDiscovered[clean] = struct{}{}
		inv.DiscoveredSockets = append(inv.DiscoveredSockets, clean)
	}

	if configDirErr != nil {
		inv.ConfigStatus = NdxBrokerConfigUnsafe
		inv.Reason = configDirErr.Error()
		inv.err = configDirErr
		return inv
	}
	if !configDirExists {
		return inv
	}

	obj, exists, err := readConfigJSONObjectReadOnly(cfgPath)
	if err != nil {
		inv.ConfigStatus = NdxBrokerConfigUnsafe
		inv.Reason = err.Error()
		inv.err = err
		return inv
	}
	if !exists {
		return inv
	}

	inv.ConfigStatus = NdxBrokerConfigPresent
	if rawSock, ok := obj["ndx_broker_socket"]; ok {
		trimmed := bytes.TrimSpace(rawSock)
		if !bytes.Equal(trimmed, []byte("null")) {
			var sock string
			if err := json.Unmarshal(trimmed, &sock); err != nil {
				parseErr := fmt.Errorf("config file %q: ndx_broker_socket must be a string", cfgPath)
				inv.ConfigStatus = NdxBrokerConfigUnsafe
				inv.Reason = parseErr.Error()
				inv.err = parseErr
				return inv
			}
			inv.ConfiguredSocket = strings.TrimSpace(sock)
		}
	}
	return inv
}

func isAllowedBrokerSystemRootSymlink(p string, st unix.Stat_t) bool {
	if st.Uid != 0 {
		return false
	}
	switch p {
	case "/tmp", "/var", "/var/run", "/run", "/etc":
		return true
	default:
		return false
	}
}

// checkBrokerAncestorsNoSymlinkEscape walks every existing ancestor component
// from "/" down to parentDir and rejects symlink escapes or non-directory
// ancestors. Root-owned OS compatibility symlinks (/tmp, /var, /var/run, /run,
// /etc) are permitted only as non-leaf ancestors.
func checkBrokerAncestorsNoSymlinkEscape(parentDir string) error {
	cleanDir := filepath.Clean(parentDir)
	if cleanDir == string(filepath.Separator) {
		return fmt.Errorf("%w: --ndx-broker-socket parent directory cannot be filesystem root", auth.ErrInsecurePermissions)
	}
	parts := strings.Split(strings.TrimPrefix(filepath.ToSlash(cleanDir), "/"), "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		cur += "/" + seg
		var st unix.Stat_t
		if err := unix.Lstat(cur, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("%w: broker socket parent directory %q does not exist: %w", ErrBrokerUnavailable, parentDir, os.ErrNotExist)
			}
			if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				return fmt.Errorf("%w: cannot access broker socket ancestor %q: %w", ErrBrokerUnavailable, cur, os.ErrPermission)
			}
			return fmt.Errorf("%w: stat broker socket ancestor %q: %w", ErrBrokerUnavailable, cur, err)
		}
		switch uint32(st.Mode) & unix.S_IFMT {
		case unix.S_IFLNK:
			if cur == cleanDir || !isAllowedBrokerSystemRootSymlink(cur, st) {
				return fmt.Errorf("%w: %w: broker socket parent path %q contains a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, cur)
			}
		case unix.S_IFDIR:
			// Safe existing directory ancestor.
		default:
			return fmt.Errorf("%w: broker socket ancestor %q is not a directory", ErrInvalidOption, cur)
		}
	}
	return nil
}

// validateBrokerSocketFile validates that clean points to an existing Unix
// domain socket (os.ModeSocket) without symlink escapes, inside a non-symlink
// non-group/world-writable parent directory (supporting separate-UID 0710/0750
// ndx-netd socket directories where the client UID has search-only access), and
// without world-accessible socket permissions.
func validateBrokerSocketFile(clean string, euid int) error {
	parentDir := filepath.Dir(clean)
	if err := checkBrokerAncestorsNoSymlinkEscape(parentDir); err != nil {
		return err
	}

	var dirSt unix.Stat_t
	if err := unix.Lstat(parentDir, &dirSt); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: broker socket parent directory %q does not exist: %w", ErrBrokerUnavailable, parentDir, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return fmt.Errorf("%w: cannot access broker socket parent directory %q: %w", ErrBrokerUnavailable, parentDir, os.ErrPermission)
		}
		return fmt.Errorf("%w: stat broker socket parent directory %q: %w", ErrBrokerUnavailable, parentDir, err)
	}
	if uint32(dirSt.Mode)&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %w: broker socket parent directory %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, parentDir)
	}
	if uint32(dirSt.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: broker socket parent %q is not a directory", ErrInvalidOption, parentDir)
	}
	if uint32(dirSt.Mode)&0o022 != 0 {
		return fmt.Errorf("%w: broker socket parent directory %q has mode %04o; must not be group- or world-writable (use 0700, 0710, or 0750)", auth.ErrInsecurePermissions, parentDir, uint32(dirSt.Mode)&0o7777)
	}

	var sockSt unix.Stat_t
	if err := unix.Lstat(clean, &sockSt); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: broker socket %q does not exist (start ndx-netd first, or omit --ndx-broker-socket for local-only setup): %w", ErrBrokerUnavailable, clean, os.ErrNotExist)
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return fmt.Errorf("%w: permission denied accessing broker socket %q (verify directory search permission and ndx-netd --uid): %w", ErrBrokerUnavailable, clean, os.ErrPermission)
		}
		return fmt.Errorf("%w: stat broker socket %q: %w", ErrBrokerUnavailable, clean, err)
	}

	modeType := uint32(sockSt.Mode) & unix.S_IFMT
	switch modeType {
	case unix.S_IFSOCK:
		// Valid Unix domain socket.
	case unix.S_IFLNK:
		return fmt.Errorf("%w: %w: broker socket %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, clean)
	case unix.S_IFREG:
		return fmt.Errorf("%w: broker socket %q is a regular file, expected a Unix domain socket", ErrInvalidOption, clean)
	case unix.S_IFDIR:
		return fmt.Errorf("%w: broker socket %q is a directory, expected a Unix domain socket", ErrInvalidOption, clean)
	default:
		return fmt.Errorf("%w: broker socket %q is not a Unix domain socket", ErrInvalidOption, clean)
	}

	if uint32(sockSt.Mode)&0o007 != 0 {
		return fmt.Errorf("%w: broker socket %q has world permissions %04o; expected owner-only 0600 (or 0660)", auth.ErrInsecurePermissions, clean, uint32(sockSt.Mode)&0o7777)
	}
	if int(sockSt.Uid) != euid && euid != 0 && sockSt.Uid != 0 && uint32(sockSt.Mode)&0o070 == 0 {
		return fmt.Errorf("%w: broker socket %q is owned by uid %d (mode %04o) and is not accessible by uid %d: %w",
			ErrBrokerUnavailable, clean, sockSt.Uid, uint32(sockSt.Mode)&0o7777, euid, os.ErrPermission)
	}
	return nil
}

func probeNdxBroker(ctx context.Context, clean string, timeout time.Duration) (brokerclient.Summary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = DefaultNdxBrokerProbeTimeout
	}
	client, err := brokerclient.New(clean)
	if err != nil {
		return brokerclient.Summary{}, fmt.Errorf("%w: initialize broker client for %q: %w", ErrBrokerUnavailable, clean, err)
	}
	defer client.Close()

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	summary, _, err := client.Identity(probeCtx)
	if err != nil {
		return brokerclient.Summary{}, fmt.Errorf("%w: GET /broker/v1/identity probe on %q failed (ensure ndx-netd is running and authorizes this UID): %w", ErrBrokerUnavailable, clean, err)
	}
	if _, err := brokerclient.ParseDeviceID(summary.DeviceID); err != nil {
		return brokerclient.Summary{}, fmt.Errorf("%w: broker at %q returned invalid ndi device_id: %w", ErrBrokerUnavailable, clean, err)
	}
	return summary, nil
}

// ReadNdxBrokerSocketFromFile inspects a JSON config file strictly read-only
// and returns the configured ndx_broker_socket path if present (or "" if the
// file does not exist or omits ndx_broker_socket).
func ReadNdxBrokerSocketFromFile(configFilePath string) (string, error) {
	obj, exists, err := readConfigJSONObjectReadOnly(configFilePath)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", nil
	}
	rawSock, ok := obj["ndx_broker_socket"]
	if !ok {
		return "", nil
	}
	trimmed := bytes.TrimSpace(rawSock)
	if bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	var sock string
	if err := json.Unmarshal(trimmed, &sock); err != nil {
		return "", fmt.Errorf("config file %q: ndx_broker_socket must be a string", configFilePath)
	}
	return strings.TrimSpace(sock), nil
}

// ProbeNdxBrokerReadOnly validates rawPath (syntax, WSL2 DrvFs policy, socket
// file type/permissions, zero symlink escapes) and performs a bounded read-only
// GET /broker/v1/identity probe without mutating any configuration on disk.
func ProbeNdxBrokerReadOnly(ctx context.Context, rawPath string, isWSL2 func() bool, timeout time.Duration) (string, brokerclient.Summary, error) {
	clean, err := ValidateNdxBrokerSocketPath(rawPath, isWSL2)
	if err != nil {
		return "", brokerclient.Summary{}, err
	}
	if err := validateBrokerSocketFile(clean, os.Geteuid()); err != nil {
		return "", brokerclient.Summary{}, err
	}
	summary, err := probeNdxBroker(ctx, clean, timeout)
	if err != nil {
		return "", brokerclient.Summary{}, err
	}
	return clean, summary, nil
}

func isReservedBrokerTarget(configDir, clean string) bool {
	if clean == filepath.Clean(configFilePath(configDir)) {
		return true
	}
	return isReservedKeystoreArtifact(configDir, clean)
}

// planNdxBroker validates an explicitly requested --ndx-broker-socket (including
// filesystem/ownership checks and live GET /broker/v1/identity probe) or plans
// preservation of an existing config.json ndx_broker_socket without mutating
// any files on disk (FR-25..FR-31, FR-45, SEC-07, Control 5b).
func planNdxBroker(inv *HostInventory, intent *InstallIntent, plan *InstallPlan) error {
	rawBroker := strings.TrimSpace(intent.NdxBrokerSocket)
	cfgPath := configFilePath(inv.ConfigDir)

	if rawBroker == "" {
		if inv.NdxBroker != nil {
			switch inv.NdxBroker.ConfigStatus {
			case NdxBrokerConfigPresent:
				if inv.NdxBroker.ConfiguredSocket != "" {
					plan.NdxBroker = &PlannedNdxBroker{
						Action:     NdxBrokerActionPreserve,
						ConfigFile: cfgPath,
						SocketPath: inv.NdxBroker.ConfiguredSocket,
						Preserved:  true,
						Reason:     "existing ndx_broker_socket in config.json preserved unchanged",
					}
				}
			case NdxBrokerConfigUnsafe:
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("existing %s is invalid or unsafe (%s); fix permissions/JSON before modifying broker configuration", cfgPath, inv.NdxBroker.Reason))
			}
		}
		return nil
	}

	clean, err := ValidateNdxBrokerSocketPath(intent.NdxBrokerSocket, intent.isWSL2)
	if err != nil {
		return err
	}
	if isReservedBrokerTarget(inv.ConfigDir, clean) {
		return fmt.Errorf("%w: --ndx-broker-socket cannot target keystore or config files inside %s", ErrInvalidOption, inv.ConfigDir)
	}
	if intent.SocketPath != "" && !isSystemdSpecifierPath(intent.SocketPath) && filepath.Clean(intent.SocketPath) == clean {
		return fmt.Errorf("%w: --ndx-broker-socket must not equal alchat primary socket path %q", ErrInvalidOption, clean)
	}

	// Verify existing config.json (if any) is safe and parseable BEFORE probing
	// or mutating anything.
	existingSocket := ""
	if inv.ConfigDirStatus == ConfigDirValid {
		obj, exists, readErr := readConfigJSONObjectReadOnly(cfgPath)
		if readErr != nil {
			return readErr
		}
		if exists {
			if rawSock, ok := obj["ndx_broker_socket"]; ok {
				trimmed := bytes.TrimSpace(rawSock)
				if !bytes.Equal(trimmed, []byte("null")) {
					var s string
					if err := json.Unmarshal(trimmed, &s); err != nil {
						return fmt.Errorf("config file %q: ndx_broker_socket must be a string", cfgPath)
					}
					existingSocket = strings.TrimSpace(s)
				}
			}
		}
	} else if inv.NdxBroker != nil && inv.NdxBroker.ConfigStatus == NdxBrokerConfigUnsafe && inv.NdxBroker.err != nil {
		return inv.NdxBroker.err
	}

	// Validate Unix domain socket path, non-symlink ancestors, ownership/mode,
	// and live GET /broker/v1/identity availability fail-closed (Control 5b).
	if err := validateBrokerSocketFile(clean, os.Geteuid()); err != nil {
		return err
	}
	summary, err := probeNdxBroker(intent.brokerProbeCtx, clean, intent.brokerProbeTimeout)
	if err != nil {
		return err
	}

	switch {
	case existingSocket == "":
		plan.NdxBroker = &PlannedNdxBroker{
			Action:     NdxBrokerActionConfigure,
			ConfigFile: cfgPath,
			SocketPath: clean,
			Probed:     true,
			DeviceID:   summary.DeviceID,
			Generation: summary.Generation,
			Peers:      summary.Peers,
			Reason:     "validated outbound ndx-netd broker socket will be persisted to config.json (client.json and authorized_keys.json untouched)",
		}
		plan.WillMutate = true

	case existingSocket == clean:
		plan.NdxBroker = &PlannedNdxBroker{
			Action:     NdxBrokerActionUnchanged,
			ConfigFile: cfgPath,
			SocketPath: clean,
			Probed:     true,
			DeviceID:   summary.DeviceID,
			Generation: summary.Generation,
			Peers:      summary.Peers,
			Preserved:  true,
			Reason:     "validated outbound ndx-netd broker socket is already configured in config.json",
		}

	default:
		plan.NdxBroker = &PlannedNdxBroker{
			Action:             NdxBrokerActionUpdate,
			ConfigFile:         cfgPath,
			SocketPath:         clean,
			PreviousSocketPath: existingSocket,
			Probed:             true,
			DeviceID:           summary.DeviceID,
			Generation:         summary.Generation,
			Peers:              summary.Peers,
			Reason:             "validated outbound ndx-netd broker socket will update ndx_broker_socket in config.json while preserving all other fields",
		}
		plan.WillMutate = true
	}

	return nil
}

// readConfigJSONObjectReadOnly opens path with O_NOFOLLOW|O_CLOEXEC, verifies
// regular file, owner UID, and non-group/world-writable mode, and decodes a
// strict top-level JSON object (no duplicate keys, no trailing tokens) using
// json.RawMessage so all sibling fields retain exact byte-for-byte precision.
func readConfigJSONObjectReadOnly(path string) (map[string]json.RawMessage, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat config file %q: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, true, fmt.Errorf("%w: %w: config file %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%w: config file %q is not a regular file", auth.ErrInsecurePermissions, path)
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, true, fmt.Errorf("%w: %w: config file %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, path)
		}
		return nil, true, fmt.Errorf("open config file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, true, fmt.Errorf("fstat config file %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return nil, true, fmt.Errorf("%w: config file %q is not a regular file", auth.ErrInsecurePermissions, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, true, fmt.Errorf("%w: config file %q is owned by uid %d, want %d", auth.ErrInsecurePermissions, path, st.Uid, os.Geteuid())
	}
	if uint32(st.Mode)&0o022 != 0 {
		return nil, true, fmt.Errorf("%w: config file %q has mode %04o; must not be group- or world-writable", auth.ErrInsecurePermissions, path, uint32(st.Mode)&0o7777)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigJSONBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read config file %q: %w", path, err)
	}
	if len(raw) > maxConfigJSONBytes {
		return nil, true, fmt.Errorf("config file %q exceeds %d byte limit", path, maxConfigJSONBytes)
	}

	obj, err := decodeStrictJSONObject(raw)
	if err != nil {
		return nil, true, fmt.Errorf("parse config file %q: %w", path, err)
	}
	return obj, true, nil
}

func decodeStrictJSONObject(raw []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected top-level JSON object")
	}
	if err := verifyNoDuplicateJSONKeys(trimmed); err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing tokens")
	}
	if obj == nil {
		return nil, errors.New("expected non-null JSON object")
	}
	return obj, nil
}

func verifyNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := walkConfigJSONTokens(dec, tok, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing tokens")
	}
	return nil
}

func walkConfigJSONTokens(dec *json.Decoder, tok json.Token, depth int) error {
	if depth > maxConfigJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("non-string JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := walkConfigJSONTokens(dec, valTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := walkConfigJSONTokens(dec, elemTok, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// ensureInstallerConfigDir creates configDir (0700) if absent and verifies
// owner-only non-symlink 0700 invariants before writing config.json.
func ensureInstallerConfigDir(configDir string) error {
	exists, err := validateExistingDirReadOnly(configDir)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	parent := filepath.Dir(configDir)
	if parent != "" && parent != configDir {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("create parent directory %q: %w", parent, err)
		}
	}
	if err := os.Mkdir(configDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create config directory %q: %w", configDir, err)
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		return fmt.Errorf("chmod config directory %q: %w", configDir, err)
	}
	_, err = validateExistingDirReadOnly(configDir)
	return err
}

// saveNdxBrokerConfig atomically persists ndx_broker_socket into
// <configDir>/config.json (mode 0600 inside validated 0700 configDir) while
// preserving all other existing JSON fields byte-for-byte. It never reads or
// modifies client.json, authorized_keys.json, or ndx-netd state.
func saveNdxBrokerConfig(configDir, socketPath string) (string, error) {
	if err := ensureInstallerConfigDir(configDir); err != nil {
		return "", err
	}
	cfgPath := configFilePath(configDir)
	obj, exists, err := readConfigJSONObjectReadOnly(cfgPath)
	if err != nil {
		return "", err
	}
	if !exists {
		obj = make(map[string]json.RawMessage, 1)
	}

	encodedSock, err := json.Marshal(socketPath)
	if err != nil {
		return "", fmt.Errorf("encode ndx_broker_socket: %w", err)
	}
	obj["ndx_broker_socket"] = json.RawMessage(encodedSock)

	payload, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal config.json: %w", err)
	}
	payload = append(payload, '\n')

	if err := writeInstallerFileAtomic(configDir, cfgPath, payload, 0o600); err != nil {
		return "", err
	}
	return cfgPath, nil
}

func writeInstallerFileAtomic(dir, dst string, data []byte, perm os.FileMode) error {
	if _, err := validateExistingDirReadOnly(dir); err != nil {
		return err
	}
	if fi, err := os.Lstat(dst); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %w: destination %q is a symlink", auth.ErrInsecurePermissions, auth.ErrSymlinkRejected, dst)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: destination %q is not a regular file", auth.ErrInsecurePermissions, dst)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".alchat-config-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename temp config file to %q: %w", dst, err)
	}
	ok = true

	if d, dErr := os.Open(dir); dErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
