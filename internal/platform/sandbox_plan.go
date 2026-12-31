package platform

import (
	"path/filepath"
	"strings"
)

// UnveilRule represents one OpenBSD unveil(2) path and permission mask
// ("r", "rwc", or "" to deny access to a nested subtree such as keys/).
type UnveilRule struct {
	Path  string
	Perms string
}

// SandboxConfig describes the post-bind filesystem and syscall surface required
// by alchat serve once its listener is bound/activated.
type SandboxConfig struct {
	// AuthReloadEnabled is true when default-ON Ed25519 authentication is active
	// so SIGHUP can reload authorized_keys.json from ConfigDir.
	AuthReloadEnabled  bool
	ConfigDir          string
	AuthorizedKeysPath string
	// DenyKeysDir, when non-empty (and present on disk on OpenBSD), is unveiled
	// with "" permissions to explicitly deny the daemon access to encrypted
	// private key files even when running under the same UID.
	DenyKeysDir string

	// DaemonManagedSocket is true when alchat bound its own AF_UNIX socket and
	// needs inode-verified lstat/unlink + flock unlock during graceful shutdown.
	DaemonManagedSocket bool
	SocketDir           string
	// AdditionalSocketDirs lists further daemon-owned socket parent directories
	// (for example a --http-socket in a different directory than --socket).
	// Each is unveiled "rwc" alongside SocketDir when DaemonManagedSocket is true.
	AdditionalSocketDirs []string

	// AllowInet adds the OpenBSD "inet" pledge promise when an opt-in loopback
	// TCP listener (--grpc-listen or --http-listen) is active (M2/P04).
	AllowInet bool

	// NotifySocket, when set to a filesystem NOTIFY_SOCKET path (leading "/"),
	// is unveiled with "w" so SendReady / SendStopping can dial unixgram.
	NotifySocket string

	// BrokerSocket, when set to an absolute AF_UNIX socket path
	// (--ndx-broker-socket), is unveiled with "w" so outbound ndx-netd
	// /broker/v1/* calls can connect(2) across a separate socket directory
	// (for example /run/ndx-netd/broker.sock) after post-bind unveil(2) lock.
	// On OpenBSD, non-directory unveil entries are tracked by name in their
	// containing directory and survive broker socket recreation.
	BrokerSocket string

	// SupplementaryGroupLookup is true when allow_gids / ndx_ingress_gids is
	// configured so OpenBSD unveil(2) allows read-only access to /etc/passwd
	// and /etc/group for CGO_ENABLED=0 supplementary-GID PeerPolicy checks.
	SupplementaryGroupLookup bool
}

// SandboxPlan is the deterministic OpenBSD unveil(2) + pledge(2) policy derived
// from SandboxConfig.
type SandboxPlan struct {
	Unveils  []UnveilRule
	Promises string
}

// SandboxResult reports whether post-bind OS sandboxing was applied on the
// current host kernel and records the computed policy.
type SandboxResult struct {
	Applied bool
	Plan    SandboxPlan
}

// BuildOpenBSDSandboxPlan computes the minimal OpenBSD post-bind unveil(2)
// rules and pledge(2) promises needed after alchat serve binds its listener:
//
//   - "stdio": Go runtime, timers, signals, structured logging, socket I/O
//   - "unix":  AF_UNIX accept(2) and SO_PEERCRED getsockopt(2)
//   - "inet":  optional, only when a loopback TCP listener is active (M2/P04)
//   - "rpath": SIGHUP authorized_keys.json reload and/or shutdown lstat(2)
//   - "cpath": daemon-managed shutdown inode-verified unlink(2)
//   - "flock": daemon-managed shutdown LOCK_UN on the directory flock FD
func BuildOpenBSDSandboxPlan(cfg SandboxConfig) SandboxPlan {
	var unveils []UnveilRule
	seenUnveil := make(map[string]int)
	addUnveil := func(path, perms string) {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			return
		}
		clean := filepath.Clean(trimmed)
		if idx, exists := seenUnveil[clean]; exists {
			unveils[idx].Perms = mergeUnveilPerms(unveils[idx].Perms, perms)
			return
		}
		seenUnveil[clean] = len(unveils)
		unveils = append(unveils, UnveilRule{Path: clean, Perms: perms})
	}

	if cfg.AuthReloadEnabled {
		addUnveil(cfg.ConfigDir, "r")
		addUnveil(cfg.AuthorizedKeysPath, "r")
		if strings.TrimSpace(cfg.DenyKeysDir) != "" {
			cleanDeny := filepath.Clean(strings.TrimSpace(cfg.DenyKeysDir))
			// Never merge deny rule onto ConfigDir itself; only apply if distinct subpath.
			if _, exists := seenUnveil[cleanDeny]; !exists {
				seenUnveil[cleanDeny] = len(unveils)
				unveils = append(unveils, UnveilRule{Path: cleanDeny, Perms: ""})
			}
		}
	}

	if cfg.DaemonManagedSocket {
		addUnveil(cfg.SocketDir, "rwc")
		for _, dir := range cfg.AdditionalSocketDirs {
			addUnveil(dir, "rwc")
		}
	}
	if ns := strings.TrimSpace(cfg.NotifySocket); strings.HasPrefix(ns, "/") {
		addUnveil(ns, "w")
	}
	if bs := strings.TrimSpace(cfg.BrokerSocket); strings.HasPrefix(bs, "/") {
		addUnveil(bs, "w")
	}
	if cfg.SupplementaryGroupLookup {
		addUnveil("/etc/passwd", "r")
		addUnveil("/etc/group", "r")
	}

	promises := []string{"stdio", "unix"}
	if cfg.AllowInet {
		promises = append(promises, "inet")
	}
	if cfg.AuthReloadEnabled || cfg.DaemonManagedSocket || cfg.SupplementaryGroupLookup {
		promises = append(promises, "rpath")
	}
	if cfg.DaemonManagedSocket {
		promises = append(promises, "cpath", "flock")
	}

	return SandboxPlan{
		Unveils:  unveils,
		Promises: strings.Join(promises, " "),
	}
}

func mergeUnveilPerms(a, b string) string {
	// Canonical OpenBSD unveil permission order: r, w, x, c.
	combined := a + b
	var out strings.Builder
	for _, flag := range []byte{'r', 'w', 'x', 'c'} {
		if strings.IndexByte(combined, flag) >= 0 {
			out.WriteByte(flag)
		}
	}
	return out.String()
}
