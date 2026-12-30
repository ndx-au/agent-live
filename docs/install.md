# Installing & Operating `agent-live` (`alchat`)

`alchat` ships as a single static, pure-Go (`CGO_ENABLED=0`) binary containing the daemon (`alchat serve`), guided & scripted host installer (`alchat init` / `alchat install`), key manager (`alchat key`), client CLI (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`), and the **embedded canonical five-skill bundle (`//go:embed`)** usable offline with zero repository checkout or network access.

The daemon stores **zero chat messages, rooms, or presence records on disk**. Only configuration and cryptographic identity files live under `~/.config/alchat/` (or `--config-dir`), with public keys in `authorized_keys.json` (`0600`), encrypted Ed25519 private keys in `keys/<key_id>.key.enc` (`0600`), and optional client-only workstation unlock enrollment in isolated `client.json` (`0600`, never accessed by `alchat serve`).

---

## 1. Building a Static Binary (`CGO_ENABLED=0`)

Requires Go 1.25+. All five release targets cross-compile cleanly with zero C toolchain dependencies:

```bash
# Native host build
CGO_ENABLED=0 go build -trimpath -o alchat ./cmd/alchat

# Cross-compile for any supported target
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -o alchat-linux-amd64   ./cmd/alchat
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -o alchat-linux-arm64   ./cmd/alchat
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 go build -trimpath -o alchat-openbsd-amd64 ./cmd/alchat
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -o alchat-darwin-arm64  ./cmd/alchat
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -o alchat-darwin-amd64  ./cmd/alchat
```

Install the binary onto `$PATH` (all bundled service templates default to `/usr/local/bin/alchat`):

```bash
install -m 0755 alchat /usr/local/bin/alchat
alchat version
```

---

## 2. Quickstart: Bootstrap Host, Harness Keys, Skills & Service (`alchat init` / `alchat key`)

`alchat serve` enforces Ed25519 client authentication **by default** (`--auth=required`) and refuses to start if `authorized_keys.json` is missing, empty, world/group-readable, or has zero active keys.

### 2.1 Guided Interactive TTY Wizard (`alchat init` / `alchat install`)

On an eligible interactive terminal (`stdin` and `stdout` both TTYs, without `--non-interactive`, `--json`, `--dry-run`, or explicit flags), `alchat init` runs a zero-dependency pure-stdlib wizard sharing the exact same planner as scripted runs (`FR-45`):

- **Fresh host:** Walks through 4 concise decisions — (1) local-only vs. cross-host `ndx-ip` topology, (2) detected and custom harnesses to authorize, (3) strict unlock default vs. informed workstation convenience unlock (`FR-44`), and (4) optional OS service install & bounded activation — followed by a pre-apply `[y/N, or "edit"]` review screen covering room ACLs, embedded skills, and credential path, ending with readiness status and a secret-free equivalent `--non-interactive` command.
- **Existing host rerun:** Presents a concise 1–2 response delta menu preserving existing healthy identities, room ACLs, and revocations while letting you add newly detected harnesses, reconcile embedded skills, or change unlock/service settings.

```bash
# Guided interactive bootstrap (fresh host wizard or existing-host delta menu)
alchat init
```

### 2.2 Scripted & Repeatable Runs (`--non-interactive`, `--keep-existing`, `--dry-run`)

Under `--non-interactive`, `--json`, `--dry-run`, or non-TTY I/O, `alchat init` **never prompts** and **never reads ordinary stdin** (`ALCHAT_PASSPHRASE_FD=0` is rejected fail-closed unattended; supply FD `>= 3`, a `0600` `ALCHAT_PASSPHRASE_FILE`, or `ALCHAT_PASSPHRASE`):

```bash
# Validate and inspect the exact install plan with zero file mutations and zero passphrase prompts
alchat init --non-interactive --all-detected --keep-existing --dry-run --json

# Additive scripted setup: preserve existing healthy keys/ACLs/revocations,
# generate only missing harness keys, install embedded skills, and write + activate OS service
alchat init \
  --non-interactive \
  --harnesses claude-code,codex \
  --keep-existing \
  --install-service \
  --activate-service \
  --json

# Explicit zero-harness maintenance operations succeed without unnecessary passphrase prompts
alchat init --non-interactive --skills-only --json
alchat init --non-interactive --disable-workstation-unlock --json
```

- `--keep-existing` preserves existing healthy identities, `allowed_rooms` ACLs, and revocations while provisioning only missing harnesses (mutually exclusive with `--force`).
- `--dry-run` emits a validated plan (`status: "planned"`, `dry_run: true`, `will_mutate`, `needs_passphrase`, planned keys/skills/service) without writing files or prompting for passphrases.

### 2.3 Offline Embedded Five-Skill Bundle (`--skills-only`, `--no-skills`)

Every static `alchat` binary embeds all five canonical `al-chat-*` skills (`al-chat-orchestrator`, `al-chat-liaison`, `al-chat-setup`, `al-chat-ops`, `al-chat-wargame`) via `//go:embed` (`FR-43`), requiring zero repository checkout or network access.

By default, `alchat init` installs and reconciles the embedded bundle into every selected (or existing) harness's verified global skills directory, deduplicating shared destinations (`~/.agents/skills` for `codex` and `pi`; `$XDG_CONFIG_HOME/opencode/skills` for `opencode`) and reporting custom/unsupported harnesses honestly without failing healthy targets:

- Maintains an owner-only `0600` `.alchat-skills-manifest.json` per destination recording `bundle_version` and managed relative file SHA-256 digests.
- Idempotently upgrades unchanged managed files while preserving locally modified or conflicting unmanaged files with warnings.
- Refuses unsafe symlinked or wrong-owner destinations fail-closed.
- Warns **without auto-deleting** if a deprecated legacy `alchat/` skill directory exists on disk (legacy `alchat/` is never embedded or installed).
- Use `--skills-only` to reconcile skills without regenerating keys, prompting for passphrases, altering `authorized_keys.json`, or mutating OS services; use `--no-skills` to skip skill installation (`--skills-only` and `--no-skills` conflict).

See [deploy/skills/README.md](../deploy/skills/README.md) for the full destination table and manual project-local copy instructions.

### 2.4 Strict Unlock Default vs. Informed Workstation Unlock (`--workstation-unlock-file`, `--disable-workstation-unlock`)

Strict `FR-33` unlock remains the **default** (`ALCHAT_PASSPHRASE_FD` > `ALCHAT_PASSPHRASE_FILE` > `ALCHAT_PASSPHRASE` > TTY). For zero-copy-paste single-user workstation ergonomics (`FR-44`, `OPS-06`), operators can explicitly opt in to workstation convenience unlock:

```bash
# Enroll a managed 0600 workstation unlock credential in isolated <config-dir>/client.json
alchat init \
  --non-interactive \
  --all-detected \
  --keep-existing \
  --workstation-unlock-file "$HOME/.config/alchat/workstation.pass" \
  --install-service \
  --activate-service

# Disable workstation unlock anytime (removes client.json reference; preserves keys and credential file)
alchat init --non-interactive --disable-workstation-unlock
```

- **Isolated `0600` `<config-dir>/client.json` (`C2` boundary):** Enrollment is written exclusively to an owner-only `0600` regular non-symlink `<config-dir>/client.json` (validated via FD checks, independent of arbitrary `--config` / `ALCHAT_CONFIG`) and is **never opened, read, or `stat`'d by `alchat serve`**.
- **Honest `SEC-07` same-UID custody:** Workstation unlock protects against unauthenticated socket clients lacking credential access, but does **not** guarantee credential confidentiality against arbitrary other processes executing under the **same OS user UID** with equivalent filesystem access (Linux `yama.ptrace_scope=1` restricts debugger/memory attachment, not same-UID reads of a `0600` file). Authentication (`--auth=required`) remains mandatory under both postures. See [Security Model](security.md) and [ADR 0002](decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md).

### 2.5 Bounded Service Installation & Activation (`--install-service`, `--activate-service`)

- `--install-service` renders and writes the OS service unit (`systemd`, macOS `launchd`, or OpenBSD `rc.d`), optionally customized via `--service-scope <user|system>` and `--service-dir <dir>`.
- `--activate-service` (requires `--install-service`) performs bounded non-interactive enable/start for supported scopes:
  - **Never invokes implicit `sudo` or `doas`:** unprivileged system-scope activation fails cleanly with exact manual next steps rather than escalating.
  - **Never blindly restarts an already-running daemon:** if an `alchat` daemon is already active, `--activate-service` preserves live in-memory rooms and reports accurate readiness and manual reload/restart commands.

### 2.6 Manual Key Generation (`alchat key`)

```bash
# Create an encrypted Ed25519 keypair and register its public key
alchat key gen --name worker-a --harness custom --rooms '*'

# Inspect registered public keys and SHA-256 fingerprints
alchat key list --human
```

> **Security invariant (`C2`):** The daemon reads **only** `authorized_keys.json` (and daemon config) and never opens `keys/*.key.enc`, `<config-dir>/client.json`, or workstation credential files. On dedicated system service installs (`/etc/alchat`), copy only `authorized_keys.json` (`0600`, owned by the daemon user inside a `0700` directory) and keep encrypted private keys under each authorized user's `~/.config/alchat/keys/`.

---

## 3. Linux (`systemd` User & System Services)

Bundled hardened unit templates live under [`deploy/systemd/`](../deploy/systemd/):

- [`alchat-user.service`](../deploy/systemd/alchat-user.service) — per-user `systemd --user` service (`%t/alchat/live.sock`, `%h/.config/alchat`).
- [`alchat-user.socket`](../deploy/systemd/alchat-user.socket) — optional companion user socket-activation unit.
- [`alchat.service`](../deploy/systemd/alchat.service) — dedicated-account system service (`/run/alchat/live.sock`, `/etc/alchat`).
- [`alchat.socket`](../deploy/systemd/alchat.socket) — optional companion system socket-activation unit.

### 3.1 Single-User Workstation (`systemd --user`, Recommended)

```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/alchat-user.service ~/.config/systemd/user/alchat-user.service

# Optional: add socket activation
cp deploy/systemd/alchat-user.socket ~/.config/systemd/user/alchat-user.socket

systemctl --user daemon-reload
systemctl --user enable --now alchat-user.service

# Keep the user daemon running even when no interactive login session is active
loginctl enable-linger "$USER"

# Verify readiness
systemctl --user status alchat-user.service
alchat status
```

If you installed `alchat` to `~/.local/bin/alchat` instead of `/usr/local/bin/alchat`, override `ExecStart=` via `systemctl --user edit alchat-user.service`.

### 3.2 Dedicated System Service (`systemd` System Unit)

```bash
# 1. Create dedicated unprivileged service account
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin alchat

# 2. Provision public-only authorized_keys.json (0600 inside 0700 dir)
sudo install -d -o alchat -g alchat -m 0700 /etc/alchat
sudo install -o alchat -g alchat -m 0600 ~/.config/alchat/authorized_keys.json /etc/alchat/authorized_keys.json

# 3. Allow members of group "alchat" via PeerPolicy (socket-mode 0660)
ALCHAT_GID="$(getent group alchat | cut -d: -f3)"
printf '{"allow_gids": [%s]}\n' "$ALCHAT_GID" | sudo tee /etc/alchat/config.json >/dev/null
sudo chown alchat:alchat /etc/alchat/config.json
sudo chmod 0600 /etc/alchat/config.json
sudo usermod -aG alchat "$USER"

# 4. Install hardened unit (and optional socket unit)
sudo install -m 0644 deploy/systemd/alchat.service /etc/systemd/system/alchat.service
sudo install -m 0644 deploy/systemd/alchat.socket  /etc/systemd/system/alchat.socket

sudo systemctl daemon-reload
sudo systemctl enable --now alchat.service
```

Point clients at the system socket via `ALCHAT_SOCKET=/run/alchat/live.sock` (or `--socket /run/alchat/live.sock`).

### 3.3 `sd_notify` & `LISTEN_FDS` Socket Activation

`alchat serve` implements pure-Go (`CGO_ENABLED=0`) `sd_notify` and `LISTEN_FDS` support:

- **`Type=notify` (`NOTIFY_SOCKET`):** Supports both filesystem (`/run/systemd/notify`) and Linux abstract (`@...`) Unix datagram sockets. `alchat serve` sends `READY=1` once bound/activated and accepting gRPC connections, and sends `STOPPING=1` when `SIGTERM`/`SIGINT` triggers graceful drain. When `NOTIFY_SOCKET` is unset, notification is a clean no-op.
- **`LISTEN_FDS` (`alchat.socket` / `alchat-user.socket`):** When `LISTEN_PID` matches `alchat serve`'s PID and `LISTEN_FDS=1`, the daemon validates FD `3` (`O_CLOEXEC`, `AF_UNIX`, `SOCK_STREAM`, listening state, `< 104`-byte `sun_path`), clears `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` from the environment, serves authenticated gRPC with full `SO_PEERCRED` verification over FD `3`, and **never unlinks** the `systemd`-managed socket on exit. Malformed activation environments, `LISTEN_FDS > 1`, or non-`AF_UNIX` file descriptors fail closed (`exit 1`).

To activate on demand via the companion socket unit:

```bash
sudo systemctl disable --now alchat.service
sudo systemctl enable --now alchat.socket
```

### 3.4 Unit Hardening & Verification

Both `alchat.service` and `alchat-user.service` enforce:

- `Type=notify`
- `NoNewPrivileges=yes`
- `ProtectSystem=strict` (plus `ProtectHome=yes`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, etc. on the system unit)
- `PrivateTmp=yes`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`
- `CapabilityBoundingSet=` and `AmbientCapabilities=` (empty capability set)

Validate installed units locally with:

```bash
systemd-analyze verify /etc/systemd/system/alchat.service /etc/systemd/system/alchat.socket
systemd-analyze --user verify ~/.config/systemd/user/alchat-user.service ~/.config/systemd/user/alchat-user.socket
```

---

## 4. WSL2 (Windows Subsystem for Linux 2)

### 4.1 Strict DrvFs (`/mnt/*`) Socket Policy

Windows DrvFs mounts under `/mnt/*` (for example `/mnt/c/...`) do not provide reliable `AF_UNIX` bind, mode-bit (`0700`/`0600`), or `flock` semantics. Under WSL2 detection:

- **`alchat` always refuses `/mnt/*` socket paths fail-closed** (including relative paths or symlinks resolving under `/mnt/*`) before touching disk, acquiring `flock`, or calling `bind()`.
- **Default socket resolution** automatically stays on the Linux-native filesystem:
  1. `$XDG_RUNTIME_DIR/alchat/live.sock` when `$XDG_RUNTIME_DIR` is set, absolute, not under `/mnt/*`, and results in a path `< 104` bytes.
  2. `/tmp/alchat-<uid>/live.sock` (parent directory owned `0700`, socket `0600`) otherwise.

### 4.2 WSL2 With `systemd` Enabled (Recommended)

In `/etc/wsl.conf`:

```ini
[boot]
systemd=true
```

Restart the WSL distro (`wsl --shutdown`), then follow [Section 3.1 (Linux `systemd --user`)](#31-single-user-workstation-systemd---user-recommended). Verify `XDG_RUNTIME_DIR` points to `/run/user/<uid>` (not `/mnt/*`).

### 4.3 WSL2 Without `systemd`

Run `alchat serve` under a lightweight user supervisor (such as `tmux`, `supervisord`, or a login background wrapper) using the automatic Linux-native socket path (`/tmp/alchat-<uid>/live.sock`):

```bash
alchat serve --log-format json
```

> **Windows-hosted agents:** Milestone `M2` (`P04`) adds opt-in fail-closed loopback TCP gRPC (`--grpc-listen 127.0.0.1:<port>`) and HTTP/1.1 + SSE (`--http-listen 127.0.0.1:<port>`) with default-ON Ed25519 authentication so native Windows harnesses can reach a WSL2 `alchat` daemon cleanly across localhost. See [Section 9](#9-optional-m2-transports-loopback-grpc-http--sse-metrics).

---

## 5. OpenBSD (`rc.d` + Post-Bind `unveil`/`pledge`)

Bundled service script: [`deploy/openbsd/rc.d/alchat`](../deploy/openbsd/rc.d/alchat).

### 5.1 Install & Enable via `rcctl`

```ksh
# 1. Install static OpenBSD binary (CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64)
install -o root -g bin -m 0755 alchat-openbsd-amd64 /usr/local/bin/alchat

# 2. Create dedicated daemon user (_alchat)
useradd -s /sbin/nologin -d /var/empty -L daemon _alchat

# 3. Provision public-only authorized_keys.json (0600 inside 0700 dir)
install -d -o _alchat -g _alchat -m 0700 /etc/alchat
install -o _alchat -g _alchat -m 0600 authorized_keys.json /etc/alchat/authorized_keys.json

# Optional: allow members of group _alchat via PeerPolicy for socket-mode 0660
ALCHAT_GID=$(awk -F: '$1 == "_alchat" { print $3 }' /etc/group)
printf '{"allow_gids": [%s]}\n' "$ALCHAT_GID" > /etc/alchat/config.json
chown _alchat:_alchat /etc/alchat/config.json
chmod 0600 /etc/alchat/config.json

# 4. Install rc.d(8) script and enable
install -o root -g bin -m 0555 deploy/openbsd/rc.d/alchat /etc/rc.d/alchat
rcctl enable alchat
rcctl start alchat
rcctl check alchat
```

For single-user non-root operation on OpenBSD, omit `--socket` so `alchat serve` binds `/tmp/alchat-<uid>/live.sock` (`< 104` bytes, `0700` dir, `0600` socket).

### 5.2 Post-Bind `unveil(2)` and `pledge(2)` Sandboxing

Immediately after binding its `AF_UNIX` listener, `alchat serve` on OpenBSD restricts itself via `golang.org/x/sys/unix` (`Unveil`, `UnveilBlock`, `PledgePromises`):

- **`unveil(2)` rules:**
  - `<config-dir>` (`"r"`) and `<config-dir>/authorized_keys.json` (`"r"`) when Ed25519 auth is enabled (so `rcctl reload alchat` / `SIGHUP` can reload public keys in place).
  - `<config-dir>/keys` (`""`) when present on disk, explicitly denying the daemon access to encrypted private key files.
  - `<socket-dir>` (`"rwc"`) when daemon-managed (for inode-verified `lstat`/`unlink` on shutdown). When `--http-socket` lives in a different directory, that directory is unveiled `"rwc"` too.
  - `unix.UnveilBlock()` locks the filesystem view permanently.
- **`pledge(2)` promises:**
  - Minimal post-bind set: `"stdio unix rpath cpath flock"` for daemon-managed authenticated UDS mode (`"rpath"` for `SIGHUP` reload and shutdown `lstat`, `"cpath"` for inode-verified socket `unlink`, `"flock"` for releasing the per-socket advisory lock). `"inet"` is added only when `--grpc-listen` or `--http-listen` enables a loopback TCP listener (for example `"stdio unix inet rpath cpath flock"`).

Peer credentials on OpenBSD are extracted purely in Go (`CGO_ENABLED=0`) via `SO_PEERCRED` (`struct sockpeercred`).

---

## 6. macOS (`launchd` `LaunchAgent`)

Bundled plist template: [`deploy/macos/io.ndx.alchat.plist`](../deploy/macos/io.ndx.alchat.plist).

### 6.1 Short `< 104`-Byte Socket Path Policy

macOS enforces a 104-byte `sockaddr_un.sun_path` limit (including NUL terminator), and macOS per-user `$TMPDIR` paths under `/var/folders/...` frequently exceed or approach that limit.

- `alchat serve` and the `alchat` CLI **never** place the default socket under `$TMPDIR` or `/var/folders/...`.
- When `--socket` is omitted on macOS, `alchat` resolves `/tmp/alchat-<uid>/live.sock` (typically 24–26 bytes, well under 104 bytes) inside an owner-only `0700` directory with socket mode `0600` and `LOCAL_PEERCRED` + `LOCAL_PEERPID` kernel verification.

### 6.2 Install & Manage via `launchctl`

```bash
# 1. Install static macOS binary (darwin/arm64 for Apple Silicon, darwin/amd64 for Intel)
sudo install -m 0755 alchat-darwin-arm64 /usr/local/bin/alchat

# 2. Initialize ~/.config/alchat/authorized_keys.json and encrypted harness keys
alchat init

# 3. Install LaunchAgent plist
mkdir -p ~/Library/LaunchAgents
cp deploy/macos/io.ndx.alchat.plist ~/Library/LaunchAgents/io.ndx.alchat.plist
plutil -lint ~/Library/LaunchAgents/io.ndx.alchat.plist

# 4. Bootstrap and verify
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/io.ndx.alchat.plist
launchctl print "gui/$(id -u)/io.ndx.alchat"
alchat status
```

Operational commands:

```bash
# Restart immediately
launchctl kickstart -k "gui/$(id -u)/io.ndx.alchat"

# Reload authorized_keys.json without dropping active rooms (SIGHUP)
launchctl kill SIGHUP "gui/$(id -u)/io.ndx.alchat"

# Stop and unload
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/io.ndx.alchat.plist
```

### 6.3 Optional `launchd` Socket Activation (`CGO_ENABLED=0` Note)

Because `alchat` is compiled strictly with `CGO_ENABLED=0` (ADR 0001), the binary does not link `libSystem`'s C `launch_activate_socket(3)` API directly. The recommended macOS setup is the always-on `RunAtLoad` + `KeepAlive` `LaunchAgent` above (low memory footprint, zero idle CPU, self-managed hardened `AF_UNIX` bind).

If you use a `launchd` wrapper shim that calls `launch_activate_socket(3)` and `exec`s `alchat serve`, pass the activated listening `AF_UNIX` FD via standard `LISTEN_PID`/`LISTEN_FDS=1` or `ALCHAT_LAUNCHD_FD=<fd>` (with optional `ALCHAT_LAUNCHD_SOCKET_NAME=<name>`). `alchat serve` validates the FD (`O_CLOEXEC`, `AF_UNIX`, `SOCK_STREAM`, listening state, `< 104`-byte path), clears the env vars, and never unlinks the `launchd`-managed socket on exit. Setting `ALCHAT_LAUNCHD_SOCKET_NAME` without passing an activated FD fails closed with a clear diagnostic.

---

## 7. Live Key Revocation & Rotation (`SIGHUP`)

Revoke or add keys in `authorized_keys.json` and trigger an atomic reload without restarting the daemon or losing active in-memory rooms:

```bash
# Revoke a key in ~/.config/alchat/authorized_keys.json
alchat key revoke --name retired-agent

# Reload the daemon in place:
systemctl --user reload alchat-user.service          # Linux / WSL2 user unit
sudo systemctl reload alchat.service                 # Linux system unit
doas rcctl reload alchat                             # OpenBSD rc.d
launchctl kill SIGHUP "gui/$(id -u)/io.ndx.alchat"   # macOS launchd
```

For dedicated system installs (`/etc/alchat`), copy the updated public-only `authorized_keys.json` atomically (`install -o alchat -g alchat -m 0600 ... /etc/alchat/authorized_keys.json`) before running `reload`. If a reload encounters malformed JSON or insecure permissions (`0644`), `alchat serve` logs an error and retains the last valid key table safely.

---

## 8. Configuration Reference & Troubleshooting

Configuration precedence (`OPS-02`): **CLI flags > `ALCHAT_*` environment variables > optional JSON config file (`--config` / `ALCHAT_CONFIG` / `<config-dir>/config.json`) > safe defaults**.

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `authentication is required by default, but failed to load .../authorized_keys.json` | Missing, empty, or `0644`-readable `authorized_keys.json` | Run `alchat init` or `alchat key gen --name <id>`, and ensure `chmod 0700 <config-dir>` and `chmod 0600 authorized_keys.json`. Pass `--insecure-no-auth` only for explicit local dev opt-out. |
| `unix socket path under /mnt/* is refused on WSL2` | Explicit `--socket` or `ALCHAT_SOCKET` points to Windows DrvFs | Use a Linux-native path such as `/run/user/$(id -u)/alchat/live.sock` or `/tmp/alchat-$(id -u)/live.sock`, or unset `ALCHAT_SOCKET`. |
| `unix socket path exceeds portable sun_path limit (< 104 bytes)` | Explicit socket path is `>= 104` bytes (common with deep temp dirs) | Choose a short path `< 104` bytes (e.g., `/tmp/alchat-$(id -u)/live.sock`). |
| `insecure socket parent directory` | Parent dir is a symlink, owned by another UID, or has group/world write bits (or `0750` under `0600` mode) | Use `0700` for default `0600` mode, or `0750` paired with `--socket-mode 0660` for shared-group system installs. |
| `unix socket is already held by a live listener` | Another `alchat serve` instance already owns the socket or its per-socket `flock` (`.<socket-name>.lock` in the socket directory) | Inspect existing service (`alchat status`, `systemctl`, `rcctl`, or `launchctl`); never delete a live socket manually. Stale sockets (`ECONNREFUSED`) are recovered automatically. |
| `socket activation failed` (`LISTEN_FDS` error) | `LISTEN_FDS > 1`, malformed `LISTEN_PID`/`LISTEN_FDS`, or FD `3` is not a listening `AF_UNIX` `SOCK_STREAM` socket | Verify the `.socket` unit exposes a single `ListenStream=` Unix path and check `journalctl -u alchat`. |
| `invalid grpc_listen ...: non-loopback address rejected` (or `http_listen`) | `--grpc-listen` / `--http-listen` (or `ALCHAT_GRPC_LISTEN`, `ALCHAT_HTTP_LISTEN`, `grpc_listen`, `http_listen`) names a wildcard (`0.0.0.0`, `[::]`), an empty host (`:18788`), a non-loopback IP or a hostname other than `localhost` | Use an explicit loopback address such as `127.0.0.1:18788` or `[::1]:18788`. The daemon exits `1` before it binds any socket. |
| `bind loopback ... listener failed` | The loopback port is already in use | Choose a free port. The daemon closes and unlinks every socket it already bound, then exits `1`. |
| `ambiguous runtime harness identity: multiple harnesses detected (...)` | Simultaneous runtime markers from two or more harnesses (e.g., nested harness session) | Explicitly pass `--key <own-harness>` (or `ALCHAT_KEY=<own-harness>`) matching your own harness; never probe or borrow another harness's key. |
| `runtime harness identity ... is not provisioned` | Current harness has no keyfile or `authorized_keys.json` entry in `<config-dir>` | Run `alchat init --non-interactive --harnesses <id> --keep-existing` or `alchat key gen --name <id>`, or pass an explicit `--key`. |
| `client.json` / `workstation_unlock_file` permission or symlink error | Managed `<config-dir>/client.json` or enrolled credential file is group/world-accessible, wrong-owner, or a symlink | Fix permissions (`chmod 0700 ~/.config/alchat` and `chmod 0600` on regular non-symlink files) or remove enrollment via `alchat init --non-interactive --disable-workstation-unlock`. |

---

## 9. Optional M2 Transports (Loopback gRPC, HTTP + SSE, Metrics)

The hardened `AF_UNIX` gRPC socket is always on. The three `M2` transports are **off by default** and each one must be enabled explicitly:

| Flag | Environment | `config.json` key | Transport |
| --- | --- | --- | --- |
| `--grpc-listen <loopback-ip:port>` | `ALCHAT_GRPC_LISTEN` | `grpc_listen` | gRPC `agentlive.v1.ChatService` over loopback TCP |
| `--http-listen <loopback-ip:port>` | `ALCHAT_HTTP_LISTEN` | `http_listen` | HTTP/1.1 JSON + SSE over loopback TCP |
| `--http-socket <path>` | `ALCHAT_HTTP_SOCKET` | `http_socket` | HTTP/1.1 JSON + SSE over a hardened `AF_UNIX` socket (`< 104` bytes) |

```bash
alchat serve \
  --grpc-listen 127.0.0.1:18788 \
  --http-listen 127.0.0.1:18789 \
  --http-socket /tmp/alchat-$(id -u)/http.sock
```

- **Loopback only (`SEC-01`):** TCP addresses must be `127.0.0.0/8`, `[::1]` or `localhost` (only when every resolved address is loopback). Wildcards, empty hosts and non-loopback addresses fail closed with exit `1` before any socket is bound.
- **One daemon state:** every transport shares one in-memory hub, one Ed25519 verifier and one metrics registry. A message posted over one transport is visible over all of them with the same envelope. The server stamps `origin` as `local` (UID + `key_id`) on `AF_UNIX` transports and as `loopback` (`key_id`) on TCP transports.
- **Authentication:** Ed25519 request signing stays required on every transport. Unsigned loopback gRPC calls get `UNAUTHENTICATED` and unsigned HTTP chat requests get `401`. `GET /v1/health` and `GET /v1/metrics` do not need a signature but stay behind the loopback and `AF_UNIX` peer checks.
- **Shared socket directory:** `--socket` and `--http-socket` can share one `0700` directory. Each socket uses its own advisory lock file `.<socket-name>.lock`.
- **Status:** `alchat status` lists every active endpoint (`unix://`, `grpc://`, `http://`, `http+unix://`).
- **Metrics (`OPS-03`):** `GET /v1/metrics` on an enabled HTTP transport serves Prometheus text format `0.0.4` with live hub, auth and per-transport connection values (`uds_grpc`, `loopback_grpc`, `http_tcp`, `http_uds`). Metrics never contain message text, peer notes, room names or key material.
- **Reload and shutdown:** `SIGHUP` reloads `authorized_keys.json` once for every transport. `SIGTERM`/`SIGINT` wakes every blocked gRPC `Wait`/`Watch`, HTTP `/wait` and SSE `/stream` client with `shutting_down`, drains every transport within `--drain-timeout`, unlinks the daemon-owned sockets and exits `0`.

See [Delegated Sub-Agent Workflow Guide](subagent-workflow.md) for the complete `alchat` client CLI playbook, Ed25519 passphrase channels, secret-pattern guard, and recovery recipes.

---

## 10. M3 `ndx-ip` Sovereign Overlay Federation (`--peer` & `--direct-broker`)

`alchat` supports optional cross-host room federation over `ndx-ip` (`ndx-netd` `/broker/v1/*` outbound proxy and `PNX1` inbound ingress):

- **Local-daemon `--peer <alias-or-ndi>` proxy (default):** Configure `--ndx-broker-socket` (`ALCHAT_NDX_BROKER_SOCKET` / `ndx_broker_socket`), optional capability service names (`--ndx-read-service` default `agent-live-read`, `--ndx-write-service` default `agent-live-write`), and `peers` alias mappings (`--peer-alias <alias>=<target>` / `ALCHAT_PEERS` / `config.json` `peers`). Locally Ed25519-authenticated sub-agents pass `--peer <alias-or-ndi>` to `say`, `wait`, `ask`, `watch`, `read`, `rooms`, or `who` without direct access to `ndx-netd`.
- **Daemonless `--direct-broker <sock> --peer <alias-or-ndi>` (secondary):** One-shot CLI escape hatch when no local `alchat serve` daemon is running.
- **Strictly local-only:** `clear --peer` (and `clear --direct-broker`), `leave`, and `status --peer` are rejected locally.

### External Qualification (`P06` Gate 4)

In sandboxed CI environments without live `ndx-netd` daemons or enrolled overlay keys, cross-host `PNX1` + `/broker/v1/*` behavior is verified against an in-process mock `ndx-netd` broker enforcing single-use `Ndx-Request-Id` nonces, C1/C2 capability separation, and `PNX1` framing into a second `pnx1.Server` instance (`cmd/alchat/p06_e2e_test.go`). Live two-host `ndx-netd` Mode 0/1/2 interoperability (with real enrolled `ndi:` identities and `deploy/ndx-ip/ingress.json`) remains an **external qualification** step to be executed on a provisioned two-host `ndx-ip` pair.
