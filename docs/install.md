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

### 1.1 Thin Portable POSIX Remote-SSH Installer (`scripts/install.sh`)

For release deployments (including remote SSH targets on Linux, macOS, WSL2, and OpenBSD), `scripts/install.sh` is a strict POSIX `/bin/sh` delivery wrapper that verifies `SHA256SUMS.txt` fail-closed, installs the `alchat` binary atomically (handling minimal non-login SSH `PATH` without silent `sudo`/`doas`), and hands off directly to `alchat init` without duplicating any wizard, keygen, skill, or config logic:

```sh
# Interactive TTY over SSH (verifies SHA256SUMS.txt, installs ~/.local/bin/alchat, runs alchat init)
sh scripts/install.sh --version v0.1.0-beta.1

# Offline / airgapped local artifact directory with unattended additive upgrade
sh scripts/install.sh --version v0.1.0-beta.1 --from-dir /path/to/release -- --non-interactive --keep-existing --json

# Binary-only verified install (also caches .chat-init/{README.md,AGENTS.md} into ~/.config/alchat/chat-init/)
sh scripts/install.sh --version v0.1.0-beta.1 --from-dir /path/to/release --binary-only

# Remote-SSH install & remote `alchat init` (stages verified installer/archive only; zero *.key.enc or passphrase transfer)
sh scripts/install.sh --remote alice@host-b.example --version v0.1.0-beta.1 -- --non-interactive --all-detected --keep-existing --json

# Remote-SSH public-key-only pairing (`alchat key export-pub` <-> `alchat key import-pub` in both directions)
sh scripts/install.sh --pair-remote alice@host-b.example --version v0.1.0-beta.1 -- --non-interactive --all-detected --keep-existing

# Preview remote pairing safely without dialing ssh or mutating disk
sh scripts/install.sh --pair-remote alice@host-b.example --version v0.1.0-beta.1 --dry-run

# Preview or run safe uninstall (`--remove` alias; preserves ~/.config/alchat/ unless --purge-config)
sh scripts/install.sh --uninstall --dry-run
sh scripts/install.sh --uninstall --grace 3
```

Remote-SSH pairing rules (`FR-53`, `SEC-06`, `SEC-07`):
- `sh scripts/install.sh --remote <ssh-target>` and `sh scripts/install.sh --pair-remote <ssh-target>` validate `<ssh-target>` fail-closed pre-dial (rejecting leading `-`, whitespace/newlines, and shell metacharacters before invoking `ssh`), and **never** copy `keys/*.key.enc` or passphrases across SSH.
- `sh scripts/install.sh --pair-remote <ssh-target>` installs and initializes each host locally on its own side, then pipes **public keys only** (`alchat key export-pub --json | ssh <ssh-target> alchat key import-pub --stdin` and symmetric peer import) so every private key remains strictly on the host where it was generated.

Verify Debian/Ubuntu login-shell `PATH` readiness (`/etc/profile` resets `PATH` on `/bin/bash -lc` used by harnesses such as `codex-cli`, so ensure `~/.profile` includes your user bin dir; `scripts/install.sh` never edits startup files automatically):

```sh
/bin/bash -lc 'command -v alchat && alchat version'
```

If the target binary directory (`sh scripts/install.sh --bin-dir <dir>`, default `$HOME/.local/bin`) is unwritable, `scripts/install.sh` fails closed without invoking `sudo` or `doas` and prints explicit manual remediation commands.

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

### 2.6 Manual Key Generation & Cross-Host Public-Key Pairing (`alchat key`, `FR-53`)

```bash
# Create an encrypted Ed25519 keypair and register its public key
alchat key gen --name worker-a --harness custom --rooms '*'

# Inspect registered public keys and SHA-256 fingerprints
alchat key list --human

# Export and import public keys ONLY across hosts over SSH (zero *.key.enc or passphrase copy)
alchat key export-pub --name worker-a --json | ssh alice@host-b.example alchat key import-pub --stdin

# Or authorize peer public keys directly during host bootstrap (`--peer-key` is an alias)
alchat init --non-interactive --authorize-key ./peer-pub.json --keep-existing --json
alchat init --non-interactive --peer-key peer-b=<base64-ed25519-pub> --keep-existing --json

# Import and immediately verify SIGHUP application on a running daemon
alchat key import-pub --file ./peer-pub.json --reload-pid "$(pgrep -f 'alchat serve')" --wait-applied --key admin-key
```

`alchat key import-pub` accepts `--stdin`, `--file <path>`, or explicit `--name`/`--key-id` + `--pub-key <base64>` (with optional `--harness` and `--rooms`), fails closed on malformed/duplicate/private-key-bearing payloads without silent overwrites or revocations unless `--force` is passed, atomically writes `0600` `authorized_keys.json`, and supports `--reload-pid` + `--wait-applied` just like `alchat key revoke`.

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

# 3. Allow members of group "alchat" (supplementary-group-aware under CGO_ENABLED=0)
#    and/or explicit client UIDs via PeerPolicy (socket-mode 0660)
ALCHAT_GID="$(getent group alchat | cut -d: -f3)"
CLIENT_UID="$(id -u "$USER")"
printf '{"allow_uids": [%s], "allow_gids": [%s]}\n' "$CLIENT_UID" "$ALCHAT_GID" | sudo tee /etc/alchat/config.json >/dev/null
sudo chown alchat:alchat /etc/alchat/config.json
sudo chmod 0600 /etc/alchat/config.json
sudo usermod -aG alchat "$USER"
# Re-login (or run `newgrp alchat`) so the kernel grants 0660 socket access via supplementary GIDs.

# 4. Install hardened unit (and optional socket unit)
sudo install -m 0644 deploy/systemd/alchat.service /etc/systemd/system/alchat.service
sudo install -m 0644 deploy/systemd/alchat.socket  /etc/systemd/system/alchat.socket

sudo systemctl daemon-reload
sudo systemctl enable --now alchat.service
```

Note on kernel `SO_PEERCRED` & binary paths:
- Kernel `SO_PEERCRED` reports the connecting process's primary GID (`cred.GID`), not supplementary groups (`usermod -aG`). `alchat serve` resolves supplementary group memberships cleanly in pure Go (`CGO_ENABLED=0`) when `allow_gids` is configured and also supports explicit `allow_uids` pinning (`allow_uids` works everywhere, including platforms without `/etc/group` entries). Both `0660` socket group membership and default-ON Ed25519 request authentication remain enforced, and `PeerPolicy` denials log structured UID/GID diagnostics.
- Point clients at the system socket via `ALCHAT_SOCKET=/run/alchat/live.sock` (or `--socket /run/alchat/live.sock`), and check `which -a alchat` so a stale `~/.local/bin/alchat` copy does not shadow `/usr/local/bin/alchat`.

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

# Allow members of group _alchat (supplementary-group-aware under CGO_ENABLED=0)
# and/or explicit client UIDs via PeerPolicy for socket-mode 0660.
# Kernel SO_PEERCRED / sockpeercred reports primary GID, so alchat serve checks
# /etc/passwd + /etc/group (unveiled read-only on OpenBSD) for supplementary groups;
# explicit allow_uids can also be listed alongside allow_gids.
ALCHAT_GID=$(awk -F: '$1 == "_alchat" { print $3 }' /etc/group)
CLIENT_UID=$(id -u <client-user>)
printf '{"allow_uids": [%s], "allow_gids": [%s]}\n' "$CLIENT_UID" "$ALCHAT_GID" > /etc/alchat/config.json
chown _alchat:_alchat /etc/alchat/config.json
chmod 0600 /etc/alchat/config.json
usermod -G _alchat <client-user>

# 4. Install rc.d(8) script and enable
install -o root -g bin -m 0555 deploy/openbsd/rc.d/alchat /etc/rc.d/alchat
rcctl enable alchat
rcctl start alchat
rcctl check alchat
```

Client targeting and binary-path hygiene:
- Export `ALCHAT_SOCKET=/var/run/alchat/live.sock` (or pass `--socket /var/run/alchat/live.sock`) so client tools connect to the system-service socket rather than a per-user `/tmp/alchat-<uid>/live.sock` path.
- Keep `/usr/local/bin/alchat` as the sole installed binary when running a system-wide installation (`which -a alchat`), avoiding dual-path binary shadowing between `/usr/local/bin/alchat` and `~/.local/bin/alchat`.
- For single-user non-root operation on OpenBSD, omit `--socket` so `alchat serve` binds `/tmp/alchat-<uid>/live.sock` (`< 104` bytes, `0700` dir, `0600` socket).

### 5.2 Post-Bind `unveil(2)` and `pledge(2)` Sandboxing

Immediately after binding its `AF_UNIX` listener, `alchat serve` on OpenBSD restricts itself via `golang.org/x/sys/unix` (`Unveil`, `UnveilBlock`, `PledgePromises`):

- **`unveil(2)` rules:**
  - `<config-dir>` (`"r"`) and `<config-dir>/authorized_keys.json` (`"r"`) when Ed25519 auth is enabled (so `rcctl reload alchat` / `SIGHUP` can reload public keys in place).
  - `<config-dir>/keys` (`""`) when present on disk, explicitly denying the daemon access to encrypted private key files.
  - `<socket-dir>` (`"rwc"`) when daemon-managed (for inode-verified `lstat`/`unlink` on shutdown). When `--http-socket` or `--ndx-ingress-socket` lives in a different directory, that directory is unveiled `"rwc"` too.
  - `/etc/passwd` (`"r"`) and `/etc/group` (`"r"`) when `allow_gids` / `--allow-gid` or `--ndx-ingress-gid` is configured so pure-Go (`CGO_ENABLED=0`) `PeerPolicy` can verify supplementary group memberships safely.
  - `--ndx-broker-socket` (`"w"`) when configured, unveiling only that exact `AF_UNIX` broker socket path for outbound `connect(2)` without exposing sibling files in `/run/ndx-netd/`.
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

## 10. M3 `ndx-ip` Sovereign Overlay Federation (`--peer`, `--ndx-broker-socket` & `--ndx-ingress-socket`)

`alchat` connects rooms across hosts over an [`ndx-ip`](https://github.com/ndx-au/ndx-ip) sovereign overlay via out-of-process `ndx-netd` privilege separation (ADR 0001). Neither `alchat serve` nor `alchat init` ever holds WireGuard or hybrid PQ-TLS private keys, enrolls overlay devices, or issues overlay grants:

- **Inbound `PNX1` ingress (room host `host-b.example`):** `ndx-netd` terminates the encrypted overlay, enforces signed `ndx-ip` C1 (`agent-live-read`) and C2 (`agent-live-write`) grants, and forwards authenticated `PNX1` frames over a dedicated `AF_UNIX` socket to `alchat serve --ndx-ingress-socket`.
- **Outbound `/broker/v1/*` proxy (caller host `host-a.example`):** `alchat init --ndx-broker-socket <path>` validates socket safety and probes `GET /broker/v1/identity` fail-closed, then persists `ndx_broker_socket` into `<config-dir>/config.json` without touching `<config-dir>/client.json`, `authorized_keys.json`, or `ndx-netd` state. Locally Ed25519-authenticated sub-agents pass `--peer <alias-or-ndi>` to `say`, `wait`, `ask`, `watch`, `read`, `rooms`, or `who` without direct access to `ndx-netd`.
- **Daemonless `--direct-broker <sock> --peer <alias-or-ndi>` (secondary escape hatch):** One-shot CLI mode when no local `alchat serve` daemon is running.
- **Strictly local-only:** `clear --peer` (and `clear --direct-broker`), `leave`, and `status --peer` are rejected locally.

All examples below use RFC 5737 documentation IP addresses (`192.0.2.10`, `198.51.100.20`, `203.0.113.11`–`203.0.113.13`) and placeholder hostnames (`host-a.example`, `host-b.example`, `dir1.example`–`dir3.example`). Never commit private hostnames, internal IPs, `state.json`, or device seeds to version control.

---

### 10.1 Prerequisites, Separate-UID Accounts & Directory Permissions

On both `host-a.example` (`192.0.2.10`, caller host) and `host-b.example` (`198.51.100.20`, room host), run `ndx-netd` and `alchat` under **distinct unprivileged UIDs** so `alchat` never has read access to `ndx-netd`'s WireGuard/TLS keys and `ndx-netd` never has read access to `alchat` harness keyfiles:

```bash
# Run on BOTH host-a.example and host-b.example
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin ndx-netd
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin alchat

ALCHAT_UID="$(id -u alchat)"
NDX_NETD_UID="$(id -u ndx-netd)"

# 1. Private ndx-netd key/state directory (0700, ndx-netd only)
sudo install -d -o ndx-netd -g ndx-netd -m 0700 /var/lib/ndx-netd
sudo install -d -o root     -g ndx-netd -m 0750 /etc/ndx-netd

# 2. Outbound broker socket directory (0710, search-only for group alchat; never group/world-writable)
sudo install -d -o ndx-netd -g alchat -m 0710 /run/ndx-netd

# 3. Inbound PNX1 ingress socket directory on room host (0710, search-only for group ndx-netd)
sudo install -d -o alchat -g ndx-netd -m 0710 /run/alchat

# 4. Private alchat public-registry & config directory (0700, alchat only)
sudo install -d -o alchat -g alchat -m 0700 /etc/alchat
```

> **Separate-UID socket ownership:** `ndx-netd serve --uid "$ALCHAT_UID"` binds `/run/ndx-netd/broker.sock` with mode `0600` owned by `$ALCHAT_UID` and verifies `SO_PEERCRED` / `LOCAL_PEERCRED` on every connection. Under Linux `systemd`, grant `ndx-netd.service` minimal `CAP_CHOWN` so `ndx-netd` can `chown` the broker socket to `$ALCHAT_UID` while keeping `alchat.service` with an empty capability set.

---

### 10.2 Offline Provisioning (`ndxctl`) & Separate C1/C2 Service Grants

Run provisioning on an isolated offline workstation (never copy `state.json` or recovery shares onto runtime hosts).

#### Step A — Baseline `ndxctl` Root, Site & Node Enrollment

```bash
# Build static ndx-ip binaries from github.com/ndx-au/ndx-ip (Go 1.27+)
# CGO_ENABLED=0 go build -o ./bin/ndxctl   ./cmd/ndxctl
# CGO_ENABLED=0 go build -o ./bin/ndx-netd ./cmd/ndx-netd
# CGO_ENABLED=0 go build -o ./bin/ndx-ipd  ./cmd/ndx-ipd

mkdir -m 0700 ./ndx-ca-work

# Initialize dual-signed root (Ed25519 + ML-DSA-87) with 2-of-3 recovery shares
ndxctl -dir ./ndx-ca-work/ca init --recovery

# Create site and enroll host-a (peer-a) and host-b (peer-b)
ndxctl -dir ./ndx-ca-work/ca site create site-a 10
PEER_A_NDI="$(ndxctl -dir ./ndx-ca-work/ca enroll site-a peer-a)"
PEER_B_NDI="$(ndxctl -dir ./ndx-ca-work/ca enroll site-a peer-b)"
echo "peer-a=$PEER_A_NDI"
echo "peer-b=$PEER_B_NDI"

# Optional baseline default-service grant (register C1/C2 services in Step B BEFORE building generation 1)
ndxctl -dir ./ndx-ca-work/ca grant peer-a peer-b
```

#### Step B — Register Separate C1 (`agent-live-read`) and C2 (`agent-live-write`) Grants, Build & Verify Generation 1

`ndxctl grant` authorizes only the default `inventory` C1 service (port `443`). To authorize `alchat`'s capability-separated C1 read (`agent-live-read`, TCP port `7443`, action `read`, consequence `1`) and C2 write (`agent-live-write`, TCP port `7444`, action `post`, consequence `2`) services matching [`deploy/ndx-ip/ingress.json`](../deploy/ndx-ip/ingress.json), register both services and grants via `ndx-ip/enrollment` (`AddServiceSpec` and `GrantServiceSpec`) against `./ndx-ca-work/ca/state.json` **before** building the initial generation-1 bundle (so `bundle-1.ndx` matches the initial `ca/pin.json` without a `ROLLBACK: history gap`):

```go
// Run on the offline provisioning host against ./ndx-ca-work/ca/state.json
// using github.com/ndx-au/ndx-ip/core/wire and github.com/ndx-au/ndx-ip/enrollment:
now := uint64(time.Now().Unix())

// 1. Register separate C1 read and C2 write services on peer-b (host-b.example)
_ = netw.AddServiceSpec("peer-b", "agent-live-read", 7443, w.Verbs{"read"}, 1, now)
_ = netw.AddServiceSpec("peer-b", "agent-live-write", 7444, w.Verbs{"post"}, 2, now)

// 2. Grant peer-a (host-a.example) separate C1 read and C2 write capabilities on peer-b
_ = netw.GrantServiceSpec("peer-a", "peer-b", "agent-live-read", w.Verbs{"read"}, 1, now)
_ = netw.GrantServiceSpec("peer-a", "peer-b", "agent-live-write", w.Verbs{"post"}, 2, now)

// 3a. Mode 0: persist updated state.json, then build & verify generation-1 bundle-1.ndx
//     (either via netw.Build(now) or via `ndxctl -dir ./ndx-ca-work/ca bundle build` below)

// 3b. Mode 1 / Mode 2: emit signed online directory records for bootstrap.json
var zeroPrev w.ID
onlineRecords, _ := netw.OnlineRecords(w.Mode(1), 1, zeroPrev, nil, now) // or w.Mode(2) for Raft
```

For Mode 0, build and offline-verify generation-1 `bundle-1.ndx` against the initial `pin.json`:

```bash
BUNDLE_1="$(ndxctl -dir ./ndx-ca-work/ca bundle build)"
mkdir -m 0700 ./ndx-ca-work/verifier
cp ./ndx-ca-work/ca/pin.json ./ndx-ca-work/verifier/pin.json
ndxctl -dir ./ndx-ca-work/verifier bundle verify "$BUNDLE_1"
```

Transfer only each host's private `device.json` (`0600`, owned by `ndx-netd`) plus `bundle-1.ndx` (Mode 0) or mutual TLS client credentials + `CA` (Mode 1/2) over an authenticated channel. Never copy `state.json` off the provisioning host.

---

### 10.3 Start `ndx-netd` (and `ndx-ipd` for Mode 1 / Mode 2)

Choose **one** overlay authority mode below. In every mode, embed the full `enrollment.Pin` JSON object from `./ndx-ca-work/ca/pin.json` (`Authority`, `Network`, `Directory`, `Prefix`, `Manifest`, `Generation`, plus `OnlineMode: 0|1|2`) in `device.json`'s `"Pin"` field (abbreviated in the snippets below for readability):

#### Mode 0 — Offline Signed Static Bundle

Place each host's `device.json` (`0600`, owned by `ndx-netd:ndx-netd`) under `/var/lib/ndx-netd/device.json` (`OnlineMode: 0`, explicit `Endpoints`, no `Streams`):

```json
{
  "DeviceID": "<PEER_A_NDI>",
  "WG": "<BASE64-32-BYTE-WG-PRIVATE-KEY>",
  "TLS": "<BASE64-32-BYTE-ED25519-TLS-SEED>",
  "Pin": {
    "OnlineMode": 0,
    "Generation": 1
  },
  "Endpoints": {
    "<PEER_B_NDI>": "198.51.100.20:51820"
  },
  "Port": 51820
}
```

Start `ndx-netd` in Mode 0 (supply `ndx-netd serve --bundle` and omit `Streams` from `device.json`):

```bash
# On host-a.example (outbound broker for local alchat UID)
sudo -u ndx-netd ndx-netd serve \
  --state /var/lib/ndx-netd/device.json \
  --bundle /var/lib/ndx-netd/bundle-1.ndx \
  --socket /run/ndx-netd/broker.sock \
  --uid "$(id -u alchat)" \
  --log-format json

# On host-b.example (inbound PNX1 ingress + optional outbound broker)
sudo -u ndx-netd ndx-netd serve \
  --state /var/lib/ndx-netd/device.json \
  --bundle /var/lib/ndx-netd/bundle-1.ndx \
  --ingress /etc/ndx-netd/ingress.json \
  --socket /run/ndx-netd/broker.sock \
  --uid "$(id -u alchat)" \
  --log-format json
```

#### Mode 1 — Single Online Directory (`ndx-ipd`)

On the directory host `dir1.example` (`203.0.113.11`), store `bootstrap.json` (mode `0600`, owned by `ndx-ipd`, containing `Pin` with `OnlineMode: 1`, `DirectorySeed`, `CA`, `Admins`, and initial `Records`) and launch standalone `ndx-ipd`:

```bash
sudo install -d -m 0700 -o ndx-ipd -g ndx-ipd /var/lib/ndx-ipd
sudo -u ndx-ipd ndx-ipd serve \
  --mode 1 \
  --data-dir /var/lib/ndx-ipd \
  --listen '203.0.113.11:9443' \
  --dns-listen '[::1]:5353' \
  --tls-cert /etc/ndx-ipd/server.pem \
  --tls-key /etc/ndx-ipd/server.key \
  --bootstrap /etc/ndx-ipd/bootstrap.json \
  --log-format json
```

On `host-a.example` and `host-b.example`, set `"OnlineMode": 1` in `device.json`, add `"Streams": ["https://dir1.example:9443/v3/stream"]` plus `"CA"`, `"Cert"`, and `"Key"`, and start `ndx-netd serve` **without** `ndx-netd serve --bundle`:

```bash
sudo -u ndx-netd ndx-netd serve \
  --state /var/lib/ndx-netd/device.json \
  --socket /run/ndx-netd/broker.sock \
  --uid "$(id -u alchat)" \
  --log-format json
```

#### Mode 2 — Three-Node HA Raft Directory (`ndx-ipd`)

Provision identical `bootstrap.json` files (`OnlineMode: 2` plus `Voters` mapping Raft IDs `1`–`3` to distinct voter SPKI digests) on `dir1.example` (`203.0.113.11`), `dir2.example` (`203.0.113.12`), and `dir3.example` (`203.0.113.13`), and start each voter with its distinct Raft ID and TLS keypair:

```bash
# Example on dir1.example (repeat with --raft-id 2 on dir2.example and --raft-id 3 on dir3.example)
sudo install -d -m 0700 -o ndx-ipd -g ndx-ipd /var/lib/ndx-ipd-1
sudo -u ndx-ipd ndx-ipd serve \
  --mode 2 \
  --raft-id 1 \
  --raft-peers '1=dir1.example:9443,2=dir2.example:9443,3=dir3.example:9443' \
  --data-dir /var/lib/ndx-ipd-1 \
  --listen '203.0.113.11:9443' \
  --dns-listen '[::1]:5353' \
  --tls-cert /etc/ndx-ipd/dir1.pem \
  --tls-key /etc/ndx-ipd/dir1.key \
  --bootstrap /etc/ndx-ipd/bootstrap.json \
  --log-format json
```

In each host's `/var/lib/ndx-netd/device.json`, set `"OnlineMode": 2` and list all three directory streams so `ndx-netd` fails over automatically across Raft voters (again omitting `ndx-netd serve --bundle`):

```json
{
  "DeviceID": "<PEER_A_NDI>",
  "WG": "<BASE64-32-BYTE-WG-PRIVATE-KEY>",
  "TLS": "<BASE64-32-BYTE-ED25519-TLS-SEED>",
  "Pin": {
    "OnlineMode": 2,
    "Generation": 1
  },
  "Endpoints": {
    "<PEER_B_NDI>": "198.51.100.20:51820"
  },
  "Port": 51820,
  "Streams": [
    "https://dir1.example:9443/v3/stream",
    "https://dir2.example:9443/v3/stream",
    "https://dir3.example:9443/v3/stream"
  ],
  "CA": "/etc/ndx-netd/ca.pem",
  "Cert": "/etc/ndx-netd/client.pem",
  "Key": "/etc/ndx-netd/client.key"
}
```

> `ndx-netd` treats `device.json` as immutable after startup and atomically persists trust-pin updates to sibling `pin.json` (`0600`) inside `/var/lib/ndx-netd/`.

---

### 10.4 Inbound `PNX1` Ingress & `alchat serve` Wiring (`host-b.example`)

1. Copy [`deploy/ndx-ip/ingress.json`](../deploy/ndx-ip/ingress.json) to `/etc/ndx-netd/ingress.json` and set `expected_target_uid` to `host-b.example`'s `alchat` UID:

```bash
ALCHAT_UID="$(id -u alchat)"
sed "s/\"expected_target_uid\": 1000/\"expected_target_uid\": ${ALCHAT_UID}/g" \
  deploy/ndx-ip/ingress.json | sudo tee /etc/ndx-netd/ingress.json >/dev/null
sudo chown root:ndx-netd /etc/ndx-netd/ingress.json
sudo chmod 0640 /etc/ndx-netd/ingress.json
```

2. Start `alchat serve` on `host-b.example` binding an **isolated** `--ndx-ingress-socket` (distinct from `--socket`), restricting kernel peer credentials to `ndx-netd`'s UID (`--ndx-ingress-uid`), and pinning allowed remote peer device IDs (`--allow-peer`):

```bash
NDX_NETD_UID="$(id -u ndx-netd)"
sudo -u alchat alchat serve \
  --config-dir /etc/alchat \
  --socket /run/alchat/live.sock \
  --ndx-ingress-socket /run/alchat/ndx-ingress.sock \
  --ndx-ingress-uid "$NDX_NETD_UID" \
  --allow-peer "$PEER_A_NDI" \
  --log-format json
```

Equivalent `/etc/alchat/config.json` (`0600`, owned by `alchat:alchat`):

```json
{
  "socket": "/run/alchat/live.sock",
  "ndx_ingress_socket": "/run/alchat/ndx-ingress.sock",
  "ndx_ingress_uid": [998],
  "allow_peer": ["<PEER_A_NDI>"]
}
```

---

### 10.5 Outbound Broker Integration (`alchat init --ndx-broker-socket`) & Peer Aliases (`host-a.example`)

Once `ndx-netd` is running on `host-a.example` with `/run/ndx-netd/broker.sock` (`0600`, owned by `alchat`), configure `alchat` fail-closed via `alchat init --ndx-broker-socket`:

```bash
# 1. Preview without modifying disk (validates socket safety & probes GET /broker/v1/identity)
alchat init \
  --non-interactive \
  --keep-existing \
  --ndx-broker-socket /run/ndx-netd/broker.sock \
  --dry-run \
  --json

# 2. Persist validated ndx_broker_socket into <config-dir>/config.json
alchat init \
  --non-interactive \
  --keep-existing \
  --ndx-broker-socket /run/ndx-netd/broker.sock \
  --json
```

Fail-closed guarantees of `alchat init --ndx-broker-socket` (`SEC-07`, ADR 0001):

- Validates that the path is absolute, `< 104` bytes, free of `..` traversal or symlink escapes, not under WSL2 `/mnt/*`, is a genuine Unix domain socket (`os.ModeSocket`, not a regular file or directory), and passes safe parent/socket ownership checks.
- Executes a bounded 3-second `GET /broker/v1/identity` probe and verifies a canonical `ndi:` device identity response before writing anything. Missing sockets, non-socket files, permission errors, and unresponsive/HTTP-500 brokers fail closed (`exit 1`) without downgrading to local-only or mutating `config.json` or `client.json`.
- Updates **only** `ndx_broker_socket` in `<config-dir>/config.json` (`0600`, preserving all other existing fields such as `peers` and `log_level`). Never creates or modifies `<config-dir>/client.json`, `authorized_keys.json`, or `ndx-netd` enrollment/grants.
- `--keep-existing` without `--ndx-broker-socket` preserves an already-configured `ndx_broker_socket` unchanged; `--skills-only` conflicts with `--ndx-broker-socket`.
- On an interactive TTY, selecting `[2] Cross-host (ndx-ip / ndx-netd)` in Step 1 of `alchat init` (or `[b]` on an existing host) prompts for the same `--ndx-broker-socket` path and runs the identical planner.

Add a peer alias for `host-b.example` in `<config-dir>/config.json` (or via `--peer-alias` / `ALCHAT_PEERS`) and start `alchat serve` on `host-a.example`:

```json
{
  "ndx_broker_socket": "/run/ndx-netd/broker.sock",
  "peers": {
    "peer-b": "<PEER_B_NDI>"
  }
}
```

```bash
alchat serve --log-format json
# Or pass peer aliases explicitly at startup:
# alchat serve --ndx-broker-socket /run/ndx-netd/broker.sock --peer-alias "peer-b=$PEER_B_NDI" --log-format json
```

---

### 10.6 Live Cross-Host Verification

Run these commands from an authorized harness on `host-a.example`:

```bash
# 1. Verify C1 read capability (agent-live-read) against host-b.example
alchat rooms --peer peer-b --json

# 2. Verify C2 write capability (agent-live-write) and confirm destination.mode == "peer"
alchat say --peer peer-b --room ops --kind status "cross-host connectivity check from host-a" --json

# 3. Verify remote presence and message readback (confirm origin.type == "ndx_ip" and origin.device_id == PEER_A_NDI)
alchat who --peer peer-b --room ops --json
alchat read --peer peer-b --room ops --tail 5 --json
```

For daemonless troubleshooting directly against the broker socket (bypassing local `alchat serve` ACLs):

```bash
alchat rooms --direct-broker /run/ndx-netd/broker.sock --peer "$PEER_B_NDI" --json
```

---

### 10.7 Live Grant Revocation & Device Revocation Verification

Confirm that `ndx-ip` enforces capability separation and revocation dynamically without restarting `alchat serve`:

1. **Selective C2 write-grant revocation (keeps C1 read working):**
   - On the offline provisioning host, remove the `agent-live-write` `Grant` entry for `peer-a` while retaining `agent-live-read`.
   - **Mode 0:** Build generation-2 `bundle-2.ndx` (`netw.Build(now)`), verify it against each host's rollback-protected `pin.json` (`ndxctl -dir ./ndx-ca-work/verifier bundle verify bundle-2.ndx`), and restart/reload `ndx-netd` with `ndx-netd serve --bundle bundle-2.ndx`.
   - **Mode 1 / Mode 2:** Publish the generation-2 replacement graph via `POST /v3/records?expected_generation=1` to `ndx-ipd`; `ndx-netd` receives the `ZoneDelta` over `/v3/stream` within milliseconds.
   - Verify on `host-a.example`:

```bash
# C2 write MUST fail closed (HTTP 403 / DENIED)
alchat say --peer peer-b --room ops "post-revocation write must fail" --json

# C1 read MUST still succeed
alchat rooms --peer peer-b --json
alchat read --peer peer-b --room ops --tail 5 --json
```

2. **Full peer revocation & rollback protection:**
   - Call `netw.Revoke(peerADeviceID)` and publish generation 3 (with signed `RevocationTombstone` in Mode 0 `bundle-3.ndx` or Mode 1/2 `POST /v3/records?expected_generation=2`).
   - Verify **both** `alchat rooms --peer peer-b` and `alchat say --peer peer-b --room ops "revoked"` fail closed (`REVOKED`), and confirm attempting to reapply generation-1 `bundle-1.ndx` is rejected with `ROLLBACK`.

---

### 10.8 Clean Teardown & Cleanup

Because `alchat` is stateless in memory, tearing down cross-host federation leaves zero chat transcripts on disk:

```bash
# 1. Stop daemons gracefully on host-a.example, host-b.example, and any dir*.example hosts
sudo systemctl stop alchat.service ndx-netd.service 2>/dev/null || true
sudo systemctl stop ndx-ipd.service 2>/dev/null || true

# 2. Remove stale runtime sockets (if run outside systemd RuntimeDirectory=)
sudo rm -f /run/alchat/ndx-ingress.sock /run/ndx-netd/broker.sock

# 3. Revert host-a.example / host-b.example to local-only config.json if keeping local alchat
#    Remove "ndx_broker_socket", "peers", "ndx_ingress_socket", "ndx_ingress_uid", and "allow_peer"
#    from <config-dir>/config.json, leaving authorized_keys.json and keys/ intact.

# 4. Wipe temporary lab/qualification CA and overlay state when decommissioning a test pair
sudo rm -rf /var/lib/ndx-netd /etc/ndx-netd /var/lib/ndx-ipd /etc/ndx-ipd
rm -rf ./ndx-ca-work
```

---

### 10.9 Known Upstream Limitation: `ndx-ip` Mode 1 Restart at `generation >= 2`

Live re-testing against upstream `ndx-au/ndx-ip@4d97e3e` confirmed that restarting `ndx-ipd serve --mode 1` after the directory reaches `generation >= 2` allows `ndx-ipd` itself to start cleanly, but previously connected `ndx-netd` peers fail closed on `/v3/stream` reconnect with `ROLLBACK: directory history` (unlinking `broker.sock` and causing `alchat --peer` calls to return `Unavailable` or `post_ack_uncertain` on `say`). See [Compatibility Contract §8.4](compatibility.md#84-ndx-ip-mode-1-restart-limitation-at-generation--2-upstream-ndx-aundx-ip4d97e3e) for root-cause details and Mode 2 / Mode 0 workarounds.

### Automated Verification in Sandboxed CI

In sandboxed CI without live two-host `ndx-netd` overlays, cross-host `PNX1` + `/broker/v1/*` behavior is verified against an in-process mock `ndx-netd` broker enforcing single-use `Ndx-Request-Id` nonces, C1/C2 capability separation, and `PNX1` framing (`cmd/alchat/p06_e2e_test.go`), and `alchat init --ndx-broker-socket` fail-closed validation and `config.json` isolation are verified end-to-end against a mock UDS `/broker/v1/identity` server (`cmd/alchat/p10_s01_e2e_test.go`).
