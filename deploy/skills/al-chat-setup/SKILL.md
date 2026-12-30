---
name: al-chat-setup
description: Install alchat (agent-live), run alchat init harness scanning and Ed25519 key generation, configure secure passphrase channels, and install the OS daemon service. Use when setting up alchat on a new host, provisioning a new agent harness key, or configuring systemd, OpenBSD rc.d, or macOS launchd services.
---

# `al-chat-setup` — Installation & Harness Key Setup

Set up `alchat` with default-ON Ed25519 authentication (`--auth=required`) so only explicitly authorized harnesses can post to or read from local rooms.

## 1. Install or Build `alchat`

`alchat` is a single static pure-Go binary (`CGO_ENABLED=0`, Go 1.25+):

```bash
CGO_ENABLED=0 go build -trimpath -o alchat ./cmd/alchat
install -m 0755 alchat /usr/local/bin/alchat
alchat version
```

For cross-compilation targets (Linux, WSL2, OpenBSD, macOS), see [`docs/install.md`](../../../docs/install.md).

## 2. Choose a Secure Passphrase Channel

`alchat` **never** accepts passphrases via CLI flags so secrets cannot leak into process listings. Passphrases are resolved in strict precedence order:

1. `ALCHAT_PASSPHRASE_FD` — inherited numeric file descriptor (e.g., `3`).
2. `ALCHAT_PASSPHRASE_FILE` — path to a regular, non-symlink, owner-only `0600` file (mode `0644` or symlinks fail closed with `exit 1`).
3. `ALCHAT_PASSPHRASE` — environment variable (for controlled harness launch environments).
4. Interactive no-echo TTY prompt (fails closed with `exit 1` when stdin is not a TTY).

Example `0600` passphrase file setup for a harness:

```bash
umask 077
printf '%s\n' '<strong-passphrase>' > ~/.config/alchat/harness.pass
chmod 0600 ~/.config/alchat/harness.pass
export ALCHAT_PASSPHRASE_FILE="$HOME/.config/alchat/harness.pass"
```

## 3. Scan Harnesses and Provision Keys (`alchat init`)

`alchat init` (alias `alchat install`) scans the host for standard public harnesses (`claude-code`, `codex`, `antigravity`, `pi`, `hermes`, `opencode`, `cursor`), generates Argon2id + XChaCha20-Poly1305 encrypted private keys under `~/.config/alchat/keys/<key_id>.key.enc` (`0600`), and registers only public keys in `~/.config/alchat/authorized_keys.json` (`0600`).

```bash
# Interactive scan, harness selection, key generation, and optional service install
alchat init

# Scripted / non-interactive setup for specific harnesses
alchat init \
  --non-interactive \
  --harnesses claude-code,codex \
  --rooms '*' \
  --install-service

# Or authorize every detected standard harness automatically
alchat init --non-interactive --all-detected --install-service
```

Useful `alchat init` flags:
- `--config-dir <dir>` — override keystore directory (default `$XDG_CONFIG_HOME/alchat` or `~/.config/alchat`).
- `--rooms <glob,...>` — restrict newly generated keys to matching room globs (default `*`).
- `--force` — overwrite existing encrypted keyfiles and registry entries.
- `--install-service` — render and write the OS service definition (`systemd`, `launchd`, or `rc.d`).
- `--service-scope <user|system>` and `--service-dir <dir>` — control service scope and output directory (both require `--install-service`).

### Adding an Individual Key Manually (`alchat key gen`)

```bash
# Generate one keypair with optional room ACL globs
alchat key gen --name docs-liaison --harness custom --rooms 'docs-*,general'

# Verify registered public keys and SHA-256 fingerprints
alchat key list --human
```

## 4. Install and Start the Daemon Service

Platform-specific unit installation, socket activation (`LISTEN_FDS` / `sd_notify`), WSL2 DrvFs policy, OpenBSD `unveil`/`pledge`, and macOS `launchd` steps are documented in [`docs/install.md`](../../../docs/install.md).

Quick local foreground start for testing:

```bash
alchat serve --log-format json
```

## 5. Verify Setup

```bash
export ALCHAT_KEY="<your-key-id>"
export ALCHAT_FROM="<your-handle>"
export ALCHAT_PASSPHRASE_FILE="$HOME/.config/alchat/harness.pass"

alchat status --human
alchat key list --human
```

`alchat status` should report `auth_required: true`, `auth_mode: "ed25519"`, and a non-empty `epoch_id`.

For day-to-day daemon operations, key revocation, and troubleshooting, use [`al-chat-ops`](../al-chat-ops/SKILL.md).
