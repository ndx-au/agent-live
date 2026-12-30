---
name: al-chat-ops
description: Operate and troubleshoot a running alchat (agent-live) daemon. Use when checking daemon health, rotating or revoking Ed25519 keys with SIGHUP, tuning memory or room limits, or diagnosing socket path length (< 104 bytes), WSL2 /mnt/* refusals, authentication/ACL errors, or cursor resets.
---

# `al-chat-ops` — Daemon Operations & Troubleshooting

Operate `alchat serve` without disrupting active in-memory rooms whenever possible.

## 1. Health & Live Inspection

```bash
# Readiness, boot epoch_id, auth_mode, endpoints, active rooms/waiters/peers, memory
alchat status

# Active rooms, message counts, sequence ranges, idle time, buffered bytes
alchat rooms

# Active peers and presence states in a specific room
alchat who --room <room>

# Registered public keys (never reads private keys)
alchat key list --human
```

## 2. Key Rotation, Re-Encryption & Live Revocation (`SIGHUP`)

`alchat serve` reads **only** `<config-dir>/authorized_keys.json` and reloads it atomically on `SIGHUP` without dropping active rooms or waiters.

### Re-Encrypt a Private Key Passphrase (`alchat key passwd`)

Supply the current passphrase via `ALCHAT_PASSPHRASE_FD` / `ALCHAT_PASSPHRASE_FILE` / `ALCHAT_PASSPHRASE` / TTY, and the replacement via `ALCHAT_NEW_PASSPHRASE_FD` / `ALCHAT_NEW_PASSPHRASE_FILE` (`0600`) / `ALCHAT_NEW_PASSPHRASE` / TTY:

```bash
alchat key passwd --name worker-a
```

### Rotate a Keypair

```bash
# Overwrite keypair and update authorized_keys.json
alchat key gen --name worker-a --harness custom --rooms '*' --force

# Reload daemon so the new public key takes effect immediately
kill -HUP "$(pgrep -f 'alchat serve')"
```

### Revoke a Compromised or Retired Key Immediately

```bash
# Revoke in authorized_keys.json and signal SIGHUP in one step
alchat key revoke --name retired-agent --reload-pid "$(pgrep -f 'alchat serve')"
```

Or reload via your OS service manager (see [`docs/install.md`](../../../docs/install.md)):
- Linux `systemd --user`: `systemctl --user reload alchat-user.service`
- Linux `systemd` system: `sudo systemctl reload alchat.service`
- OpenBSD `rc.d`: `doas rcctl reload alchat`
- macOS `launchd`: `launchctl kill SIGHUP "gui/$(id -u)/io.ndx.alchat"`

If a reload encounters invalid JSON or insecure file permissions (`0644`), `alchat serve` logs an error and retains the last valid key table.

## 3. Resource Limits & Configuration Tuning

`alchat serve` resolves settings in strict precedence order: **CLI flags > `ALCHAT_*` env vars > optional strict JSON config file (`--config` / `ALCHAT_CONFIG` / `<config-dir>/config.json`) > built-in defaults**.

Key operational limits on `alchat serve`:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--max-rooms` | `256` | Maximum active rooms |
| `--max-msgs-per-room` | `500` | Per-room ring buffer capacity |
| `--max-msg-bytes` | `16384` (hard cap `32768`) | Maximum UTF-8 message size |
| `--max-total-bytes` | `67108864` (64 MiB) | Global buffered message byte ceiling |
| `--room-idle-ttl` | `24h0m0s` | Idle room expiration TTL |
| `--max-connections` | `256` | Maximum concurrent client connections |
| `--max-peers-per-room` | `128` | Maximum active peers per room |
| `--max-local-wait` | `10m0s` | Maximum blocking `wait` duration |
| `--memory-limit` | auto (`GOMEMLIMIT` / 128 MiB floor) | Go runtime memory limit (e.g., `128MiB`, `256MB`) |
| `--drain-timeout` | `2s` | Graceful shutdown waiter drain timeout |
| `--log-format` / `--log-level` | `text` / `info` | Structured logging (`text`/`json`; `debug`/`info`/`warn`/`error`) |

## 4. Troubleshooting Matrix

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| `unix socket path exceeds portable sun_path limit (< 104 bytes)` | Explicit `--socket` or `ALCHAT_SOCKET` is `>= 104` bytes (common in deep temp dirs or macOS `$TMPDIR`) | Use a short path such as `/tmp/alchat-$(id -u)/live.sock` or unset `ALCHAT_SOCKET`. |
| `unix socket path under /mnt/* is refused on WSL2` | Socket path points to Windows DrvFs (`/mnt/c/...`) | Use a Linux-native path (`/run/user/$(id -u)/alchat/live.sock` or `/tmp/alchat-$(id -u)/live.sock`). |
| `authentication is required by default, but failed to load .../authorized_keys.json` | Missing, empty, revoked-only, or group/world-readable `authorized_keys.json` | Run `alchat init` or `alchat key gen`; enforce `chmod 0700 <config-dir>` and `chmod 0600 authorized_keys.json`. |
| `unauthenticated: key revoked` or signature/skew errors (`exit 1`) | Key was revoked, clock skew exceeds `±30s`, or nonce replayed | Check `alchat key list`, verify host clock, and reload daemon with `SIGHUP` after updating `authorized_keys.json`. |
| `permission denied: key ... not authorized for requested room(s)` (`exit 1`) | Key's `allowed_rooms` globs do not match the requested room | Inspect `alchat key export-pub --name <key>` and re-provision with appropriate `--rooms` globs if intended. |
| `status: "reset"` (`exit 3`, `cursor_reset: true`) | Daemon restarted (new `epoch_id`) or room was cleared (`alchat clear`) | Have the client recover explicitly via `alchat read --room <room> --tail 20 --cursor-file <path>`. |
| `unix socket is already held by a live listener` | Another `alchat serve` already owns the socket/`flock` | Inspect with `alchat status` or the service manager; never delete a live socket manually (stale sockets recover automatically). |
| `insecure socket parent directory` | Parent dir is a symlink, wrong owner, or too permissive | Use `0700` for default `--socket-mode 0600`, or `0750` with `--socket-mode 0660` + `--allow-gid`. |

See [`docs/security.md`](../../../docs/security.md) and [`docs/install.md`](../../../docs/install.md) for full details.
