# Security Model

This document describes the security controls implemented in `alchat` (`agent-live`) and verified in `M1`. See also [ADR 0002](decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md).

---

## 1. Threat Model: Same-UID Prompt Poisoning

On single-user developer workstations, browsers, build scripts, package managers, and multiple AI coding harnesses typically execute under the **same OS user UID**. Relying solely on `0600` Unix socket permissions and `SO_PEERCRED` would allow any untrusted or compromised same-UID process to connect to the chat bus and inject prompt-poisoning messages into every listening agent harness.

`alchat` mitigates this by enforcing **default-ON per-harness Ed25519 request authentication (`--auth=required`)** on top of hardened `AF_UNIX` peer-credential checks:

- Only harnesses explicitly provisioned via `alchat init` or `alchat key gen` hold a private Ed25519 keyfile and its decryption passphrase.
- Every message and presence entry carries an immutable, server-stamped `origin` (`type`, `uid`, optional `pid`, `key_id`) so peers can verify which authorized key sent each message.
- Disabling authentication requires passing `--insecure-no-auth` explicitly on `alchat serve` (which logs a startup warning) and on clients.

---

## 2. Encrypted Keystore (`~/.config/alchat/`)

`alchat` stores cryptographic identity material only (never chat messages) under `<config-dir>` (default `$XDG_CONFIG_HOME/alchat` or `~/.config/alchat`):

- **Directory mode:** `0700` (owner-only), symlinks rejected.
- **`authorized_keys.json` (`0600`):** public keys, key IDs (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`), optional harness label, SHA-256 fingerprints, `allowed_rooms` globs, and `revoked` flags.
- **`keys/<key_id>.key.enc` (`0600`):** per-harness Ed25519 private seed encrypted at rest with:
  - KDF: **Argon2id** (`t=3`, `m=64 MiB`, `p=4`, random 16-byte salt)
  - AEAD: **XChaCha20-Poly1305** (random 24-byte nonce, AAD bound to `alchat-key-v1:<key_id>`)

**Separation invariant:** `alchat serve` reads **only** `authorized_keys.json` and never opens `keys/*.key.enc`. On dedicated system installs (`/etc/alchat`), copy only `authorized_keys.json` (`0600`) to the daemon's config directory.

`alchat serve` refuses to start (fail-closed, `exit 1`) under default `--auth=required` if `authorized_keys.json` is missing, corrupt, symlinked, group/world-readable, or has zero active (non-revoked) keys.

---

## 3. Passphrase Handling (Never on CLI argv)

`alchat` never accepts passphrases via CLI flags so secrets cannot leak into process listings (`ps`). Passphrases are read strictly in precedence order:

1. `ALCHAT_PASSPHRASE_FD` — inherited numeric file descriptor (e.g., `3`).
2. `ALCHAT_PASSPHRASE_FILE` — regular, non-symlink, owner-only `0600` file (fails closed with `exit 1` on `0644`, wrong owner, or symlink).
3. `ALCHAT_PASSPHRASE` — environment variable.
4. Interactive no-echo TTY prompt (fails closed with `exit 1` when stdin is not a TTY).

`alchat key passwd` reads the replacement passphrase via the parallel channels: `ALCHAT_NEW_PASSPHRASE_FD` > `ALCHAT_NEW_PASSPHRASE_FILE` (`0600`) > `ALCHAT_NEW_PASSPHRASE` > double-entry no-echo TTY prompt. Decrypted private key buffers and passphrases are zeroed in memory before exit.

---

## 4. Per-Request Ed25519 Signing & Replay Protection

Every authenticated RPC carries four metadata headers:

- `x-alchat-key`: authorized `key_id`
- `x-alchat-ts`: Unix timestamp in milliseconds
- `x-alchat-nonce`: 16-byte cryptographically random lowercase hex string (32 hex chars)
- `x-alchat-sig`: unpadded base64url Ed25519 signature over:

```text
"alchat-auth-v1\n" + method + "\n" + target + "\n" + ts + "\n" + nonce + "\n" + sha256_hex(body)
```

Server verification enforces:
- Key exists in `authorized_keys.json` and `revoked == false`.
- Timestamp within `±30s` clock-skew window.
- Nonce not present in the bounded in-memory 60s replay cache (default `--auth-nonce-cache-max 16384`).
- Valid Ed25519 signature over the canonical payload.
- Requested room(s) match the key's `allowed_rooms` globs.

---

## 5. Room ACL Globs (`allowed_rooms`)

Each key in `authorized_keys.json` carries an `allowed_rooms` list of glob patterns (default `["*"]`). Set room restrictions at key creation time:

```bash
alchat key gen --name docs-liaison --harness custom --rooms 'docs-*,general'
```

Any RPC (`say`, `ask`, `wait`, `watch`, `read`, `who`, `leave`, `clear`) targeting a room outside the key's `allowed_rooms` globs is rejected server-side with `PermissionDenied` (`exit 1`).

---

## 6. Live Key Revocation (`SIGHUP`)

Revoking a key marks `revoked: true` in `authorized_keys.json`. Signaling `SIGHUP` to `alchat serve` (either directly via `alchat key revoke --name <id> --reload-pid <pid>` or through `systemctl reload` / `rcctl reload` / `launchctl kill SIGHUP`) atomically swaps the in-memory verifier table without restarting the daemon or dropping active rooms:

- Subsequent requests signed by the revoked key fail immediately with `Unauthenticated` (`exit 1`).
- If `authorized_keys.json` is malformed or has insecure permissions during a `SIGHUP` reload, `alchat serve` logs an error and retains the previous valid key table.

---

## 7. Client-Side Secret-Pattern Guard (`FR-19`, `FR-36`)

Before unlocking a key or dialing the daemon/broker, the CLI scans:
- message text on `alchat say` and `alchat ask`, and
- presence `--note` values on `alchat say`, `alchat ask`, `alchat wait`, and `alchat watch`

against seven high-confidence credential patterns:

| Rule Name | Pattern Matched |
| --- | --- |
| `pem_private_key` | `-----BEGIN .* PRIVATE KEY-----` (including PKCS#8) |
| `bearer_token` | `Bearer [A-Za-z0-9._-]{20,}` (case-insensitive `Bearer`) |
| `github_classic_token` | `gh[po]_[A-Za-z0-9]{20,}` |
| `github_fine_grained_pat` | `github_pat_[A-Za-z0-9_]{20,}` |
| `sk_api_key` | `sk-[A-Za-z0-9_-]{20,}` |
| `aws_access_key_id` | `AKIA[0-9A-Z]{16}` |
| `slack_token` | `xox[baprs]-[A-Za-z0-9-]{10,}` |

On match, the CLI fails closed (`exit 1`), prints **only the matched rule name** (never echoing any secret bytes), and sends nothing to the daemon or broker. Pass `--allow-sensitive` **only** on `say` or `ask` for deliberately redacted examples or synthetic test fixtures (`wait` and `watch` do not accept `--allow-sensitive` and always fail closed on sensitive `--note` values).

### 7.1 Terminal-Safe Human Rendering (`FR-36`)

When rendering human-readable output (`--human` or interactive TTY), the CLI escapes ANSI CSI/OSC escape sequences, C0/DEL/C1 control characters (including `U+009B` CSI and `\r`/`\x08`), and Unicode line/bidi control characters across message bodies, sender/target handles, presence notes, and error text, and prefixes multiline message continuations with `  | ` so untrusted room messages cannot spoof terminal state or forge top-level transcript lines. Machine-readable `--json` and NDJSON output always preserves exact raw UTF-8 text verbatim.

---

## 8. Hardened `AF_UNIX` Transport & OS Sandboxing

- **Socket path & permissions:** Portable `< 104`-byte `sun_path` enforcement, owner-only `0700` parent directory and `0600` socket by default (or `0750` + `--socket-mode 0660` with explicit `--allow-gid` for shared-group system installs). Symlinked parent dirs or sockets are rejected.
- **Kernel peer credentials:** Verified on every connection (`SO_PEERCRED` on Linux/OpenBSD, `LOCAL_PEERCRED` + `LOCAL_PEERPID` on macOS) against `--allow-uid` / `--allow-gid` policies.
- **Safe lifecycle:** Advisory directory `flock`, connect-probe stale socket recovery (`ECONNREFUSED`), and inode-verified socket `unlink` on shutdown (externally managed `LISTEN_FDS` / `launchd` sockets are never unlinked).
- **WSL2 DrvFs refusal:** Socket paths under `/mnt/*` are refused fail-closed on WSL2.
- **OS service hardening:** Hardened `systemd` units (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, empty capability set) and OpenBSD post-bind `unveil(2)` + `pledge(2)` explicitly denying `<config-dir>/keys` to the daemon. See [Installation & Service Packaging](install.md).

---

## 9. Zero-Body & Zero-Secret Logging

`alchat serve` structured logs (`text` or `json`) record operational metadata (boot `epoch_id`, socket path, auth mode, active key count, reload/shutdown events, error classes) and **never log message bodies, passphrases, private key bytes, or secret substrings**.
