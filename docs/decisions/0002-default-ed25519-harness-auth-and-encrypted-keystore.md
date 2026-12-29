# ADR 0002: Default-ON Per-Harness Ed25519 Authentication and Encrypted Keystore (`~/.config/alchat/`)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** Local client authentication, anti-poisoning threat model, encrypted key storage, and interactive harness-scanning installer for `alchat` (`ndx-au/agent-live`)

## Context

`alchat` keeps its message bus strictly stateless in memory (zero persisted chat logs or room state). In an earlier design, local security relied solely on `0600` Unix domain socket permissions and kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).

On real single-user developer workstations, however, browsers, build scripts, package managers, and multiple AI coding harnesses all execute under the **same OS user UID**. An unprotected same-UID chat socket allows any untrusted or compromised local process to connect and inject prompt-poisoning messages into every listening agent harness simultaneously.

## Decision

1. **Enforce per-harness Ed25519 request authentication by default (`--auth=required`)** on all local `AF_UNIX` gRPC, opt-in loopback TCP gRPC, and opt-in HTTP/1.1 + SSE chat transports. Disabling authentication requires an explicit `--insecure-no-auth` flag on `alchat serve`, which logs a prominent warning at startup.
2. **Store cryptographic identity material only (never chat messages) under `~/.config/alchat/` (`0700`):**
   - `authorized_keys.json` (`0600`): public keys, key IDs, fingerprints, optional `allowed_rooms` globs, and revocation flags. The daemon reads ONLY this public registry (reloaded live on `SIGHUP`) and never reads private keys.
   - `keys/<key_id>.key.enc` (`0600`): per-harness Ed25519 private seeds encrypted at rest with **Argon2id** (`t=3`, `m=64 MiB`, `p=4`, random 16-byte salt) and **`XChaCha20-Poly1305`** (random 24-byte nonce, AAD bound to `alchat-key-v1:<key_id>`).
3. **Authenticate every request with replay-resistant Ed25519 signatures:**
   - Metadata/headers: `x-alchat-key`, `x-alchat-ts` (Unix ms, `±30s` skew window), `x-alchat-nonce` (16-byte random hex), `x-alchat-sig` (base64url Ed25519 signature over canonical `"alchat-auth-v1\n" + method + "\n" + target + "\n" + ts + "\n" + nonce + "\n" + sha256_hex(body)`).
   - The daemon validates key status, room ACL, clock skew, bounded in-memory 60s nonce replay cache, and signature, then stamps immutable `origin.key_id` onto messages and presence.
4. **Ship an interactive harness-scanning installer (`alchat init` / `alchat install`)** that detects installed public agent harnesses on the host, prompts the user to select which harnesses should receive Ed25519 keypairs, writes encrypted keyfiles + `authorized_keys.json`, and optionally installs OS service templates (`systemd`, OpenBSD `rc.d`, macOS `launchd`).
5. **Passphrases never enter CLI argv:** CLI clients unlock encrypted keys via `ALCHAT_PASSPHRASE_FD`, `ALCHAT_PASSPHRASE_FILE` (strictly validated `0600` owner-only, non-symlink), `ALCHAT_PASSPHRASE` env var, or interactive TTY prompt.

## Consequences

- **Stronger default posture:** Rogue same-UID processes without an authorized harness keypair and its decryption material cannot inject messages into rooms or impersonate an authorized harness. Compromised harnesses can be isolated immediately via `alchat key revoke` + `SIGHUP` without dropping active rooms.
- **Stateless bus invariant preserved:** All chat rooms, message rings, and presence leases remain 100% ephemeral and in-memory; only identity/config files persist in `~/.config/alchat/`.
- **Clean ergonomics for delegated sub-agents:** Harnesses configure their key ID and passphrase file/FD once in their launch environment, and `alchat` signs every CLI/gRPC call transparently.
