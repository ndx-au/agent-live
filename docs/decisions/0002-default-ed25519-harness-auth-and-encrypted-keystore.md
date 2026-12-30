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

---

## Addendum (2026-12-30, M4 / `SEC-07` — Threat Boundaries, Principal Equivalence & Custody Honesty)

Field dogfooding and pre-Beta security review (`P08`, `PRD.md` v1.3 `FR-39`, `FR-44`, `FR-46`, `SEC-07`) refine and state explicitly the following threat boundaries ahead of `P09` zero-copy-paste workstation bootstrap:

1. **Honest same-UID workstation credential custody (no overstated kernel claims):**
   - Strict unlock (`FR-33`: interactive TTY prompt, inherited passphrase FD, or externally managed secret outside the default workstation filesystem) protects against unauthenticated same-UID processes that lack access to the decryption secret.
   - Explicit workstation convenience unlock enrollment (storing a `0600` workstation credential file on disk under the same OS user, planned in `P09` / `FR-44`) remains strictly opt-in. It protects against unauthenticated socket clients that lack access to that credential file, but does **not** guarantee credential confidentiality against arbitrary other processes executing under the **same OS user UID** with equivalent filesystem access.
   - Kernel hardening settings such as Linux `yama.ptrace_scope=1` restrict cross-process memory/debugger attachment (`ptrace` / `/proc/<pid>/mem`); they do **not** prevent another process running as the same UID from reading a `0600` file owned by that UID. Documentation and installer UX must state this custody boundary plainly rather than overclaiming same-UID secrecy.
2. **Shared batch-passphrase compromise boundary:**
   - When multiple harness keyfiles (`keys/<key_id>.key.enc`) are encrypted with a shared batch passphrase, compromising that passphrase exposes all keyfiles encrypted under it (a shared credential-compromise boundary), even though each `key_id` remains independently revocable in `authorized_keys.json` and independently ACL-scoped via `allowed_rooms`.
   - Operators requiring per-harness decryption isolation must assign distinct passphrases per keyfile (for example via `alchat key passwd --name <key_id>`).
3. **Isolated `<config-dir>/client.json` daemon boundary (`C2`):**
   - Client-only workstation unlock enrollment (`FR-44`) must reside exclusively in a dedicated, owner-only `0600` regular non-symlink `<config-dir>/client.json` validated via FD-based ownership/mode checks and resolved independently of arbitrary `--config` / `ALCHAT_CONFIG` files.
   - **`alchat serve` structural isolation:** The daemon reads **only** `authorized_keys.json` (and daemon configuration). `alchat serve` must **never** open, read, or `stat` `<config-dir>/client.json`, any enrolled workstation credential file, or `keys/*.key.enc`.
4. **Server authorization independence & server-authoritative registry truth (`FR-39`, `SEC-07`):**
   - Declared sender handles (`from`), harness runtime detection markers, installer probes, and client-selected identity hints are untrusted selection inputs and must never serve as authorization principals.
   - Effective authorization is determined exclusively by verified cryptographic authentication against the daemon's loaded `authorized_keys.json`, observable via additive `StatusResponse` fields (`registry_generation`, canonical SHA-256 `registry_hash`, and `registry_loaded_at`) and verifiable after `SIGHUP` via `alchat key revoke --reload-pid <pid> --wait-applied`. Failed `SIGHUP` reloads retain the prior key table and `(registry_generation, registry_hash, registry_loaded_at)` unchanged.
5. **Transitive credential-centric principal equivalence:**
   - Authenticated local `AF_UNIX` UDS callers and authenticated loopback TCP callers share the same credential-centric authenticated ownership principal: verified `key_id`. Local UDS connections continue to enforce kernel `SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid` admission (`--allow-uid` / `--allow-gid`) and retain immutable `origin.local.uid` (and optional `pid`) in message and presence provenance.
   - Verified remote `ndx_ip` (`PNX1` ingress) callers are attributed to their verified `origin.ndx_ip.device_id` (`ndi:<64-hex>`). Operators must note that `ndx_ip` establishes **device-level accountability** for the remote peer host, not per-harness identity on that remote host.
6. **`FR-46` first-claim active-presence handle lease semantics & `--human` origin visibility:**
   - While an authenticated origin principal holds active presence (`listening`, `working`, or `reconnecting`) for handle `H` in room `R`, the `Hub` rejects cross-origin `Post`, `Wait`, `Watch`, or `Leave` attempts claiming `from = H` (`PERMISSION_DENIED` / HTTP `403`) without disturbing the legitimate peer's presence.
   - This is strictly an ephemeral **first-claim active-presence lease**, not a permanent handle namespace or authorization principal: the owning principal remains free to use multiple handles concurrently or rename after `Leave`/expiry.
   - Human-readable (`--human`) message (`read`, `tail`, `wait`, `watch`, `ask`, `say`) and presence (`who`) rendering surfaces the immutable sanitized server-stamped origin directly beside `from` (`handle [key:<key_id>]`, `handle [ndi:<short>]`, `handle [local:uid=<uid>]`, or `handle [loopback]`) so declared handles can never mask authenticated origin.
7. **Explicit `allowed_rooms` scope & `Status` disclosure policy:**
   - A key's `allowed_rooms` globs govern all room-scoped operations (`Post`, `Read`, `Tail`, `Wait`, `Watch`, `Who`, `Leave`, `ListRooms` filtering, and single-room `Clear --room <room>`).
   - Global `Clear --all` strictly requires the literal wildcard `"*"` entry (`AuthorizedKey.AllowsAllRooms()`); scoped patterns or character-class globs (such as `proj-*` or `[0az_*]*`) do not qualify.
   - `alchat status` (`StatusResponse`) returns authenticated daemon-wide operational metadata (version, `epoch_id`, auth mode, endpoints, aggregate room/message/byte/waiter/peer/eviction/dedup counters, uptime, heap allocation, and `registry_generation`/`registry_hash`/`registry_loaded_at`) and discloses **zero room names, handles, message bodies, private keys, or passphrases** (`SEC-05`).
