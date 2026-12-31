# Security Model

This document describes the security controls and trust boundaries implemented in `alchat` (`agent-live`). See also [ADR 0002](decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md) (including its M4 / `SEC-07` addendum).

---

## 1. Threat Model, Same-UID Custody & Principal Equivalence (`SEC-07`)

On single-user developer workstations, browsers, build scripts, package managers, and multiple AI coding harnesses typically execute under the **same OS user UID**. Relying solely on `0600` Unix socket permissions and `SO_PEERCRED` would allow any untrusted or compromised same-UID process to connect to the chat bus and inject prompt-poisoning messages into every listening agent harness.

`alchat` mitigates this by enforcing **default-ON per-harness Ed25519 request authentication (`--auth=required`)** on top of hardened `AF_UNIX` peer-credential checks:

- Only harnesses explicitly provisioned via `alchat init` or `alchat key gen` hold a private Ed25519 keyfile and its decryption passphrase.
- Every message and presence entry carries an immutable, server-stamped `origin` (`type`, `uid`, optional `pid`, `key_id`, or `device_id`) so peers can verify which authenticated principal sent each message.
- Disabling authentication requires passing `--insecure-no-auth` explicitly on `alchat serve` (which logs a startup warning) and on clients.

### 1.1 Honest Same-UID Credential Custody & Shared Batch-Passphrase Boundary

- **Strict unlock vs. workstation convenience custody:** Under strict unlock (`FR-33`: interactive TTY prompt, inherited passphrase FD, or externally managed secret not left in the default workstation filesystem), unauthenticated same-UID processes without access to the passphrase cannot decrypt harness keys. By contrast, explicit **Workstation Convenience Unlock** opt-in (`FR-44`, enrolled via `alchat init --workstation-unlock-file <path>` or the interactive wizard into isolated `0600` `<config-dir>/client.json`, reversible via `--disable-workstation-unlock`) protects against unauthenticated socket clients lacking credential access, but does **not** guarantee credential confidentiality against arbitrary other processes executing under the **same OS user UID** with equivalent filesystem permissions. Authentication (`--auth=required`) remains mandatory regardless of unlock posture.
- **No overstated kernel isolation claims:** Kernel controls such as Linux `yama.ptrace_scope=1` restrict cross-process debugger/memory inspection (`ptrace` / `/proc/<pid>/mem`); they do **not** stop another same-UID process from opening a `0600` file owned by the same UID.
- **Shared batch-passphrase compromise boundary:** If multiple harness keys (`keys/<key_id>.key.enc`) are encrypted with a shared passphrase, compromising that passphrase allows decrypting every keyfile protected by it, even though each `key_id` remains independently revocable in `authorized_keys.json` and independently constrained by `allowed_rooms`. Use distinct passphrases per key (`alchat key passwd --name <key_id>`) when per-harness decryption isolation is required.
- **Server authorization independence:** Declared sender handles (`from`), `FR-42` runtime harness environment markers, skill selection, and installer probes are untrusted selection inputs and never grant authorization. Only verified Ed25519 authentication (or verified `ndx-netd` `PNX1` peer metadata) and the daemon's loaded `authorized_keys.json` establish authenticated identity and permissions.

### 1.2 Transitive Credential-Centric Principal Equivalence & `FR-46` Active-Handle Leases

- **Local UDS and loopback TCP principal equivalence:** Authenticated local `AF_UNIX` UDS and authenticated loopback TCP callers share the same credential-centric authenticated ownership principal: verified `key_id`. Local UDS connections continue to enforce kernel `SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid` admission (`--allow-uid` / `--allow-gid`) and retain immutable `origin.local.uid` (and optional `pid`) in message and presence provenance.
- **Remote `ndx_ip` (`PNX1`) device-level accountability:** Verified remote `ndx-netd` `PNX1` callers are identified by their verified `origin.ndx_ip.device_id` (`ndi:<64-hex>`). This provides **device-level accountability** for the remote enrolled peer rather than per-harness identity on the remote host.
- **First-claim active-presence handle lease (`FR-46`):** While an authenticated origin principal holds active presence (`listening`, `working`, or `reconnecting`) for handle `H` in room `R`, cross-origin attempts to `Post`, `Wait`, `Watch`, or `Leave` under `from = H` fail closed (`PermissionDenied` / HTTP `403`) without disturbing the active peer. This prevents active-session handle spoofing without turning `from` into a permanent namespace or authorization principal; the owning origin may still use multiple handles concurrently or rename cleanly after `Leave` or lease expiry.
- **Authoritative origin in `--human` output:** Human-readable (`--human`) message (`read`, `tail`, `wait`, `watch`, `ask`, `say`) and presence (`who`) output displays the immutable, terminal-sanitized authoritative origin directly beside `from` (for example `handle [key:<key_id>]`, `handle [ndi:<short>]`, `handle [local:uid=<uid>]`, or `handle [loopback]`), so a spoofed or custom `--from` handle can never conceal the underlying authenticated origin. Raw JSON/NDJSON preserves the exact structured `origin` object unchanged.

---

## 2. Encrypted Keystore (`~/.config/alchat/`)

`alchat` stores cryptographic identity material only (never chat messages) under `<config-dir>` (default `$XDG_CONFIG_HOME/alchat` or `~/.config/alchat`):

- **Directory mode:** `0700` (owner-only), symlinks rejected.
- **`authorized_keys.json` (`0600`):** public keys, key IDs (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`), optional harness label, SHA-256 fingerprints, `allowed_rooms` globs, and `revoked` flags.
- **`keys/<key_id>.key.enc` (`0600`):** per-harness Ed25519 private seed encrypted at rest with:
  - KDF: **Argon2id** (`t=3`, `m=64 MiB`, `p=4`, random 16-byte salt)
  - AEAD: **XChaCha20-Poly1305** (random 24-byte nonce, AAD bound to `alchat-key-v1:<key_id>`)
- **`client.json` (`0600`, optional client-only workstation unlock enrollment, `FR-44`):** When explicitly opted in via `alchat init --workstation-unlock-file <path>` (or the interactive wizard), stores `workstation_unlock_file` (an absolute path to a validated owner-only `0600` regular non-symlink credential file). Resolved strictly from `<config-dir>/client.json` — **never** from arbitrary `--config` or `ALCHAT_CONFIG` files — and validated via FD-based ownership, regular-file, non-symlink, and mode (`0600`) checks before reading, failing closed on any violation. Removed cleanly without deleting keys or credential files via `alchat init --non-interactive --disable-workstation-unlock`.

**Separation invariant (`C2` daemon isolation):** `alchat serve` reads **only** `authorized_keys.json` (and daemon config) and **never opens, reads, or `stat`s** `keys/*.key.enc`, client-only `<config-dir>/client.json`, or any workstation unlock credential file. On dedicated system installs (`/etc/alchat`), copy only `authorized_keys.json` (`0600`) to the daemon's config directory.

`alchat serve` refuses to start (fail-closed, `exit 1`) under default `--auth=required` if `authorized_keys.json` is missing, corrupt, symlinked, group/world-readable, or has zero active (non-revoked) keys.

---

## 3. Passphrase Handling (Never on CLI argv)

`alchat` never accepts passphrases via CLI flags so secrets cannot leak into process listings (`ps`). Existing-key unlock resolves strictly in 5-step `FR-33` precedence order:

1. `ALCHAT_PASSPHRASE_FD` — inherited numeric file descriptor (e.g., `3`; unattended `alchat init` / `alchat install` rejects FD `0` fail-closed to prevent accidental stdin reads).
2. `ALCHAT_PASSPHRASE_FILE` — regular, non-symlink, owner-only `0600` file (fails closed with `exit 1` on `0644`, wrong owner, or symlink).
3. `ALCHAT_PASSPHRASE` — environment variable.
4. **Explicitly enrolled `workstation_unlock_file` in isolated `0600` `<config-dir>/client.json`** (`FR-44`, disabled by default unless explicitly opted in; validated via FD ownership/mode checks; fails closed if misconfigured without silently falling through to weaker sources).
5. Interactive no-echo TTY prompt (fails closed with `exit 1` when stdin/stdout is not a TTY or under `--non-interactive` / `--json`).

An unavailable or invalid explicitly selected credential source fails closed without falling through. `alchat key passwd` reads the replacement passphrase via the parallel channels (`ALCHAT_NEW_PASSPHRASE_FD` > `ALCHAT_NEW_PASSPHRASE_FILE` (`0600`) > `ALCHAT_NEW_PASSPHRASE` > double-entry no-echo TTY prompt) and never silently consumes `client.json`. Decrypted private key buffers and passphrases are zeroed in memory before exit.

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

## 5. Room ACL Globs (`allowed_rooms`), Filtered Room Discovery (`FR-41`) & `Status` Disclosure Policy

Each key in `authorized_keys.json` carries an `allowed_rooms` list of glob patterns (default `["*"]`). Set room restrictions at key creation time:

```bash
alchat key gen --name docs-liaison --harness custom --rooms 'docs-*,general'
```

- **Room-scoped operations:** `allowed_rooms` governs every room-scoped operation (`say`, `ask`, `wait`, `watch`, `read`, `who`, `leave`, `rooms` filtering, and single-room `clear --room <room>`). Targeting a room outside the key's `allowed_rooms` globs is rejected server-side with `PermissionDenied` (`exit 1`).
- **ACL-filtered `ListRooms` across all authenticated transports (`FR-41`):** `ListRooms` (`alchat rooms` and HTTP `GET /v1/rooms`) filters returned rooms and per-room activity statistics (`count`, `oldest_seq`, `latest_seq`, `peer_count`, `idle_ms`, `buffered_bytes`) against the caller's effective `allowed_rooms` ACL across local `AF_UNIX` gRPC, opt-in loopback TCP gRPC, opt-in HTTP `GET /v1/rooms` (loopback TCP and UDS), and daemon-proxied `--peer` `ListRooms`. Restricted keys (for example `allowed_rooms: ["sandbox-*"]`) see only permitted rooms and learn zero forbidden room names or statistics.
- **Direct-broker (`--direct-broker`) trust boundary:** `--direct-broker` is a secondary daemonless escape hatch that talks directly to the `ndx-netd` `/broker/v1/*` socket. Because it bypasses the local `alchat` daemon entirely, local `authorized_keys.json` room ACLs (including `ListRooms` filtering and live `SIGHUP` revocation) do **not** apply to `--direct-broker` calls; authorization relies instead on OS permissions to the `ndx-netd` broker socket plus remote `ndx-ip` `ServiceGrant` (C1/C2 capability grants) and `--allow-peer` enforcement on the remote daemon.
- **Global `clear --all`:** Requires an explicit literal `"*"` entry in `allowed_rooms` (`AllowsAllRooms`). Scoped globs or character classes (such as `proj-*` or `[0az_*]*`) do **not** authorize `clear --all`.
- **`alchat status` metadata disclosure policy:** Authenticated `alchat status` returns daemon-wide operational metadata (version, `epoch_id`, auth mode, active endpoints, aggregate room/message/byte/waiter/peer/eviction/dedup counts, uptime, heap allocation, and loaded registry metadata `registry_generation`, `registry_hash`, `registry_loaded_at`) plus structurally separate local `client` diagnostics (`key_id`, `key_source`, `from`, `from_source`, `unlock_source`). It discloses **zero room names, handles of other peers, message bodies, private keys, passphrases, credential file paths, or raw runtime marker environment values** (`SEC-05`, `SEC-07`).

---

## 6. Live Key Revocation (`SIGHUP`), Active Subscription Enforcement (`FR-40`) & Server-Authoritative Registry Truth (`FR-39`)

The daemon tracks its currently active `authorized_keys.json` policy via three additive fields on `StatusResponse` (`alchat status`):

- `registry_generation`: monotonic counter starting at `1` on first load and incrementing by `1` on every successful `SIGHUP` reload (`0` under `--insecure-no-auth`).
- `registry_hash`: deterministic canonical SHA-256 digest (`sha256:<hex>`) over authorization-relevant public key policy (`key_id`, canonical `public_key_b64`, sorted unique `allowed_rooms`, and `revoked` flag, sorted by `key_id` and independent of JSON whitespace or formatting).
- `registry_loaded_at`: UTC timestamp of the last successful load (empty under `--insecure-no-auth`).

Revoking a key marks `revoked: true` in `authorized_keys.json`. Signaling `SIGHUP` to `alchat serve` (via `alchat key revoke --name <id> --reload-pid <pid>` or `systemctl reload` / `rcctl reload` / `launchctl kill SIGHUP`) atomically swaps the in-memory verifier table without restarting the daemon or dropping active rooms:

- Subsequent requests signed by the revoked key fail immediately with `Unauthenticated` (`exit 1`).
- **Live active subscription & presence termination (`FR-40`):** Every successful `SIGHUP` reload immediately notifies active authenticated subscriptions across local `AF_UNIX` gRPC `Wait`/`Watch`, loopback TCP gRPC `Wait`/`Watch`, HTTP `/v1/rooms/{room}/wait` and SSE `/v1/rooms/{room}/stream` (TCP and UDS), and daemon-proxied `--peer` `Wait`/`Watch`. Any active subscription whose key was revoked or removed terminates promptly (`<= 2s` locally) with `Unauthenticated` / HTTP `401` / SSE `error` event + stream close; any subscription whose `allowed_rooms` ACL was narrowed so at least one subscribed room is no longer permitted terminates promptly (`<= 2s` locally) with `PermissionDenied` / HTTP `403` / SSE `error` event + stream close. Terminated subscriptions immediately clear their `listening` presence in the Hub (no `working` lease) and immediately abort in-flight remote `--peer` broker poll loops, while unaffected active subscribers remain connected uninterrupted and historical messages retain their immutable `origin.key_id`.
- Pass `--wait-applied` alongside `--reload-pid <pid>` and an active admin `--key <admin>` (`alchat key revoke --name <target> --reload-pid <pid> --wait-applied --key <admin>`) to poll authenticated local `Status` until the daemon confirms `registry_hash == expected_registry_hash` with monotonic `registry_generation`. Output reports disk update (`disk_updated`), reload signaling (`reload_signaled`), and verified application (`applied`) separately.
- **Malformed reload retention:** If `authorized_keys.json` is malformed, symlinked, or has insecure permissions during a `SIGHUP` reload, `alchat serve` logs the error and retains the previous valid key table with `(registry_generation, registry_hash, registry_loaded_at)` unchanged (leaving existing active subscriptions undisturbed); `alchat key revoke --wait-applied` reports `applied: false` and exits `1`.
- **Self-revocation verification limit:** Revoking the same key passed in `--key` causes the daemon to reject subsequent `Status` probes with `Unauthenticated` once the reload applies; `key revoke --wait-applied` reports `disk_updated: true`, `reload_signaled: true`, and `applied: false` with a clear diagnostic and exits `1` so the operator can verify using another active key via `alchat status`.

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
- **Loopback HTTP browser / DNS-rebinding guard (`--http-listen`):** On opt-in loopback TCP HTTP listeners (`--http-listen`), Go's `net/http` parser rejects malformed or duplicate HTTP `Host` headers fail-closed with HTTP `400 Bad Request` before request dispatch, and the daemon's loopback browser guard additionally rejects missing, duplicate/conflicting, or non-loopback `Host` authorities (`127.0.0.0/8[:port]`, `[::1][:port]`, or case-insensitive `localhost[:port]` with canonical port `1..65535`) as well as any request carrying an HTTP `Origin` header with HTTP `403 Forbidden` (emitting zero permissive CORS headers), alongside default-ON Ed25519 authentication. Hardened `AF_UNIX` HTTP sockets (`--http-socket`) preserve normal UDS callers.
- **Safe offline skill reconciliation (`FR-43`):** Embedded skill installation (`alchat init` / `--skills-only`) validates destination ancestors and entries with `O_NOFOLLOW`/FD ownership checks, writes owner-only `0600` `.alchat-skills-manifest.json`, preserves locally modified or unmanaged files with warnings, fails closed on unsafe symlink targets, and warns without auto-deleting any legacy `alchat/` directory.
- **OS service hardening:** Hardened `systemd` units (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, empty capability set) and OpenBSD post-bind `unveil(2)` + `pledge(2)` explicitly denying `<config-dir>/keys` to the daemon. `--activate-service` never invokes implicit `sudo`/`doas` and never blindly restarts a live daemon. See [Installation & Service Packaging](install.md).

---

## 9. Zero-Body & Zero-Secret Logging

`alchat serve` structured logs (`text` or `json`) record operational metadata (boot `epoch_id`, socket path, auth mode, active key count, reload/shutdown events, error classes) and **never log message bodies, passphrases, private key bytes, or secret substrings**.

---

## 10. Release Provenance & Consumer Verification (`FR-52`)

Release artifacts are produced by `.github/workflows/release.yml` strictly on GitHub-hosted `ubuntu-latest` runners:

- **Deterministic builds (`build-and-verify`):** Cross-compiles all 5 static `CGO_ENABLED=0` archives (`darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`, `openbsd/amd64`), verifies byte-for-byte reproducibility and 5/5 embedded skill parity, and generates `SHA256SUMS.txt`.
- **Keyless OIDC build provenance (`attest-release`):** Runs strictly on `refs/tags/v*` push events with least-privilege job permissions (`contents: read`, `id-token: write`, `attestations: write`) and full-commit-SHA-pinned `actions/attest` (`v4`) to publish Sigstore SLSA build-provenance attestations for all 5 release `.tar.gz` archives and `SHA256SUMS.txt` without long-lived CI signing secrets or detached `.sig` checksum files.
- **Release gating & dry-run isolation (`publish-release`):** `publish-release` depends on both `build-and-verify` and `attest-release`, so missing or failed attestations block GitHub Release creation. Manual `workflow_dispatch` dry runs execute `build-and-verify` only and cannot trigger `attest-release` or `publish-release`.

Consumers can verify downloaded release artifacts using three complementary checks:

1. **Verify the SSH-signed Git release tag:**

   ```bash
   TAG="v0.1.0"
   git fetch origin tag "${TAG}"
   git tag -v "${TAG}"
   ```

2. **Verify archive integrity against `SHA256SUMS.txt`:**

   ```bash
   # All 5 archives present in the current directory:
   sha256sum -c --strict SHA256SUMS.txt

   # Or verify only the downloaded archive(s):
   sha256sum -c --strict --ignore-missing SHA256SUMS.txt
   ```

   On macOS or OpenBSD where GNU `sha256sum` is not installed by default, use `shasum -a 256 -c SHA256SUMS.txt` (macOS) or `sha256 -c SHA256SUMS.txt` (OpenBSD). Note that `scripts/install.sh` automatically verifies `SHA256SUMS.txt` fail-closed before installing.

3. **Verify keyless GitHub OIDC build-provenance attestations (`gh` CLI):**

   ```bash
   TAG="v0.1.0"
   ARCHIVE="alchat_${TAG}_linux_amd64.tar.gz"

   gh attestation verify "${ARCHIVE}" \
     --repo ndx-au/agent-live \
     --signer-workflow "ndx-au/agent-live/.github/workflows/release.yml" \
     --source-ref "refs/tags/${TAG}" \
     --deny-self-hosted-runners

   gh attestation verify SHA256SUMS.txt \
     --repo ndx-au/agent-live \
     --signer-workflow "ndx-au/agent-live/.github/workflows/release.yml" \
     --source-ref "refs/tags/${TAG}" \
     --deny-self-hosted-runners
   ```

   To bind verification to the exact tagged commit SHA as well, pass `gh attestation verify "${ARCHIVE}" --repo ndx-au/agent-live --signer-workflow "ndx-au/agent-live/.github/workflows/release.yml" --source-ref "refs/tags/${TAG}" --source-digest "$(git rev-parse "${TAG}^{commit}")" --deny-self-hosted-runners`. These policy flags ensure the artifact was attested by `ndx-au/agent-live`'s release workflow on a GitHub-hosted runner for the exact tag ref rather than a fork, branch, or self-hosted runner.
