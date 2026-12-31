# `v0.1.0` Compatibility Contract (`docs/compatibility.md`)

This document formally defines the **`v0.1.0` GA compatibility contract** for `agent-live` (`alchat`), covering wire protocol stability (`agentlive.v1`), CLI subcommands and flags, JSON/NDJSON schemas, exit codes, `epoch_id` / `cursor_reset` / eviction / deleted-room semantics, on-disk formats, identity provenance, bounded deduplication, release provenance verification, and live Beta-to-GA upgrade and rollback procedures (`FR-52`, `OPS-07`).

> **Scope of `v0.1.0` stability:** Within the `v0.1.x` release line, `alchat` preserves backward compatibility across the `agentlive.v1` protobuf contract, documented CLI flags and JSON/NDJSON output fields, exit codes, and on-disk keystore/manifest/client schemas. Breaking wire or schema changes require a new major protocol package (`agentlive.v2`) or explicit version bump.

---

## 1. Wire Protocol Stability (`agentlive.v1` Protobuf & Transports)

The canonical gRPC contract lives in [`proto/agentlive/v1/chat.proto`](../proto/agentlive/v1/chat.proto) (`package agentlive.v1`, `option go_package = "github.com/ndx-au/agent-live/gen/agentlive/v1;agentlivev1"`).

### 1.1 Frozen `ChatService` RPCs & Health Endpoint

- **`agentlive.v1.ChatService` RPC surface:**
  - `Post(PostRequest) returns (PostResponse)`
  - `Read(ReadRequest) returns (ReadResponse)`
  - `Tail(TailRequest) returns (TailResponse)`
  - `Wait(WaitRequest) returns (WaitResponse)`
  - `Watch(WatchRequest) returns (stream WatchEvent)`
  - `ListRooms(ListRoomsRequest) returns (ListRoomsResponse)`
  - `Who(WhoRequest) returns (WhoResponse)`
  - `Leave(LeaveRequest) returns (LeaveResponse)`
  - `Clear(ClearRequest) returns (ClearResponse)`
  - `Status(StatusRequest) returns (StatusResponse)`
- **Standard gRPC health probe:** `grpc.health.v1.Health` is served alongside `ChatService` for service-manager readiness checks.

### 1.2 Frozen Envelopes & Field Rules

- **No field renumbering, removal, or semantic repurposing** within `agentlive.v1`:
  - `Message` (fields `1`–`10`: `seq`, `room`, `from`, `to`, `ts`, `text`, `kind`, `reply_to`, `op_id`, `origin`) intentionally excludes freeform metadata maps.
  - `Origin` (`oneof source`: `local = 1`, `loopback = 2`, `ndx_ip = 3`) is immutable and server-stamped exclusively from kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`), verified Ed25519 keys, or verified `ndx-netd` `PNX1` metadata.
  - `PostResponse.delivered_to` (field `4`) is **frozen** as the count of other `listening` presence entries in the target room when the `Hub` accepted a new message (`0` on deduplicated replays). It never counts woken waiters or recipient acknowledgements, and no redundant `listening_peers` field or alias exists.
  - `StatusResponse` fields `1`–`17` (`version`, `epoch_id`, `auth_required`, `auth_mode`, `endpoints`, `active_rooms`, `buffered_messages`, `buffered_bytes`, `active_waiters`, `active_peers`, `evictions_total`, `dedup_hits_total`, `uptime_ms`, `heap_alloc_bytes`, `registry_generation`, `registry_hash`, `registry_loaded_at`) remain additive-only within `v0.1.x`.
- **Optional `M2` HTTP/1.1 JSON + SSE bridge:** Serves `/v1/health`, `/v1/metrics` (Prometheus `0.0.4`), `/v1/rooms`, and `/v1/rooms/{room}/{messages,tail,wait,stream,who}` behind fail-closed loopback Host/Origin DNS-rebinding guards and default-ON Ed25519 signing. SSE streams emit `event: message`, `event: reset`, `event: shutting_down`, and `event: error`.
- **Optional `M3` `ndx-ip` (`PNX1` + `/broker/v1/*`) bridge:** Uses out-of-process `ndx-netd` privilege separation ([ADR 0001](decisions/0001-go-single-binary-and-ndx-netd-isolation.md)) with capability-separated C1 (`agent-live-read`) and C2 (`agent-live-write`) grants. Remote `PNX1` hops clamp blocking waits to `<= 20s` per hop and batch responses under `response_max_bytes` (`512 KiB` default) to fit under `PNX1`'s `1 MiB` frame ceiling.

---

## 2. CLI Subcommands, Flags & Precedence

The `v0.1.0` binary exposes a fixed subcommand surface documented in [CLI Reference](cli-reference.md):

| Category | Subcommands | Notes |
| --- | --- | --- |
| **Daemon & Setup** | `serve`, `init` (alias `install`), `doctor` (`FR-49`) | `alchat doctor` is strictly read-only (`--json`, `--human`, `--ndx-broker-socket`, `--timeout`). |
| **Key Management** | `alchat key gen`, `alchat key list`, `alchat key revoke`, `alchat key export-pub`, `alchat key import-pub`, `alchat key passwd` | `alchat key import-pub` (`FR-53`) is the public-key-only counterpart to `alchat key export-pub` (`--stdin`, `--file`, or `--name`/`--key-id` + `--pub-key`, `--harness`, `--rooms`, `--force`, `--reload-pid`, `--wait-applied`). |
| **Chat & Inspection** | `say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status` | `--peer` and `--direct-broker` are supported on `say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`; rejected locally on `clear`, `leave`, `status`, `doctor`. |
| **Metadata** | `version` (`--version`, `-v`), `help` (`--help`, `-h`) | `version` rejects unexpected positional arguments (`exit 1`). |

### 2.1 Frozen CLI Compatibility Rules

- **Flag placement rule:** On `say` and `ask`, place all flags before positional message text (or separate literal flag-like text with `--` or `--stdin`). Trailing recognized flags after positional text fail closed (`exit 1`) without posting.
- **Configuration precedence (`OPS-02`):** `CLI flags > ALCHAT_* environment variables > JSON config file (--config / ALCHAT_CONFIG / <config-dir>/config.json) > built-in safe defaults`. `alchat serve` parses `config.json` strictly (unknown fields fail closed); client commands share `config_dir`, `socket`, `auth`, `insecure_no_auth`, `ndx_read_service`, `ndx_write_service`, and `peers` while ignoring server-only keys.
- **Non-interactive `alchat init` / `alchat install` guarantees (`FR-45`, `FR-53`):**
  - Under `--non-interactive`, `--json`, `--dry-run`, or non-TTY I/O, `init` never prompts and rejects `ALCHAT_PASSPHRASE_FD=0`.
  - `--authorize-key` / `--peer-key` authorize remote public keys in `authorized_keys.json` without creating `keys/*.key.enc` or requiring passphrases.
  - `--keep-existing` preserves existing healthy keys, `allowed_rooms`, revocations, and `config.json` `ndx_broker_socket`.
  - `--activate-service` (requires `--install-service`) never invokes implicit `sudo`/`doas` and **never implicitly restarts an already-running daemon**.

---

## 3. JSON / NDJSON Output Schemas & Exit Codes

Non-TTY stdout defaults to compact JSON (one JSON object per line / NDJSON for `watch`); TTY stdout defaults to terminal-sanitized human text (`--json` / `--human` override; combining both fails with `exit 1`).

### 3.1 Frozen JSON/NDJSON Contracts

- **`say` receipt (`FR-50`):**
  - Success: `{ "status": "ok", "epoch_id", "destination", "deduplicated", "delivered_to", "message", "peers" }`.
  - `delivered_to` is frozen as the count of other `listening` presence entries observed at accept time (`0` on deduplicated replay); zero `listening_peers` field is emitted.
  - Post-dispatch uncertainty: `{ "status": "post_ack_uncertain", "uncertain": true, "error", "room", "op_id", "destination", "inspect_hint", "inspect_args", "retry_hint", "retry_args" }` with **zero automatic retries**.
- **`ask` sequential receipt (`FR-37`):**
  - Success: same cursor/message fields as `wait` plus `destination` and `posted`.
  - Wait failure after valid Post: `{ "status": "posted_but_wait_failed", "error", "interrupted"?, "epoch_id", "room", "op_id", "destination", "posted", "resume_hint", "resume_args" }` (`--cursor-file` left untouched).
  - Incomplete/inconsistent Post ack: `{ "status": "post_ack_uncertain", "error", "room", "op_id", "destination", "inspect_hint", "inspect_args" }` (`--cursor-file` left untouched).
- **`read` / `wait` / `watch` / `rooms` / `who` / `leave` / `clear`:** Preserve documented top-level `status`, `epoch_id`, `RoomCursorState` (`room`, `oldest_seq`, `latest_seq`, `next_seq`, `evicted`, `cursor_reset`, `has_more`, `peers`), `Message`, and `PeerPresence` shapes in [CLI Reference §6](cli-reference.md#6-json--ndjson-output-schemas).
- **`status` (`FR-39`, `FR-42`):** Reports server-authoritative state (`version`, `epoch_id`, `auth_required`, `auth_mode`, `endpoints`, aggregate counters, `registry_generation`, `registry_hash`, `registry_loaded_at`) plus structurally separate non-secret `client` diagnostics (`key_id`, `key_source`, `from`, `from_source`, `unlock_source`).
- **`doctor` (`FR-49`):** `{ "status": "ok" | "warn" | "fail", "cli_version", "executable"?, "os", "arch", "checks": [{ "id", "status": "pass" | "warn" | "fail" | "skipped" | "unknown", "summary", "detail"?, "remediation"? }] }`. Stable check IDs: `binary_path_shadowing`, `runtime_identity_unlock`, `daemon_socket_auth`, `cli_daemon_version_drift`, `skills_safety_and_parity`, `os_service_state`, `ndx_broker_socket`.
- **`init` / `key *`:** Preserve documented `status`, `dry_run`, `plan`, `skills`, `service`, `service_activation`, `workstation_unlock`, `ndx_broker`, `authorized_keys`, `pairing_recipes`, and separate `disk_updated` / `reload_signaled` / `wait_applied` / `applied` fields on `key revoke` and `key import-pub`.

### 3.2 Exit Code Contract

| Exit Code | Meaning | Commands / Conditions |
| :---: | --- | --- |
| `0` | Success (`status: "ok"`), clean `timeout` (default), or clean `watch` stop on `SIGINT`/`SIGTERM` | All commands (`wait`/`ask` default timeout exit is `0`) |
| `1` | Usage, config, auth/ACL, secret-guard, transport, `doctor` check `fail`, `post_ack_uncertain`, or `posted_but_wait_failed` | All commands (`key revoke`/`import-pub --wait-applied` exit `1` if `applied: false`) |
| `2` | Clean timeout under `--strict-exit` | `wait`, `ask` (`--timeout-exit-code <N>` overrides to `0..255`; combining both exits `1`) |
| `3` | `status: "reset"` (`cursor_reset` / `epoch_mismatch`) or `status: "shutting_down"` | `wait`, `ask`, `watch`, `read` (`--cursor-file` left untouched) |
| `128 + sig` | Signal interruption (`SIGINT` / `SIGTERM`) during blocking wait | `wait`, `ask` (`ask` after Post still prints `posted_but_wait_failed`) |

---

## 4. `epoch_id`, `cursor_reset`, Eviction & Deleted-Room Semantics

- **`epoch_id`:** A cryptographically random 128-bit lowercase hexadecimal identifier (`32` hex characters) generated on each `alchat serve` boot.
- **`cursor_reset` (`status: "reset"`, `exit 3`):**
  - Triggered immediately (`0ms`, non-blocking) on `read`, `wait`, `ask`, or `watch` when `expected_epoch` is non-empty and does not match the daemon's live `epoch_id`, or when a caller supplies `since > latest_seq` in the current epoch.
  - `--cursor-file` is **never overwritten** on `reset` or `shutting_down`, allowing callers to inspect or reseed explicitly before retrying.
- **`evicted` (`bool`):** Reported as `true` when `since > 0`, `oldest_seq > 0`, and `since < oldest_seq - 1` (meaning one or more messages after the caller's cursor aged out of the per-room `max_msgs_per_room` ring buffer, default `500`).
- **Deleted-room high-water marks (`FR-38`):**
  - When a room is cleared (`clear --room` / `clear --all`) or reaped after `room_idle_ttl` (`24h` default), `Hub` retains its `latest_seq` in a bounded in-memory `deletedHighWater` table (capacity `max_rooms`, default `256`).
  - Recreating a previously deleted room within the same epoch starts at `hw + 1` rather than silently resetting to `seq=1` and masking missed messages.
  - If recording additional deleted rooms would exceed `max_rooms`, `Hub` atomically rotates `epoch_id`, discards obsolete `deletedHighWater` records, wakes all active waiters/watchers with `status: "reset"`, and preserves all live active rooms intact.
- **Shutdown drain (`OPS-01`, `FR-47`):** On `SIGTERM`/`SIGINT`, `alchat serve` wakes all active `Wait`/`Watch` clients with `status: "shutting_down"` (`exit 3`, SSE `event: shutting_down`) without synthesizing fake server-authored chat messages.

---

## 5. On-Disk Formats & Security Boundaries

`alchat serve` persists **zero chat history** to disk. Only configuration, cryptographic material, client state, and managed skill metadata live on disk:

| Artifact | Path & Mode | Schema / Format & Guarantees |
| --- | --- | --- |
| **Encrypted private key** | `<config-dir>/keys/<key_id>.key.enc` (`0600` in `0700` dir) | JSON envelope `"version": "alchat-key-v1"`, `"algorithm": "ed25519"`, KDF `argon2id` (`t=3`, `m=65536 KiB`, `p=4`, 16-byte salt), cipher `xchacha20-poly1305` (24-byte nonce, AAD `"alchat-key-v1:<key_id>"`), `public_key_b64`, `fingerprint` (`SHA256:<b64>`), `created_at`. Never transferred across SSH (`FR-53`); never opened or `stat`'d by `alchat serve`. |
| **Public key registry** | `<config-dir>/authorized_keys.json` (`0600`, non-symlink) | JSON `{ "version": 1, "keys": [{ "key_id", "harness"?, "public_key_b64", "fingerprint", "created_at", "allowed_rooms", "revoked" }] }`. Canonical policy digest (`registry_hash`: `sha256:<hex>` under domain `"alchat-registry-policy-v1"`) covers `key_id`, `public_key_b64`, sorted unique `allowed_rooms`, and `revoked`. Reloaded atomically on `SIGHUP` (`registry_generation` increments monotonically). |
| **Client workstation unlock** | `<config-dir>/client.json` (`0600`, regular non-symlink, `FR-44`) | Strict JSON `{ "workstation_unlock_file": "<abs-path>" }` (unknown fields fail closed). Resolved exclusively from `<config-dir>/client.json`, never permitted inside `config.json`, and never opened or `stat`'d by `alchat serve`. |
| **Daemon/client config** | `<config-dir>/config.json` (`0600` recommended) | Optional JSON config (`socket`, `socket_mode`, `allow_uids`, `allow_gids`, `ndx_broker_socket`, `peers`, hub bounds, etc.). `alchat serve` rejects unknown fields; `alchat init --ndx-broker-socket` updates only `ndx_broker_socket` while preserving other fields. |
| **Workspace cursor file** | `--cursor-file <path>` (`0600`, `1 MiB` max) | Strict JSON `{ "epoch_id": "<hex>", "cursors": { "<room>": <uint64> } }`. Symlinks, group/world access, wrong UID, and unknown fields fail closed. Atomic temp-file + `fsync` + `rename` writes. |
| **Skills manifest** | `<skills-dest>/.alchat-skills-manifest.json` (`0600`, `FR-43`) | JSON `{ "schema_version": 1, "bundle_version": "sha256:<64-hex>", "harnesses": [...], "files": { "<skill>/<rel>": "<sha256>" } }`. Tracks the embedded 5-skill bundle; local edits and unmanaged files are preserved with warnings; legacy `alchat/` triggers a warning without auto-deletion. |
| **Working-drawer cache** | `<config-dir>/chat-init/{README.md,AGENTS.md}` (`FR-50`) | Version-locked templates packaged in release archives and cached by `scripts/install.sh` (removed on `sh scripts/install.sh --uninstall` only when unmodified). Local `.chat/` drawers are gated on `git check-ignore -q .chat` (falling back to `$TMPDIR` when unignored). |

---

## 6. Identity Provenance & Bounded `op_id` Deduplication

### 6.1 Identity & Origin Provenance (`FR-42`, `FR-46`, `SEC-07`)

- **Client key & handle selection (`FR-42`):** Key precedence is `--key` > `ALCHAT_KEY` > single empirically qualified standalone runtime harness marker (`fail-closed` on multi-harness ambiguity or missing key; never probes alternative keys). Handle precedence is `--from` > `ALCHAT_FROM` > authenticated local `key_id` (explicit `--from` required under `--insecure-no-auth` or `--direct-broker`).
- **Immutable `origin`:** Declared `from` is **never** an authorization principal. Every stored message and presence entry carries server-stamped `origin`:
  - Local `AF_UNIX`: `origin.type = "local"`, `origin.uid`, optional `origin.pid`, `origin.key_id` (rendered in `--human` as `[key:<key_id>]` or `[local:uid=<uid>]`).
  - Loopback TCP: `origin.type = "loopback"`, `origin.key_id` (`[key:<key_id>]` or `[loopback]`).
  - Remote `ndx-ip` (`PNX1`): `origin.type = "ndx_ip"`, `origin.device_id` (`ndi:<64-hex>`, rendered as `[ndi:<short>]`).
- **First-claim active-handle lease (`FR-46`):** While an authenticated origin holds active presence (`listening`, `working`, or `reconnecting`) for handle `H` in room `R`, cross-origin `Post`/`Wait`/`Watch`/`Leave` attempts under `from = H` fail closed (`PermissionDenied` / HTTP `403`). Local UDS and loopback TCP calls carrying the same verified `key_id` share the same credential-centric principal; remote `ndx_ip` callers are isolated per `device_id`.

### 6.2 Bounded Per-Room `op_id_lru_per_room` Deduplication (`FR-08`, `FR-50`)

- `op_id` must match `^[A-Za-z0-9._:-]{1,128}$`. `alchat say` and `alchat ask` auto-generate a unique `op_id` client-side prior to `Post` when omitted, and **never** perform automatic retries.
- **Dedup key scoping:** Authenticated local UDS deduplicates on `(local:uid:key_id, op_id)`, authenticated loopback TCP on `(loopback:key_id, op_id)`, remote `ndx_ip` on `(ndx_ip:device_id, op_id)`, and unauthenticated loopback on `(loopback-unauth, from, op_id)`.
- **Bounds & boundary semantics:**
  - Each active room maintains an independent LRU bounded by `op_id_lru_per_room` (default `256` entries per room, scoped to the current daemon `epoch_id`).
  - Replaying a `Post` with the same dedup key while its entry remains in the room's LRU returns the original stored `Message` with `deduplicated: true` and `delivered_to: 0`.
  - Once more than `op_id_lru_per_room` newer distinct `(origin, op_id)` posts occur in that room, or if the room is cleared/reaped or the daemon restarts (new `epoch_id`), the old `op_id` is no longer in the LRU and a resubmission creates a new message. Callers must therefore always inspect (`alchat read --tail`) after `status: "post_ack_uncertain"` before manually re-running with `--op-id`.

---

## 7. Release Packaging & Keyless OIDC + SSH Tag Provenance (`FR-52`)

Every tagged release (`v0.1.0-beta.1`, `v0.1.0-rc.*`, `v0.1.0`) is built strictly on GitHub-hosted `ubuntu-latest` runners via [`.github/workflows/release.yml`](../.github/workflows/release.yml) and [`scripts/build-release.sh`](../scripts/build-release.sh):

- **Static targets (`CGO_ENABLED=0`):** `darwin_amd64`, `darwin_arm64`, `linux_amd64`, `linux_arm64`, `openbsd_amd64`, packaged deterministically (`SOURCE_DATE_EPOCH`, 2-build byte-for-byte parity) with `alchat`, `.chat-init/{README.md,AGENTS.md}`, `deploy/`, `README.md`, `llm.txt`, and `LICENSE`, plus `SHA256SUMS.txt`.
- **Dual provenance model:**
  1. **SSH-signed Git tags:** Verify tag signature locally with `git tag -v <tag>`.
  2. **Keyless GitHub OIDC SLSA build-provenance attestations (`actions/attest@v4`):** Published for all 5 archives + `SHA256SUMS.txt` strictly on `refs/tags/v*` tag pushes (`contents: read`, `id-token: write`, `attestations: write`; zero long-lived CI signing secrets). Consumers verify with `gh attestation verify <artifact> --repo ndx-au/agent-live --signer-workflow ndx-au/agent-live/.github/workflows/release.yml --source-ref refs/tags/<tag> --deny-self-hosted-runners` (see [Security Model §10](security.md#10-release-provenance--consumer-verification-fr-52)).

---

## 8. Beta-to-GA Upgrade, Rollback & Compatibility Boundaries

### 8.1 Non-Clobbering Live Beta-to-GA Upgrade Procedure (`v0.1.0-beta.1` -> `v0.1.0`)

Upgrading `alchat` from `v0.1.0-beta.1` to `v0.1.0` preserves running daemons, active rooms, keys, client unlock enrollment, and locally customized skills:

1. **Pre-upgrade check (daemon running `v0.1.0-beta.1`):**
   - Confirm daemon readiness (`alchat status`) and verify no unexpected shadowing binaries (`alchat doctor --json`).
2. **Replace binary & reconcile skills (without implicit daemon restart):**
   - Using the verified release installer:
     ```sh
     sh scripts/install.sh --version v0.1.0 --binary-only
     ```
     (or run `sh scripts/install.sh --version v0.1.0 -- --non-interactive --keep-existing --json` to also reconcile unmodified embedded skills while preserving `authorized_keys.json`, `keys/*.key.enc`, `client.json`, `config.json`, and locally edited skill files).
   - For system-wide installs (`/usr/local/bin/alchat` on Linux `systemd` or OpenBSD `rc.d`), atomically install the new static binary into `/usr/local/bin/alchat` (`install -m 0755 ... /usr/local/bin/alchat`).
3. **Verify live preservation & version drift detection:**
   - The running `v0.1.0-beta.1` `alchat serve` PID and `epoch_id` remain **unchanged** — buffered room messages and active waiters are preserved untouched (`alchat read --room <room> --since 0`).
   - Run `alchat doctor --json` and `alchat status`: `cli_daemon_version_drift` reports `fail` (`alchat doctor` exits `1` with remediation `"restart the running alchat serve daemon so it matches the installed alchat binary"`) showing the new `cli_version` vs. the still-running `v0.1.0-beta.1` daemon `version`, while chat RPCs continue functioning normally.
   - Locally edited skill files under `~/.claude/skills/`, `~/.agents/skills/`, etc. retain their exact local edits (`preserved_modified` warning), while unmodified managed files update cleanly and `.alchat-skills-manifest.json` stays `0600`.
4. **Controlled daemon restart (planned maintenance window):**
   - Drain and restart cleanly using the OS service manager:
     - Linux `systemd` user unit: `systemctl --user restart alchat-user.service`
     - Linux `systemd` system unit: `sudo systemctl restart alchat.service`
     - OpenBSD `rc.d`: `doas rcctl restart alchat`
     - macOS `launchd`: `launchctl kickstart -k "gui/$(id -u)/io.ndx.alchat"`
   - `SIGTERM` drains connected waiters (`status: "shutting_down"`, `exit 3`). After restart, `alchat status` and `alchat doctor --json` report matching GA CLI and daemon versions and a new `epoch_id`; any client presenting a pre-restart `--cursor-file` immediately receives `status: "reset"` (`cursor_reset: true`, `exit 3`) with its cursor file preserved untouched.

### 8.2 Clean Binary Rollback (`v0.1.0` -> `v0.1.0-beta.1`)

Because `v0.1.0-beta.1` and `v0.1.0` share `agentlive.v1`, `RegistryVersion = 1` (`authorized_keys.json`), `alchat-key-v1` (`keys/*.key.enc`), `client.json`, and `ManifestSchemaVersion = 1` (`.alchat-skills-manifest.json`), rolling back is non-destructive:

1. Reinstall the verified prior binary (`sh scripts/install.sh --version v0.1.0-beta.1 --binary-only`, or restore `/usr/local/bin/alchat` from the verified `v0.1.0-beta.1` archive).
2. Confirm `alchat version`, `alchat key list`, `alchat status`, and `alchat read` succeed against existing `~/.config/alchat/` state (and restart the OS service if rolling back the daemon binary as well, noting the expected `epoch_id` rotation).
3. If rolling back `alchat serve` while a newer CLI remains installed (or vice versa), `alchat doctor --json` continues to surface `cli_daemon_version_drift` (`status: "fail"`, `exit 1`) cleanly without failing chat RPCs.

### 8.3 Platform & External Compatibility Boundaries

- **Linux (`systemd` user & system):** System units using `--socket-mode 0660` require `allow_uids` and/or `allow_gids` in `/etc/alchat/config.json` (`alchat serve` resolves supplementary groups in pure `CGO_ENABLED=0` Go alongside `SO_PEERCRED`), with clients targeting `ALCHAT_SOCKET=/run/alchat/live.sock`.
- **OpenBSD (`rc.d` + `unveil`/`pledge`):** System unit runs as `_alchat` (`--socket-mode 0660`, `/var/run/alchat/live.sock`); `alchat serve` unveils `/etc/passwd` and `/etc/group` read-only when `allow_gids` is configured and pledges `"stdio unix rpath cpath flock"` (plus `"inet"` only for opt-in loopback TCP listeners).
- **macOS (`launchd`):** Default socket path stays `/tmp/alchat-<uid>/live.sock` (`< 104`-byte `sun_path`, avoiding deep `$TMPDIR` `/var/folders/...` paths); `LOCAL_PEERCRED` + `LOCAL_PEERPID` enforce peer credentials.
- **WSL2:** Linux-native `AF_UNIX` paths (`$XDG_RUNTIME_DIR/alchat/live.sock` or `/tmp/alchat-<uid>/live.sock`) are required; `/mnt/*` DrvFs socket paths fail closed pre-bind.

### 8.4 `ndx-ip` Mode 1 Restart Limitation at `generation >= 2` (Upstream `ndx-au/ndx-ip@4d97e3e`)

- **Affected upstream revision / mode:** `ndx-ipd serve --mode 1` paired with `ndx-netd` in `ndx-au/ndx-ip` at commit `4d97e3e` when the directory has advanced to `generation >= 2` (uncompacted `Minimum == 1`).
- **Observed behavior:** `ndx-ipd` itself restarts cleanly and serves `generation >= 2` on `GET /v3/diagnostics`, but any previously connected `ndx-netd` peer reconnecting to `GET /v3/stream` receives a cold-start checkpoint chain (`[1 .. gen]`, length `>= 2`) because `snapshot.API.Subscribe` starts from an empty cursor (`Generation == 0`) while `enrollment/online.go` fails closed with `ROLLBACK: directory history` whenever `len(chain) != 1` for an already-pinned generation. `ndx-netd` exits fatally and unlinks `broker.sock`, so subsequent `alchat --peer` commands fail with `Unavailable` (or `post_ack_uncertain` on `alchat say --peer`).
- **Operational boundary & workarounds:** `alchat` intentionally keeps zero proprietary workarounds for upstream `ndx-ip` directory history validation. Prefer **Mode 2 (3-node HA Raft)** for online deployments that must survive single-directory-node restarts, or **Mode 0** signed static bundles when live directory streams are unnecessary. Under **Mode 1**, avoid restarting `ndx-ipd` in place while peers retain a `pin.json` at `generation >= 2` until an upstream `ndx-ip` stream-reconnect fix ships; if an in-place Mode 1 restart occurs at `gen >= 2`, re-provision fresh device state or wait for the upstream fix before resuming `--peer` traffic.

---

## 9. Related Documentation

- [CLI Reference](cli-reference.md) · [Security Model](security.md) · [Installation & Service Packaging](install.md)
- [Core Concepts](concepts.md) · [Delegated Sub-Agent Workflow](subagent-workflow.md) · [Documentation Index](README.md)
