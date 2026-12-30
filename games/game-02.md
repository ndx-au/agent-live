---
game: game-02
gate: B01
title: "Live Two-Host ndx-netd Mode 0 / Mode 1 / Mode 2 Federation Qualification Drill"
date_utc: "2026-12-30T14:57:05Z"
tested_revision: "270fe1d0f2cfe9790bdda83f73e217b7f0373a46"
status: "PASS"
transport: "ndx-netd-overlay"
modes_verified:
  - mode: 0
    authority: "signed-static-bundle"
    status: "PASS"
  - mode: 1
    authority: "single-ndx-ipd-https-stream"
    status: "PASS"
  - mode: 2
    authority: "three-node-raft-ha-ndx-ipd"
    status: "PASS"
topology:
  - role: "host-a-caller"
    os_arch: "linux/amd64"
    doc_ip: "192.0.2.10"
    device_id: "ndi:<host-a-id>"
    components: ["ndx-netd", "alchat serve", "alchat init", "alchat cli"]
  - role: "host-a-c1-only"
    os_arch: "linux/amd64"
    doc_ip: "192.0.2.10"
    device_id: "ndi:<host-a-ro-id>"
    components: ["ndx-netd (C1-only grant)", "alchat serve", "alchat cli"]
  - role: "host-b-room-host"
    os_arch: "openbsd/amd64"
    doc_ip: "198.51.100.20"
    device_id: "ndi:<host-b-id>"
    components: ["ndx-netd (--ingress)", "alchat serve (--ndx-ingress-socket)", "ndx-ipd (Mode 1/2)"]
controls:
  control_5a_real_two_host_no_mock_no_ssh_tunnel: true
  control_5d_c1_only_rejects_c2_403: true
  control_5d_live_grant_revocation_enforced: true
  control_5d_stale_overlay_returns_503: true
  control_5d_remote_restart_exit_3_reset: true
  control_5d_local_disconnect_aborts_polling: true
  control_5e_yaml_and_sec06_hygiene_clean: true
interop_fixes_committed:
  - "fix(openbsd,docs): unveil outbound ndx-broker-socket and clarify Section 10.2 bundle order (270fe1d)"
daemon_shutdown_clean: true
teardown_verified_zero_leftovers: true
---

# Game 02 (`B01`) — Live Two-Host `ndx-netd` Mode 0 / Mode 1 / Mode 2 Federation Drill

## 1. Scenario, Topology & Control `5a` Proof

Closed release-blocking Gate `B01` (`P10-S03`, PRD `FR-25`..`FR-31`, `SEC-04`, `SEC-06`, `OPS-06`) by running real static `CGO_ENABLED=0` `alchat` binaries built at revision `270fe1d0f2cfe9790bdda83f73e217b7f0373a46` across two independently enrolled cross-OS hosts running real `ndx-netd`, real `ndxctl`, and real `ndx-ipd` daemons over direct UDP WireGuard + hybrid post-quantum TLS 1.3 (`X25519MLKEM768` / HTTP/2) overlay tunnels:

| Node Role | OS / Arch | Documentation IP | Redacted Device ID | Runtime Processes & Wiring |
| --- | --- | --- | --- | --- |
| `host-a` (caller) | Linux `amd64` | `192.0.2.10` | `ndi:<host-a-id>` | Real `ndx-netd serve` outbound broker + `alchat init --ndx-broker-socket` + `alchat serve --peer-alias` + authorized `host-a-agent` CLI |
| `host-a-ro` (C1-only) | Linux `amd64` | `192.0.2.10` | `ndi:<host-a-ro-id>` | Separate enrolled `ndx-netd serve` principal holding only C1 `agent-live-read` grant (zero C2 write grant) + isolated `alchat serve` |
| `host-b` (room host) | OpenBSD 8.0 `amd64` | `198.51.100.20` | `ndi:<host-b-id>` | Real `ndx-netd serve --ingress` (`agent-live-read` port `7443`, `agent-live-write` port `7444`) + `alchat serve --ndx-ingress-socket --ndx-ingress-uid --allow-peer` under OpenBSD `unveil(2)`/`pledge(2)` + local `host-b-local` peer |
| `dir1` / `dir1`–`dir3` | OpenBSD 8.0 `amd64` | `198.51.100.20` (Mode 1: `:19443`; Mode 2: `:19441`–`:19443`) | Mutual hybrid TLS 1.3 SPKI-pinned voters | Real `ndx-ipd serve --mode 1` (Mode 1) and 3-node Raft HA `ndx-ipd serve --mode 2` cluster (Mode 2) |

### Control `5a` Attestation (Zero Mock, Zero SSH Port-Forwarding)

- **Real independently enrolled overlay identities:** Every mode provisioned fresh dual-signed (`Ed25519` + `ML-DSA-87`) roots, distinct per-node `WG` and `TLS` keypairs, and distinct canonical `ndi:` device IDs across `host-a`, `host-a-ro`, and `host-b` (stored in `0600` files inside `0700` isolated temp directories).
- **Real `ndx-netd` & `ndx-ipd` processes:** All cross-host `alchat` traffic traversed real `ndx-netd` userspace WireGuard + hybrid PQ-TLS 1.3 tunnels directly between `host-a` and `host-b`, and all Mode 1/2 authority updates streamed over real mutual hybrid TLS 1.3 HTTP/2 from real `ndx-ipd` instances.
- **Zero SSH tunnels:** SSH was used strictly as an out-of-band operator control channel to deploy ephemeral artifacts, launch/inspect/stop services on `host-b`, run local `host-b` peer commands, and remove temp directories on teardown. Zero SSH `-L`/`-R` or socket-forwarding tunnels carried chat or directory traffic.

### Live `P10-S01` (`alchat init --ndx-broker-socket`) Validation

Executed against the live `host-a` `ndx-netd` broker socket in all three modes:

- `alchat init --non-interactive --no-skills --keep-existing --ndx-broker-socket <broker.sock> --dry-run --json` probed `GET /broker/v1/identity`, returned `"probed": true`, `"device_id": "ndi:<host-a-id>"`, `"generation": 1`, `"peers": 1`, `"will_mutate": true`, and made zero disk writes.
- Applying without `--dry-run` persisted `"ndx_broker_socket"` into `0600` `<config-dir>/config.json` (`"written": true`), left `authorized_keys.json` untouched, and did not create or touch `<config-dir>/client.json`.

---

## 2. Mode 0, Mode 1 & Mode 2 Interoperability Matrix

Every command below ran from `host-a` via `alchat <cmd> --peer peer-b` through `host-a`'s Ed25519-authenticated `alchat serve` -> `ndx-netd` `/broker/v1/call` -> WireGuard + hybrid PQ-TLS 1.3 -> `host-b`'s `ndx-netd` `PNX1` ingress -> `host-b`'s sandboxed OpenBSD `alchat serve`:

| Operation / Invariant | Mode 0 (`ndx-netd serve --bundle`) | Mode 1 (`ndx-ipd serve --mode 1`) | Mode 2 (3-Node Raft `ndx-ipd serve --mode 2`) | Verdict |
| --- | --- | --- | --- | --- |
| Authority bootstrap & peer sync | `ndxctl init --recovery`, `site create`, `enroll`, C1/C2 `AddServiceSpec`/`GrantServiceSpec`, `ndxctl bundle build` + `ndxctl bundle verify` (`verified generation 1`); both `ndx-netd` loaded gen `1` | Real `ndx-ipd serve --mode 1` committed gen `1`; both `ndx-netd` synced via `GET /v3/stream` (`stale: false`, `generation: 1`) | 3 real Raft voters elected leader `voter 2` and committed gen `1`; both `ndx-netd` synced with 3-URL `Streams` (`stale: false`, `generation: 1`) | PASS |
| `alchat rooms --peer peer-b` (C1) | `status: "ok"`, initial `rooms: []`, cold tunnel setup `333 ms` | `status: "ok"`, initial `rooms: []` | `status: "ok"`, initial `rooms: []` | PASS |
| `alchat say --peer peer-b` (C2) | `seq: 1`, `destination: {mode: "peer", peer: "peer-b", via: "daemon"}`, `294 ms` | `seq: 1`, `destination.mode: "peer"`, `283 ms` | `seq: 1`, `destination.mode: "peer"`, `289 ms` | PASS |
| Local `alchat say` on `host-b` + `alchat who --peer peer-b` + `alchat read --peer peer-b` | `seq: 1` stamped `origin: {type: "ndx_ip", device_id: "ndi:<host-a-id>"}` (no `key_id`); `seq: 2` stamped `origin: {type: "local", uid: 1000, key_id: "host-b-local"}` (no `device_id`); both peers visible in `who` | Identical strict `ndx_ip` (`device_id`) vs. `local` (`key_id`) origin separation verified across `who` and `read` | Identical strict `ndx_ip` (`device_id`) vs. `local` (`key_id`) origin separation verified across `who` and `read` | PASS |
| C2 `operation_id` retry deduplication (`alchat say --op-id`) | 1st call: `seq: 3, deduplicated: false`; 2nd call with identical `--op-id`: `seq: 3, deduplicated: true` (zero duplicate message) | 1st call: `seq: 3, deduplicated: false`; retry: `seq: 3, deduplicated: true` | 1st call: `seq: 3, deduplicated: false`; retry: `seq: 3, deduplicated: true` | PASS |
| `alchat wait --peer peer-b --cursor-file` (C1) | Blocked on `since=3`, woke on `host-b` post `seq: 4` (`status: "ok"`), persisted `epoch_id` + cursor `4` | Blocked on `since=3`, woke on `host-b` post `seq: 4` (`status: "ok"`), updated cursor file | Blocked on `since=3`, woke on `host-b` post `seq: 4` (`status: "ok"`), updated cursor file | PASS |
| `alchat watch --peer peer-b` (C1) | Streamed `host-b` post `seq: 5` live as NDJSON with `cursor.next_seq: 5` | Streamed `host-b` post `seq: 5` live as NDJSON | Streamed `host-b` post `seq: 5` live as NDJSON | PASS |
| `alchat ask --peer peer-b` (C2 `Post` + C1 `Wait`) | Posted `seq: 6` (`kind: "question"`, `origin.type: "ndx_ip"`), received `host-b` reply `seq: 7` (`reply_to: 6`, `origin.type: "local"`), `784 ms` | Posted `seq: 6` (`ndx_ip`), received `host-b` reply `seq: 7` (`reply_to: 6`, `local`) | Posted `seq: 6` (`ndx_ip`), received `host-b` reply `seq: 7` (`reply_to: 6`, `local`) | PASS |
| Live HA failover & post-failover replication | *(N/A for offline Mode 0)* | Stale recovery verified after `ndx-ipd` restart at gen `1` (`2565 ms`) | Stopped active Raft leader `voter 2` -> surviving 2-of-3 quorum `{voter 1, voter 3}` elected `voter 3` in `1018 ms`; post-failover `say` (`seq: 8`) & `read` succeeded without downtime; gen `2` C2 revocation committed on 2-of-3 quorum and propagated to `host-a` `ndx-netd` in `183 ms` | PASS |

---

## 3. Known-Bad Controls (`5a`, `5d`, `5e`) Scoreboard

| Control | Live Test Procedure | Expected Fail-Closed Behavior | Observed Live Result | Verdict |
| --- | --- | --- | --- | --- |
| **`5a`** — No mock / no SSH tunnel | Inspect running daemons and transport paths across Mode 0, 1, and 2 | Real `ndx-netd` + real `alchat serve` on two independently enrolled hosts; zero mocks or SSH port forwarding | Verified real `ndx-netd` on Linux (`host-a`) and OpenBSD (`host-b`), real `ndx-ipd` (Modes 1 & 2), zero SSH `-L`/`-R` forwarding | PASS |
| **`5d` #1** — C1-only capability separation | Mode 0 `host-a-ro` (`ndi:<host-a-ro-id>`) granted only `agent-live-read` (C1); ran `rooms`, `read`, `wait`, and `say` via `--peer peer-b` | `rooms`/`read`/`wait` succeed; `say --peer` fails closed with typed HTTP `403` | `rooms` (`rc=0`), `read` (`rc=0`), `wait --since 7 --timeout 1s` (`status: "timeout"`, `rc=0`); `say --peer` failed closed with `rc=1`: `rpc error: code = PermissionDenied desc = broker error DENIED (HTTP 403): request denied by broker` | PASS |
| **`5d` #2a** — Live selective C2 grant revocation | Published gen `2` removing `agent-live-write` (keeping `agent-live-read`) via `POST /v3/records?expected_generation=1` on Mode 1 and post-failover Mode 2 | `ndx-netd` advances to gen `2` live; `say --peer` fails closed (`403 DENIED`); `rooms`/`read` keep succeeding | Mode 1 propagated in `201 ms`, Mode 2 (2-of-3 quorum) in `183 ms`; `say --peer` rejected (`rc=1`, `PermissionDenied`, `broker error DENIED (HTTP 403)`); `rooms` and `read` succeeded (`rc=0`) | PASS |
| **`5d` #2b** — Live full peer revocation | Mode 1 gen `2 -> 3` revoking `host-a` with signed `RevocationTombstone` via `POST /v3/records?expected_generation=2` | `host-a` loses overlay access immediately; `host-b` drops peer | `host-a` `ndx-netd` exited fail-closed (`TRUST: directory stream authorization`), `host-b` `ndx-netd` updated to `generation: 3, peers: 0`, and `alchat rooms --peer peer-b` failed closed (`rc=1`) | PASS |
| **`5d` #3** — Stale overlay view (`503 STALE`) | Stopped Mode 1 `ndx-ipd` at gen `1` and waited for the 60-second `PeerView` TTL to expire naturally | `ndx-netd` marks view stale (`ndx_netd_stale 1`); `alchat rooms --peer` fails closed with typed HTTP `503` (`STALE`) | View expired `51 s` after `ndx-ipd` stop (`stale: true`, `ndx_netd_stale 1`, `ndx_netd_renewal_failures_total 9`); `alchat rooms --peer peer-b` failed closed (`rc=1`): `rpc error: code = Unavailable desc = broker error STALE (HTTP 503): broker overlay authority view is stale`; restarting `ndx-ipd` auto-recovered in `2565 ms` | PASS |
| **`5d` #4** — Remote daemon restart (`exit 3`) | Restarted `host-b` `alchat serve` (new `epoch_id`), then ran `alchat wait --peer peer-b --cursor-file` from `host-a` | Immediate `exit 3` (`status: "reset"`, `cursor_reset: true`) without hanging; cursor file untouched | Returned `rc=3` in `275 ms` with `status: "reset"`, `cursor_reset: true`, new `epoch_id`; cursor file SHA-256 identical before and after | PASS |
| **`5d` #5** — Local CLI disconnect aborts polling | Started blocking `alchat wait --peer peer-b --since 7 --timeout 60s` on `host-a`; sent `SIGKILL` to CLI after `2.5 s`; inspected `ndx-netd` `/broker/v1/metrics` at `+2 s` and `+24 s` (> 1 full `20 s` wait hop) plus `host-b` logs | Outbound broker poll aborts promptly; zero leaked background broker calls | `ndx_netd_broker_requests_total{endpoint="call"}` moved from `ok=10, error=1` to `ok=10, error=2` at `+2 s` and stayed frozen at `ok=10, error=2` at `+24 s`; `host-b` logged `pnx1 request canceled by peer stream` (`cause: "EOF"`, `duration_ms: 2252`) | PASS |
| **`5e`** — Report YAML & `SEC-06` hygiene | Validated `games/game-02.md` frontmatter with PyYAML `yaml.safe_load`, CI `SEC-06` regex scan, and `scripts/check-docs-flags.sh` | Valid YAML, `0` private hostname/IP/path/email/secret hits, `0` unknown CLI flags | PyYAML `yaml.safe_load` PASS; `SEC-06` hygiene scan `0` matches; `scripts/check-docs-flags.sh` PASS | PASS |

---

## 4. `docs/install.md` Section 10 Validation & Interop Findings

Executing the `docs/install.md` Section 10 runbook end-to-end against real `ndx-netd` on Linux (`host-a`) and OpenBSD 8.0 (`host-b`) uncovered one real OpenBSD interop defect and two documentation ordering/clarity gaps, all fixed and re-verified at `270fe1d`:

1. **Real OpenBSD + `ndx-netd` interop bug fixed (`270fe1d`):** Under Section 10.1's production separate-directory layout (`/run/alchat/live.sock` vs. `/run/ndx-netd/broker.sock`), OpenBSD `alchat serve --ndx-broker-socket` locked `unveil(2)` without unveiling the outbound broker socket, causing every outbound `--peer` call to fail with `connect: no such file or directory` (`ENOENT`). Fixed by unveiling `BrokerSocket` with `"w"` (exact socket path only, preserving parent-directory isolation and omitting `"inet"` from `pledge(2)`) in `internal/platform/sandbox_plan.go` and `cmd/alchat/serve.go`, covered by unit tests (`TestOpenBSDSandboxPlanM2TransportMatrix`, `TestBuildSandboxConfigM3BrokerSocket`), and live-verified on OpenBSD 8.0 across both initial connection (`unveil_rules: 5`) and post-unlink/recreate broker restart.
2. **`docs/install.md` Section 10.2 & 10.3 clarified (`270fe1d`):** Reordered Section 10.2 so `AddServiceSpec` / `GrantServiceSpec` run **before** the initial `ndxctl bundle build` (ensuring `bundle-1.ndx` is generation `1` matching initial `ca/pin.json` without triggering `ROLLBACK: history gap`), and explicitly documented that `device.json`'s `"Pin"` object must embed the full `enrollment.Pin` JSON from `ca/pin.json`.
3. **Upstream `ndx-ip` operational observation (non-blocking for `alchat`):** When restarting standalone Mode 1 `ndx-ipd` while an already-running `ndx-netd` was pinned at `generation >= 2`, `ndx-netd` logged `ROLLBACK: directory history` on reconnect because `ndx-ipd` emitted the full `[1..N]` checkpoint chain on a cold stream cursor whereas `enrollment.online()` requires a single checkpoint on same-generation renewal. At generation `1` (single checkpoint), `ndx-netd` auto-recovered cleanly in `2565 ms`. Recorded for upstream `ndx-ip` follow-up.

---

## 5. Clean Teardown & Residual Verification

- Every ephemeral `ndx-ipd`, `ndx-netd`, and `alchat serve` process on both `host-a` and `host-b` was stopped cleanly via `EXIT` cleanup traps.
- All temporary directories, keys, bundles, sockets, and logs on both hosts were deleted.
- Post-teardown process and directory checks confirmed **zero** surviving drill processes, sockets, or temporary directories on either `host-a` or `host-b`, and zero chat transcripts persisted on disk.
