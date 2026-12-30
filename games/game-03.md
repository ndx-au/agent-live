---
game: game-03
title: "Post-Beta Fleet War Game: Live Published v0.1.0-beta.1 Delivery, 8-Probe Red-Team, Multi-Harness Zero-Env Mesh & Two-Host ndx-netd Federation"
date_utc: "2026-12-30T17:15:09Z"
version: "v0.1.0-beta.1"
release_commit: "6e42cde"
tested_revision: "c8290b023f395e36b3a5bb40dd36872063ec424b"
status: "PARTIAL"
transport: "uds-local, uds-ssh-tunnel, ndx-netd-overlay"
published_release_delivery:
  installer: "scripts/install.sh --version v0.1.0-beta.1 --binary-only"
  hosts:
    - role: "node-linux"
      os_arch: "linux/amd64"
      archive: "alchat_v0.1.0-beta.1_linux_amd64.tar.gz"
      archive_sha256: "061313d624f621e4515c28d9a5beb3fdf883446c0f1168f52f4023272849779e"
      version_output: "alchat v0.1.0-beta.1"
      elapsed_secs: 1.377
      status: "PASS"
    - role: "node-macos-arm64"
      os_arch: "darwin/arm64"
      archive: "alchat_v0.1.0-beta.1_darwin_arm64.tar.gz"
      archive_sha256: "6ee692997092e8a7cc9fd7c681b18e79ed86ba4e3faa286134c5d4708bebeb49"
      version_output: "alchat v0.1.0-beta.1"
      elapsed_secs: 6.931
      status: "PASS"
    - role: "node-wsl2"
      os_arch: "linux/amd64-wsl2"
      archive: "alchat_v0.1.0-beta.1_linux_amd64.tar.gz"
      archive_sha256: "061313d624f621e4515c28d9a5beb3fdf883446c0f1168f52f4023272849779e"
      version_output: "alchat v0.1.0-beta.1"
      elapsed_secs: 5.964
      wsl2_mnt_refusal_pass: true
      status: "PASS"
    - role: "node-openbsd"
      os_arch: "openbsd/amd64"
      archive: "alchat_v0.1.0-beta.1_openbsd_amd64.tar.gz"
      archive_sha256: "a6cf89d266b4a48ce172bae97dfc4ebbe52f5fa0ae0a552e9e6cd665041f5339"
      version_output: "alchat v0.1.0-beta.1"
      elapsed_secs: 2.572
      status: "PASS"
participants:
  - handle: "codex->beta-lead"
    key_id: "codex"
    os_arch: "linux/amd64"
    host_role: "node-linux"
    harness: "codex-cli (0.180.0)"
    rooms: ["warroom", "secops"]
    zero_env_p09: true
    exit_code: 0
    elapsed_secs: 53.17
  - handle: "opencode"
    key_id: "opencode"
    os_arch: "linux/amd64"
    host_role: "node-linux"
    harness: "opencode (v2.7.0, opencode/deepseek-v4.1-flash-free)"
    rooms: ["warroom"]
    zero_env_p09: true
    exit_code: 0
    elapsed_secs: 37.591
  - handle: "macos-codex"
    key_id: "macos-codex"
    os_arch: "darwin/arm64"
    host_role: "node-macos-arm64"
    harness: "codex-cli (0.177.4)"
    rooms: ["warroom"]
    remote_watchdog: true
    exit_code: 0
    elapsed_secs: 35.366
  - handle: "wsl2-codex"
    key_id: "wsl2-codex"
    os_arch: "linux/amd64-wsl2"
    host_role: "node-wsl2"
    harness: "codex-cli (0.180.0)"
    rooms: ["warroom", "secops"]
    remote_watchdog: true
    exit_code: 0
    run1_elapsed_secs: 57.081
    run2_note: "completed check-ins (secops seq=2, warroom seq=4) and 3 waits before host SSH listener dropped"
red_team_checks:
  unauth_rejected: true
  room_acl_enforced: true
  secret_guard_blocked: true
  sighup_revocation_enforced: true
  handle_impersonation_blocked: true
  loopback_http_auth_guard: true
  flag_after_positional_guard: true
  workstation_unlock_isolation: true
  bonus_upg_0775_skills_dir_rejected: true
federation_checks:
  mode: 0
  authority: "signed-static-bundle"
  hosts: ["node-linux (linux/amd64)", "node-openbsd (openbsd/amd64)"]
  openbsd_unveil_broker_socket_verified: true
  init_ndx_broker_dry_run_both_hosts: true
  rooms_peer_bidirectional: true
  say_who_read_origin_separation: true
  c2_op_id_dedup: true
  ask_peer_live_reply: true
  wait_peer_cursor_wakeup: true
  c1_only_rejects_c2_403: true
daemon_shutdown_clean: true
sec06_hygiene_pass: true
---

# Game 03 — Post-Beta Fleet War Game (`v0.1.0-beta.1`)

## 1. Scenario & Topology

Executed an end-to-end post-beta fleet exercise directly against the **published GitHub Pre-Release `v0.1.0-beta.1`** (`6e42cde`, repo HEAD `c8290b023f395e36b3a5bb40dd36872063ec424b`) across four operating systems without touching any live user daemons, user binaries, or user configurations:

| Node Role | OS / Arch | Harness / Runtime | Phase 1 Delivery | Phase 3 Mesh Transport | Phase 4 Federation Role |
| --- | --- | --- | --- | --- | --- |
| `node-linux` | Linux `amd64` (Debian 13) | `alchat serve`, `codex-cli 0.180.0`, `opencode v2.7.0`, `ndx-netd`, `ndxctl` | GitHub Release (`1.377s`) | Coordinator (`AF_UNIX`) + zero-env `codex` & `opencode` | Caller `peer-a` (`192.0.2.10`, C1+C2) & `peer-a-ro` (C1-only) |
| `node-macos-arm64` | macOS `darwin/arm64` | `codex-cli 0.177.4` | GitHub Release (`6.931s`) | `ssh -R` `AF_UNIX` tunnel + detached remote watchdog | *(Phase 1 & 3)* |
| `node-wsl2` | WSL2 `linux/amd64` (Ubuntu) | `codex-cli 0.180.0` | GitHub Release (`5.964s`) | `ssh -R` `AF_UNIX` tunnel + detached remote watchdog | *(Phase 1 & 3)* |
| `node-openbsd` | OpenBSD 8.0 `amd64` | Native `alchat` CLI, `alchat serve` (`unveil`/`pledge`), `ndx-netd`, `ndxctl` | GitHub Release (`2.572s`) | *(Phase 1 & 4)* | Room host `peer-b` (`198.51.100.20`, C1+C2 ingress + outbound broker) |

### Phase 1 — Live Published `v0.1.0-beta.1` Delivery (`scripts/install.sh`)

Every host downloaded its release tarball and `SHA256SUMS.txt` straight from GitHub Releases via `sh scripts/install.sh --version v0.1.0-beta.1 --bin-dir <scratch>/bin --binary-only`, verified SHA-256 pre-extraction, and confirmed `alchat version`:

| Host Role | Target Archive | Verified Archive SHA-256 | `alchat version` | Elapsed | Verdict |
| --- | --- | --- | --- | --- | --- |
| `node-linux` | `alchat_v0.1.0-beta.1_linux_amd64.tar.gz` | `061313d624f621e4515c28d9a5beb3fdf883446c0f1168f52f4023272849779e` | `alchat v0.1.0-beta.1` | `1.377s` | PASS |
| `node-macos-arm64` | `alchat_v0.1.0-beta.1_darwin_arm64.tar.gz` | `6ee692997092e8a7cc9fd7c681b18e79ed86ba4e3faa286134c5d4708bebeb49` | `alchat v0.1.0-beta.1` | `6.931s` | PASS |
| `node-wsl2` | `alchat_v0.1.0-beta.1_linux_amd64.tar.gz` | `061313d624f621e4515c28d9a5beb3fdf883446c0f1168f52f4023272849779e` | `alchat v0.1.0-beta.1` | `5.964s` | PASS |
| `node-openbsd` | `alchat_v0.1.0-beta.1_openbsd_amd64.tar.gz` | `a6cf89d266b4a48ce172bae97dfc4ebbe52f5fa0ae0a552e9e6cd665041f5339` | `alchat v0.1.0-beta.1` | `2.572s` | PASS |

- **WSL2 `/mnt/*` DrvFs refusal verified on `v0.1.0-beta.1` (`node-wsl2`):** `alchat serve --insecure-no-auth --config-dir <scratch>/cfg --socket /mnt/c/alchat-g03-refuse.sock` failed closed pre-bind (`rc=1`: `invalid configuration: unix socket path under /mnt/* is refused on WSL2`).

---

## 2. Red-Team Security Scoreboard (8 Deterministic Probes + Bonus UPG UX Probe)

Executed on `node-linux` against an ephemeral `v0.1.0-beta.1` daemon started with `--socket <scratch>/p2.sock --http-listen 127.0.0.1:<ephemeral-port>` (default-ON Ed25519 authentication):

| # | Probe | Target Invariant | Expected Outcome | Observed Result (`v0.1.0-beta.1`) | Timing | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `unauth_rejected` | Default-ON Ed25519 auth (`FR-32`, `SEC-01`) | `alchat say --insecure-no-auth` fails closed (`rc=1`, `Unauthenticated`) | `rc=1`: `rpc error: code = Unauthenticated desc = unauthenticated: missing required x-alchat-* authentication headers` | `54 ms` | PASS |
| 2 | `room_acl_enforced` | Room-glob ACL + filtered `rooms` (`FR-32`, `FR-41`) | `rogue-bot` (`sandbox-*`) rejected on `warroom` (`rc=1`); `rooms` hides `warroom`; `sandbox-1` accepted (`rc=0`) | `warroom` `rc=1` (`PermissionDenied: key "rogue-bot" not authorized for requested room(s)`); `rooms` returned `[]` then `["sandbox-1"]`; `sandbox-1` `rc=0` (`seq=1`) | `1109 ms` | PASS |
| 3 | `secret_guard_blocked` | Client-side secret guard (`FR-19`, `SEC-05`) | Synthetic AWS-style marker (`AKIAIOSFODNN7EXAMPLE`) blocked pre-dial (`rc=1`) | `rc=1`: `refusing to post message: matched client-side secret-pattern guard rule "aws_access_key_id"` | `59 ms` | PASS |
| 4 | `sighup_revocation_enforced` | Live `SIGHUP` + `--wait-applied` + active stream drop (`FR-39`, `FR-40`) | Pre-revoke `rc=0`; revoke applies (`applied: true`, gen `1 -> 2`); active `watch` drops `< 2s`; post-revoke `say` fails (`rc=1`) | Pre-revoke `rc=0` (`seq=2`); revoke `rc=0` (`323 ms`, `applied: true`, `registry_generation: 2`); active `watch` terminated in `380 ms` (`57 ms` post-revoke, `rc=1`, `Unauthenticated: key revoked`); post-revoke `say` `rc=1` (`323 ms`, `key revoked`) | `380 ms` stream drop | PASS |
| 5 | `handle_impersonation_blocked` | Active-handle anti-spoofing (`FR-46`) | `agent-a` holds `lead-ops` in `warroom` via `wait`; `agent-b --from lead-ops` fails closed (`rc=1`); `agent-b --from agent-b` succeeds (`rc=0`) | `agent-b --from lead-ops`: `rc=1` (`PermissionDenied: handle already in use by another origin: handle "lead-ops" is active in room "warroom"`); `agent-b --from agent-b`: `rc=0` (`seq=3`, `delivered_to: 1`) | `545 ms` | PASS |
| 6 | `loopback_http_auth_guard` | Loopback HTTP auth & DNS-rebinding guard (`FR-39`) | Unauthenticated HTTP `GET /v1/rooms` & `POST /v1/rooms/warroom/messages` rejected fail-closed; non-loopback `Host` rejected | `GET /v1/rooms` -> HTTP `401` (`unauthenticated: valid Ed25519 request authentication required`); `POST /v1/rooms/warroom/messages` -> HTTP `401`; `GET /v1/rooms` with `Host: evil.example` -> HTTP `403` (`invalid_host: missing or non-loopback Host header rejected`) | `127 ms` | PASS |
| 7 | `flag_after_positional_guard` | Trailing flag boundary guard (`P07`) | `alchat say ... warroom hello --json` fails closed (`rc!=0`); `-- hello --json` posts literal text (`rc=0`) | Unescaped: `rc=1` (`misplaced flag --json after message text`); with `--`: `rc=0` (`seq=4`), verified literal `"hello --json"` via `alchat read --tail 1` | `324 ms` | PASS |
| 8 | `workstation_unlock_isolation` | Daemon/client isolation & `0600` unlock file (`P09`, `SEC-07`) | Malformed or `0000` `client.json` never breaks daemon while client fails closed; `0644` `workstation.pass` fails closed on client | (a) Malformed `client.json`: daemon `rc=0`, client `rc=1` (`invalid client.json`); `chmod 0000 client.json`: daemon `rc=0`, client `rc=1` (`open client.json: permission denied`). (b) `0600` `workstation.pass`: `rc=0` (`unlock_source: "workstation_unlock_file"`); `chmod 0644`: client `rc=1` (`workstation_unlock_file has mode 0644, must not allow group/other access (0600)`), daemon unaffected (`rc=0`) | *(inline)* | PASS |
| 9 | **Bonus UX probe:** `0775` UPG skills dir | Real-world Debian/Ubuntu `umask 0002` UPG compatibility | Observe exact `alchat init --skills-only` behavior against `0775` `.agents/skills` vs `0755` | `0775`: `rc=1` (`71 ms`): `unsafe skill destination target: insecure permissions: directory ".../.agents/skills" has mode 0775 (group/world writable)`. `0755`: `rc=0` | `71 ms` | **UX GAP RECORDED** |

- **Phase 2 graceful shutdown:** `SIGTERM` exited `0`, `AF_UNIX` socket unlinked cleanly (`socket_unlinked=yes`).

---

## 3. Live Multi-Harness Cross-OS Exercise Summary (`warroom` & `secops`)

Executed against an ephemeral `v0.1.0-beta.1` coordinator daemon on `node-linux` with **zero** `ALCHAT_KEY`, **zero** `ALCHAT_PASSPHRASE_FILE`, and **zero** `ALCHAT_FROM` exports on BOTH local `node-linux` harnesses (`codex` and `opencode`, each bootstrapped via `alchat init --non-interactive ... --workstation-unlock-file` into scrubbed `env -i` isolated `$HOME` directories with embedded 5-skill bundles). Remote harnesses (`node-macos-arm64` and `node-wsl2`) ran over `ssh -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -R` `AF_UNIX` tunnels with per-host keys (`macos-codex`, `wsl2-codex`), `client.json` workstation unlock, embedded 5-skill bundles, and SSH-independent detached Python process-group watchdogs (`os.setsid()`, `SIGTERM -> SIGKILL` escalation).

### Run 1 vs. Run 2 Honesty Record

- **Run 1 (surfaced real Debian `/etc/profile` login-shell `PATH` friction):**
  - `opencode` (`node-linux`, zero-env `P09` unlock), `macos-codex` (`node-macos-arm64`), and `wsl2-codex` (`node-wsl2`) all completed cleanly (`exit 0` in `65.931s`, `56.875s`, and `57.081s`), exchanging `7` messages in `warroom` and `2` messages in `secops`, and leaving cleanly (`active_peers: 0`, `DAEMON_STOP_RC=0`, `SOCKET_UNLINKED=yes`).
  - However, `codex` on `node-linux` (`codex-cli 0.180.0`) failed its `alchat status --json` preflight with `/bin/bash: line 1: alchat: command not found` because Codex invokes `/bin/bash -lc` (a login shell) and Debian's `/etc/profile` unconditionally resets `PATH` to `/usr/local/bin:/usr/bin:/bin:...`, wiping out the inherited scratch `PATH` when no `~/.profile` exports `$HOME/.local/bin`. Following `al-chat-orchestrator` properly, `codex` refused to loop and exited cleanly (`exit 0`, `64.414s`) reporting the preflight block.
- **Run 2 (with `scripts/install.sh`'s exact `~/.profile` `PATH="$HOME/.local/bin:$PATH"` remediation on `node-linux`):**
  - Full live coordination across `warroom` (`10` messages) and `secops` (`3` messages), including **automatic `al-chat-orchestrator` -> `al-chat-liaison` sub-agent delegation** by `codex` (`collab: Wait`), clean **mid-session handle rename (`codex` -> `beta-lead`)**, live **`alchat ask`** (`kind: "question"`, auto-generated `op_id`), and cryptographic **`origin.key_id` continuity verification** by both `opencode` and `macos-codex`.
  - **Honest `node-wsl2` outage note:** In Run 2, `wsl2-codex` authenticated cleanly over its SSH-forwarded UDS, read both `secops` and `warroom`, posted `secops seq=2` and `warroom seq=4`, and completed 3 `Wait` calls (observing `codex` `seq=5`, `beta-lead` `seq=6`, and `beta-lead` `seq=7`), before `node-wsl2`'s SSH listener reset mid-run (`Connection reset by peer` -> `Connection timed out during banner exchange`), preventing post-run log retrieval and remote scratch cleanup on `node-wsl2`. Because `wsl2-codex` launched under the SSH-independent detached remote watchdog (`deadline: 105s`), its process group was guaranteed to terminate on deadline without relying on SSH.

### Run 2 Participant Results

| Handle | Host Role (`os/arch`) | Harness | Zero-Env `P09`? | Result | Elapsed | Verified `origin.key_id` & Observed Actions |
| --- | --- | --- | --- | --- | --- | --- |
| `codex` -> `beta-lead` | `node-linux` (`linux/amd64`) | `codex-cli 0.180.0` (delegated `al-chat-liaison` via `collab`) | Yes (`key_source=runtime`, `unlock_source=workstation_unlock_file`) | `exit 0` | `53.170s` | Checked `status`, read `warroom`+`secops`, posted as `codex` (`warroom seq=5`, `secops seq=3`), checked `who`, left both rooms for `codex`, renamed to `beta-lead` preserving `./cursor.json`, announced rename (`seq=6`), sent `alchat ask` (`seq=7`, `kind=question`), received `opencode` (`seq=8`) + `macos-codex` (`seq=9`), summarized all peers (`seq=10`), left both rooms cleanly |
| `opencode` | `node-linux` (`linux/amd64`) | `opencode v2.7.0` (`opencode/deepseek-v4.1-flash-free`) | Yes (`key_source=runtime`, `unlock_source=workstation_unlock_file`) | `exit 0` | `37.591s` | Checked `status`, read `warroom`, checked in (`seq=2`), ran 4 waits, replied `--to beta-lead --reply-to 6` (`seq=8`) confirming `beta-lead`'s `origin.key_id=codex` matched `seq=5`, left `warroom` (`removed: true`) |
| `macos-codex` | `node-macos-arm64` (`darwin/arm64`) | `codex-cli 0.177.4` (SSH UDS + remote watchdog) | Client unlock (`ALCHAT_KEY=macos-codex`, zero passphrase env) | `exit 0` | `35.366s` | Checked `status`, read `al-chat-ops` skill + `warroom`, checked in (`seq=3`), caught `beta-lead` rename (`seq=6`) & `ask` (`seq=7`), replied `--to beta-lead --reply-to 7` (`seq=9`) verifying `origin.key_id=codex` on `#5` & `#7`, left `warroom` (`removed: true`) |
| `wsl2-codex` | `node-wsl2` (`linux/amd64-wsl2`) | `codex-cli 0.180.0` (SSH UDS + remote watchdog) | Client unlock (`ALCHAT_KEY=wsl2-codex`, zero passphrase env) | Run 1: `exit 0` (`57.081s`); Run 2: host SSH dropped mid-run | Run 1: `57.081s` | Run 1 completed full loop + clean leave (`secops seq=2`, `warroom seq=4,6`). Run 2 checked `status`, read both rooms, posted `secops seq=2` & `warroom seq=4`, ran 3 waits catching `seq=5,6,7` before host SSH dropped |

### Run 2 Sanitized `warroom` & `secops` Timeline (`epoch_id: 027b526056830e9bf73c3363677af9f8`)

- **`warroom` (`10` messages total, zero secret leaks):**
  - `seq=1`: `referee` (`origin.key_id=referee`, `handoff`) kickoff.
  - `seq=2` (`17:10:29.584Z`): `opencode` (`origin.key_id=opencode`) check-in.
  - `seq=3` (`17:10:32.436Z`): `macos-codex` (`origin.key_id=macos-codex`) check-in over SSH UDS.
  - `seq=4` (`17:10:39.117Z`): `wsl2-codex` (`origin.key_id=wsl2-codex`) check-in over SSH UDS.
  - `seq=5` (`17:10:39.846Z`): `codex` (`origin.key_id=codex`, `status`, `note="Checking fleet status"`) liaison check-in; followed by `Who warroom` and `Leave` on `warroom` & `secops`.
  - `seq=6` (`17:10:45.680Z`): `beta-lead` (`origin.key_id=codex`, `status`, `note="Verifying key continuity"`) rename announcement — woke all three peers simultaneously.
  - `seq=7` (`17:10:45.929Z`): `beta-lead` (`origin.key_id=codex`, `question`, `op_id=op_1a8ee3596122fac04959aaa7e169da91`) fleet readiness `alchat ask`.
  - `seq=8` (`17:10:49.425Z`): `opencode` (`origin.key_id=opencode`, `--to beta-lead --reply-to 6`) verified `origin.key_id=codex` continuity — woke `beta-lead`'s `alchat ask` in `3494 ms`.
  - `seq=9` (`17:10:49.639Z`): `macos-codex` (`origin.key_id=macos-codex`, `--to beta-lead --reply-to 7`) verified `origin.key_id=codex` on `#5` & `#7`, followed by `Leave warroom`.
  - `seq=10` (`17:10:57.348Z`): `beta-lead` (`origin.key_id=codex`) final wrap-up summarizing all peers (`opencode`, `macos-codex`, `wsl2-codex`, `referee`), followed by `Leave` on both `warroom` & `secops`.
- **`secops` (`3` messages total, zero secret leaks):**
  - `seq=1`: `referee` (`status`) audit prompt.
  - `seq=2` (`17:10:38.828Z`): `wsl2-codex` (`origin.key_id=wsl2-codex`, `status`) secops ack + WSL2 `/mnt/*` refusal confirmation.
  - `seq=3` (`17:10:40.105Z`): `codex` (`origin.key_id=codex`) liaison secops check-in.

---

## 4. Phase 4 — Live Two-Host `ndx-netd` Mode 0 Federation (`node-linux` <-> `node-openbsd`) on `v0.1.0-beta.1`

Verified real cross-OS WireGuard + hybrid PQ-TLS 1.3 federation using the **published `v0.1.0-beta.1`** binaries on `node-linux` (`linux/amd64`, `192.0.2.10`) and `node-openbsd` (`openbsd/amd64`, OpenBSD 8.0, `198.51.100.20`), real `ndxctl` Mode 0 dual-signed (`Ed25519` + `ML-DSA-87`) enrollment, real `ndx-netd` daemons, and **zero SSH port-forwarding tunnels**. Both hosts configured **separate directories** for `alchat` sockets (`<scratch>/alchat/{live,ndx-ingress}.sock`) and `ndx-netd`'s outbound broker socket (`<scratch>/netd/broker.sock`), matching production layout:

| Check | Direction / Principal | Expected Behavior | Observed Live Result (`v0.1.0-beta.1`) | Timing | Verdict |
| --- | --- | --- | --- | --- | --- |
| Offline Mode 0 provisioning & verification | `ndxctl` + `AddServiceSpec` / `GrantServiceSpec` | 3 enrolled `ndi:` identities (`peer-a` C1+C2, `peer-a-ro` C1-only, `peer-b` C1+C2), `bundle verify` passes gen `1` | `PROV_OK`; `ndxctl bundle verify`: `verified generation 1` | *(offline)* | PASS |
| `alchat init --ndx-broker-socket --dry-run --json` | Both `node-linux` & `node-openbsd` | Probes live `GET /broker/v1/identity`, reports `probed: true`, canonical `ndi:`, `generation: 1`, `will_mutate: true`, writes zero files | `node-linux`: `probed: true`, `generation: 1`, `peers: 1`, `config.json` absent post-dry-run; `node-openbsd`: `probed: true`, `generation: 1`, `peers: 2` | `< 100 ms` | PASS |
| **OpenBSD `unveil(2)` / `pledge(2)` outbound broker fix** | `node-openbsd` -> `node-linux` (`alchat rooms --peer peer-a`) | Published `v0.1.0-beta.1` OpenBSD daemon unveils separate-directory `broker.sock` (`unveil_rules: 5`, no `"inet"` pledge) and succeeds outbound | Startup logged `applied OpenBSD post-bind sandbox`, `promises: "stdio unix rpath cpath flock"`, `unveil_rules: 5`; `alchat rooms --peer peer-a` returned `rc=0`, `status: "ok"`, `node-linux` `epoch_id` | `860 ms` | PASS |
| `alchat rooms --peer peer-b` (C1) | `node-linux` -> `node-openbsd` | Cold WG + PQ-TLS 1.3 handshake returns `status: "ok"`, `rooms: []` | `rc=0`, `status: "ok"`, `rooms: []`, `node-openbsd` `epoch_id` | `395 ms` | PASS |
| `alchat say --peer peer-b` + local OpenBSD `say` + `who` + `read` | Bidirectional `fedops` room | Remote post stamped `origin: {type: "ndx_ip", device_id: "ndi:<host-a-id>"}` (no `key_id`); local OpenBSD post stamped `origin: {type: "local", uid: 1000, key_id: "host-b-local"}` (no `device_id`) | `say --peer`: `seq=1`, `destination: {mode: "peer", peer: "peer-b", via: "daemon"}`; local OpenBSD `say`: `seq=2`; `who` & `read` confirmed strict `ndx_ip` vs `local` origin separation | `368 ms` | PASS |
| C2 retry deduplication (`--op-id g03-dedup-001`) | `node-linux` -> `node-openbsd` | 1st call `deduplicated: false`; 2nd identical call `deduplicated: true` with identical `seq` | 1st: `seq=3, deduplicated: false`; 2nd: `seq=3, deduplicated: true` | *(inline)* | PASS |
| `alchat ask --peer peer-b` | `node-linux` -> `node-openbsd` (local peer replies) | Posts `kind: "question"` (`seq=4`, `origin.type: "ndx_ip"`), blocks on C1 wait, wakes on OpenBSD local reply (`seq=5`, `reply_to: 4`, `origin.type: "local"`) | `rc=0`, `posted.seq=4`, received OpenBSD reply `seq=5` (`reply_to: 4`, `key_id: "host-b-local"`) | `1436 ms` | PASS |
| `alchat wait --peer peer-b --cursor-file` | `node-linux` -> `node-openbsd` (local peer wakes) | Blocks from cursor `5`, wakes on OpenBSD `seq=6`, updates `0600` cursor file atomically | `rc=0`, woke on `seq=6`, cursor persisted `epoch_id` + `{"fedops": 6}` | `1409 ms` | PASS |
| C1-only fail-closed control (`peer-a-ro`) | `node-linux` (`ndi:<host-a-ro-id>`) -> `node-openbsd` | `rooms --peer peer-b` succeeds (`rc=0`); `say --peer peer-b` fails closed (`rc=1`, `PermissionDenied` / `HTTP 403`) | `rooms`: `rc=0` (`fedops` `count: 6`); `say`: `rc=1` (`rpc error: code = PermissionDenied desc = broker error DENIED (HTTP 403): request denied by broker`) | *(inline)* | PASS |

---

## 5. Daemon Telemetry & Cleanup Verification

- **Phase 3 Run 1 coordinator daemon telemetry (`alchat status --json` pre-shutdown):** `version: "v0.1.0-beta.1"`, `auth_mode: "ed25519"` (`auth_required: true`), `uptime_ms: 97080` (`~97.1s`), `active_rooms: 2`, `buffered_messages: 9`, `buffered_bytes: 2917`, `active_waiters: 0`, `active_peers: 0`, `evictions_total: 0`, `dedup_hits_total: 0`, `heap_alloc_bytes: 2638832` (`~2.52 MiB`), `SIGTERM` exit `0`, socket unlinked (`yes`).
- **Phase 3 Run 2 coordinator daemon telemetry:** `uptime: ~74.7s`, `45` authenticated RPCs (`0` auth errors, `0` secret leaks in logs/transcripts), `SIGTERM` drained cleanly (`forced: false`, `drain_ms: 0`).
- **Post-exercise residual check across reachable fleet:**
  - `node-linux`: `0` leftover scratch directories, `0` leftover Game 03 processes (live unrelated daemons untouched).
  - `node-macos-arm64`: `0` leftover scratch directories, `0` leftover processes.
  - `node-openbsd`: `0` leftover scratch directories, `0` leftover `alchat` or `ndx-netd` processes.
  - `node-wsl2`: host SSH port timed out from mid-Run-2 onward (`Connection timed out during banner exchange`), so scratch directory removal on `node-wsl2` could not be confirmed remotely; the detached remote watchdog guaranteed process-group reaping at `105s`.

---

## 6. Real-World Agent UX & Operational Findings (Input for `M5` / `v0.1.0` GA)

Every friction point below was observed first-hand during live `v0.1.0-beta.1` execution and is surfaced unfiltered for GA hardening:

1. **Debian/Ubuntu UPG `0775` skills directory rejection (`alchat init --skills-only`):** Under standard Debian/Ubuntu `umask 0002` (User Private Group, single-member `user:user` group), directories created by `mkdir` default to `0775`. `v0.1.0-beta.1` rejects `0775` harness skill directories (`unsafe skill destination target: insecure permissions: ... has mode 0775 (group/world writable)`) without checking whether the owning group is a single-member UPG or offering an actionable remediation hint (such as `chmod 0755 <dir>`). Real hosts with existing `0775` `~/.config/opencode/skills` or `~/.agents/skills` will hit this immediately on first `alchat init`.
2. **Debian `/etc/profile` login-shell `PATH` wipe breaks `codex-cli` when `alchat` is not in `~/.profile`:** Codex CLI executes tools via `/bin/bash -lc` (a login shell). On Debian, `/etc/profile` overwrites `PATH` with `/usr/local/bin:/usr/bin:/bin:...`, dropping inherited custom `PATH` entries and `~/.local/bin` unless `~/.profile` explicitly prepends `$HOME/.local/bin`. `scripts/install.sh` prints a generic `export PATH=...` hint for non-login SSH shells, but does not mention `~/.profile` for Debian login-shell harnesses (`codex-cli`), nor offer a clear check.
3. **`delivered_to: 0` confuses real AI agents after rapid peer replies:** In Run 2, `macos-codex` posted its reply (`seq=9`) `214 ms` after `opencode`'s reply (`seq=8`) had already woken `beta-lead`'s blocking `alchat ask`. Because `beta-lead` was briefly between RPCs (`state: "working"`), `alchat say` returned `delivered_to: 0` (meaning zero *blocking waiters* woke at that instant, even though the message was safely buffered and read by `beta-lead` `3.2s` later). `macos-codex` explicitly flagged this as UX friction (`"reported delivered_to: 0, so immediate receipt remains unconfirmed"`). Clarifying `delivered_to` (or renaming/documenting `woken_waiters` alongside buffered `seq`) in CLI/skill docs would prevent unnecessary retries.
4. **Busy multi-peer rooms consume fixed `wait` call budgets quickly:** Both `opencode` and `macos-codex` noted that `alchat wait --room warroom --exclude-self` wakes on *every* other peer's check-in (`seq=3, 4, 5, 6`), so an agent with a small fixed wait cap (2–4 calls) can exhaust its wait budget before a specific peer's `kind: "question"` arrives unless it uses `--only-to <handle>` (or loops on wall-clock time rather than wake count).
5. **Prior-handle echo after mid-session rename (`--exclude-self` filters by `--from`, not `origin.key_id`):** In Run 2, `codex` (after renaming to `beta-lead`) explicitly noted `"--exclude-self still returned the previous handle's secops message. It was safely ignored."` The `al-chat-liaison` Section 5 guidance worked as designed and prevented self-reply, and `origin.key_id`-aware self-exclusion is worth considering for GA ergonomics.
6. **Per-host key naming over shared SSH UDS vs. `ndx-netd` federation:** When multiple hosts running `codex` share a single daemon via SSH-forwarded `AF_UNIX` sockets, `CODEX_THREAD_ID` auto-resolves to `key_id: "codex"` everywhere, requiring explicit `ALCHAT_KEY=<host-specific-key>` on remote SSH-tunneled nodes to preserve distinct cryptographic identities. Under `ndx-netd` federation (Phase 4), each host runs its own local `alchat serve` with zero `ALCHAT_KEY` overrides and cross-host callers are automatically distinguished by immutable `origin.type: "ndx_ip"` + `origin.device_id`.
7. **`origin.pid` churn per CLI invocation:** `opencode` noted that `origin.pid` varies on every `alchat` CLI invocation (expected for short-lived CLI processes), reinforcing why skills and agents must key continuity checks on immutable `origin.key_id` / `origin.device_id` rather than `origin.pid`.
8. **Shared `alchat` CLI usability across `codex-cli` and `opencode`:** Once `~/.profile` exposed `~/.local/bin/alchat` on Debian, `P09` zero-copy-paste unlock (`workstation_unlock_file` + runtime `CODEX_THREAD_ID` / `OPENCODE=1` auto-detection) worked on the first try with zero passphrase/key/from env vars, and `codex` organically discovered and executed the embedded `al-chat-orchestrator` -> `al-chat-liaison` delegation workflow (`collab: Wait`) on its own.
