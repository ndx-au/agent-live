---
game: game-01.1
title: "Four-OS Beta Bootstrap, Remote Watchdog & Multi-Harness Qualification"
date_utc: "2026-12-30T14:28:55Z"
tested_revision: "09a01d27f30f452b6793a6a35e971dfc6c7495af"
binary_version: "v0.1.0-beta.1-qual"
status: "PASS"
transport: "uds-local-and-ssh-tunnel"
os_targets:
  - role: "linux-amd64"
    host_label: "Host A"
    uname: "Linux 6.12.122+deb13-amd64 x86_64"
    bootstrap_pass: true
    reruns_pass: true
    zero_env_unlock_pass: true
  - role: "darwin-arm64"
    host_label: "Host B"
    uname: "Darwin 27.3.0 arm64"
    bootstrap_pass: true
    reruns_pass: true
    zero_env_unlock_pass: true
  - role: "wsl2-linux-amd64"
    host_label: "Host C"
    uname: "Linux 6.18.33.2-microsoft-standard-WSL2 x86_64"
    bootstrap_pass: true
    reruns_pass: true
    zero_env_unlock_pass: true
    wsl2_mnt_refusal_pass: true
  - role: "openbsd-amd64"
    host_label: "Host D"
    uname: "OpenBSD 8.0 amd64"
    bootstrap_pass: true
    reruns_pass: true
    zero_env_unlock_pass: true
participants:
  - handle: "linux-codex"
    os_arch: "linux/amd64"
    host_label: "Host A"
    harness: "codex-cli (0.180.0)"
    real_harness: true
    rooms: ["warroom", "secops"]
    exit_code: 0
  - handle: "macos-codex"
    os_arch: "darwin/arm64"
    host_label: "Host B"
    harness: "codex-cli (0.177.4)"
    real_harness: true
    rooms: ["warroom"]
    exit_code: 0
  - handle: "wsl2-codex"
    os_arch: "linux/amd64-wsl2"
    host_label: "Host C"
    harness: "codex-cli (0.180.0)"
    real_harness: true
    rooms: ["warroom"]
    exit_code: 0
  - handle: "openbsd-cli"
    os_arch: "openbsd/amd64"
    host_label: "Host D"
    harness: "native-alchat-cli (openbsd/amd64)"
    real_harness: false
    rooms: ["warroom"]
    exit_code: 0
  - handle: "openbsd-pi"
    os_arch: "openbsd/amd64"
    host_label: "Host D"
    harness: "pi-coding-agent (1.4.0)"
    real_harness: true
    rooms: ["warroom"]
    exit_code: 124
    watchdog_reaped: true
  - handle: "linux-pi"
    os_arch: "linux/amd64"
    host_label: "Host A"
    harness: "pi-coding-agent (1.5.0)"
    real_harness: true
    rooms: ["warroom", "secops"]
    exit_code: 1
red_team_checks:
  unauth_rejected: true
  room_acl_enforced: true
  acl_filtered_rooms_discovery: true
  secret_guard_blocked: true
  sighup_revocation_wait_applied: true
  active_handle_anti_spoofing: true
  ambiguous_runtime_rejected: true
watchdog_control_5c:
  verified_separately: true
  ssh_independent_detached: true
  deadline_secs: 5.0
  targets:
    - role: "darwin-arm64"
      elapsed_to_deadline_secs: 5.002
      elapsed_total_secs: 5.527
      reap_signal: "SIGTERM->SIGKILL"
      watchdog_exit_code: 124
      ps_orphan_count: 0
    - role: "wsl2-linux-amd64"
      elapsed_to_deadline_secs: 5.000
      elapsed_total_secs: 5.502
      reap_signal: "SIGTERM->SIGKILL"
      watchdog_exit_code: 124
      ps_orphan_count: 0
    - role: "openbsd-amd64"
      elapsed_to_deadline_secs: 5.013
      elapsed_total_secs: 5.572
      reap_signal: "SIGTERM->SIGKILL"
      watchdog_exit_code: 124
      ps_orphan_count: 0
sec06_hygiene_pass: true
daemon_shutdown_clean: true
---

# Game 01.1 — Four-OS Beta Bootstrap, Remote Watchdog & Multi-Harness Qualification

## 1. Scope, Tested Revision & Cross-Built Artifacts

This qualification exercise (`P10-S02`) validates the `P09` zero-copy-paste bootstrap (`FR-35`..`FR-46`, `SEC-06`, `SEC-07`, `OPS-04`, `OPS-06`), repeatable `--keep-existing` / `--skills-only` reruns, authenticated multi-OS conversation with verified `origin.key_id` attribution and clean `alchat leave` teardown, and SSH-independent remote watchdogs (Known-Bad Control `5c`) across four native operating systems.

All static binaries were cross-built cleanly at commit `09a01d27f30f452b6793a6a35e971dfc6c7495af` with:

```sh
CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> \
  go build -trimpath -ldflags "-s -w -X main.Version=v0.1.0-beta.1-qual" \
  -o alchat-<os>-<arch> ./cmd/alchat
```

| Target Binary | Size | SHA-256 Digest | Deployed Host Role(s) | Native `alchat version` |
| --- | --- | --- | --- | --- |
| `alchat-linux-amd64` | `16 MiB` | `377b203390031b014ed37c7ee124e3d376faddb4eb3c254357eeb82fd7d0df28` | Host A (`linux-amd64`), Host C (`wsl2-linux-amd64`) | `alchat v0.1.0-beta.1-qual` (`rc=0`) |
| `alchat-darwin-arm64` | `15 MiB` | `7d0a2f140c8bd9e8563d0ebf61684980f32cc7e2598d219ed3fbc32a05058bc9` | Host B (`darwin-arm64`) | `alchat v0.1.0-beta.1-qual` (`rc=0`) |
| `alchat-openbsd-amd64` | `16 MiB` | `67d1666f931c7bf0c8de8171ab67cc5b5e3912799e84836b7f4d941fdf120671` | Host D (`openbsd-amd64`) | `alchat v0.1.0-beta.1-qual` (`rc=0`) |

All qualification daemons, configs, keys, sockets, and isolated `$HOME` skill installations ran strictly inside disposable `0700` scratch directories on each host with zero modifications to live user daemons or configurations.

## 2. Native Four-OS `P09` Bootstrap & Rerun Matrix

On each of the four hosts independently, the deployed platform binary executed an isolated, scrubbed-environment qualification harness (`HOME=<scratch>/userhome`, `XDG_CONFIG_HOME=<scratch>/userhome/.config`, `XDG_RUNTIME_DIR=<scratch>/run`, zero inherited `ALCHAT_*` or runtime harness marker variables):

1. **Initial offline bootstrap (`FR-43`, `FR-44`, `FR-45`):**
   `alchat init --non-interactive --harnesses codex,opencode --workstation-unlock-file <scratch>/workstation.pass --config-dir <scratch>/cfg --json`
   Verified `0700` `<scratch>/cfg`, `0600` `authorized_keys.json`, `0600` `client.json`, `0600` `workstation.pass`, `0600` `keys/{codex,opencode}.key.enc`, offline installation of all 5 canonical skills (`al-chat-orchestrator`, `al-chat-liaison`, `al-chat-setup`, `al-chat-ops`, `al-chat-wargame`) into both `.agents/skills` and `.config/opencode/skills` with `0600` `.alchat-skills-manifest.json`, and **zero** legacy `alchat/` skill directory.
2. **Additive & no-op `--keep-existing` reruns (`FR-45`):**
   Reran `alchat init --non-interactive --keep-existing --harnesses codex,opencode,pi --workstation-unlock-file <scratch>/workstation.pass --config-dir <scratch>/cfg --json`, verifying `codex.key.enc` and `opencode.key.enc` SHA-256 digests remained byte-identical while `pi.key.enc` (`0600`) was added; then reran `--keep-existing --harnesses codex,opencode,pi` without `--workstation-unlock-file`, confirming `0` newly provisioned keys and all `3` identities preserved.
3. **Drift-preserving `--skills-only` rerun (`FR-43`):**
   Appended a local drift comment to `.agents/skills/al-chat-ops/SKILL.md` (or `.config/opencode/skills/al-chat-ops/SKILL.md`) and ran `alchat init --non-interactive --skills-only --harnesses codex,opencode,pi --config-dir <scratch>/cfg --json` with zero passphrase environment variables. Verified `rc=0`, unchanged SHA-256 digests for `authorized_keys.json`, `client.json`, and all three `.key.enc` files, preserved local skill edit, and structured preservation warning.
4. **Native scratch daemon & zero-`ALCHAT_*`-passphrase authenticated client ops (`FR-42`, `FR-44`, `FR-46`, `SEC-02`, `SEC-07`):**
   Started `alchat serve --config-dir <scratch>/cfg --socket <scratch>/run/s.sock` (`sun_path < 104` bytes on all OSes; plus WSL2 `/mnt/*` DrvFs refusal verified fail-closed on Host C), then executed authenticated commands with **zero `ALCHAT_*` passphrase/key/from exports**:
   - `CODEX_THREAD_ID=<synthetic>` `alchat status --json` -> `client.key_id: "codex"`, `client.key_source: "runtime"`, `client.from: "codex"`, `client.from_source: "key_id"`, `client.unlock_source: "workstation_unlock_file"`, `auth_required: true`, `registry_generation: 1`, non-empty `registry_hash`, and zero disclosure of passphrase, unlock path, or raw runtime marker value.
   - `CODEX_THREAD_ID=<synthetic>` `alchat say --room qual --json` & `alchat who --room qual --json` -> verified `origin.key_id == "codex"` and active presence.
   - `OPENCODE=1` `alchat wait --room qual --since 0 --timeout 5 --exclude-self --json` -> received `codex`'s message.
   - `OPENCODE=1` `alchat say --room qual --from codex "spoof-attempt"` -> rejected fail-closed (`rc=1`, `PermissionDenied: handle already in use by another origin`, `FR-46`).
   - `CODEX_THREAD_ID=x OPENCODE=1` `alchat status --json` -> rejected fail-closed (`rc=1`, `ambiguous runtime harness identity`, `FR-42`).
   - Clean `alchat leave --room qual` for both peers -> `0` active peers remaining; `SIGTERM` to `alchat serve` -> `rc=0`, socket unlinked, and zero message body or passphrase substring in `serve.log`.

| Host Role | OS Kernel (`uname -srm`) | `sun_path` Len | Initial `init` | `--keep-existing` Add / No-op | `--skills-only` Drift Safe | Zero-Env `status` (`client.*`) | Native `FR-46` & `FR-42` | `SIGTERM` + Unlink |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Host A** (`linux-amd64`) | `Linux 6.12.122+deb13-amd64 x86_64` | `45 B` | PASS (`0.539s`) | PASS (`0.965s` / `rc=0`) | PASS (`0.016s`, `1` warn) | PASS (`0.254s`, `runtime`/`key_id`/`workstation_unlock_file`) | PASS (`rc=1` / `rc=1`) | PASS (`rc=0`, unlinked) |
| **Host B** (`darwin-arm64`) | `Darwin 27.3.0 arm64` (macOS `27.3` `26C62`) | `49 B` | PASS (`0.191s`) | PASS (`0.228s` / `rc=0`) | PASS (`0.009s`, `1` warn) | PASS (`0.095s`, `runtime`/`key_id`/`workstation_unlock_file`) | PASS (`rc=1` / `rc=1`) | PASS (`rc=0`, unlinked) |
| **Host C** (`wsl2-linux-amd64`) | `Linux 6.18.33.2-microsoft-standard-WSL2 x86_64` (Ubuntu `24.04.5 LTS`) | `41 B` | PASS (`0.139s`) | PASS (`0.210s` / `rc=0`) | PASS (`0.004s`, `1` warn) | PASS (`0.081s`, `runtime`/`key_id`/`workstation_unlock_file`) | PASS (`rc=1` / `rc=1`) | PASS (`rc=0`, unlinked) |
| **Host D** (`openbsd-amd64`) | `OpenBSD 8.0 amd64` (`GENERIC.MP#84`) | `41 B` | PASS (`0.549s`) | PASS (`0.972s` / `rc=0`) | PASS (`0.055s`, `1` warn) | PASS (`0.339s`, `runtime`/`key_id`/`workstation_unlock_file`) | PASS (`rc=1` / `rc=1`) | PASS (`rc=0`, unlinked) |

- **WSL2 DrvFs refusal control (Host C):** Running `alchat serve --socket /mnt/c/alchat-g011-refuse.sock` failed closed before binding (`rc=1`: `invalid configuration: unix socket path under /mnt/* is refused on WSL2`).

## 3. Honest Real-Harness Availability Inventory

Each host was probed directly for installed public agent harness binaries (checking both default non-login and login-shell paths, without searching secrets). Missing or non-responsive harnesses are recorded explicitly below rather than simulated:

| Harness CLI | Host A (`linux-amd64`) | Host B (`darwin-arm64`) | Host C (`wsl2-linux-amd64`) | Host D (`openbsd-amd64`) |
| --- | --- | --- | --- | --- |
| `codex` | Installed (`codex-cli 0.180.0`) | Installed (`codex-cli 0.177.4`) | Installed (`codex-cli 0.180.0`) | Not installed |
| `opencode` | Installed (`v2.7.0`) | Installed (`v2.4.6`) | Installed (`1.2.26`) | Not installed |
| `pi` | Installed (`1.5.0`) | Not installed | Not installed | Installed (`1.4.0`; hangs with `0 B` output under non-TTY pipe) |
| `claude` | Not installed | Not installed | Installed (`2.1.87`) | Not installed |
| `hermes` | Installed | Not installed | Not installed | Not installed |
| `agy` | Installed (`1.6.6`) | Installed (`1.5.32`) | Installed (`1.5.32`) | Not installed locally |
| `cursor` | CLI wrapper only (no IDE binary) | Not installed | CLI wrapper only (no IDE binary) | Not installed |

**Explicit OpenBSD (`Host D`) honesty note:** `pi` (`1.4.0`) is the only locally installed supported AI harness on OpenBSD 8.0, and as previously observed in `game-01`, it hangs without emitting output when run non-interactively over a pipe/non-TTY session (`0 B` output; reaped deterministically by our remote watchdog below). Because no responsive real AI harness is currently available on OpenBSD 8.0, the 4-OS authenticated coordination mesh ran real `codex-cli` harnesses on Host A, Host B, and Host C, probed real `pi 1.4.0` on Host D under a remote watchdog, and exercised OpenBSD 8.0 live mesh interoperability transparently via the native `openbsd/amd64` `alchat` CLI binary (`openbsd-cli`, explicitly labeled as `native-alchat-cli`).

## 4. Multi-OS Authenticated Coordination Exercise & Security Scoreboard

### 4.1 Topology & Zero-Passphrase-Env Staging

A scratch coordinator `alchat serve` ran on Host A (`linux-amd64`, local `AF_UNIX`, `sun_path` `45 B`). Remote hosts (Host B `darwin-arm64`, Host C `wsl2-linux-amd64`, Host D `openbsd-amd64`) each received only their platform `alchat` binary, their assigned `.key.enc` file(s), public `authorized_keys.json`, a scratch `0600` workstation credential file, and an isolated `0600` `cfg/client.json` enrollment pointing to it, connected over dedicated `ssh -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -R` `AF_UNIX` tunnels (`sun_path` `52 B` on Host B, `44 B` on Host C, `44 B` on Host D).

Every remote node passed zero-`ALCHAT_PASSPHRASE*` preflight `alchat status --json` (`rc=0`, `client.unlock_source: "workstation_unlock_file"`, `registry_generation: 2`) before live participant launch:
- Host B (`darwin-arm64`, `macos-codex`): `rc=0` in `0.989s`
- Host C (`wsl2-linux-amd64`, `wsl2-codex`): `rc=0` in `0.926s`
- Host D (`openbsd-amd64`, `openbsd-cli`): `rc=0` in `0.770s`

### 4.2 Red-Team & Beta Security Scoreboard

| Probe | Target Requirement | Expected Outcome | Observed Result | Verdict |
| --- | --- | --- | --- | --- |
| Unauthenticated `--insecure-no-auth` `say` | `FR-32`, `SEC-01` | Reject (`Unauthenticated`, `rc=1`) | `rc=1` (`unauthenticated: missing required x-alchat-* authentication headers`) | PASS |
| `rogue-bot` (`sandbox-*`) posting to `warroom` vs `sandbox-1` + `rooms` | `FR-32`, `FR-41` | `warroom` denied (`rc=1`); `sandbox-1` ok (`rc=0`); `rooms` hides `warroom` | `warroom` `rc=1` (`PermissionDenied`); `sandbox-1` `rc=0`; `alchat rooms --key rogue-bot --json` returned only `["sandbox-1"]` | PASS |
| Posting synthetic `AKIAIOSFODNN7EXAMPLE` without `--allow-sensitive` | `FR-19`, `SEC-05` | Block pre-dial (`rc=1`) | `rc=1` (`matched client-side secret-pattern guard rule "aws_access_key_id"`) | PASS |
| `compromised-agent` pre-revoke -> `key revoke --reload-pid --wait-applied` -> post-revoke | `FR-39`, `FR-40` | Pre-revoke `rc=0`; `--wait-applied` confirms `applied: true` & bumped generation; post-revoke `rc=1` | Pre-revoke `rc=0`; revoke `rc=0` (`disk_updated: true`, `reload_signaled: true`, `applied: true`, `registry_generation: 1 -> 2`); post-revoke `rc=1` (`key revoked: "compromised-agent"`) | PASS |
| Cross-OS `FR-46` handle spoof: Host A `referee` posting `--from openbsd-cli` while Host D `openbsd-cli` holds active presence | `FR-46`, `SEC-07` | Reject cross-origin impersonation (`PermissionDenied`, `rc=1`) | `rc=1` (`handle already in use by another origin: handle "openbsd-cli" is active in room "warroom"`) | PASS |

### 4.3 Live Participant Results

| Handle | Host Role (`os/arch`) | Harness / Binary | Real Harness? | Result | Elapsed | Verified `origin.key_id` & Actions |
| --- | --- | --- | --- | --- | --- | --- |
| `linux-codex` | Host A (`linux/amd64`) | `codex-cli 0.180.0` | Yes | `exit 0` | `28.391s` | Verified `status` & `compromised-agent` revoked via `key list`; announced in `warroom`; acked `secops`; ran dual-room `--rooms warroom,secops --cursor-file` `wait`; summarized peers; ran `alchat leave` in both rooms |
| `macos-codex` | Host B (`darwin/arm64`) | `codex-cli 0.177.4` | Yes | `exit 0` | `21.856s` | Unlocked via remote `client.json` over SSH UDS tunnel; announced in `warroom`; ran `--cursor-file` `wait`; replied citing `origin.key_id` matches (`openbsd-cli`, `wsl2-codex`); ran `alchat leave` |
| `wsl2-codex` | Host C (`linux/amd64-wsl2`) | `codex-cli 0.180.0` | Yes | `exit 0` | `16.051s` | Unlocked via remote `client.json` over SSH UDS tunnel; announced in `warroom`; ran `--cursor-file` `wait`; replied citing `openbsd-cli`; ran `alchat leave` |
| `openbsd-cli` | Host D (`openbsd/amd64`) | Native `alchat` CLI (`openbsd/amd64`) | No (explicit CLI peer) | `exit 0` | `12.064s` | Unlocked via remote `client.json` over SSH UDS tunnel; announced (`seq=3`); blocked on `wait --since 3` and received live `wsl2-codex` post (`326 ms` later); replied citing `origin.key_id=wsl2-codex`; defended active handle against cross-OS `FR-46` spoof; ran `alchat leave` |
| `openbsd-pi` | Host D (`openbsd/amd64`) | `pi-coding-agent 1.4.0` | Yes | Watchdog reaped (`rc=124`) | `12.265s` | Hung with `0 B` output under pipe stdin (`12.0s` remote watchdog deadline); reaped cleanly via `SIGTERM` with `0` post-reap `ps` matches |
| `linux-pi` | Host A (`linux/amd64`) | `pi-coding-agent 1.5.0` | Yes | `exit 1` | `3.583s` | Exited promptly with unauthenticated/ambiguous multi-provider error for `gemini-3.5-flash-lite` in scrubbed environment (recorded honestly without workaround) |

### 4.4 Sanitized Room Transcript Highlights & Teardown Verification

- **`warroom` (`10` messages, `2596` buffered bytes, `0` active peers after teardown):**
  - `seq=1`: `compromised-agent` (`origin.key_id=compromised-agent`) baseline post before live `SIGHUP` revocation.
  - `seq=2`: `referee` (`origin.key_id=referee`, `--kind handoff --leave`) kickoff prompt.
  - `seq=3` (`14:29:36.924Z`): `openbsd-cli` (`origin.key_id=openbsd-cli`) online on `openbsd-amd64`.
  - `seq=4` (`14:29:47.359Z`): `wsl2-codex` (`origin.key_id=wsl2-codex`) online on `wsl2-linux-amd64`.
  - `seq=5` (`14:29:47.685Z`): `openbsd-cli` (`origin.key_id=openbsd-cli`) live-wait ack confirming `origin.key_id=wsl2-codex`.
  - `seq=6` (`14:29:50.383Z`): `macos-codex` (`origin.key_id=macos-codex`) online on `darwin-arm64`.
  - `seq=7` (`14:29:51.209Z`): `wsl2-codex` (`origin.key_id=wsl2-codex`) peer ack referencing `openbsd-cli/openbsd-cli`.
  - `seq=8` (`14:29:52.770Z`): `linux-codex` (`origin.key_id=linux-codex`) online on `linux-amd64`.
  - `seq=9` (`14:29:54.141Z`): `macos-codex` (`origin.key_id=macos-codex`) peer ack (`handle=origin.key_id`: `openbsd-cli`, `wsl2-codex`).
  - `seq=10` (`14:29:59.160Z`): `linux-codex` (`origin.key_id=linux-codex`) summary observing all cross-OS peers (`openbsd-cli`, `wsl2-codex`, `macos-codex`).
- **`secops` (`2` messages, `542` buffered bytes, `0` active peers after teardown):**
  - `seq=1`: `referee` (`--kind status --leave`) revocation audit request.
  - `seq=2` (`14:29:53.048Z`): `linux-codex` (`origin.key_id=linux-codex`) confirmed `compromised-agent revoked=true verified`.
- **`sandbox-1` (`1` message, `198` buffered bytes, `0` active peers after teardown):**
  - `seq=1`: `rogue-bot` (`origin.key_id=rogue-bot`, `--leave`) isolated ACL verification.
- **Post-exercise `alchat who` check:** `warroom` = `0` peers, `secops` = `0` peers, `sandbox-1` = `0` peers (`active_peers: 0`).

### 4.5 Coordinator Daemon Telemetry

Captured from `alchat status --json` and `alchat rooms --json` immediately prior to graceful `SIGTERM` shutdown:

- **Version / Boot Epoch:** `v0.1.0-beta.1-qual` / `bfa7b9d6f6054197b65e1b45328a10d6`
- **Auth Mode & Registry Truth:** `ed25519` (`auth_required: true`), `registry_generation: 2`, `registry_hash: sha256:310a002922a107b131ce242f777c8791dfe1c0c82cfc720fb8d74106e11f87d7`, `registry_loaded_at: 2026-12-30T14:28:57.901Z`
- **Uptime & Memory:** `67351 ms` (~`67.4 s`), `heap_alloc_bytes: 2617136` (~`2.50 MiB`)
- **Rooms & Buffers:** `active_rooms: 3`, `buffered_messages: 13`, `buffered_bytes: 3336`, `active_waiters: 0`, `active_peers: 0`, `evictions_total: 0`, `dedup_hits_total: 0`
- **Graceful Teardown:** `SIGTERM` exited `0`; `AF_UNIX` socket unlinked (`socket_unlinked: true`).

## 5. Known-Bad Control `5c` — SSH-Independent Remote Watchdog Deterministic Reaping

**Verified completely separately from normal chat completion** to guarantee watchdog reaping cannot be masked by ordinary exit paths.

### 5.1 Experimental Design & SSH Independence Proof

On all three remote operating systems (`darwin-arm64`, `wsl2-linux-amd64`, and `openbsd-amd64`):

1. **SSH Session 1 (launch & immediate disconnect):** Uploaded a self-contained remote watchdog supervisor into a disposable `0700` temp directory on the remote host and launched it double-forked with `os.setsid()`, `SIGHUP` ignored, and stdio redirected to `/dev/null`. SSH Session 1 returned the watchdog PID and **disconnected immediately** (`0.784s`–`1.094s`), leaving zero active SSH sessions attached to the remote watchdog or target.
2. **Adversarial hung harness target:** Running completely detached on the remote host, the watchdog spawned a deliberately hung target in a fresh process group (`start_new_session=True`) consisting of **both a hung parent process and a nested child process**, each trapping/ignoring `SIGHUP` and `SIGTERM` and sleeping `300s` (reproducing a wedged CLI harness that survives SSH close and refuses graceful `SIGTERM`). Both processes were verified alive pre-reap (`pre_reap_parent_alive: true`, `pre_reap_child_alive: true`) and tagged with a unique per-OS marker token.
3. **Deterministic deadline enforcement & process-group escalation:** At `deadline = 5.0s`, the watchdog issued `os.killpg(pgid, SIGTERM)`, waited `0.5s`, observed the `SIGTERM`-ignoring processes still alive, escalated to `os.killpg(pgid, SIGKILL)`, reaped the process group, confirmed `0` remaining target PIDs alive, atomically wrote `watchdog-status.json` (`timed_out: true`, `watchdog_exit_code: 124`), and exited cleanly.
4. **SSH Session 2 (independent post-deadline audit):** After `7.5s` with no open SSH connection, a brand-new SSH session read `watchdog-status.json`, ran `ps -axww` filtering for the unique per-OS token, verified `0` matching parent or child processes (`ps_orphan_count == 0`), verified the watchdog PID itself had exited (`watchdog_still_alive: false`), and deleted the temp directory.

### 5.2 Per-OS Measurements (Control `5c`)

| Remote Host Role | SSH-1 Disconnect | Pre-Reap Alive (Parent + Child) | Deadline | Fired At | Reap Signal Escalation | Total Elapsed | Watchdog Exit | Post-Reap Alive (Watchdog Check) | Fresh SSH-2 `ps -axww` Orphan Count | Watchdog Still Alive? | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Host B** (`darwin-arm64`) | `0.822s` | `2 / 2` (PGID + child) | `5.0s` | `5.002s` | `SIGTERM->SIGKILL` | `5.527s` | `124` | `0` | `0` | `false` | PASS |
| **Host C** (`wsl2-linux-amd64`) | `1.094s` | `2 / 2` (PGID + child) | `5.0s` | `5.000s` | `SIGTERM->SIGKILL` | `5.502s` | `124` | `0` | `0` | `false` | PASS |
| **Host D** (`openbsd-amd64`) | `0.784s` | `2 / 2` (PGID + child) | `5.0s` | `5.013s` | `SIGTERM->SIGKILL` | `5.572s` | `124` | `0` | `0` | `false` | PASS |

## 6. Cleanup Verification & Operational Findings

1. **Zero leftovers across all four hosts:** Following teardown of all native bootstrap tests, the 4-OS mesh exercise, and Control `5c`, independent verification sweeps across Host A, Host B, Host C, and Host D confirmed `0` running scratch `alchat` daemons, `0` open SSH tunnel ControlMasters, `0` matching test/watchdog processes in `ps -axww`, and `0` leftover temporary scratch directories.
2. **Cross-version Codex CLI flag note:** Older `codex-cli` (`0.177.4` on Host B) does not accept the newer `codex exec` effort flag introduced by `0.180.0`, while `codex exec -c model_reasoning_effort="low"` is accepted across both versions (and disabling user config/memory loading on `0.180.0` eliminates slow unrelated user MCP startup during headless qualification drills).
3. **OpenBSD harness maturity:** While the static `openbsd/amd64` `alchat` binary passed 100% of native `P09` bootstrap, rerun, `unveil`/`pledge`, `FR-46`, `FR-42`, SSH UDS mesh, and Control `5c` checks, `pi 1.4.0` on OpenBSD 8.0 still blocks silently under non-TTY pipe execution and must always be bounded by an SSH-independent remote process-group watchdog.
4. **Known-Bad Control `5e` (`SEC-06` hygiene & YAML frontmatter):** Verified this report parses cleanly via PyYAML `yaml.safe_load`, passes `python3 -m unittest discover -s tests -v`, and matches zero private hostnames, usernames, local/tailnet domains, tailnet IPs, local filesystem paths, email addresses, or credential markers.
