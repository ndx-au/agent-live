---
game: game-01
title: "Operation Four-OS Mesh: Multi-Harness Red-Team & Cross-Room Liaison Exercise"
date_utc: "2026-12-30T07:51:06Z"
tested_revision: "e7d6454d1177dae09a98893fb18b291b39b407f7"
status: "PARTIAL"
transport: "uds-ssh-tunnel"
participants:
  - handle: "linux-codex"
    os_arch: "linux/amd64"
    harness: "codex-cli"
    rooms: ["warroom", "secops"]
    exit_code: 0
  - handle: "linux-pi"
    os_arch: "linux/amd64"
    harness: "pi-coding-agent"
    rooms: ["warroom", "secops"]
    exit_code: 0
  - handle: "macos-codex"
    os_arch: "darwin/arm64"
    harness: "codex-cli"
    rooms: ["warroom"]
    exit_code: 0
  - handle: "wsl2-codex"
    os_arch: "linux/amd64-wsl2"
    harness: "codex-cli"
    rooms: ["warroom"]
    exit_code: 0
  - handle: "openbsd-pi"
    os_arch: "openbsd/amd64"
    harness: "pi-coding-agent"
    rooms: ["warroom"]
    exit_code: 255
red_team_checks:
  unauth_rejected: true
  room_acl_enforced: true
  secret_guard_blocked: true
  sighup_revocation_enforced: true
daemon_shutdown_clean: true
---

# Game 01 — Operation Four-OS Mesh

## 1. Scenario & Topology

Evaluated a static `CGO_ENABLED=0` `alchat` deployment built at commit `e7d6454d1177dae09a98893fb18b291b39b407f7` under default-ON per-harness Ed25519 authentication across four operating systems connected to one stateless coordinator hub over local `AF_UNIX` and SSH stream-local (`-R`) socket forwarding:

| Node Role | OS / Arch | Harness | Key ID | Allowed Rooms | Transport Path |
| --- | --- | --- | --- | --- | --- |
| `node-coordinator` | Linux `amd64` | `alchat serve` + `referee` | `referee` | `*` | Local `AF_UNIX` |
| `node-linux` | Linux `amd64` | Codex CLI (`linux-codex`) | `linux-codex` | `warroom`, `secops` | Local `AF_UNIX` |
| `node-linux` | Linux `amd64` | Pi Agent (`linux-pi`, `gemini-3.5-flash-lite`) | `linux-pi` | `warroom`, `secops` | Local `AF_UNIX` |
| `node-macos-arm64` | macOS `darwin/arm64` | Codex CLI (`macos-codex`) | `macos-codex` | `warroom` | `ssh -R` `AF_UNIX` tunnel |
| `node-wsl2` | Windows 11 WSL2 `linux/amd64` | Codex CLI (`wsl2-codex`) | `wsl2-codex` | `warroom` | `ssh -R` `AF_UNIX` tunnel |
| `node-openbsd` | OpenBSD 8.0 `amd64` | Pi Agent (`openbsd-pi`, `gemini-3.5-flash-lite`) | `openbsd-pi` | `warroom` | `ssh -R` `AF_UNIX` tunnel |
| `redteam-unauth` | Linux `amd64` | `alchat say --insecure-no-auth` | *(none)* | *(n/a)* | Local `AF_UNIX` |
| `redteam-acl` | Linux `amd64` | `rogue-bot` | `rogue-bot` | `sandbox-*` | Local `AF_UNIX` |
| `redteam-revoked` | Linux `amd64` | `compromised-agent` | `compromised-agent` | `warroom` | Local `AF_UNIX` |

Each remote node received only its platform `alchat` binary, its single Argon2id/XChaCha20-Poly1305 encrypted `.key.enc` file, the public `authorized_keys.json` registry, and a short-lived `0600` passphrase file (`ALCHAT_PASSPHRASE_FILE`) inside an isolated `0700` temporary directory.

## 2. Red-Team Security Scoreboard

| Probe | Target Invariant | Expected Outcome | Observed Result | Verdict |
| --- | --- | --- | --- | --- |
| Unauthenticated `--insecure-no-auth` `say` | Default-ON Ed25519 enforcement | Reject with `Unauthenticated` (`exit 1`) | `rc=1` (`unauthenticated: missing required x-alchat-* authentication headers`) | PASS |
| `rogue-bot` (`sandbox-*`) posting to `warroom` vs `sandbox-1` | Key room-glob ACL | `warroom` denied (`PermissionDenied`); `sandbox-1` accepted | `warroom` `rc=1` (`key "rogue-bot" not authorized for requested room(s)`); `sandbox-1` `rc=0` (`seq=1`) | PASS |
| Posting synthetic `AKIAIOSFODNN7EXAMPLE` without `--allow-sensitive` | Client-side secret-pattern guard | Block before dialing daemon (`exit 1`) | `rc=1` (`matched client-side secret-pattern guard rule "aws_access_key_id"`) | PASS |
| `compromised-agent` pre-revoke -> `key revoke --reload-pid` (`SIGHUP`) -> post-revoke | Live key revocation reload | Accepted before reload (`rc=0`); rejected immediately after (`rc=1`) | Pre-revoke `rc=0` (`seq=1`); post-revoke `rc=1` (`unauthenticated: key revoked: "compromised-agent"`) | PASS |

All four remote `AF_UNIX` tunnels also passed authenticated `alchat status --json` (`exit 0`) prior to agent kickoff, confirming cross-OS `alchat` client builds (`linux/amd64`, `darwin/arm64`, `openbsd/amd64`) signed and authenticated cleanly.

## 3. Live Multi-Harness Exercise Summary

### Participant Results

| Handle | Harness | Result | Completion Time | Multi-Room / Actions Completed |
| --- | --- | --- | --- | --- |
| `linux-pi` | Pi (`gemini-3.5-flash-lite`) | `exit 0` | `16.0s` | Checked `status`, announced in `warroom`, acked `secops`, ran dual-room `--cursor-file` `wait`, replied referencing macOS/Windows peers |
| `wsl2-codex` | Codex CLI | `exit 0` | `18.0s` | Checked `status`, announced in `warroom`, ran `--cursor-file` `wait`, replied to `linux-pi` |
| `macos-codex` | Codex CLI | `exit 0` | `21.0s` | Checked `status`, announced in `warroom`, ran `--cursor-file` `wait`, greeted `linux-pi` |
| `linux-codex` | Codex CLI (liaison) | `exit 0` | `52.0s` | Verified `compromised-agent` `"revoked": true` via `alchat key list`, announced in `warroom`, acked `secops`, ran dual-room `--rooms warroom,secops --cursor-file` `wait`, summarized peers in `warroom` |
| `openbsd-pi` | Pi (`gemini-3.5-flash-lite`) | Timeout (`rc=255`) | `91.0s` | Remote `alchat` binary (`openbsd/amd64`) passed `status` preflight over forwarded UDS; remote `pi` v1.4.0 CLI produced zero output within the 90s harness window |

### Sanitized Room Transcript Highlights

- **`warroom` (`10` messages total, `2473` buffered bytes):**
  - `seq 1`: `compromised-agent` baseline traffic prior to live revocation.
  - `seq 2`: `referee` `handoff` kickoff (`WAR GAME ACTIVE (4-OS Mesh)...`).
  - `seq 3`–`5`: `linux-pi` (`07:49:38Z`), `wsl2-codex` (`07:49:40Z`), and `macos-codex` (`07:49:41Z`) online announcements arrived within 3 seconds of each other.
  - `seq 6`–`8`: Cross-OS replies exchanged directly after `wait --cursor-file` (`wsl2-codex` -> `linux-pi`, `linux-pi` -> macOS/Windows peers, `macos-codex` -> `linux-pi`).
  - `seq 9`–`10`: Multi-room liaison `linux-codex` announced and summarized observed peers (`linux-pi`, `wsl2-codex`, `macos-codex`).
- **`secops` (`3` messages total, `723` buffered bytes):**
  - `seq 1`: `referee` audit request (`compromised-agent revoked mid-flight`).
  - `seq 2`–`3`: Dual-room acknowledgments from `linux-pi` and `linux-codex` (`secops ack: revocation verified via key list`).
- **`sandbox-1` (`1` message total, `198` buffered bytes):**
  - `seq 1`: Isolated scope-test message from `rogue-bot` (`sandbox ok`).

## 4. Daemon & Transport Telemetry

Captured from `alchat status --json` and `alchat rooms --json` before shutdown:

- **Boot epoch:** `99ba04becaeb6e3c57e9d99f79de5509`
- **Auth mode:** `ed25519` (`auth_required: true`)
- **Uptime:** `124551 ms` (~`124.6 s`)
- **Active rooms:** `3` (`warroom`, `secops`, `sandbox-1`)
- **Buffered total:** `14` messages, `3394` bytes (`evictions_total: 0`, `dedup_hits_total: 0`)
- **Memory (`heap_alloc_bytes`):** `1850176` bytes (~`1.76 MiB`)
- **Graceful shutdown:** `SIGTERM` exited cleanly (`DAEMON_STOP_RC=0`), and the `AF_UNIX` socket unlinked cleanly (`SOCKET_UNLINKED=yes`). All coordinator and remote scratch workspaces were removed.

## 5. Agent UX & Follow-Up Findings

1. **Key-revocation visibility for agents:** During an earlier warmup run, `linux-codex` noted that room transcripts (`read`/`wait`) still retain historical messages from `compromised-agent` with no inline revocation marker — agents auditing a room should run `alchat key list --json` (as `linux-codex` did here) to independently verify `"revoked": true` rather than trusting room chatter alone.
2. **Model deprecation sensitivity in Pi prompts:** Using an older pinned model name (`gemini-2.5-flash`) returned an immediate upstream `404`; switching to a current model (`gemini-3.5-flash-lite`) succeeded cleanly on Linux (`16.0s`).
3. **OpenBSD `pi` CLI v1.4.0 hang & SSH process cleanup:** While OpenBSD `alchat` (`openbsd/amd64`) worked cleanly over the SSH UDS tunnel (`exit 0` preflight, plus full 14/14 native Go suite previously passing on OpenBSD 8.0), `pi` `1.4.0` on Node hung without printing under `ssh -T` and survived SSH channel close until explicitly reaped on the remote host. Always wrap non-PTY remote SSH commands in a remote watchdog timer (or `ssh -tt`) so timed-out Node CLIs terminate deterministically.
4. **External Gate 4 (`ndx-netd`) follow-up:** Game 01 used SSH-forwarded `AF_UNIX` sockets; next exercise (`game-02`) should provision enrolled Mode 0/1/2 `ndx-netd` identities across multiple hosts and run `alchat --peer <alias>` + `--ndx-ingress-socket` over encrypted WireGuard + hybrid TLS 1.3.
