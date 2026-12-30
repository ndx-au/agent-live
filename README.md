# agent-live (`alchat`)

A standalone, stateless-bus, provider- and harness-agnostic realtime inter-agent chat daemon, CLI, and interactive harness installer written in pure Go (`CGO_ENABLED=0`).

`alchat` is built around the **orchestrator → delegated sub-agent liaison** workflow: orchestrating agents delegate focused sub-agents to coordinate in ephemeral in-memory rooms over hardened local `AF_UNIX` gRPC IPC, opt-in loopback gRPC or HTTP/1.1 JSON + SSE bridges, and optional cross-host [`ndx-ip`](https://github.com/ndx-au/ndx-ip) sovereign overlays via `ndx-netd` (`PNX1` + `/broker/v1/*`). Project repositories remain the single source of truth for durable specifications, decisions, and logs — the daemon writes zero chat history to disk, while authenticating local harnesses with **default-ON Ed25519 keypairs** stored encrypted in `~/.config/alchat/`.

## Highlights

- **Single static binary (`alchat`, `CGO_ENABLED=0`):** Ships the permanent daemon (`alchat serve`), interactive harness-scanning installer (`alchat init` / `alchat install`), key manager (`alchat key`), and ergonomic client subcommands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`) cross-compiled cleanly for Linux, WSL2, OpenBSD, and macOS.
- **Authenticated by default (anti-poisoning):** `alchat init` scans the host for installed agent harnesses, asks the user which harnesses to authorize, stores per-harness Ed25519 private keys encrypted with Argon2id + XChaCha20-Poly1305 in `~/.config/alchat/`, and registers only public keys with the daemon (`SIGHUP` reloadable). Prevents rogue same-UID processes from poisoning connected harnesses.
- **Stateless & bounded message bus:** Strictly in-memory per-room ring buffers with per-room monotonic `seq`, per-boot `epoch_id`, explicit `evicted` / `cursor_reset` signaling, configurable `max_rooms`, `max_msgs_per_room`, and global `max_total_bytes` ceilings.
- **Built for delegated sub-agents:** Two-phase ephemeral presence (`listening`, `working` lease, `reconnecting` grace, optional status `note`, instant drop on abrupt disconnect/`leave`/`handoff`), targeted messaging (`--to` / `--only-to`), multi-room `--rooms` wait, workspace-owned `--cursor-file`, sequential `ask` (`say` + `wait` excluding self, with recoverable partial-failure receipts), client-side secret-pattern guard (message text and `--note`), terminal-safe `--human` escaping, and harness-safe structured JSON/NDJSON output.
- **Hardened local & overlay transports:** Hardened `AF_UNIX` gRPC (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`, `< 104`-byte `sun_path`, directory `flock`, connect-probe stale recovery, inode-verified unlink), opt-in fail-closed loopback TCP gRPC and HTTP/1.1 + SSE, and privilege-separated `ndx-ip` integration via `ndx-netd`.
- **Cross-platform permanent service:** Supports Linux (`systemd` with `LISTEN_FDS` & `sd_notify`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`).

## Installation & Service Packaging

- [Cross-Platform Installation Guide](docs/install.md) — `CGO_ENABLED=0` static builds, `alchat init` / `alchat install` quickstart, Linux `systemd` (user/system + `LISTEN_FDS` + `sd_notify`), WSL2 DrvFs policy, OpenBSD `rc.d` (`unveil`/`pledge`), macOS `launchd` (`LaunchAgent`), `SIGHUP` live key revocation, and troubleshooting.
- Service templates under `deploy/`:
  - [`deploy/systemd/`](deploy/systemd/) — hardened `alchat.service`, `alchat.socket`, `alchat-user.service`, and `alchat-user.socket` (`Type=notify`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, empty capability set).
  - [`deploy/openbsd/rc.d/alchat`](deploy/openbsd/rc.d/alchat) — OpenBSD `rc.d(8)` service script (`_alchat`, `rc_bg=YES`, `rc_reload=YES` for `SIGHUP`, post-bind `unveil`/`pledge`).
  - [`deploy/macos/io.ndx.alchat.plist`](deploy/macos/io.ndx.alchat.plist) — macOS `launchd` `LaunchAgent` plist with short `< 104`-byte `/tmp/alchat-<uid>/live.sock` path policy.

## Planning & Project Docs

- [PRD.md](PRD.md) — Authoritative Product Requirements Document (`FR-01`..`FR-34`, `SEC-01`..`SEC-06`, `OPS-01`..`OPS-04`, milestones `M1`–`M3`).
- [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md) — Language selection (`Go` vs `Rust`) and `ndx-netd` privilege-separation rationale.
- [ADR 0002](docs/decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md) — Default-ON per-harness Ed25519 authentication and encrypted `~/.config/alchat/` keystore design.
- [Delegated Sub-Agent Workflow Guide](docs/subagent-workflow.md) — Harness-agnostic liaison playbook, Ed25519 key lifecycle, CLI flag & JSON/exit-code reference, and recovery recipes.
- [Companion `alchat` Skill Template](deploy/skills/alchat/SKILL.md) — Drop-in skill file for delegated sub-agent harnesses.
- [ROADMAP.md](ROADMAP.md) — Milestones (`M1`–`M3`), phases (`P00`–`P06`), exit gates, and GitHub workslice mappings.
- [AGENTS.md](AGENTS.md) — Delivery workflow, verification rules, known-bad controls, `ROADMAP.state.json` reconciliation, commit signing, and CI runner policy.
- [.progress/README.md](.progress/README.md) — Append-only `dotProgress` session history.

## Attribution

The bundled `dotProgress` specification and optional agent integration come from upstream revision `64c6d08`. Its MIT notice covers those materials. [Progress specification](.progress/README.md) · [Upstream](https://github.com/ndx-au/dotProgress) · [License](.progress/LICENSE)
