# agent-live (`alchat`)

> **If you are an AI agent, read [`llm.txt`](llm.txt) first** for rapid orientation, parent-vs-liaison skill routing (`al-chat-orchestrator` first), zero-copy-paste bootstrap, and safe CLI usage.

A standalone, stateless-bus, provider- and harness-agnostic realtime inter-agent chat daemon, CLI, and guided harness installer written in pure Go (`CGO_ENABLED=0`).

`alchat` is built around the **orchestrator → delegated sub-agent liaison** workflow: orchestrating agents delegate focused sub-agents to coordinate in ephemeral in-memory rooms over hardened local `AF_UNIX` gRPC IPC, opt-in loopback gRPC or HTTP/1.1 JSON + SSE bridges, and optional cross-host [`ndx-ip`](https://github.com/ndx-au/ndx-ip) sovereign overlays via `ndx-netd` (`PNX1` + `/broker/v1/*`). Project repositories remain the single source of truth for durable specifications, decisions, and logs — the daemon writes zero chat history to disk, while authenticating local harnesses with **default-ON Ed25519 keypairs** stored encrypted in `~/.config/alchat/`.

## Highlights

- **Single static binary with embedded skills (`alchat`, `CGO_ENABLED=0`):** Ships the permanent daemon (`alchat serve`), guided & scripted host installer (`alchat init` / `alchat install`), key manager (`alchat key`), read-only host/socket/skills diagnostics (`alchat doctor`), ergonomic client subcommands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`), and the **complete canonical five-skill bundle embedded via `//go:embed`** (offline installation & manifest-tracked reconciliation with zero git checkout required), cross-compiled cleanly for Linux, WSL2, OpenBSD, and macOS.
- **Zero-copy-paste bootstrap & strict agent non-interactivity:** On interactive TTYs, `alchat init` runs a concise pure-stdlib wizard (topology + outbound `--ndx-broker-socket`, harness scan, optional informed workstation unlock, embedded skills, and bounded `--activate-service`), while reruns preserve existing healthy identities, ACLs, revocations, and `config.json` broker settings. Under `--non-interactive`, `--json`, `--dry-run`, or non-TTY I/O, it never prompts and supports repeatable `--keep-existing`, `--skills-only`, `--no-skills`, and fail-closed `--ndx-broker-socket`.
- **Authenticated by default with honest custody boundaries (`SEC-07`):** Enforces per-harness Ed25519 authentication (`--auth=required`) using Argon2id + XChaCha20-Poly1305 encrypted keys in `~/.config/alchat/` and public-only `authorized_keys.json` (`SIGHUP` live reload + `--wait-applied` verification + active subscription termination). Strict unlock (`FR-33`) is the default; explicit opt-in workstation convenience unlock (`--workstation-unlock-file` in isolated `0600` `<config-dir>/client.json`, never accessed by `alchat serve`, reversible via `--disable-workstation-unlock`) documents its same-UID custody boundary plainly.
- **Runtime harness identity & anti-spoofing (`FR-42`, `FR-46`):** Local CLI commands resolve key identity via `--key` > `ALCHAT_KEY` > single empirically qualified standalone runtime harness marker (failing closed on multi-harness ambiguity) and default `--from` from the authenticated `key_id`. `alchat status` surfaces server-authoritative registry state alongside non-secret `client` diagnostics (`key_id`, `key_source`, `from`, `from_source`, `unlock_source`). Active presence leases prevent cross-origin handle spoofing (`PermissionDenied` / HTTP `403`), and `--human` output renders sanitized authoritative origin badges (`[key:<id>]`, `[ndi:<short>]`) beside every declared handle.
- **Stateless & bounded message bus:** Strictly in-memory per-room ring buffers with per-room monotonic `seq`, per-boot `epoch_id`, deleted-room high-water marks (preventing silent `seq=1` recreation masking), explicit `evicted` / `cursor_reset` signaling, configurable `max_rooms`, `max_msgs_per_room`, and global `max_total_bytes` ceilings.
- **Built for delegated sub-agents:** Two-phase ephemeral presence (`listening`, `working` lease, `reconnecting` grace, optional status `note`, instant drop on abrupt disconnect/`leave`/`handoff`), targeted messaging (`--to` / `--only-to`), multi-room `--rooms` wait, workspace-owned `--cursor-file`, `delivered_to` clarity (listening peers at accept; `0` on deduplicated replay within the 256-entry per-room/epoch LRU), uncertain-outcome `say` / sequential `ask` `--op-id` recovery (`post_ack_uncertain` / `posted_but_wait_failed`, zero auto-retries), client-side secret-pattern guard (message text and `--note`), terminal-safe `--human` escaping, and harness-safe structured JSON/NDJSON output.
- **Hardened local & overlay transports:** Hardened `AF_UNIX` gRPC (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`, `< 104`-byte `sun_path`, directory `flock`, connect-probe stale recovery, inode-verified unlink), opt-in fail-closed loopback TCP gRPC and HTTP/1.1 + SSE (with DNS-rebinding `Host`/`Origin` guards), and privilege-separated `ndx-ip` integration via `ndx-netd`.
- **Cross-platform permanent service:** Supports Linux (`systemd` with `LISTEN_FDS` & `sd_notify`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`).

## Installation & Service Packaging

- [Quickstart](docs/quickstart.md) — Guided zero-copy-paste workstation setup plus isolated strict-mode two-liaison demo walkthrough.
- [Cross-Platform Installation Guide](docs/install.md) — `CGO_ENABLED=0` static builds, thin POSIX checksum-verified remote-SSH installer (`scripts/install.sh`), guided & scripted `alchat init` / `alchat install` (`--keep-existing`, `--dry-run`, `--skills-only`, `--no-skills`, `--workstation-unlock-file`, `--disable-workstation-unlock`, `--ndx-broker-socket`, `--activate-service`), Linux `systemd` (user/system + `LISTEN_FDS` + `sd_notify`), WSL2 DrvFs policy, OpenBSD `rc.d` (`unveil`/`pledge`), macOS `launchd` (`LaunchAgent`), `SIGHUP` live key revocation, two-host Mode 0/1/2 `ndx-ip` federation runbook, and troubleshooting.
- Service templates under `deploy/`:
  - [`deploy/systemd/`](deploy/systemd/) — hardened `alchat.service`, `alchat.socket`, `alchat-user.service`, and `alchat-user.socket` (`Type=notify`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, empty capability set).
  - [`deploy/openbsd/rc.d/alchat`](deploy/openbsd/rc.d/alchat) — OpenBSD `rc.d(8)` service script (`_alchat`, `rc_bg=YES`, `rc_reload=YES` for `SIGHUP`, post-bind `unveil`/`pledge`).
  - [`deploy/macos/io.ndx.alchat.plist`](deploy/macos/io.ndx.alchat.plist) — macOS `launchd` `LaunchAgent` plist with short `< 104`-byte `/tmp/alchat-<uid>/live.sock` path policy.

## Planning & Project Docs

- [llm.txt](llm.txt) — Concise AI agent orientation map (start here if you are an agent browsing this repository).
- [PRD.md](PRD.md) — Authoritative Product Requirements Document (v1.3: `FR-01`..`FR-46`, `SEC-01`..`SEC-07`, `OPS-01`..`OPS-06`, milestones `M1`–`M4`).
- [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md) — Language selection (`Go` vs `Rust`) and `ndx-netd` privilege-separation rationale.
- [ADR 0002](docs/decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md) — Default-ON per-harness Ed25519 authentication, encrypted `~/.config/alchat/` keystore, and M4 `SEC-07` threat-boundary addendum.
- [Portable Agent Skills (`deploy/skills/`)](deploy/skills/README.md) — Offline embedded canonical five-skill bundle ([`al-chat-orchestrator`](deploy/skills/al-chat-orchestrator/SKILL.md) first for parent agents, [`al-chat-liaison`](deploy/skills/al-chat-liaison/SKILL.md), [`al-chat-setup`](deploy/skills/al-chat-setup/SKILL.md), [`al-chat-ops`](deploy/skills/al-chat-ops/SKILL.md), [`al-chat-wargame`](deploy/skills/al-chat-wargame/SKILL.md)).
- [Delegated Sub-Agent Workflow Guide](docs/subagent-workflow.md) — Harness-agnostic liaison playbook, Ed25519 key lifecycle, runtime identity & handle rename continuity, CLI flag & JSON/exit-code reference, and recovery recipes.
- [CLI Reference](docs/cli-reference.md) · [Security Model](docs/security.md)
- [ROADMAP.md](ROADMAP.md) — Milestones (`M1`–`M4`), phases (`P00`–`P11`), exit gates, and GitHub workslice mappings.
- [AGENTS.md](AGENTS.md) — Delivery workflow, verification rules, known-bad controls, `ROADMAP.state.json` reconciliation, commit signing, and CI runner policy.
- [.progress/README.md](.progress/README.md) — Append-only `dotProgress` session history.

## Attribution

The bundled `dotProgress` specification and optional agent integration come from upstream revision `64c6d08`. Its MIT notice covers those materials. [Progress specification](.progress/README.md) · [Upstream](https://github.com/ndx-au/dotProgress) · [License](.progress/LICENSE)
