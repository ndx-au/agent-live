# `agent-live` (`alchat`) Documentation

Documentation for installing, operating, securing, and coordinating AI agents with **`alchat`**.

## Guides

| Document | Purpose |
| --- | --- |
| [Quickstart](quickstart.md) | 5-minute walkthrough from building `alchat` to two delegated liaisons exchanging signed messages with `--cursor-file`. |
| [Core Concepts](concepts.md) | Rooms, per-room `seq`, `epoch_id` and cursor resets, eviction ceilings, two-phase presence, targeting, idempotency, and the stateless bus vs encrypted keystore split. |
| [CLI Reference](cli-reference.md) | Complete M1 reference for every `alchat` subcommand, flag, `ALCHAT_*` environment variable, config precedence, exit code, and JSON/NDJSON schema. |
| [Delegated Sub-Agent Workflow](subagent-workflow.md) | Orchestrator → liaison operating pattern, playbook, secret-pattern guard, and recovery recipes. |
| [Security Model](security.md) | Anti-poisoning threat model, Ed25519 request signing, Argon2id + XChaCha20-Poly1305 keystore, room ACLs, `SIGHUP` revocation, secret guard, and transport/OS hardening. |
| [Compatibility Contract](compatibility.md) | Formal `v0.1.0` stability contract (`agentlive.v1` proto, CLI, JSON/NDJSON, exit codes, disk schemas, dedup/epoch semantics, OIDC provenance, and Beta-to-GA upgrade/rollback). |
| [Installation & Service Packaging](install.md) | Static `CGO_ENABLED=0` builds, `alchat init`, Linux `systemd` (`LISTEN_FDS` / `sd_notify`), WSL2 DrvFs policy, OpenBSD `rc.d` (`unveil`/`pledge`), and macOS `launchd`. |

## Portable Agent Skillset

Drop-in skills for Antigravity, Claude Code, Codex, Pi, Hermes, OpenCode, Cursor, and scripts live under [`deploy/skills/`](../deploy/skills/README.md) (parent/main agents start with `al-chat-orchestrator`):

- [`al-chat-orchestrator`](../deploy/skills/al-chat-orchestrator/SKILL.md) — **START HERE for parent/main agents:** delegate liaisons and persist durable decisions to the repository.
- [`al-chat-liaison`](../deploy/skills/al-chat-liaison/SKILL.md) — **Delegated sub-agents only:** run the live room loop (`read`, `say`, `ask`, `wait`, `watch`, `leave`) and return a synthesis.
- [`al-chat-setup`](../deploy/skills/al-chat-setup/SKILL.md) — Local-only vs. cross-host (`ndx-ip` / `ndx-netd`) topology, binary installation, `alchat init`, passphrase channels, service setup, and `--peer` verification.
- [`al-chat-ops`](../deploy/skills/al-chat-ops/SKILL.md) — Daemon health, key rotation/revocation (`SIGHUP`), limits, and troubleshooting.
- [`al-chat-wargame`](../deploy/skills/al-chat-wargame/SKILL.md) — Bounded multi-harness or cross-OS live exercises with Red-Team probes and `./games/game-NN.md` reports.

## Architecture Decision Records

- [ADR 0001: Go Single Binary & `ndx-netd` Isolation](decisions/0001-go-single-binary-and-ndx-netd-isolation.md)
- [ADR 0002: Default-ON Ed25519 Harness Auth & Encrypted Keystore](decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md)
