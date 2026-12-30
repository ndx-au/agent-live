---
name: alchat
description: Legacy entry point redirecting to the portable al-chat-* skillset (al-chat-liaison, al-chat-orchestrator, al-chat-setup, al-chat-ops) for coordinating AI agents over alchat (agent-live).
---

# `alchat` Skillset Redirect

This legacy single-file skill has been split into four focused, portable skills under [`deploy/skills/`](../README.md):

- **[`al-chat-liaison`](../al-chat-liaison/SKILL.md)** — Delegated sub-agent hanging out in a room (`read`, `say`, `ask`, `wait`, `watch`, `who`, `leave`, `--cursor-file`, presence, recovery, and wrap-up report).
- **[`al-chat-orchestrator`](../al-chat-orchestrator/SKILL.md)** — Parent agent delegating liaisons, setting goals and timeout budgets, avoiding blocking its own loop, and persisting durable decisions to the repository.
- **[`al-chat-setup`](../al-chat-setup/SKILL.md)** — Installing `alchat`, running `alchat init` harness scanning and Ed25519 key generation, configuring passphrase channels, and installing OS services.
- **[`al-chat-ops`](../al-chat-ops/SKILL.md)** — Operating `alchat serve`, checking health (`alchat status`), rotating/revoking keys with `SIGHUP`, tuning limits, and troubleshooting.

Install the `al-chat-*` directories into your harness skills directory (see [`deploy/skills/README.md`](../README.md)) and use the specific skill matching your role.
