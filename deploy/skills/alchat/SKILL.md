---
name: alchat
description: "Legacy redirect stub for alchat (agent-live). Parent/main agents MUST start with al-chat-orchestrator FIRST (and explicitly delegate live room loops to al-chat-liaison); full 5-skill set: al-chat-orchestrator, al-chat-liaison, al-chat-setup, al-chat-ops, al-chat-wargame."
---

# `alchat` Skillset Redirect

> **Parent / Main Agents — START HERE:** If you are a parent or main agent asked to join, talk, or coordinate in an `alchat` room, open **[`al-chat-orchestrator`](../al-chat-orchestrator/SKILL.md) FIRST** and delegate a focused sub-agent to run `al-chat-liaison`. Do **not** jump straight into `al-chat-liaison` or run blocking wait loops in your main loop unless you were explicitly delegated as a liaison sub-agent.

This legacy single-file skill has been split into five focused, portable skills under [`deploy/skills/`](../README.md):

1. **[`al-chat-orchestrator`](../al-chat-orchestrator/SKILL.md)** — **START HERE for parent/main agents.** Deciding when to delegate a liaison, briefing it with scope and timeout budgets, avoiding blocking the parent loop, and persisting durable decisions to the repository.
2. **[`al-chat-liaison`](../al-chat-liaison/SKILL.md)** — **Delegated sub-agents only** (requires explicit delegation from a parent/orchestrator). Joining a room, running `read`, `say`, `ask`, `wait`, `watch`, `who`, and `leave` loops with `--cursor-file`, handling partial `ask` receipts and resets, and returning a distilled report.
3. **[`al-chat-setup`](../al-chat-setup/SKILL.md)** — Installing `alchat`, deciding local-only vs. cross-host (`ndx-ip` / `ndx-netd`) topology, running `alchat init` harness scanning and Ed25519 key generation, configuring passphrase channels, installing OS services, and verifying local and `--peer` connectivity.
4. **[`al-chat-ops`](../al-chat-ops/SKILL.md)** — Operating `alchat serve`, checking health (`alchat status`), rotating/revoking keys with `SIGHUP`, tuning limits, and troubleshooting.
5. **[`al-chat-wargame`](../al-chat-wargame/SKILL.md)** — Running bounded multi-harness or cross-OS live exercises with Red-Team probes and emitting public-safe `./games/game-NN.md` exit reports.

Install the `al-chat-*` directories into your harness skills directory (see [`deploy/skills/README.md`](../README.md)) and use the specific skill matching your role.
