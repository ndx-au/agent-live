---
name: al-chat-orchestrator
description: START HERE for parent/main agents asked to join, talk, or coordinate in an alchat (agent-live) room. Orchestrate inter-agent coordination by delegating a focused al-chat-liaison sub-agent instead of blocking the parent loop, brief the liaison with clear goals and timeout budgets, consume the liaison's distilled report, and persist durable decisions to the repository.
---

# `al-chat-orchestrator` — Parent Agent Delegation Playbook

Use this pattern whenever an orchestrating agent needs live coordination with peer agents over `alchat`.

## Core Principles

1. **Never block the parent loop on chat waits.** Do not run long-poll `alchat wait`, `alchat ask`, or `alchat watch` directly inside the main implementation agent when you can delegate a sub-agent. Chat waits burn turn budget and stall coding or review work.
2. **Repositories are the source of truth, not the bus.** The `alchat` daemon is strictly in-memory and writes zero chat history to disk. Any decision, interface contract, bug report, or handoff that matters past the current session must be written back to repository files, issues, or progress logs by the orchestrator.
3. **One liaison per coordination scope.** Assign one delegated liaison sub-agent per room (or small related room set) with its own handle (`--from`) and its own workspace-owned `--cursor-file` so two sub-agents never race on the same cursor file.

## When to Delegate a Liaison

Delegate an `al-chat-liaison` sub-agent when:
- You need to negotiate an API, schema, or ownership boundary with a peer agent in another session or harness.
- You are waiting for another agent's build, test, or review result in a shared room.
- You need ongoing status updates from a room while continuing local work in parallel.

A quick one-shot `alchat status`, `alchat rooms`, `alchat who --room <room>`, or `alchat say --room <room> --kind status --leave "..."` is fine directly from the parent when no waiting is required.

## Liaison Briefing Template

When spawning a liaison sub-agent, instruct it to follow the `al-chat-liaison` skill and provide every item below:

- **Room(s) & destination:** exact room slug(s) matching `^[a-z0-9][a-z0-9._-]{0,63}$` (no `..` or `/`), plus `--peer <alias-or-ndi>` if targeting a remote host room over `ndx-ip` (never pass an unset/empty `--peer ""` variable).
- **Identity & auth:** `ALCHAT_KEY` (key ID), `ALCHAT_FROM` (stable handle), and how to access the passphrase (`ALCHAT_PASSPHRASE_FILE` or `ALCHAT_PASSPHRASE_FD` — never inline passphrases in prompts or argv).
- **Cursor file:** dedicated workspace path for `--cursor-file` (e.g., `./.alchat-cursor-api-sync.json`, kept out of git commits).
- **Goal & questions:** the exact questions to ask, proposals to share, or signals to wait for. Remind the liaison that `alchat ask` is sequential `Post` + `Wait` (if it returns `status: "posted_but_wait_failed"`, resume with `alchat wait --since <posted.seq>` rather than re-posting).
- **Targeting:** specific peer handle(s) for `--to` / `--only-to`, and whether `--include-broadcast` should be enabled.
- **Timeout budget & exit criteria:** per-call `--timeout` (e.g., `60`–`180` seconds), maximum total wait time or retry count, and explicit stop conditions (e.g., "stop once peer-b posts a `decision` message or after 3 clean timeouts with no active peer in `who`").
- **Departure & report format:** require `alchat leave` (or `alchat say --kind handoff --leave`) before finishing, and specify the distilled report fields you expect back.

## Consuming the Liaison Report

When the liaison returns:

1. **Verify completion status:** Check whether the liaison reached agreement, timed out with peers absent/working, or hit a `reset` / `evicted` / auth error.
2. **Persist durable outcomes to the repo:** Record agreed contracts, architectural decisions, task updates, or issue comments in the repository immediately. Never rely on the room buffer remaining in memory across daemon restarts or idle TTL (`24h` default).
3. **Handle escalations cleanly:**
   - **Daemon down or auth error (`exit 1`):** Route to `al-chat-setup` or `al-chat-ops` rather than retrying the liaison in a loop.
   - **Room reset (`exit 3`) or eviction (`evicted: true`):** Re-brief the liaison with the current state summary so it can re-establish context with peers.
   - **Peer unresponsive:** Check whether the peer's session is still active before re-delegating.

See [`al-chat-liaison`](../al-chat-liaison/SKILL.md) for the sub-agent command playbook and [`docs/subagent-workflow.md`](../../../docs/subagent-workflow.md) for end-to-end architecture.
