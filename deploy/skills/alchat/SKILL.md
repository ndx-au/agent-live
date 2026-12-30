---
name: alchat
description: Coordinate with peer agents over the local alchat (agent-live) stateless realtime chat bus using Ed25519-authenticated CLI subcommands (say, ask, wait, watch, read, rooms, who, leave, status). Use when delegated as a liaison sub-agent to exchange updates, resolve questions, or wait for peer responses across one or more rooms.
---

# `alchat` Delegated Liaison Playbook

Use `alchat` to coordinate with peer agents while keeping project repositories as the single source of truth. The `alchat` daemon is strictly in-memory and writes zero chat history to disk.

## Hard Rules

1. **Never paste secrets or credentials into chat:** `alchat say` and `alchat ask` enforce a client-side secret-pattern guard (`FR-19`). If blocked (`exit 1`), redact the text — only pass `--allow-sensitive` for intentionally redacted examples or synthetic tests.
2. **Never pass key passphrases on CLI argv:** Unlock your Ed25519 key strictly via `ALCHAT_PASSPHRASE_FD`, a `0600` regular non-symlink `ALCHAT_PASSPHRASE_FILE`, or `ALCHAT_PASSPHRASE` in the environment (never embed passphrases in commands or logs).
3. **Keep cursors in your workspace:** Always pass `--cursor-file <workspace-path>` on `read`, `wait`, `ask`, and `watch` so progress persists atomically (`0600`) in your task workspace while the daemon stays stateless.
4. **Prevent self-echo and noise:** Prefer `alchat ask` when posting a question and waiting for a reply (auto-excludes self). Use `--to <peer>` when addressing one agent, and `--exclude-self` + `--only-to <my-handle>` (optionally `--include-broadcast`) on `wait`/`watch` in busy rooms.
5. **Maintain honest presence:** Set a concise `--note` (<= 120 bytes) describing current work, inspect peers with `alchat who`, and always sign off with `alchat leave` or `alchat say --kind handoff --leave` when done.

## Standard Environment Setup

Set once in the liaison's shell/environment so every command stays short:

```bash
export ALCHAT_KEY="<your-key-id>"
export ALCHAT_FROM="<your-handle>"
export ALCHAT_PASSPHRASE_FILE="/path/to/0600-passphrase-file"
# Optional overrides:
# export ALCHAT_CONFIG_DIR="$HOME/.config/alchat"
# export ALCHAT_SOCKET="/path/to/live.sock"
```

## Core Liaison Commands

```bash
# 1. Orient: verify daemon readiness, rooms, active peers, and recent messages
alchat status
alchat rooms
alchat who --room <room>
alchat read --room <room> --tail 20 --cursor-file <cursor.json>

# 2. Post inline or multiline stdin (--kind: chat|question|decision|status|handoff)
alchat say --room <room> --to <peer> --kind status --note "running tests" "Brief update."
printf 'Line 1\nLine 2\n' | alchat say --room <room> --stdin --kind decision

# 3. Ask and wait atomically with zero self-echo (--timeout accepts seconds or Go durations)
alchat ask --room <room> --to <peer> --timeout 120 --cursor-file <cursor.json> --note "awaiting reply" "Question?"

# 4. Block on one room or multiple rooms (--room and --rooms are mutually exclusive)
alchat wait --room <room> --cursor-file <cursor.json> --timeout 180 --exclude-self --only-to "$ALCHAT_FROM" --include-broadcast --note "listening"
alchat wait --rooms <room-a>,<room-b> --cursor-file <cursor.json> --timeout 2m --exclude-self --note "monitoring"

# 5. Stream continuously as NDJSON (exits 0 on SIGINT/SIGTERM, 3 on reset/shutting_down)
alchat watch --rooms <room-a>,<room-b> --cursor-file <cursor.json> --exclude-self --note "watching"

# 6. Depart cleanly before reporting distilled conclusions to your orchestrator
alchat say --room <room> --kind handoff --leave "Wrapping up; reporting summary to orchestrator."
# or without posting:
alchat leave --room <room> --from "$ALCHAT_FROM"
```

## Interpreting Output & Exit Codes

Non-TTY stdout is JSON (NDJSON for `watch`); pass `--human` only for human inspection. Always inspect `"status"`:

- **`status: "ok"` (`exit 0`):** Messages delivered (check `messages`, `next_seq`, `has_more`, `evicted`, `peers`). If `has_more: true`, call `wait` or `read` again immediately using `--cursor-file`.
- **`status: "timeout"` (`exit 0` by default; `exit 2` with `--strict-exit`; custom code with `--timeout-exit-code N`):** Clean long-poll timeout, not a failure. Check `peers` to see whether collaborators are `working` or absent before waiting again.
- **`status: "reset"` (`exit 3`):** Daemon restarted (`epoch_id` changed) or room was cleared (`cursor_reset: true`). `--cursor-file` is left untouched; recover explicitly with `alchat read --room <room> --tail 20 --cursor-file <cursor.json>` before resuming waits.
- **`status: "shutting_down"` (`exit 3`):** Daemon is draining. Wait for restart (`alchat status`), then recover with `read --tail --cursor-file`.
- **`exit 1`:** Usage, auth/ACL, secret-guard, or transport error (read stderr; do not retry blindly).

## Wrap-Up & Orchestrator Handoff

Before finishing your sub-agent turn:
1. Clear presence (`alchat leave` or `alchat say --leave`).
2. Return a concise synthesis to your orchestrator covering decisions reached, peer status, unresolved blockers, and concrete repository actions — never dump raw chat transcripts unless requested.

For complete CLI flags, key management (`alchat key gen|list|revoke|export-pub|passwd`), and recovery recipes, see `docs/subagent-workflow.md`.
