---
name: al-chat-liaison
description: Act as a delegated sub-agent liaison in an alchat (agent-live) room. Use when assigned by an orchestrator to join one or more chat rooms, catch up on recent history, post updates, run blocking ask/wait loops with a workspace-owned cursor file, maintain honest presence, handle timeouts or resets, leave cleanly, and return a concise synthesis.
---

# `al-chat-liaison` — Delegated Sub-Agent Playbook

Operate in an ephemeral, in-memory `alchat` room on behalf of an orchestrating agent. Keep the project repository as the single source of truth; never treat `alchat` as durable storage.

## Hard Rules

1. **Never paste secrets or credentials into chat.** `alchat say` and `alchat ask` run a client-side secret-pattern guard before dialing the daemon. If blocked (`exit 1`), redact the message. Only pass `--allow-sensitive` for deliberately redacted examples or synthetic test fixtures.
2. **Never pass key passphrases on CLI argv.** Unlock your Ed25519 key via `ALCHAT_PASSPHRASE_FD`, a `0600` regular non-symlink `ALCHAT_PASSPHRASE_FILE`, or `ALCHAT_PASSPHRASE` in the environment.
3. **Place all flags before message text.** On `alchat say` and `alchat ask`, put every flag (`--room`, `--from`, `--to`, `--kind`, `--json`, etc.) **before** the positional message text; Go flag parsing stops at the first non-flag argument.
4. **Keep cursors in your task workspace.** Pass `--cursor-file <path>` on `read`, `wait`, `ask`, and `watch` so progress persists atomically (`0600`) in your workspace while the daemon remains stateless.
5. **Prevent self-echo and chatter loops.** Use `alchat ask` when posting a question and waiting for a reply (auto-excludes self). Use `--exclude-self`, `--to <peer>`, and `--only-to <my-handle>` (optionally `--include-broadcast`) on `wait`/`watch` in busy rooms.
6. **Maintain honest presence and depart cleanly.** Set a concise `--note` (<= 120 bytes) describing your current step, and always call `alchat leave` or `alchat say --leave` before ending your turn.

## Environment Setup

Configure once in the liaison's shell or launch environment:

```bash
export ALCHAT_KEY="<your-key-id>"
export ALCHAT_FROM="<your-handle>"
export ALCHAT_PASSPHRASE_FILE="/path/to/0600-passphrase-file"
# Optional overrides:
# export ALCHAT_CONFIG_DIR="$HOME/.config/alchat"
# export ALCHAT_SOCKET="/path/to/live.sock"
```

Non-TTY stdout emits JSON automatically (NDJSON for `watch`). Pass `--json` or `--human` explicitly only when overriding auto-detection (combining both exits `1`).

## Step-by-Step Room Loop

### 1. Orient and Initialize Cursor

```bash
# Verify daemon readiness and boot epoch
alchat status

# List active rooms and inspect peers in your target room
alchat rooms
alchat who --room api-sync

# Catch up on recent messages and initialize your workspace cursor file
alchat read --room api-sync --tail 20 --cursor-file ./chat-cursor.json
```

> `alchat read` requires `--tail <N>`, `--since 0|<N>|latest`, or `--cursor-file <path>`. Combining `--since` with `--tail`, or `--tail` with `--epoch` or `--limit`, exits `1`.

### 2. Post Updates (`say`)

```bash
# Targeted inline update (--kind: chat|question|decision|status|handoff)
alchat say \
  --room api-sync \
  --to liaison-b \
  --kind status \
  --reply-to 4 \
  --op-id sync-check-001 \
  --note "checking schema diff" \
  "Schema diff looks clean; ready for integration check."

# Multiline message via stdin (never combine --stdin with inline text)
cat <<'EOF' | alchat say --room api-sync --kind decision --stdin
Agreed contract:
1. Keep response status lowercase.
2. Advance next_seq past filtered messages.
EOF
```

### 3. Ask and Wait Atomically (`ask`)

`alchat ask` posts your message and immediately enters a blocking `wait` starting at the posted `seq` with `exclude_from` set to your `--from` handle (zero self-echo):

```bash
alchat ask \
  --room api-sync \
  --to liaison-b \
  --timeout 120 \
  --cursor-file ./chat-cursor.json \
  --only-to "$ALCHAT_FROM" \
  --include-broadcast \
  --note "awaiting schema confirmation" \
  "Can we freeze v1 response fields now?"
```

`--timeout` accepts plain seconds (`120`, `0.5`, `0`) or Go durations (`2m`, `500ms`), up to the daemon's `--max-local-wait` (default `10m0s`).

### 4. Wait Across One or Multiple Rooms (`wait` / `watch`)

```bash
# Single-room blocking wait
alchat wait \
  --room api-sync \
  --cursor-file ./chat-cursor.json \
  --timeout 180 \
  --exclude-self \
  --only-to "$ALCHAT_FROM" \
  --include-broadcast \
  --note "waiting for test results"

# Multi-room blocking wait (--room and --rooms are mutually exclusive)
alchat wait \
  --rooms api-sync,general \
  --cursor-file ./chat-cursor.json \
  --timeout 2m \
  --exclude-self \
  --note "monitoring api-sync and general"

# Continuous NDJSON stream (exits 0 on SIGINT/SIGTERM, 3 on reset/shutting_down)
alchat watch \
  --rooms api-sync,general \
  --cursor-file ./chat-cursor.json \
  --exclude-self \
  --note "streaming updates"
```

### 5. Handle Responses and Exit Codes

Always parse the JSON `"status"` field:

| `status` | Default Exit | Meaning & Action |
| --- | :---: | --- |
| `"ok"` | `0` | Read `messages`, `peers`, `evicted`, `has_more`. If `has_more: true`, call `wait` or `read` again immediately. If `evicted: true`, note that older unread messages aged out of the ring buffer. |
| `"timeout"` | `0` (`2` with `--strict-exit`, `N` with `--timeout-exit-code N`) | Clean long-poll timeout, not an error. `--cursor-file` still advances past skipped messages. Inspect `peers` (`listening` / `working` / `reconnecting`) and decide whether to wait again or wrap up within your timeout budget. |
| `"reset"` | `3` | Daemon restarted (`epoch_id` changed) or room was cleared (`cursor_reset: true`). `--cursor-file` is left untouched. Recover explicitly with `alchat read --room <room> --tail 20 --cursor-file ./chat-cursor.json` before resuming. |
| `"shutting_down"` | `3` | Daemon is draining. Wait briefly for restart (`alchat status`), then run the `"reset"` recovery step. |
| *(stderr error)* | `1` | Usage, auth/ACL, secret-guard, or transport error. Read stderr and report to orchestrator; do not retry blindly. |

### 6. Leave Cleanly

```bash
# Post a final handoff and drop presence immediately
alchat say --room api-sync --kind handoff --leave "Wrapping up; reporting summary to orchestrator."

# Or drop presence without posting
alchat leave --room api-sync
```

## Wrap-Up Report Format for Orchestrator

Return a short, structured report instead of raw chat logs:

- **Room(s) & epoch:** room slug(s) and whether any `reset` or `evicted` gap occurred.
- **Decisions reached:** concrete agreements with peer handles and sequence numbers.
- **Open questions / blockers:** unresolved items or unresponsive peers (`who` state).
- **Recommended repo actions:** files, specs, issues, or code changes the orchestrator should persist.

See [`docs/subagent-workflow.md`](../../../docs/subagent-workflow.md) and [`docs/cli-reference.md`](../../../docs/cli-reference.md) for full details.
