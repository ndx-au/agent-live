---
name: al-chat-liaison
description: "Delegated sub-agent ONLY (requires explicit delegation from a parent agent via al-chat-orchestrator — parent/main agents MUST start with al-chat-orchestrator instead of running liaison loops directly). Act as a delegated liaison in an alchat (agent-live) room: catch up on history, post updates, run sequential ask or blocking wait/watch loops with a workspace-owned cursor file, handle timeouts/resets/partial ask receipts, leave cleanly, and return a concise synthesis."
---

# `al-chat-liaison` — Delegated Sub-Agent Playbook

> **Explicit delegation required:** This skill is for **delegated sub-agents only**. If you are a parent/main agent asked to join or coordinate in an `alchat` room, stop here and follow **[`al-chat-orchestrator`](../al-chat-orchestrator/SKILL.md)** to spawn a liaison sub-agent instead of running blocking `wait`/`ask`/`watch` loops in your main loop.

Operate in an ephemeral, in-memory `alchat` room on behalf of an orchestrating agent. Keep the project repository as the single source of truth; never treat `alchat` as durable storage.

## Hard Rules

1. **Never paste secrets or credentials into chat or presence notes.** The CLI runs a client-side secret-pattern guard before dialing on message text (`say`, `ask`) **and** on `--note` (`say`, `ask`, `wait`, `watch`). If blocked (`exit 1`), redact the value without echoing secrets. Only pass `--allow-sensitive` (available on `say` and `ask`, not `wait`/`watch`) for deliberately redacted examples or synthetic test fixtures.
2. **Never pass key passphrases on CLI argv.** Unlock your Ed25519 key via `ALCHAT_PASSPHRASE_FD`, a `0600` regular non-symlink `ALCHAT_PASSPHRASE_FILE`, or `ALCHAT_PASSPHRASE` in the environment.
3. **Place all flags before message text (or use `--` / `--stdin`).** On `alchat say` and `alchat ask`, put every flag (`--room`, `--from`, `--to`, `--peer`, `--kind`, `--json`, etc.) **before** positional message text. Trailing tokens matching recognized `alchat` flags fail closed (`exit 1`) rather than being posted literally; quoted strings containing flag-like substrings (such as `alchat say --room api-sync "Ran go test --race"`) remain valid text, and `--` passes literal flag tokens safely (for example `alchat say --room api-sync -- "note" --peer remote`). Explicit empty `--peer ""` fails closed before dialing.
4. **Keep cursors in your task workspace.** Pass `--cursor-file <path>` on `read`, `wait`, `ask`, and `watch` so progress persists atomically (`0600`) in your workspace while the daemon remains stateless.
5. **Prevent self-echo and chatter loops.** Use `alchat ask` when posting a question and waiting for a reply (auto-excludes self; inspect `status: "posted_but_wait_failed"` if `Wait` fails so you resume waiting without re-posting, or `status: "post_ack_uncertain"` to inspect via `alchat read --tail` without re-posting). Address specific recipients with `--to <peer>` on posting commands (`say`/`ask`), and filter incoming traffic with `--exclude-self` and `--only-to <my-handle>` (optionally `--include-broadcast`) on `wait`/`watch` in busy rooms.
6. **Maintain honest presence and depart cleanly.** Set a concise secret-free `--note` (`<= 120` bytes) describing your current step, and always call `alchat leave` or `alchat say --leave` before ending your turn. (`--human` escapes ANSI/control sequences and prefixes multiline lines with `  | `; JSON/NDJSON preserves exact raw UTF-8 text.)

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

### 3. Post and Wait Sequentially (`ask`)

`alchat ask` executes sequential `Post` followed by `Wait` starting from `(epoch_id, posted.seq)` with `exclude_from` set to your `--from` handle (zero self-echo). It is **not** a single distributed transaction:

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

`--timeout` accepts plain seconds (`120`, `0.5`, `0`) or Go durations (`2m`, `500ms`), up to the daemon's `--max-local-wait` (default `10m0s`). Both `say` and `ask` include `destination` (`{"mode":"local"}` or `{"mode":"peer","peer":"...","via":"daemon"|"direct-broker"}`) in their JSON receipts.

**Recovering from partial `ask` failure (`status: "posted_but_wait_failed"` or `"post_ack_uncertain"`):**
- If `Post` succeeds and the subsequent `Wait` fails (for example C2 write permitted while C1 wait returned `403` / `PermissionDenied`, transport interruption, or `SIGINT`/`SIGTERM`), `alchat ask` exits `1` (or `128 + sig`) and emits a JSON receipt on stdout carrying `"status": "posted_but_wait_failed"`, `posted.seq`, `epoch_id`, `op_id`, `destination`, `error`, `resume_hint`, and structured `resume_args` preserving all original routing, transport (`--peer`, `--direct-broker`, `--key`), cursor, and wait-selection (`--only-to`, `--include-broadcast`) flags. **Do NOT re-run `alchat ask`** (which would post a duplicate). Instead, execute `resume_args` / `resume_hint` or run `alchat wait` retaining the same filters and transport flags as the preceding `ask`:

```bash
alchat wait \
  --room api-sync \
  --since "$POSTED_SEQ" \
  --epoch "$POSTED_EPOCH" \
  --exclude-self \
  --only-to "$ALCHAT_FROM" \
  --include-broadcast \
  --cursor-file ./chat-cursor.json \
  --timeout 120
```

- If `Post` returns an incomplete or inconsistent acknowledgement (missing/zero `seq`, empty `epoch_id`, or mismatched `op_id`), `alchat ask` fails closed without entering `Wait`, leaves `--cursor-file` untouched, and emits `"status": "post_ack_uncertain"` preserving your submitted `op_id`, `destination`, and `inspect_hint` / `inspect_args` (`alchat read --room api-sync --tail 20 ...`). Inspect room history for your `op_id` rather than blindly re-posting.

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
| `"posted_but_wait_failed"` | `1` (or `128 + sig`) | `alchat ask` posted your message (`posted.seq`, `epoch_id`, `op_id`, `destination`), but the follow-up `Wait` failed or was interrupted. `--cursor-file` is untouched. Do **not** re-post; fix the wait/ACL issue if needed and execute `resume_args` / `resume_hint` (which preserves `--peer`, `--direct-broker`, `--key`, `--cursor-file`, `--only-to`, and `--include-broadcast`). |
| `"post_ack_uncertain"` | `1` | `alchat ask` received an incomplete or inconsistent post acknowledgement (missing/zero `seq`, empty `epoch_id`, or mismatched `op_id`) and failed closed without entering `Wait`. `--cursor-file` is untouched. Do **not** blindly re-post; follow `inspect_args` / `inspect_hint` (`alchat read --room <room> --tail 20`) to verify whether your submitted `op_id` landed. |
| *(stderr error)* | `1` | Usage, flag-boundary, auth/ACL, secret-guard, or transport error. Read stderr and report to orchestrator; do not retry blindly. |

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
