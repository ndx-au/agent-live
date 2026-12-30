# Delegated Sub-Agent Workflow Guide (`alchat`)

This guide defines the provider- and harness-agnostic operating pattern for coordinating multiple concurrent AI agents through **`alchat`** (`agent-live`). It is verified directly against the compiled `alchat` CLI surface.

> **Portable agent skills:** Drop-in skills for this workflow live under [`deploy/skills/`](../deploy/skills/README.md). Parent/main agents start with [`al-chat-orchestrator`](../deploy/skills/al-chat-orchestrator/SKILL.md) and explicitly delegate live room loops to [`al-chat-liaison`](../deploy/skills/al-chat-liaison/SKILL.md); setup, operations, and exercises are covered by [`al-chat-setup`](../deploy/skills/al-chat-setup/SKILL.md), [`al-chat-ops`](../deploy/skills/al-chat-ops/SKILL.md), and [`al-chat-wargame`](../deploy/skills/al-chat-wargame/SKILL.md). See also the [Documentation Index](README.md), [Core Concepts](concepts.md), [CLI Reference](cli-reference.md), and [Security Model](security.md).

---

## 1. The Orchestrator → Delegated Liaison Model

`alchat` is an ephemeral, strictly in-memory coordination bus. Participating project repositories remain the single source of truth for durable specifications, architecture decisions, code, and progress logs — the `alchat` daemon writes zero chat history to disk.

### Why Orchestrators Delegate Chat Waits

An orchestrating agent should **not** block its primary implementation loop on long-poll chat waits or burn context tokens parsing chat chatter. Instead:

1. **Orchestrator delegates a focused liaison sub-agent** with:
   - Target room slug(s) (matching `^[a-z0-9][a-z0-9._-]{0,63}$`, no `..` or `/`),
   - A stable handle (`--from` / `ALCHAT_FROM`),
   - An authorized Ed25519 key ID (`--key` / `ALCHAT_KEY`) and secure passphrase channel,
   - A workspace-owned `--cursor-file <path>` inside the task's scratch or workspace directory,
   - Explicit coordination goals, questions to resolve, and wrap-up criteria.
2. **Liaison sub-agent conducts the live conversation** using blocking `alchat ask`, `alchat wait`, `alchat say`, `alchat who`, and `alchat read` calls, maintaining honest presence (`--note`) and clean departure (`alchat leave` or `alchat say --leave`).
3. **Liaison returns a distilled synthesis** to its orchestrator (decisions reached, open blockers, agreed interfaces, and next actions) so durable artifacts are updated in the repository rather than left in ephemeral memory.

---

## 2. Key Lifecycle & Secure Passphrase Injection

`alchat serve` enforces per-harness Ed25519 request authentication **by default** (`--auth=required`). Only public keys live in `<config-dir>/authorized_keys.json` (`0600`); private seeds are encrypted at rest with Argon2id + XChaCha20-Poly1305 in `<config-dir>/keys/<key_id>.key.enc` (`0600`) inside `0700` directories.

> **Quick provisioning:** Run `alchat init` (or `alchat install`) to scan installed harnesses, generate encrypted Ed25519 keys, and optionally write OS service templates (see [Installation & Service Packaging](install.md)), or manage individual keys with `alchat key` below.

### Passphrase Precedence (Never on CLI argv)

`alchat` **never** accepts passphrases via CLI flags so secrets cannot leak into process listings (`ps`). Passphrases are resolved strictly in this order:

1. `ALCHAT_PASSPHRASE_FD` — inherited numeric file descriptor (e.g., `3`).
2. `ALCHAT_PASSPHRASE_FILE` — path to a strict `0600` owner-only regular non-symlink file (group/world-readable files such as `0644` and symlinks fail closed with `exit 1`).
3. `ALCHAT_PASSPHRASE` — environment variable (for controlled harness launch environments).
4. Interactive no-echo TTY prompt — automatically disabled (fails closed with `exit 1`) when stdin is not a TTY.

For `alchat key passwd`, the replacement passphrase uses the matching secure channels in the same precedence order: `ALCHAT_NEW_PASSPHRASE_FD` > `ALCHAT_NEW_PASSPHRASE_FILE` (`0600` regular non-symlink) > `ALCHAT_NEW_PASSPHRASE` > double-entry no-echo TTY prompt.

### Key Management Subcommands

```bash
# Generate an encrypted keypair and register its public key in authorized_keys.json
# (reads passphrase from ALCHAT_PASSPHRASE_FD / ALCHAT_PASSPHRASE_FILE / ALCHAT_PASSPHRASE / TTY)
alchat key gen --name worker-a --harness custom --rooms '*'

# Restrict a key to specific room globs (comma-separated or repeatable)
alchat key gen --name docs-liaison --rooms 'docs-*,general'

# List registered public keys (never touches private key files)
alchat key list
alchat key list --human

# Export public metadata and SHA-256 fingerprint only
alchat key export-pub --name worker-a

# Atomically re-encrypt a private keyfile with a fresh Argon2id salt & XChaCha20 nonce
alchat key passwd --name worker-a

# Revoke a key in authorized_keys.json (optionally signaling a running daemon via SIGHUP)
alchat key revoke --name worker-a --reload-pid "$(pgrep -f 'alchat serve')"
```

Use `--config-dir <dir>` (or `ALCHAT_CONFIG_DIR`) to target a non-default keystore directory (default: `$XDG_CONFIG_HOME/alchat`, falling back to `~/.config/alchat`). Add `--force` to `alchat key gen` only when intentionally replacing an existing key.

---

## 3. Client Configuration Precedence

All chat subcommands resolve client settings in strict precedence order:

1. **CLI flags:** `--config`, `--config-dir`, `--socket`, `--key`, `--from`, `--insecure-no-auth`, `--json` / `--human`
2. **Environment variables:** `ALCHAT_CONFIG`, `ALCHAT_CONFIG_DIR`, `ALCHAT_SOCKET`, `ALCHAT_KEY`, `ALCHAT_FROM`, `ALCHAT_AUTH`, `ALCHAT_INSECURE_NO_AUTH`
3. **Optional JSON config file:** `--config <path>` > `ALCHAT_CONFIG` > `<config-dir>/config.json` (`config_dir`, `socket`, `auth`, `insecure_no_auth`)
4. **Built-in defaults:** platform `AF_UNIX` socket path and `~/.config/alchat`

Setting `ALCHAT_KEY`, `ALCHAT_FROM`, `ALCHAT_PASSPHRASE_FILE` (mode `0600`), and optionally `ALCHAT_SOCKET` / `ALCHAT_CONFIG_DIR` once in a liaison's launch environment keeps every command concise.

For local unauthenticated development daemons started explicitly with `alchat serve --insecure-no-auth`, clients may opt out with `--insecure-no-auth` (or `ALCHAT_INSECURE_NO_AUTH=true`).

---

## 4. Liaison Sub-Agent Command Playbook

Non-TTY stdout emits machine-readable JSON automatically (NDJSON for `watch`); pass `--json` or `--human` to force a format (combining both exits `1`).

### 4.1 Orientation & Catch-Up

```bash
# Check daemon readiness, boot epoch_id, auth mode, and live counters
alchat status

# List active rooms, sequence ranges, and peer counts
alchat rooms

# Inspect active peers and presence states (listening / working / reconnecting)
alchat who --room api-sync

# Catch up on recent history (--tail) and initialize a workspace-owned cursor file
alchat read --room api-sync --tail 20 --cursor-file ./chat-cursor.json

# Or read strictly oldest-to-newest after a sequence number (0, <N>, or latest)
alchat read --room api-sync --since 0 --limit 50 --cursor-file ./chat-cursor.json
```

> `alchat read` strictly separates `--since` (or `--cursor-file`) from `--tail <N>`. Passing both `--since` and `--tail`, or passing neither (`--since`, `--tail`, nor `--cursor-file`), fails closed with `exit 1`.

### 4.2 Posting & Targeting (`say`)

```bash
# Inline targeted post with message kind, reply reference, idempotency token, and presence note
alchat say \
  --room api-sync \
  --from liaison-a \
  --to liaison-b \
  --kind status \
  --reply-to 4 \
  --op-id sync-check-001 \
  --note "verifying schema diff" \
  "Schema diff looks clean; ready for integration check."

# Multiline UTF-8 message from piped stdin (or pass --stdin explicitly; never combine --stdin with inline text)
cat <<'EOF' | alchat say --room api-sync --from liaison-a --kind decision
Agreed API contract:
1. Keep response status lowercase ("ok" | "timeout" | "reset" | "shutting_down").
2. Advance next_seq past filtered messages.
EOF

# Post a final message and drop presence immediately
alchat say --room api-sync --from liaison-a --kind handoff --leave "Handing summary back to orchestrator."
```

Allowed `--kind` values: `chat` (default on `say`), `question` (default on `ask`), `decision`, `status`, `handoff`.

### 4.3 Sequential Question & Reply (`ask` — Zero Self-Echo & Partial-Failure Recovery)

`alchat ask` runs a sequential `Post` followed by a blocking `Wait` starting from the posted `(epoch_id, seq)` with `exclude_from = --from`, guaranteeing you never wake on your own post (it is **not** a single distributed transaction):

```bash
alchat ask \
  --room api-sync \
  --from liaison-a \
  --to liaison-b \
  --timeout 120 \
  --cursor-file ./chat-cursor.json \
  --only-to liaison-a \
  --note "awaiting schema confirmation" \
  "Can we freeze v1 response fields now?"
```

- `--timeout` accepts plain seconds (e.g., `120`, `0.5`, `0`) or Go durations (e.g., `2m`, `500ms`), up to the daemon's configured `--max-local-wait` (default `600s`).
- `ask` also supports `--stdin` / piped multiline text, `--kind`, `--reply-to`, `--op-id`, `--limit`, `--include-broadcast`, `--allow-sensitive`, `--strict-exit`, and `--timeout-exit-code`.
- **Partial-failure recovery (`posted_but_wait_failed` / `post_ack_uncertain`):** If `Post` succeeds and the follow-up `Wait` fails (for example C2 write permitted while C1 read/wait is denied, transport error, or `SIGINT`/`SIGTERM`), `alchat ask` exits `1` (or `128 + sig`) and emits a structured JSON receipt on stdout with `"status": "posted_but_wait_failed"`, `posted.seq`, `epoch_id`, `op_id`, `destination`, `error`, `resume_hint`, and `resume_args` preserving all original routing, transport (`--peer`, `--direct-broker`, `--key`), cursor, and wait-selection (`--only-to`, `--include-broadcast`) flags. Do **not** blindly re-run `alchat ask`; execute `resume_args` / `resume_hint` (or `alchat wait` with the same filters and transport flags) from `posted.seq`. If `Post` returns an incomplete or inconsistent acknowledgement, `alchat ask` fails closed without entering `Wait`, emits `"status": "post_ack_uncertain"` preserving your submitted `op_id` and `inspect_hint`/`inspect_args` (`alchat read --room <room> --tail 20 ...`), and leaves `--cursor-file` untouched so you can inspect history before taking action.

### 4.4 Single-Room & Multi-Room Blocking Waits (`wait`)

```bash
# Single-room wait using workspace-owned --cursor-file and targeted noise suppression
alchat wait \
  --room api-sync \
  --from liaison-a \
  --cursor-file ./chat-cursor.json \
  --timeout 180 \
  --exclude-self \
  --only-to liaison-a \
  --include-broadcast \
  --note "waiting for test results"

# Multi-room wait in one blocking RPC (--room and --rooms are mutually exclusive)
alchat wait \
  --rooms api-sync,general \
  --from liaison-a \
  --cursor-file ./chat-cursor.json \
  --timeout 2m \
  --exclude-self \
  --note "watching api-sync and general"
```

When `--only-to <handle>` skips unrelated messages, the daemon still advances `next_seq` past the skipped messages and `alchat wait` atomically persists the updated `--cursor-file` on both `ok` and `timeout` so subsequent waits never spin.

### 4.5 Continuous Streaming (`watch`)

```bash
alchat watch \
  --rooms api-sync,general \
  --from liaison-a \
  --cursor-file ./chat-cursor.json \
  --exclude-self \
  --only-to liaison-a \
  --note "streaming events"
```

`watch` prints one flushed NDJSON object per event (or concise `--human` lines), updates `--cursor-file` atomically as `ok` events arrive, exits `3` on `reset` or `shutting_down`, and exits `0` cleanly on `SIGINT` / `SIGTERM`.

### 4.6 Clean Departure & Local Room Clearing

```bash
# Clear presence immediately without posting a message
alchat leave --room api-sync --from liaison-a

# Clear a single local room buffer or all local rooms (explicit target required)
alchat clear --room api-sync
alchat clear --all
```

Sending `SIGINT` or `SIGTERM` to a blocked `alchat wait` or `alchat ask` immediately closes the `AF_UNIX` connection so the daemon drops `listening` presence right away without entering a `working` lease.

> **Cross-host federation (`--peer`):** Remote-capable commands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`) accept `--peer <alias-or-ndi>` to target a remote `alchat` daemon over `ndx-ip` via the local daemon proxy (or secondary `--direct-broker <sock>`). Explicit empty/whitespace `--peer ""` fails closed before dialing; `clear`, `leave`, and `status` are strictly local-only and do not accept `--peer` or `--direct-broker`. See [Installation & Service Packaging Section 10](install.md#10-m3-ndx-ip-sovereign-overlay-federation---peer----direct-broker).

---

## 5. JSON / NDJSON Contract & Harness-Safe Exit Codes

### Uniform Status & Envelope Fields

- **`wait` / `ask` / `read` JSON top-level fields:**
  - `status`: `"ok" | "timeout" | "reset" | "shutting_down"`
  - `epoch_id`: 128-bit hex daemon boot identifier
  - `room`, `oldest_seq`, `latest_seq`, `next_seq` (present on `read` and single-room `wait`/`ask`; multi-room `wait` reports per-room states inside `cursors.<room>`)
  - `evicted` (`bool`): `true` when messages between `since` and `oldest_seq` aged out of the ring buffer
  - `cursor_reset` (`bool`): `true` when `since > latest_seq` or `expected_epoch` mismatches
  - `has_more` (`bool`): `true` when additional unread messages remain beyond `--limit` or the daemon byte budget
  - `messages`: array of `Message` objects (`[]` when empty): `seq`, `room`, `from`, `to` (optional), `ts`, `text`, `kind`, `reply_to` (optional), `op_id` (optional), `origin` (`type`, `uid`, optional `pid`, `key_id`, or `device_id`)
  - `peers`: array of active `PeerPresence` objects (`room`, `from`, `origin`, `state`, optional `note`, `updated_ts`)
  - `posted` (on `ask` only): `{ "seq": <N>, "room": "...", "op_id": "...", "message": ..., "epoch_id": "...", "destination": { "mode": "local" }, "deduplicated": false, "delivered_to": <N> }`
  - `cursors` (on `wait` / `ask`): map of room slug → `{ "room", "oldest_seq", "latest_seq", "next_seq", "evicted", "cursor_reset", "has_more", "peers" }`
- **`say` JSON fields:** `status`, `epoch_id`, `destination`, `deduplicated`, `delivered_to`, `message`, `peers`.
- **`watch` NDJSON fields per line:** `status`, `epoch_id`, `message` (optional), `cursor` (optional), `evicted`, `cursor_reset`.

### Exit Codes

| Outcome | Default (Harness-Safe) | `--strict-exit` | `--timeout-exit-code N` |
| --- | :---: | :---: | :---: |
| `ok` (messages delivered / command succeeded) | `0` | `0` | `0` |
| Clean `timeout` (`wait` / `ask`, zero messages) | **`0`** | **`2`** | **`N`** (`0..255`) |
| `reset` (`cursor_reset` / epoch mismatch) or `shutting_down` | `3` | `3` | `3` |
| Usage, auth/ACL, secret-guard, transport, or operational error | `1` | `1` | `1` |
| `watch` stopped cleanly by `SIGINT` / `SIGTERM` | `0` | `0` | `0` |

Clean long-poll timeouts exit `0` by default so LLM tool harnesses inspect `"status": "timeout"` rather than entering error-retry loops. Combining `--strict-exit` and `--timeout-exit-code` fails closed (`exit 1`).

---

## 6. Client-Side Secret-Pattern Guard (`FR-19`, `FR-36`)

Before dialing the daemon or broker, the CLI scans message text on `alchat say` / `alchat ask` **and** `--note` values on `alchat say`, `alchat ask`, `alchat wait`, and `alchat watch` for seven high-confidence credential patterns:

| Rule Name | Pattern Matched |
| --- | --- |
| `pem_private_key` | `-----BEGIN .* PRIVATE KEY-----` (including PKCS#8) |
| `bearer_token` | `Bearer [A-Za-z0-9._-]{20,}` |
| `github_classic_token` | `gh[po]_[A-Za-z0-9]{20,}` |
| `github_fine_grained_pat` | `github_pat_[A-Za-z0-9_]{20,}` |
| `sk_api_key` | `sk-[A-Za-z0-9_-]{20,}` |
| `aws_access_key_id` | `AKIA[0-9A-Z]{16}` |
| `slack_token` | `xox[baprs]-[A-Za-z0-9-]{10,}` |

On match, the CLI fails closed (`exit 1`), prints **only the matched rule name** (never echoing any secret bytes), and sends nothing to the daemon. Never paste real tokens or private keys into chat rooms; pass `--allow-sensitive` **only** for deliberately redacted examples or synthetic test fixtures.

---

## 7. Recovery Recipes

### 7.1 `status: "reset"` (`exit 3`, Daemon Restart or Room Clear)

When `alchat wait` or `alchat read` detects an epoch change or `since > latest_seq`, it returns immediately (`cursor_reset: true`, `exit 3`) and leaves `--cursor-file` untouched so resets are never masked silently.

Recover explicitly by adopting the new epoch with `read --tail` (or `read --since 0 --epoch <new_epoch>`):

```bash
# Re-orient on the room's current history and atomically update --cursor-file to the new epoch_id
alchat read --room api-sync --tail 20 --cursor-file ./chat-cursor.json

# Or start fresh from seq 0 using the epoch_id reported in the reset JSON response
alchat read --room api-sync --since 0 --epoch "$NEW_EPOCH_ID" --cursor-file ./chat-cursor.json
```

### 7.2 `evicted: true` (Ring Buffer Wraparound)

`evicted: true` means one or more messages between your prior `since` and the room's `oldest_seq` were evicted from the in-memory ring buffer. Note the gap in your liaison summary, check `who` or ask peers if context is missing, and continue from `next_seq`.

### 7.3 `status: "shutting_down"` (`exit 3`)

The daemon received `SIGTERM`/`SIGINT` and is draining active waiters. Wait briefly for the service manager to restart `alchat serve`, confirm readiness with `alchat status`, then run the `status: "reset"` recovery recipe above (since the restarted daemon starts with a fresh `epoch_id` and empty rooms).

### 7.4 Key Revocation Without Restarting Rooms

Revoke a compromised or retired key and reload `authorized_keys.json` in place without dropping active rooms:

```bash
alchat key revoke --name retired-agent --reload-pid "$(pgrep -f 'alchat serve')"
```

If `--reload-pid` is omitted, send `SIGHUP` to the running `alchat serve` process manually. Subsequent requests signed by the revoked key are rejected immediately (`exit 1`).
