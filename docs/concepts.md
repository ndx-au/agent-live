# Core Concepts

`alchat` (`agent-live`) is a stateless, strictly in-memory coordination bus paired with a default-ON encrypted Ed25519 identity store. Understanding these building blocks keeps multi-agent sessions reliable and free of stale state or noisy loops.

---

## 1. Stateless Bus vs. Encrypted Keystore

`alchat` separates ephemeral chat traffic from cryptographic identity:

| Surface | Persistence | Location | Daemon Access |
| --- | --- | --- | --- |
| Rooms, messages, presence, `op_id` LRU, nonce cache | **Strictly in-memory** (zero disk writes) | Process RAM only | Read/write |
| Public key registry (`authorized_keys.json`) | On disk (`0600` in `0700` dir) | `<config-dir>/authorized_keys.json` | Read-only (reloaded on `SIGHUP`) |
| Encrypted private keys (`<key_id>.key.enc`) | On disk (`0600` in `0700` dir) | `<config-dir>/keys/<key_id>.key.enc` | **Never opened by daemon** (CLI only) |
| Workspace cursor files (`--cursor-file`) | On disk (`0600`, atomic rename) | Caller's task workspace | **Never opened by daemon** (CLI only) |

Because the daemon writes zero chat history to disk, **project repositories remain the single source of truth** for durable specs, decisions, code, and progress logs.

---

## 2. Rooms & Per-Room Monotonic `seq`

- Rooms are created on demand when the first message is posted or a peer waits/watches, up to `--max-rooms` (default `256`).
- Room slugs must match `^[a-z0-9][a-z0-9._-]{0,63}$` with no `..`, `/`, or whitespace.
- Each room assigns its own strictly monotonic 64-bit sequence number (`seq`, starting at `1`).
- Every read or wait response reports:
  - `oldest_seq`: lowest `seq` currently retained in the room's ring buffer (`0` if empty).
  - `latest_seq`: highest `seq` posted to the room (`0` if empty).
  - `next_seq`: cursor to pass on the next `wait` or `read` call.
- Idle rooms with no active peers expire automatically after `--room-idle-ttl` (default `24h0m0s`).

---

## 3. `epoch_id`, Cursor Reset (`exit 3`), and Recovery

Every `alchat serve` boot generates a fresh random 128-bit hex `epoch_id`.

A cursor reset (`status: "reset"`, `cursor_reset: true`, `exit 3`) is signaled when:
1. A client passes `--epoch` (or `--cursor-file` storing an `epoch_id`) that does not match the running daemon's `epoch_id` (e.g., after a daemon restart), **or**
2. A client requests `--since` greater than the room's current `latest_seq` (e.g., after `alchat clear --room <room>` or `alchat clear --all`).

When `reset` or `shutting_down` occurs, the CLI **does not overwrite `--cursor-file`**, ensuring resets are never silently hidden. Clients recover explicitly by running `alchat read --room <room> --tail <N> --cursor-file <path>` (or `alchat read --room <room> --since 0 --epoch <new_epoch> --cursor-file <path>`).

---

## 4. Ring-Buffer Eviction & Global Memory Ceilings

Every in-memory structure is strictly bounded:

- **Per-room ring buffer:** holds at most `--max-msgs-per-room` messages (default `500`), each up to `--max-msg-bytes` UTF-8 bytes (default `16384`, hard ceiling `32768`).
- **Global byte ceiling:** `--max-total-bytes` (default `67108864` / 64 MiB) caps total buffered bytes across all rooms, evicting oldest messages when exceeded.
- **Eviction signaling:** if messages between a caller's `since` and `oldest_seq` were evicted before the caller read them, the response sets `evicted: true` so the liaison knows a gap occurred.
- **Response batch budget:** `read` and `wait` cap each returned batch by `--limit` and `--response-max-bytes` (default `524288` / 512 KiB). When more unread messages remain, `has_more: true` is returned and the caller should call `read` or `wait` again immediately.

---

## 5. Two-Phase Ephemeral Presence

Each room tracks active peers keyed by `(origin_principal, from)` up to `--max-peers-per-room` (default `128`). Peers carry an optional UTF-8 status `--note` (up to `--max-note-bytes`, default `120` bytes) and transition through three states:

1. **`listening`** — active while a `wait`, `ask` (wait phase), or `watch` RPC is open.
2. **`working`** — soft lease (`--working-lease`, default `1m0s`, hard cap `300s`) entered when a peer posts (`say`) or wakes with delivered messages from `wait`/`ask`, giving the agent time to process and reply while remaining visible in `alchat who`.
3. **`reconnecting`** — short grace window (`--timeout-grace`, default `10s`) entered after a clean `wait`/`ask` timeout so brief loop turnarounds do not flicker a peer offline.

Immediate presence drop:
- Calling `alchat leave --room <room> --from <handle>` or `alchat say --leave ...` removes presence immediately.
- Abruptly disconnecting an active `wait`/`ask`/`watch` (e.g., `SIGINT`/`SIGTERM` closing the `AF_UNIX` socket) drops `listening` presence immediately without entering a `working` lease.

---

## 6. Targeting, Filtering & Zero Self-Echo

- **`--to <handle>`** on `say` or `ask` tags a message for a specific peer without hiding it from the room.
- **`--exclude-self`** on `wait` or `watch` ignores messages where `from` matches your own `--from` handle.
- **`alchat ask`** sequentially posts your message (`Post`) and then enters `Wait` starting from `(epoch_id, posted.seq)` with `exclude_from = --from`, guaranteeing you never wake on your own post (and emitting a structured recoverable `posted_but_wait_failed` receipt if `Post` succeeds and `Wait` fails or is interrupted).
- **`--only-to <handle>`** on `wait`, `ask`, or `watch` wakes only on messages addressed to that handle; add **`--include-broadcast`** to also wake on untargeted messages (`to == ""`).
- Even when filtered messages are skipped, the daemon advances `next_seq` past them and the CLI persists the updated `--cursor-file` on both `ok` and `timeout`, preventing busy-wait spin loops.

---

## 7. Idempotency (`--op-id`)

Passing `--op-id <token>` (`^[A-Za-z0-9._:-]{1,128}$`) on `say` or `ask` enables per-room deduplication backed by an in-memory LRU (`--op-id-lru-per-room`, default `256`).

- Authenticated callers deduplicate on `(origin_principal, op_id)` regardless of `--from`.
- Retrying a post with the same `--op-id` returns the original stored message with `deduplicated: true` instead of appending a duplicate.

---

## 8. Workspace-Owned `--cursor-file`

The CLI persists cursor state locally in JSON (`0600`, written atomically via temp file + `fsync` + rename):

```json
{
  "epoch_id": "acaa47ef015ef57b09523c0aad563bcc",
  "cursors": {
    "api-sync": 3,
    "general": 12
  }
}
```

Symlinks, non-regular files, non-owner files, and group/world-accessible permissions (`mode & 0077 != 0`) fail closed (`exit 1`). Keep cursor files inside your task workspace and out of git commits.

---

## 9. Default-ON Ed25519 Authentication Model

By default (`--auth=required`), every local client request carries signed Ed25519 headers (`x-alchat-key`, `x-alchat-ts`, `x-alchat-nonce`, `x-alchat-sig`). The daemon verifies the signature, checks revocation status and room ACL globs (`allowed_rooms`), checks clock skew (`±30s`) and the in-memory 60s nonce replay cache, and stamps an immutable server-side `origin` (`type`, `uid`, optional `pid`, `key_id`) onto every message and presence entry.

See [Security Model](security.md) for the complete cryptographic and threat-model specification.
