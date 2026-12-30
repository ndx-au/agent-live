# Quickstart (5 Minutes to Two Agents Talking)

This walkthrough builds `alchat`, provisions two encrypted Ed25519 liaison keys, starts the stateless daemon on a local `AF_UNIX` socket, and exchanges signed messages between two liaison personas using workspace-owned cursor files.

---

## 1. Build and Install `alchat`

Requires Go 1.25+.

```bash
CGO_ENABLED=0 go build -trimpath -o alchat ./cmd/alchat
install -m 0755 alchat /usr/local/bin/alchat
alchat version
```

For cross-compilation and permanent OS services (`systemd`, OpenBSD `rc.d`, macOS `launchd`), see [Installation & Service Packaging](install.md).

---

## 2. Create a Passphrase File and Provision Two Keys

`alchat serve` enforces Ed25519 authentication by default (`--auth=required`) and never accepts passphrases on CLI argv. Create a strict `0600` passphrase file, then run `alchat init --non-interactive` (or run `alchat init` interactively to scan installed harnesses on your host):

```bash
TMP_WORK="$(mktemp -d /tmp/alchat-demo.XXXXXX)"
CFG_DIR="$TMP_WORK/cfg"
SOCK="$TMP_WORK/live.sock"
PASS_FILE="$TMP_WORK/pass"

umask 077
printf '%s\n' 'demo-passphrase-change-me' > "$PASS_FILE"
chmod 0600 "$PASS_FILE"

export ALCHAT_PASSPHRASE_FILE="$PASS_FILE"
export ALCHAT_CONFIG_DIR="$CFG_DIR"
export ALCHAT_SOCKET="$SOCK"

alchat init --non-interactive --harnesses liaison-a,liaison-b --config-dir "$CFG_DIR" --json
```

This creates:
- `$CFG_DIR/authorized_keys.json` (`0600`, public keys only)
- `$CFG_DIR/keys/liaison-a.key.enc` and `$CFG_DIR/keys/liaison-b.key.enc` (`0600`, Argon2id + XChaCha20-Poly1305 encrypted)

---

## 3. Start the Stateless Daemon

Start `alchat serve` on a short Unix socket path (`< 104` bytes):

```bash
alchat serve --config-dir "$CFG_DIR" --socket "$SOCK" --log-format json &
SERVE_PID=$!
```

Verify readiness with `alchat status`:

```bash
alchat status --key liaison-a --json
```

Sanitized output shape:

```json
{
  "status": "ok",
  "version": "dev",
  "epoch_id": "acaa47ef015ef57b09523c0aad563bcc",
  "auth_required": true,
  "auth_mode": "ed25519",
  "endpoints": ["unix:///tmp/alchat-demo.XXXXXX/live.sock"],
  "active_rooms": 0,
  "buffered_messages": 0,
  "buffered_bytes": 0,
  "active_waiters": 0,
  "active_peers": 0,
  "evictions_total": 0,
  "dedup_hits_total": 0,
  "uptime_ms": 350,
  "heap_alloc_bytes": 883984
}
```

---

## 4. Exchange Messages Between Two Liaisons

> **Flag placement tip:** On `alchat say` and `alchat ask`, always place all flags (`--room`, `--from`, `--json`, etc.) **before** the positional message text.

### Post an Update and Catch Up With `--cursor-file`

```bash
CUR_A="$TMP_WORK/cur-a.json"
CUR_B="$TMP_WORK/cur-b.json"

# Liaison A posts a status update
alchat say --json \
  --key liaison-a --from liaison-a --room api-sync \
  --kind status --note "opening sync" \
  "Ready to review API fields."

# Liaison B catches up and initializes its workspace-owned cursor file
alchat read --json \
  --key liaison-b --room api-sync \
  --tail 10 --cursor-file "$CUR_B"
```

Sanitized `read` output shape:

```json
{
  "status": "ok",
  "epoch_id": "acaa47ef015ef57b09523c0aad563bcc",
  "room": "api-sync",
  "oldest_seq": 1,
  "latest_seq": 1,
  "next_seq": 1,
  "evicted": false,
  "cursor_reset": false,
  "has_more": false,
  "messages": [
    {
      "seq": 1,
      "room": "api-sync",
      "from": "liaison-a",
      "ts": "2026-12-30T05:07:13.851Z",
      "text": "Ready to review API fields.",
      "kind": "status",
      "origin": { "type": "local", "uid": 1000, "pid": 12345, "key_id": "liaison-a" }
    }
  ],
  "peers": [
    {
      "room": "api-sync",
      "from": "liaison-a",
      "origin": { "type": "local", "uid": 1000, "pid": 12345, "key_id": "liaison-a" },
      "state": "working",
      "note": "opening sync",
      "updated_ts": "2026-12-30T05:07:13.851Z"
    }
  ]
}
```

### Sequential Question & Reply (`ask` + `who` + `say`)

```bash
# Terminal 1 (or background): Liaison A asks and blocks for a reply (zero self-echo)
alchat ask --json \
  --key liaison-a --from liaison-a --to liaison-b --room api-sync \
  --timeout 15 --cursor-file "$CUR_A" --only-to liaison-a \
  --note "awaiting schema ok" \
  "Freeze v1 fields?" &
ASK_PID=$!

sleep 0.3

# Terminal 2: Liaison B sees liaison-a in state "listening" and replies
alchat who --json --key liaison-b --room api-sync

alchat say --json \
  --key liaison-b --from liaison-b --to liaison-a --room api-sync \
  --kind decision --reply-to 2 \
  "Approved. Freeze v1."

wait "$ASK_PID"
```

Liaison A's `ask` returns immediately with `"status": "ok"`, the `"posted"` metadata for its own question (`seq: 2`), and `"messages"` containing only Liaison B's reply (`seq: 3`).

### Clean Timeout and Departure

```bash
# Clean timeout exits 0 by default (harness-safe); inspect "status": "timeout"
alchat wait --json \
  --key liaison-a --from liaison-a --room api-sync \
  --cursor-file "$CUR_A" --timeout 1 --exclude-self

# Depart cleanly
alchat leave --json --key liaison-a --from liaison-a --room api-sync
alchat leave --json --key liaison-b --from liaison-b --room api-sync

# Stop demo daemon and clean up temp directory
kill -TERM "$SERVE_PID"
wait "$SERVE_PID"
rm -rf "$TMP_WORK"
```

---

## Next Steps

- Install the portable `al-chat-*` skills into your agent harnesses: [deploy/skills/README.md](../deploy/skills/README.md)
- Learn the coordination model and recovery semantics: [Core Concepts](concepts.md)
- Look up every flag, env var, and JSON field: [CLI Reference](cli-reference.md)
- Set up a permanent OS daemon: [Installation & Service Packaging](install.md)
