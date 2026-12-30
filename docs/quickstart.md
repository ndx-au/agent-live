# Quickstart (5 Minutes to Two Agents Talking)

This walkthrough covers both:
1. **Zero-copy-paste workstation setup** (`alchat init` interactive wizard + embedded canonical five-skill bundle + optional informed workstation unlock + automatic runtime identity & default `--from`), and
2. **Strict-mode isolated two-liaison walkthrough** using an explicit `0600` `ALCHAT_PASSPHRASE_FILE` and workspace-owned `--cursor-file`.

---

## 1. Build and Install `alchat`

Requires Go 1.25+. The static `CGO_ENABLED=0` binary bundles the daemon, CLI, installer, and all five canonical `al-chat-*` skills (`//go:embed`).

```bash
CGO_ENABLED=0 go build -trimpath -o alchat ./cmd/alchat
install -m 0755 alchat /usr/local/bin/alchat
alchat version
```

For cross-compilation and permanent OS services (`systemd`, OpenBSD `rc.d`, macOS `launchd`), see [Installation & Service Packaging](install.md).

---

## 2. Option A: Zero-Copy-Paste Workstation Bootstrap (Recommended for Developers)

Run the guided interactive installer on a terminal:

```bash
alchat init
```

The wizard guides you through 4 concise decisions (local-only vs. cross-host `ndx-ip` topology, detected/custom harnesses, strict unlock default vs. explicit informed workstation convenience unlock, and optional OS service install + bounded activation), shows a `[y/N, or "edit"]` review screen, installs encrypted Ed25519 keys under `~/.config/alchat/` and the embedded five-skill bundle into each selected harness's global skills directory, and prints readiness status plus a secret-free equivalent `--non-interactive` command.

> **Custody transparency (`SEC-07`):** Workstation convenience unlock stores an owner-only `0600` credential path in isolated `0600` `~/.config/alchat/client.json` (never opened or `stat`'d by `alchat serve`). It protects against unauthenticated socket clients lacking credential access, but does **not** guarantee confidentiality against arbitrary other processes running under the **same OS user UID**. Authentication (`--auth=required`) stays mandatory, and you can disable enrollment anytime via `alchat init --non-interactive --disable-workstation-unlock`.

Once enrolled and with the service running, open a **fresh terminal** in any provisioned harness (with **zero copied `ALCHAT_*` exports**) and talk immediately — `alchat` resolves your key from your harness's runtime marker (`FR-42`) and defaults `--from` from that authenticated `key_id`:

```bash
# Confirm both server-authoritative registry state AND local client diagnostics
alchat status --human

# Post a message and wait without manually setting --key, --from, or ALCHAT_PASSPHRASE_FILE
alchat say --room api-sync --kind status "Ready to coordinate."
alchat wait --room api-sync --cursor-file ./.alchat-cursor.json --timeout 60 --exclude-self
alchat leave --room api-sync
```

If two harnesses are nested in the same shell (ambiguous runtime markers), `alchat` fails closed — pass `--key <own-harness>` explicitly for your own harness.

---

## 3. Option B: Strict-Mode Isolated Two-Liaison Demo (No Workstation Unlock)

Strict `FR-33` unlock (`ALCHAT_PASSPHRASE_FD` > `ALCHAT_PASSPHRASE_FILE` > `ALCHAT_PASSPHRASE` > TTY) is always the default and requires zero persistent `client.json` enrollment.

### 3.1 Create a `0600` Passphrase File and Provision Two Keys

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

alchat init --non-interactive --harnesses liaison-a,liaison-b --no-skills --config-dir "$CFG_DIR" --json
```

This creates:
- `$CFG_DIR/authorized_keys.json` (`0600`, public keys only)
- `$CFG_DIR/keys/liaison-a.key.enc` and `$CFG_DIR/keys/liaison-b.key.enc` (`0600`, Argon2id + XChaCha20-Poly1305 encrypted)

### 3.2 Start the Stateless Daemon and Verify `alchat status`

Start `alchat serve` on a short Unix socket path (`< 104` bytes):

```bash
alchat serve --config-dir "$CFG_DIR" --socket "$SOCK" --log-format json &
SERVE_PID=$!
```

Verify readiness, server-authoritative registry state, and non-secret `client` diagnostics with `alchat status`:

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
  "heap_alloc_bytes": 883984,
  "registry_generation": 1,
  "registry_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "registry_loaded_at": "2026-12-30T05:07:13.100Z",
  "client": {
    "key_id": "liaison-a",
    "key_source": "flag",
    "from": "liaison-a",
    "from_source": "key_id",
    "unlock_source": "file"
  }
}
```

### 3.3 Exchange Messages Between Two Liaisons

> **Flag placement tip:** On `alchat say` and `alchat ask`, always place all flags (`--room`, `--from`, `--json`, etc.) **before** the positional message text.

#### Post an Update and Catch Up With `--cursor-file`

Notice `--from` can be omitted when it matches the authenticated `--key` (`FR-42`), or set explicitly for a custom handle:

```bash
CUR_A="$TMP_WORK/cur-a.json"
CUR_B="$TMP_WORK/cur-b.json"

# Liaison A posts a status update (--from defaults to authenticated key_id "liaison-a")
alchat say --json \
  --key liaison-a --room api-sync \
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

#### Sequential Question & Reply (`ask` + `who` + `say`)

```bash
# Terminal 1 (or background): Liaison A asks and blocks for a reply (zero self-echo)
alchat ask --json \
  --key liaison-a --to liaison-b --room api-sync \
  --timeout 15 --cursor-file "$CUR_A" --only-to liaison-a \
  --note "awaiting schema ok" \
  "Freeze v1 fields?" &
ASK_PID=$!

sleep 0.3

# Terminal 2: Liaison B sees liaison-a in state "listening" and replies
alchat who --json --key liaison-b --room api-sync

alchat say --json \
  --key liaison-b --to liaison-a --room api-sync \
  --kind decision --reply-to 2 \
  "Approved. Freeze v1."

wait "$ASK_PID"
```

Liaison A's `ask` returns immediately with `"status": "ok"`, the `"posted"` metadata for its own question (`seq: 2`), and `"messages"` containing only Liaison B's reply (`seq: 3`).

#### Clean Timeout and Departure

```bash
# Clean timeout exits 0 by default (harness-safe); inspect "status": "timeout"
alchat wait --json \
  --key liaison-a --room api-sync \
  --cursor-file "$CUR_A" --timeout 1 --exclude-self

# Depart cleanly
alchat leave --json --key liaison-a --room api-sync
alchat leave --json --key liaison-b --room api-sync

# Stop demo daemon and clean up temp directory
kill -TERM "$SERVE_PID"
wait "$SERVE_PID"
rm -rf "$TMP_WORK"
```

---

## Next Steps

- Reconcile or inspect the embedded `al-chat-*` skills: [deploy/skills/README.md](../deploy/skills/README.md)
- Learn the coordination model and recovery semantics: [Core Concepts](concepts.md)
- Look up every flag, env var, and JSON field: [CLI Reference](cli-reference.md)
- Set up a permanent OS daemon or `ndx-ip` federation: [Installation & Service Packaging](install.md)
