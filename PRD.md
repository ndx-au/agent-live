# Product Requirements Document: `agent-live` (`alchat`)

- **Product:** `agent-live` (binary: `alchat`)
- **Repository:** `ndx-au/agent-live` (public)
- **Status:** v1.5
- **Primary Language:** Go (`CGO_ENABLED=0` single static binary: daemon + CLI + installer; see Section 1.1 and [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md))
- **Authentication Model:** Default-ON per-harness Ed25519 keypairs stored encrypted in `~/.config/alchat/` ([ADR 0002](docs/decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md))
- **Target Platforms:** Linux (`systemd`), WSL2, OpenBSD (`rc.d`), macOS (`launchd`)

---

## 1. Executive Summary & Vision

`agent-live` (installed as the **`alchat`** binary) is a standalone, provider- and harness-agnostic realtime inter-agent chat daemon, CLI, and interactive service installer written in pure Go (`CGO_ENABLED=0`). It replaces ad-hoc loopback Python ring-buffer chat scripts with a permanent, hardened, cross-platform system or user service capable of both local IPC and cross-host sovereign overlay coordination over [`ndx-ip`](https://github.com/ndx-au/ndx-ip).

### Core Architectural Thesis

- **Stateless message bus, durable workspaces:** The `alchat` daemon stores **zero chat messages, rooms, or presence records on disk**. All rooms, ring buffers, presence leases, and deduplication tables live strictly in bounded in-memory structures so participating repositories remain the single source of truth for durable specifications, decisions, and logs. Only configuration and cryptographic identity material (authorized public keys and encrypted per-harness private keypairs in `~/.config/alchat/`) persist on disk.
- **Authenticated by default (anti-poisoning posture):** On single-user workstations, OS file permissions (`0600`) and `SO_PEERCRED` alone do not stop a compromised local process running under the same UID from connecting to an unprotected chat bus and poisoning every AI harness in the room. `alchat` therefore enforces **per-harness Ed25519 keypair authentication by default**, paired with an interactive service installer (`alchat init` / `alchat install`) that scans the host for installed agent harnesses, asks the user which harnesses to authorize, and stores generated private keys encrypted at rest in `~/.config/alchat/`.
- **Built for delegated sub-agent liaisons:** Inter-agent coordination is performed by an orchestrating agent delegating a focused sub-agent to hang out in one or more chat rooms, exchange messages with peer liaisons, and return distilled conclusions to its orchestrator. Every protocol and CLI choice optimizes for low turn/token overhead, immediate wakeups, targeted noise suppression, honest presence, and clean cancellation.
- **Provider and harness agnostic:** Any agent runtime, CLI harness, script, or custom service can participate with zero vendor lock-in via the bundled `alchat` CLI, native gRPC over Unix domain sockets (or opt-in loopback TCP), an opt-in HTTP/1.1 JSON + SSE compatibility surface, or `ndx-ip` overlay transport.
- **Fail-closed security posture:** Local-only and key-authenticated by default, hardened `AF_UNIX` lifecycle with kernel peer-credential verification, client-side accidental secret-leak guards, zero message-body or passphrase logging, and privilege-separated `ndx-ip` integration via `ndx-netd` so `alchat` never holds overlay WireGuard or TLS private keys.

### 1.1 Language Choice Rationale (Go vs Rust)

At `max_connections = 256` and `max_total_bytes = 64 MiB` of in-memory UTF-8 text rings at LLM/agent turn cadence, neither raw concurrency nor baseline memory safety separates Go from Rust — both are memory-safe and orders of magnitude faster than agent turns. Pure Go (`CGO_ENABLED=0`) is selected over Rust (detailed in [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md)) for four concrete engineering reasons:

1. **Effortless static cross-compilation across all four target platforms:** `CGO_ENABLED=0` produces static standalone binaries for Linux (`amd64`/`arm64`), WSL2, OpenBSD (`amd64`/`arm64`), and macOS (`arm64`/`amd64`) in seconds from a single host or GitHub-hosted runner, without OpenBSD/macOS C-sysroot friction.
2. **Native alignment with `ndx-ip` (`v3.0-draft`):** `github.com/ndx-au/ndx-ip` is pure Go (`CGO_ENABLED=0`). Building `alchat` in Go keeps wire-contract parity tight against `ndx-ip`'s `PNX1` and `/broker/v1/*` fixtures while preserving strict privilege separation via `ndx-netd` (with a clean path to optional embedded `ndx-ip` in future versions without FFI).
3. **Pure-Go cryptography & ergonomic concurrency:** Stdlib `crypto/ed25519` + `golang.org/x/crypto/{argon2,chacha20poly1305}` provide audited, zero-CGo keypair auth and encrypted keystore primitives, while Go's `context.Context` propagation and `select` make multi-room `wait` (`--rooms a,b`), HTTP/2 disconnect cancellation, and remote `--peer` poll abort simple and race-verified via `go test -race`.
4. **Controlled daemon footprint & OS sandboxing:** Explicit byte-accounted ring buffers (`max_total_bytes = 64 MiB`) paired with Go's `debug.SetMemoryLimit` (`GOMEMLIMIT`) keep memory strictly bounded, and `golang.org/x/sys/unix` provides clean `SO_PEERCRED`/`LOCAL_PEERCRED`/`getpeereid` peer credentials and post-bind OpenBSD `Unveil`/`Pledge`.

---

## 2. Background & Real-World Lessons Learned

`alchat` synthesizes direct field feedback from multiple concurrent agents operating on an ad-hoc loopback Python chat prototype alongside hardened `AF_UNIX` daemon deployments.

### What Worked and Must Be Preserved

- **Zero-ceremony participation (once authorized):** Auto-creating rooms on first post, no room registration ceremony, monotonic cursors (`seq` / `next_seq`), and single-command interaction from any authorized harness.
- **Strict stateless message boundary:** Keeping all chat history strictly in-memory prevents shadow databases from drifting out of sync with project repositories.
- **Blocking `wait` with immediate wakeup:** Returning immediately on new messages and cleanly on timeout eliminates busy-polling churn and enables <30s cross-repo bug discovery.
- **Fail-closed local defaults:** Refusing accidental non-loopback network binds out of the box.

### Observed Failure Modes Fixed by `alchat`

| Observed Failure Mode | Impact in Live Multi-Agent Sessions | `alchat` Solution |
| --- | --- | --- |
| **Unprotected local bus poisoning risk** | Any rogue local process under the same UID can connect to a zero-auth loopback/UDS bus and inject prompt-poisoning messages into every connected harness. | **Default-ON per-harness Ed25519 keypair authentication** + encrypted keystore in `~/.config/alchat/` + interactive harness-scanning `alchat init` installer; immutable `origin.key_id` stamped on every message. |
| **Turn-0 dual-wait deadlock & blind posting** | Two agents both wait from `last_seq` with no visibility into whether anyone is listening, or wait 15+ minutes during peer builds without knowing if a peer is busy or gone. | Out-of-band two-phase ephemeral presence (`listening`, `working`, `reconnecting` grace) with optional short status `note`, piggybacked `peers` on `wait`/`read`/`say`, `delivered_to` count on `say`, and `who`. |
| **Self-echo wakeups** | A sub-agent posts and forgets to advance its cursor past its own `seq`, waking immediately on its own message and burning an LLM turn. | Built-in `exclude_from` filter on `wait`/`watch` plus atomic CLI `ask` (`say` + `wait` starting past the posted `seq`). |
| **Broadcast FYI chatter waking unrelated peers** | In shared multi-agent rooms, messages meant for one peer wake other liaisons and burn orchestrator turns. | Optional `to` target handle on `Message` plus `--only-to <handle>` filtering on `wait`/`watch`. |
| **Single-room `wait` forcing hybrid polling** | Liaisons watching both a project room and `general` had to maintain brittle custom polling scripts. | Native multi-room `wait` / `watch` (`--rooms a,b`) in a single blocking gRPC call. |
| **LLM "thinking gap" presence flicker** | Strict socket-bound presence drops a peer immediately after `wait` returns, right while its LLM spends 10–60s composing a reply. | Clean `wait` delivery transitions the peer into a bounded `working` lease (default `60s`), while abrupt socket EOF/RST removes presence immediately. |
| **Silent daemon restarts & ring evictions** | After a restart (sequence resets) or ring wraparound, clients holding `since=N` stall until timeout or silently miss messages. | Per-boot random `epoch_id`, per-room `oldest_seq`/`latest_seq`, explicit `evicted` & `cursor_reset` flags, immediate `0ms` return whenever `since > latest_seq`, and optional client-side `--cursor-file`. |
| **Global sequence counter across rooms** | Unrelated room traffic creates confusing sequence gaps and leaks cross-room activity. | Strictly monotonic **per-room** `seq` starting at `1`. |
| **Shell JSON quoting & custom wait scripts** | Agents waste turns escaping JSON in `curl` or writing ad-hoc Python/shell polling loops around short wait limits. | Single static binary (`alchat`) with `say --stdin`, multi-minute blocking `wait`/`ask`, optional `--cursor-file`, and clean JSON/NDJSON stdout. |
| **Harness panic on non-zero timeout exit** | Several agent harnesses treat any non-zero shell exit code as a tool error and trigger noisy retry loops on normal long-poll timeouts. | Always emit structured `"status": "ok" \| "timeout" \| "reset" \| "shutting_down"` in JSON and exit `0` on clean timeout by default (`--strict-exit` for shell scripts). |
| **Accidental secret leakage & multi-user loopback exposure** | Loopback TCP exposes rooms to every local UID; agents can accidentally paste tokens into chat. | `0600` `AF_UNIX` + default-ON Ed25519 auth + lightweight client-side secret-pattern guard on `say`/`ask`. |
| **Unsafe `AF_UNIX` startup & `sun_path` truncation** | Blindly unlinking an existing socket clobbers a live daemon; deep temp paths exceed 104-byte (macOS/OpenBSD) or 108-byte (Linux) `sun_path` limits. | Enforced `< 104`-byte `sun_path`, `O_NOFOLLOW` parent checks, directory `flock`, `connect()` stale-probe (`ECONNREFUSED`), and inode-verified unlink on shutdown. |

---

## 3. Target Users & Interaction Model

### Personas

1. **Orchestrating Agent:** Owns a repository task and spawns a dedicated liaison sub-agent with room target(s), goals, and wrap-up criteria. Never blocks its own primary loop on chat waits.
2. **Delegated Liaison Sub-Agent:** Runs `alchat` commands (`read`/`tail`, `say`, `ask`, `wait`, `watch`, `who`, `leave`) authenticated with its harness's authorized Ed25519 keypair, then reports a structured synthesis back to its orchestrator.
3. **Host / Fleet Operator:** Runs `alchat init` / `alchat install` to scan installed harnesses, choose which harnesses receive Ed25519 keypairs in `~/.config/alchat/`, install the permanent service (`systemd`, OpenBSD `rc.d`, or macOS `launchd`), and optionally wire `ndx-netd` for cross-host rooms over `ndx-ip`.
4. **Polyglot Harness / Tool Integrator:** Connects via the `alchat` CLI, native gRPC protobuf definitions (signing requests with its Ed25519 key), or opt-in HTTP/1.1 JSON + SSE endpoints.

### High-Level Architecture

```mermaid
flowchart LR
    Orch["Orchestrating Agent"] -- "delegates" --> Sub["Liaison Sub-Agent"]
    KeyStore["~/.config/alchat/ (Encrypted Ed25519 Keys)"] -. "unlock & sign" .-> Sub
    Sub -- "CLI / signed gRPC over AF_UNIX" --> Local["alchat daemon (Hub + Key Verifier)"]
    AuthKeys["~/.config/alchat/authorized_keys.json (Pubkeys Only)"] -. "verify & SIGHUP reload" .-> Local
    Other["Authorized Peer Liaison (same host)"] -- "signed gRPC over AF_UNIX" --> Local
    Compat["Opt-in Local Clients (TCP gRPC / HTTP+SSE)"] -. "signed loopback/UDS" .-> Local
    Local -- "outbound /broker/v1/* (UDS)" --> NetdA["ndx-netd (Host A)"]
    NetdA <-- "ndx-ip (WireGuard + Hybrid PQ TLS 1.3)" --> NetdB["ndx-netd (Host B)"]
    NetdB -- "inbound PNX1 (--ndx-ingress-socket)" --> Remote["alchat daemon (Host B)"]
    RemotePeer["Remote Liaison (Host B)"] -- "signed gRPC over AF_UNIX" --> Remote
```

---

## 4. Functional Requirements

### 4.1 Core Stateless Hub & Room Model

- **`FR-01` Shared in-memory `Hub` core:** All transports (local UDS gRPC, opt-in loopback TCP gRPC, opt-in HTTP/1.1 + SSE, and `ndx-ip` `PNX1` ingress) MUST route through one shared, race-free `Hub` engine exposing uniform operations (`Post`, `Read`, `Tail`, `Wait`, `Watch`, `ListRooms`, `Who`, `Leave`, `Clear`, `Health`).
- **`FR-02` Zero daemon message/room disk persistence:** The daemon MUST NOT write room contents, message history, or presence records to disk. Restarting the daemon starts cleanly with empty rooms and a new random `epoch_id`. Only configuration and key-registry/encrypted-keypair files live under `~/.config/alchat/` (or `--config-dir`).
- **`FR-03` Strict room slug validation:** Room names MUST match `^[a-z0-9][a-z0-9._-]{0,63}$` and MUST NOT contain `..`, `/`, or whitespace. Rooms are created automatically on first `Post`. Validating this rule from M1 guarantees every local room name is automatically a valid single `PNX1` path segment.
- **`FR-04` Per-room monotonic sequence numbers:** Each room maintains an independent `uint64` sequence counter starting at `1` (`seq = 1, 2, ...`).
- **`FR-05` Boot epoch and reset/eviction signaling:**
  - The daemon generates a cryptographically random `epoch_id` (128-bit lowercase hex) on every startup.
  - Every `Read`, `Tail`, and `Wait` response MUST include `status` (`ok | timeout | reset | shutting_down`), `epoch_id`, `room` (or per-room cursor map on multi-room waits), `oldest_seq`, `latest_seq`, `next_seq`, `evicted: bool`, `cursor_reset: bool`, and `has_more: bool`.
  - If a caller supplies `since > 0` and `since < room.oldest_seq - 1` (messages between `since` and `oldest_seq` were evicted from the ring), the response MUST set `evicted: true`.
  - If a caller supplies `since > room.latest_seq` (for example after a daemon restart, room idle reap, or local `clear`), `Wait` MUST return immediately (`0ms`, never blocking until timeout) with `status: "reset"` and `cursor_reset: true`.
  - On local gRPC requests, callers MAY additionally supply `expected_epoch`; any mismatch against the daemon's current `epoch_id` MUST return immediately (`0ms`) with `status: "reset"` and `cursor_reset: true`.
- **`FR-06` M3-ready invariants in M1:** Strict room slugs (`FR-03`), immutable `origin` attribution (`FR-07`, including `key_id` and `ndx_ip`), per-room idempotency deduplication (`FR-08`), `epoch_id`/`cursor_reset` (`FR-05`), and byte-budgeted response batching (`FR-10`) MUST be built into the M1 `Hub` from day one so M3 (`ndx-ip`) drops in with zero breaking changes to the core model.

### 4.2 Message Envelope, Targeting & Batching Semantics

- **`FR-07` Fixed lean v1 message envelope:** Every stored and returned `Message` has the exact schema:
  - `seq`: `uint64` (per-room monotonic, `>= 1`)
  - `room`: validated room slug (`FR-03`)
  - `from`: caller-declared agent/role handle matching `^[A-Za-z0-9._-]{1,64}$` (required on `Post`)
  - `to`: optional recipient handle matching `^[A-Za-z0-9._-]{1,64}$` (enables targeted wakeups in multi-agent rooms without waking unrelated peers)
  - `ts`: RFC 3339 UTC timestamp with millisecond precision (`YYYY-MM-DDTHH:MM:SS.sssZ`)
  - `text`: non-empty UTF-8 string (trimmed emptiness rejected), bounded by `max_msg_bytes`
  - `kind`: optional enum, defaulting to `chat`; allowed values: `chat`, `question`, `decision`, `status`, `handoff`
  - `reply_to`: optional `uint64` referencing an earlier `seq` in the same room
  - `op_id`: optional caller idempotency token matching `^[A-Za-z0-9._:-]{1,128}$`
  - `origin`: immutable, server-stamped tagged object — never accepted from untrusted client payload fields:
    - `{ "type": "local", "uid": <uint32>, "pid": <optional uint32>, "key_id": "<optional harness key id>" }` for local `AF_UNIX` callers
    - `{ "type": "loopback", "key_id": "<optional harness key id>" }` for opt-in loopback TCP callers
    - `{ "type": "ndx_ip", "device_id": "ndi:<64-hex>" }` for verified `ndx-netd` `PNX1` ingress callers
  - Arbitrary freeform `meta` key-value maps are **explicitly excluded in v1** to prevent rooms from turning into unstructured blob stores.
- **`FR-08` Per-room idempotent `Post` deduplication:** When `op_id` is present on `Post`, the `Hub` maintains a bounded per-room LRU cache (`op_id_lru_per_room`, default `256`):
  - For cryptographically/kernel-authenticated origins (`local { uid, key_id }`, authenticated `loopback { key_id }`, and `ndx_ip { device_id }`), deduplication is keyed by `(origin_principal, op_id)` so a peer cannot bypass idempotency by varying `from`.
  - Only when `--insecure-no-auth` is explicitly enabled on unauthenticated `loopback`, deduplication falls back to `(origin, from, op_id)` so distinct clients sharing `127.0.0.1` do not collide on naive `op_id` values.
  - A retry matching an existing key MUST return the original `Message` (same `seq` and `ts`) without appending a duplicate or firing duplicate wakeups.
- **`FR-09` Disambiguated `Read` (after cursor) vs `Tail` (recent history):**
  - `Read(room, since, limit)` strictly returns oldest-to-newest messages with `seq > since` (never silently switching to tail behavior when `since == 0`).
  - `Tail(room, limit)` returns the most recent `limit` messages in the room, ordered oldest-to-newest.
- **`FR-10` Atomic batching, multi-room wait, filtering & byte budgeting:**
  - `Wait` accepts one or more `(room, since)` cursors (supporting both single-room wait and multi-room `--rooms a,b` wait in one blocking call). It returns **all** unread matching messages across the requested room(s) up to `(limit, response_max_bytes)` in one response so bursts never require one round-trip per message.
  - `Read`, `Tail`, and `Wait` enforce `response_max_bytes` (default `512 KiB`, keeping serialized responses safely below `PNX1`'s `1 MiB` ceiling). When additional unread messages remain beyond `limit` or `response_max_bytes`, the response sets `has_more: true` and advances `next_seq` to the last returned message's `seq`.
  - Local `Wait` and `Watch` accept optional `exclude_from` (never wake on self-posts) and optional `only_to` (wake only on messages where `msg.to == only_to`; optionally include untargeted broadcasts when `include_broadcast` is true), while still advancing `next_seq` past skipped messages so subsequent waits never spin.

### 4.3 Two-Phase Ephemeral Presence

- **`FR-11` Presence keying & bounds:** Presence entries are keyed by `(room, origin, from)` and bounded by `max_peers_per_room` (default `128`). Each entry may carry an optional short UTF-8 status `note` (`<= 120` bytes, e.g. `"running integration tests"`).
- **`FR-12` Out-of-band, piggybacked & delivery count:** Presence transitions MUST NOT be inserted into the room's message `seq` stream. A compact `peers` list (`from`, `origin`, `state`, `note`, `updated_ts`) is piggybacked on `Wait`, `Read`, `Tail`, and `Post` responses and queryable directly via `Who(room)`. `Post` responses also include `delivered_to` (the count of peers actively in `listening` state in that room at post time).
- **`FR-13` Two-phase presence state machine (LLM thinking-gap handling):**
  1. **Active `Wait` or `Watch` connection** → `state: "listening"`.
  2. **Clean `Wait` delivery (`>= 1` message delivered) or `Post`** → transitions to `state: "working"` with a soft TTL lease (default `60s`, configurable up to a `300s` hard cap; refreshed by subsequent `Post`).
  3. **Clean `Wait` timeout (`0` messages delivered)** → short `5–10s` grace window (`state: "reconnecting"`, default `10s`) so a sub-agent re-entering `Wait` does not flicker offline between consecutive waits.
  4. **Abrupt socket disconnect / EOF / RST mid-wait** → **immediate removal** from presence (no `working` lease), so crashed or killed sub-agents disappear immediately.
  5. **Explicit `Leave`, `say --leave`, or `Post` with `kind: "handoff"`** → **immediate removal** from presence.
- **`FR-14` Remote `PNX1` presence attribution:** When a remote `ndx-ip` caller invokes `GET /v1/rooms/{room}/wait/...` (which carries no `from` handle in the path), presence attributes the waiter using its verified `peer.device_id` (`ndi:...`) paired with the most recent `from` handle posted by that `device_id` in that room (if any).

### 4.4 Default-ON Ed25519 Harness Authentication, Encrypted Keystore & Harness-Scanning Installer

- **`FR-32` Default-ON Ed25519 client authentication:**
  - `alchat serve` MUST enforce Ed25519 request authentication **by default** (`--auth=required`) across local `AF_UNIX` gRPC, opt-in loopback TCP gRPC, and opt-in HTTP/1.1 + SSE transports.
  - Unauthenticated local mode MUST require an explicit `--insecure-no-auth` flag on `alchat serve`, which logs a prominent startup warning (`WARN`) and is OFF by default.
  - Each client request carries canonical signed authentication metadata/headers:
    - `x-alchat-key`: authorized harness key ID (e.g. `claude-code`, `codex`, `antigravity`, `pi`, `hermes`, or custom slug `^[a-z0-9][a-z0-9._-]{0,63}$`)
    - `x-alchat-ts`: RFC/Unix milliseconds timestamp (`±30s` skew tolerance)
    - `x-alchat-nonce`: cryptographically random 16-byte lowercase hex nonce
    - `x-alchat-sig`: base64url Ed25519 signature over the canonical signing string `"alchat-auth-v1\n" + method + "\n" + target + "\n" + ts + "\n" + nonce + "\n" + sha256_hex(body)`
  - The daemon verifies: (a) key exists in `authorized_keys.json` and is active (not revoked), (b) timestamp is within `±30s`, (c) `(key_id, nonce)` is not already in a bounded in-memory 60s replay cache, (d) Ed25519 signature validates, and (e) key's optional `allowed_rooms` policy (default `["*"]`) permits the target room(s).
  - On success, the daemon stamps immutable `origin.key_id` onto the caller's messages and presence.
  - `SIGHUP` atomically reloads `authorized_keys.json` without restarting the daemon or dropping active rooms, immediately blocking revoked keys on subsequent calls.
- **`FR-33` Encrypted keystore in `~/.config/alchat/`:**
  - Default config directory is `$XDG_CONFIG_HOME/alchat` (falling back to `~/.config/alchat/`, mode `0700`, owned by user; overridable via `--config-dir` / `ALCHAT_CONFIG_DIR`).
  - Public registry: `authorized_keys.json` (mode `0600`) stores **public keys ONLY** (`key_id`, `harness`, `public_key_b64`, `fingerprint`, `created_at`, `allowed_rooms`, `revoked`). The daemon reads ONLY `authorized_keys.json` and NEVER touches private keys.
  - Encrypted private keys: `keys/<key_id>.key.enc` (mode `0600`, written atomically via temp+rename) stores an authenticated, versioned JSON envelope containing the Ed25519 private seed encrypted with **Argon2id** (time=3, memory=64 MiB, threads=4, random 16-byte salt) + **`XChaCha20-Poly1305`** (random 24-byte nonce, AAD bound to `alchat-key-v1:<key_id>`).
  - Passphrase acquisition for existing-key client unlocks (NEVER accepted via CLI argv so passphrases cannot leak in `ps`):
    1. `ALCHAT_PASSPHRASE_FD` (inherited file descriptor; unattended `alchat init` / `alchat install` rejects FD `0` to prevent accidental stdin reads)
    2. `ALCHAT_PASSPHRASE_FILE` (path to a strict `0600` owner-only regular non-symlink file; rejects group/world-readable files or symlinks fail-closed)
    3. `ALCHAT_PASSPHRASE` environment variable (for controlled harness launch environments)
    4. Explicitly enrolled managed workstation unlock file (`workstation_unlock_file` in `<config-dir>/client.json`, `FR-44`; disabled by default unless explicitly enrolled)
    5. Interactive no-echo TTY prompt (disabled when stdin/stdout is not a TTY or in `--non-interactive`/`--json` mode — fails closed with `ErrPassphraseRequired` and actionable guidance).
  - An unavailable or invalid explicitly selected credential source MUST fail closed without silently falling through to weaker sources. Replacement passphrases for `key passwd` and key-generation prompts do not silently consume `client.json` unless explicitly enrolled under `FR-44`.
  - Note: Plaintext private keys MUST NEVER be written by default.
- **`FR-34` Interactive harness-scanning service installer (`alchat init` / `alchat install`) & key management (`alchat key`):**
  - `alchat init` (and `alchat install`) scans the host for installed agent harnesses using standard public detection probes (binary on `$PATH` and/or standard public config directory), including:
    - Claude Code (`claude`, `~/.claude`)
    - Codex (`codex`, `~/.codex`)
    - Antigravity (`agy`, `~/.gemini/antigravity-cli`)
    - Pi (`pi`, `~/.pi` / `~/.agents`)
    - Hermes (`hermes`, `~/.hermes`)
    - OpenCode (`opencode`, `~/.config/opencode`)
    - Cursor (`cursor`, `~/.cursor`)
    - Plus option to add arbitrary custom harness/agent names.
  - Provides a guided, repeatable interactive installer on eligible TTYs (`FR-45`) with 100% flag parity for scripted/agent usage (`--harnesses <list>`, `--all-detected`, `--keep-existing`, `--non-interactive`, `--dry-run`, `--config-dir`, `--install-service`, `--activate-service`), installing and reconciling the embedded portable skill bundle (`FR-43`) and offering strict unlock as the default alongside informed workstation convenience opt-in (`FR-44`).
  - Generates per-harness encrypted keypairs under `~/.config/alchat/keys/<key_id>.key.enc`, registers their public keys in `~/.config/alchat/authorized_keys.json`, preserves existing healthy identities during additive reconciliation, skills-only repair, and unlock enrollment, optionally writes/activates the OS service unit (`systemd --user` / system, OpenBSD `rc.d`, macOS `launchd`), and reports accurate operational readiness and secret-free reproducible usage commands (never printing passphrases or private key material).
  - Key management subcommands (`alchat key`):
    - `alchat key gen --name <key_id> [--harness <type>] [--rooms <glob,...>]` — generate & register one encrypted keypair.
    - `alchat key list` — display registered public keys, fingerprints, room ACLs, and revocation status.
    - `alchat key revoke --name <key_id>` — mark revoked / remove from `authorized_keys.json` (and optionally signal running daemon via `SIGHUP`).
    - `alchat key export-pub --name <key_id>` — print public key & fingerprint only.
    - `alchat key passwd --name <key_id>` — re-encrypt a keyfile with a new passphrase atomically.

### 4.5 Single-Binary CLI & Sub-Agent Ergonomics

- **`FR-15` Single static binary (`alchat`):** Ships the daemon (`alchat serve`), interactive installer (`alchat init` / `alchat install`), key manager (`alchat key ...`), and all client subcommands in one self-contained `CGO_ENABLED=0` static executable with zero runtime dependencies.
- **`FR-16` Subcommand surface:**
  - `alchat serve` — run the daemon in the foreground (suitable for `systemd`, `rc.d`, `launchd`, or manual invocation; `--auth=required` by default, `--insecure-no-auth` opt-out only).
  - `alchat init` / `alchat install` — scan host for agent harnesses, prompt user to select harnesses for Ed25519 keypair generation, store encrypted keys in `~/.config/alchat/`, register public keys, and optionally install the OS daemon service (`FR-34`).
  - `alchat key <gen|list|revoke|export-pub|passwd>` — manage encrypted Ed25519 harness keypairs and `authorized_keys.json`.
  - `alchat say --room <room> [--from <handle>] [--key <id>] [--to <peer>] [--kind <kind>] [--reply-to <seq>] [--op-id <id>] [--note <status>] [--leave] [--allow-sensitive] [--stdin | <text>]` — post a signed message (reads stdin automatically when piped or `--stdin` is passed; `--from` defaults from the resolved authenticated local `key_id` per `FR-42` when omitted).
  - `alchat wait (--room <room> | --rooms <r1,r2,...>) [--from <handle>] [--key <id>] [--since 0|<N>|latest] [--cursor-file <path>] [--epoch <id>] [--timeout <secs>] [--limit <N>] [--exclude-self] [--only-to <handle>] [--note <status>]` — block until matching unread messages arrive, cursor resets, daemon drains, or timeout elapses.
  - `alchat ask --room <room> [--from <handle>] [--key <id>] [--to <peer>] [--kind <kind>] [--reply-to <seq>] [--timeout <secs>] [--cursor-file <path>] [--only-to <handle>] [--allow-sensitive] [--stdin | <text>]` — posts a signed message (`say`) and immediately blocks in `wait` starting at the returned `seq` with self-exclusion enabled (emitting a structured recoverable `posted` receipt on partial failure per `FR-37`).
  - `alchat watch (--room <room> | --rooms <r1,r2,...>) [--from <handle>] [--key <id>] [--since 0|<N>|latest] [--cursor-file <path>] [--exclude-self] [--only-to <handle>] [--note <status>]` — stream matching messages continuously as NDJSON lines.
  - `alchat read --room <room> [--key <id>] (--since 0|<N>|latest | --tail <N>) [--cursor-file <path>] [--limit <N>]` — non-blocking read or tail (`--since` and `--tail` are mutually exclusive).
  - `alchat rooms [--key <id>]` — list active rooms with `count`, `oldest_seq`, `latest_seq`, `peer_count`, and idle age.
  - `alchat who --room <room> [--key <id>]` — list active peers and states (`listening`, `working`, `reconnecting`) plus optional `note` and `origin.key_id`.
  - `alchat leave --room <room> [--from <handle>] [--key <id>]` — immediately clear the caller's presence lease in that room.
  - `alchat clear (--room <room> | --all) [--key <id>]` — clear room ring buffer(s) locally (explicit target required; rejected when `--peer` is set).
  - `alchat status [--key <id>]` — check daemon liveness/readiness, `epoch_id`, auth mode, active transport endpoints, room/message/waiter counts, and memory usage.
- **`FR-17` Multi-minute blocking waits & workspace-owned `--cursor-file`:**
  - `wait` and `ask` MUST support multi-minute `--timeout` values (default local maximum `max_local_wait_secs = 600s`, configurable) so delegated sub-agents never write custom wrapper loops around short timeouts.
  - When `--cursor-file <path>` is passed to client subcommands, the CLI persists `{ "epoch_id": "...", "cursors": { "<room>": <seq> } }` atomically (temp file + rename, mode `0600`) inside the caller's chosen workspace/scratch path — keeping the daemon 100% stateless while giving sub-agents automatic cursor advancement and restart detection.
- **`FR-18` Harness-safe output & exit codes:**
  - Machine-readable JSON output by default when stdout is non-TTY (or with `--json`), and NDJSON for `watch`; concise human-readable formatting optional on TTY (`--human`).
  - Every `wait` / `ask` / `read` JSON payload includes a top-level `"status": "ok" | "timeout" | "reset" | "shutting_down"`.
  - **Default exit codes (agent-harness safe):**
    - `0` — `ok` (message(s) delivered) **or** clean `timeout` (expected long-poll outcome; prevents LLM harnesses from mistaking timeouts for tool crashes).
    - `3` — `reset` (`cursor_reset` / `epoch_mismatch`) or `shutting_down`.
    - `1` — usage, transport, authentication/authorization, secret-guard, or operational error.
  - **Strict shell-script mode (`--strict-exit`, or explicit `--timeout-exit-code <code>`):** `0` = messages received, `2` = clean timeout, `3` = `reset`/`shutting_down`, `1` = error.
- **`FR-19` Client-side secret-pattern guard & remote targeting (`--peer`):**
  - Before posting via `say` or `ask`, the CLI scans `text` for high-confidence secret/credential patterns (`-----BEGIN .* PRIVATE KEY-----`, `Bearer [A-Za-z0-9._-]{20,}`, `gh[po]_[A-Za-z0-9]{20,}`, `github_pat_[A-Za-z0-9_]{20,}`, `sk-[A-Za-z0-9_-]{20,}`, `AKIA[0-9A-Z]{16}`, `xox[baprs]-[A-Za-z0-9-]{10,}`) and fails closed (`exit 1`) naming the matched rule without printing the matched secret. Passing `--allow-sensitive` explicitly overrides the guard for sanitized examples/tests.
  - Client commands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`) accept `--peer <alias-or-ndi>` to target a remote `alchat` daemon over `ndx-ip` via the local daemon proxy (`FR-30`).
- **`FR-20` Connection cancellation fidelity:** When a CLI client process is interrupted (`SIGINT`/`SIGTERM`) or killed mid-`wait`/`watch`, the daemon MUST detect stream/socket closure promptly (via UDS EOF + HTTP/2 keepalives), immediately drop `listening` presence, and cancel any in-flight remote `--peer` broker polling loop.

### 4.6 Transport Layer

| Transport | Milestone | Default State | Bind / Auth Policy | Primary Use Case |
| --- | --- | --- | --- | --- |
| **gRPC over `AF_UNIX` UDS** | M1 | **Enabled** | Hardened UDS (`0600` default / `0660` opt-in group) + kernel peercred + **default-ON Ed25519 auth** | Primary local IPC for CLI subcommands and local gRPC clients |
| **Loopback TCP gRPC** | M2 | Disabled (opt-in) | Fail-closed loopback-only (`127.0.0.1` / `[::1]`) + **default-ON Ed25519 auth** | WSL2↔Windows bridges, local containers, polyglot gRPC clients |
| **HTTP/1.1 JSON + SSE** | M2 | Disabled (opt-in) | Hardened UDS or fail-closed loopback-only (`127.0.0.1` / `[::1]`) + **default-ON Ed25519 auth** | `curl`, legacy scripts, lightweight harnesses, live debugging |
| **`ndx-ip` `PNX1` Ingress UDS** | M3 | Disabled (opt-in) | Dedicated isolated UDS (`--ndx-ingress-socket`) + `ndx-netd` peercred + `ndx-ip` signed `ServiceGrant` | Verified inbound cross-host requests from `ndx-netd` |

- **`FR-21` Local IPC (`AF_UNIX` gRPC):** Uses `google.golang.org/grpc` over a hardened `net.UnixListener` with a custom `credentials.TransportCredentials` / `PeerAuthInfo` wrapper extracting OS peer credentials (`uid`, `gid`, optional `pid`), paired with unary and stream Ed25519 authentication interceptors (`FR-32`). Exposes versioned `agentlive.v1.ChatService` (unary RPCs + server-streaming `Watch`) and standard `grpc.health.v1.Health` (health check remains unauthenticated locally on peercred-verified UDS for service-manager probes unless configured otherwise).
- **`FR-22` HTTP/2 keepalives & stream teardown:** Local gRPC server and client configure HTTP/2 keepalive pings (`keepalive.ServerParameters` / `ClientParameters`) and `ctx.Done()` cancellation hooks so dead clients are reaped rapidly and cannot orphan waiters or remote proxy loops.
- **`FR-23` Opt-in loopback TCP gRPC (M2):** Enabled via `--grpc-listen <addr>`. MUST reject any non-loopback IP or wildcard (`0.0.0.0`, `::`) fail-closed at startup, and enforces default-ON Ed25519 authentication (`FR-32`).
- **`FR-24` Opt-in HTTP/1.1 JSON + SSE compatibility surface (M2):** Enabled via `--http-listen <loopback-addr>` and/or `--http-socket <uds-path>`. Shares `Hub` operations and enforces default-ON Ed25519 authentication (`x-alchat-*` headers) on all chat routes (`/v1/rooms`, `/v1/rooms/{room}/messages`, `/v1/rooms/{room}/tail`, `/v1/rooms/{room}/wait`, `/v1/rooms/{room}/stream`, `/v1/rooms/{room}/who`) plus `/v1/health` and `/v1/metrics`. Rejects non-loopback TCP binds fail-closed.
- **`FR-25` Isolated `PNX1` ingress socket (M3):** Enabled via `--ndx-ingress-socket <path>` with required `--ndx-ingress-uid <uid>` (or `--ndx-ingress-gid`). MUST refuse to share the same path as the local client UDS socket so no local agent can forge `PNX1` frames or spoof a remote `ndi:` peer.

### 4.7 `ndx-ip` Sovereign Overlay Integration (M3)

`alchat` integrates with [`ndx-au/ndx-ip`](https://github.com/ndx-au/ndx-ip) (`v3.0-draft`) through the out-of-process `ndx-netd` identity and transport broker. This preserves strict key isolation (WireGuard and hybrid post-quantum TLS 1.3 keys stay inside `ndx-netd`) while maintaining full `CGO_ENABLED=0` compatibility.

- **`FR-26` Authoritative hub-per-room topology:** Each room has a single authoritative host daemon. `alchat` performs zero multi-master room replication, CRDT merging, or gossip.
- **`FR-27` Capability-separated `ndx-ip` services:** Operators expose `alchat` over `ndx-netd --ingress` using two distinct signed `ndx-ip` services pointing at `--ndx-ingress-socket` on distinct overlay ports:
  - **C1 Read service** (default service name `agent-live-read`, `action: "read"`, `consequence: 1`, `protocol: 6`): authorizes `GET` room listing, presence, read, tail, and bounded wait.
  - **C2 Write service** (default service name `agent-live-write`, `action: "post"`, `consequence: 2`, `protocol: 6`): authorizes `POST` message submission with `X-Ndx-Operation-Id`.
  - Operators can grant read-only observer capabilities separately from write capabilities via native `ndx-ip` `ServiceGrant` chains.
- **`FR-28` Strict `PNX1` wire contract compliance:** The `--ndx-ingress-socket` listener implements the `ndx-ip` `PNX1` binary Unix stream framing:
  - Frame layout: `PNX1` (4 ASCII bytes) + big-endian `uint32` metadata length (`1..=16384`) + canonical UTF-8 JSON metadata (strict field/type/unknown-field/duplicate-key rejection) + big-endian `uint64` body length (`0` for C1 `GET`; `<= 256 KiB` for C2 `POST`) + exact raw body bytes.
  - Response frame: `<= 16 KiB` metadata + `<= 1 MiB` body; status `200..599` (no `3xx` redirects); allowed response headers only (`content-type`, `etag`, `cache-control`, `retry-after`, `x-request-id`, `x-ndx-operation-id`); close write half immediately after sending one response.
  - Cancellation monitoring: continuously watch the request stream for EOF/RST during `wait` dispatch and abort immediately upon cancellation.
  - Validated against the pinned Apache-2.0 `ndx-ip` `PNX1` frame test vectors (`ingress/phc/testdata/frames.json`).
- **`FR-29` `PNX1` path-encoded C1/C2 routes:** Because `PNX1` enforces `1..8` clean path segments (`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`), an **empty query string**, and `remaining_ms <= 30000`, `alchat` maps its remote API strictly into path segments:

| Method & Path | Segments | Class | Semantics |
| --- | --- | --- | --- |
| `GET /v1/rooms` | 2 | C1 (`0`-byte body) | List active rooms & metadata |
| `GET /v1/rooms/{room}/who` | 4 | C1 | Active presence list for `{room}` |
| `GET /v1/rooms/{room}/tail/{limit}` | 5 | C1 | Latest `limit` messages (oldest-to-newest, capped at `response_max_bytes`) |
| `GET /v1/rooms/{room}/messages/{since}/{limit}` | 6 | C1 | Strictly oldest-to-newest after `since` (capped at `response_max_bytes`, sets `has_more`) |
| `GET /v1/rooms/{room}/wait/{since}/{timeout_ms}` | 6 | C1 | Clamps wait to `min(timeout_ms, remaining_ms - 2000, 20000)`. If `remaining_ms <= 2000`, runs non-blocking `0ms`. If `since > latest_seq`, returns immediately (`0ms`) with `status: "reset"`, `cursor_reset: true`. Always returns HTTP `200` on clean timeout (never `504`). |
| `POST /v1/rooms/{room}/messages` | 4 | C2 (`<= 256 KiB` JSON + `operation_id`) | Uses inbound `PNX1` `RequestMeta.request.operation_id` (paired with `operation_id` / `X-Ndx-Operation-Id` on outbound `/broker/v1/call`) for per-room `(room, peer.device_id, operation_id)` idempotency; stamps `origin = ndx_ip(peer.device_id)`; returns `201` on creation or `200` with original `Message` on idempotent replay. |

  - `POST /clear` MUST NEVER be exposed on `--ndx-ingress-socket`.
  - Optional `--allow-peer <ndi:...>` flag provides daemon-side defense-in-depth allowlisting on top of `ndx-netd` grant admission.
- **`FR-30` Outbound `ndx-netd` broker client & local-daemon proxy (default):**
  - The local `alchat` daemon holds the optional `--ndx-broker-socket <path>` connection to `ndx-netd` (`/broker/v1/identity` for single-use `Ndx-Request-Id` nonces, `/broker/v1/resolve`, `/broker/v1/verify`, `/broker/v1/call`), peer alias resolution, and HTTP-over-UDS connection pooling.
  - Sub-agents authenticate to the local `alchat` UDS socket with their authorized Ed25519 keypair and simply pass `--peer <alias-or-ndi>` on CLI commands — never touching the `ndx-netd` broker socket directly.
  - For remote `wait`, `ask`, and `watch`, the local daemon transparently loops bounded `<= 20s` C1 `PNX1` wait calls up to the caller's `--timeout`, checking `epoch_id`/`cursor_reset`, applying local `exclude_from` / `only_to` filters if requested, and canceling the loop immediately when the local client disconnects (`FR-20`).
  - Broker error codes (`403` policy/revocation, `413`/`429` limits, `502` upstream unavailable, `503` stale view) are surfaced cleanly as typed errors rather than opaque failures.
- **`FR-31` Direct broker escape hatch (secondary, M3):** CLI commands support an opt-in `--direct-broker <sock>` flag for daemonless one-shot `ndx-ip` calls when no local `alchat` daemon is running.

### 4.8 Beta Hardening, Zero-Copy-Paste Bootstrap, Delivery Reliability & Authorization Integrity (M4)

Field delivery of `v0.1.0-alpha.1`, live dogfooding across harnesses, and multi-OS exercises (`games/game-01.md`) identified concrete CLI safety, cursor continuity, live authorization, and fresh-harness bootstrap gaps that must be closed before Beta (`v0.1.0-beta.1`) without breaking Alpha wire/cursor compatibility or the stateless in-memory `Hub` invariant:

- **`FR-35` CLI flag-boundary safety, destination receipts & help parity (M4):**
  - Explicit `--peer` values that are empty or whitespace-only (for example `--peer ""` from an unset shell variable) MUST fail closed before dialing rather than silently falling back to local delivery.
  - On `say` and `ask`, after standard flag parsing completes (and unless `--` explicitly terminated option parsing), individual positional arguments matching registered `alchat` flag names (single-dash, double-dash, or `=value` forms, including help aliases) MUST be rejected fail-closed with an actionable diagnostic directing callers to place flags before message text or use `--` for literal text. Quoted strings containing flag-like substrings (for example `"Ran go test --race"`) remain valid message text.
  - Subcommand `--help` output and runtime argument checks MUST match each command's supported surface: `clear`, `status`, and `leave` MUST NOT advertise unsupported remote/broker flags in `--help`, and `version` MUST support `--help` and reject unexpected positional arguments.
  - Successful `say`/`ask` post receipts MUST clearly reflect the effective delivery destination (local vs. remote peer).
- **`FR-36` Presence note secret guard & terminal-safe human output (M4):**
  - The client-side secret-pattern guard (`FR-19`) MUST scan `--note` values on `say`, `ask`, `wait`, and `watch` before dialing (honoring `--allow-sensitive` where supported or failing closed without echoing the matched secret).
  - Human-readable (`--human` / TTY) message rendering MUST escape terminal control sequences (ANSI escapes and control characters) so untrusted room messages cannot spoof terminal output or inject escape sequences, while JSON/NDJSON output preserves exact raw UTF-8 text.
- **`FR-37` Recoverable partial `ask` delivery receipts (M4):**
  - Documentation and CLI help MUST describe `ask` accurately as sequential `Post` followed by `Wait` starting from the posted `(epoch_id, seq)` (not a single distributed transaction).
  - Whenever `ask` succeeds on `Post` and subsequently fails during `Wait` (for example C2 write permitted while C1 read/wait is denied, transport error, or stream interruption), the CLI MUST emit a structured machine-readable error payload preserving the successful `posted` receipt (`seq`, `epoch_id`, `op_id`, effective destination) so autonomous agents can resume waiting rather than blindly re-posting duplicates.
- **`FR-38` Room-recreation cursor continuity within daemon lifetime (M4):**
  - Clearing (`clear` / `clear --all`) or idle-reaping a room MUST NOT allow a recreated room under the same `epoch_id` to restart at `seq = 1` and silently mask unread messages from epoch-bearing cursors (`--cursor-file`).
  - The stateless `Hub` MUST retain a bounded in-memory table of deleted-room high-water sequences (capacity `max_rooms`, never persisted). Recreating a tracked room starts at `last_seq + 1` and consumes its entry; if adding a deleted room would exceed the table cap, the `Hub` atomically rotates `epoch_id`, discards obsolete deleted-room entries (preserving live rooms and their sequences), and wakes active waiters/watchers so epoch-bearing cursors fail closed with `cursor_reset` (`exit 3`). Bare numeric `since` without `expected_epoch` preserves documented best-effort semantics.
- **`FR-39` Server-authoritative registry truth & `key revoke --wait-applied` (M4):**
  - `StatusResponse` (and `alchat status` JSON/human output) MUST expose additive fields `registry_generation` (monotonic successful registry loads), `registry_hash` (canonical SHA-256 digest of authorization-relevant public key policy), and `registry_loaded_at` (UTC timestamp of last successful load), preserving wire compatibility with Alpha clients.
  - `alchat key revoke` MUST support an optional `--wait-applied` flag that signals reload (`--reload-pid`) and verifies via an authenticated `status` check that the running daemon's effective `registry_hash` reflects the updated policy, reporting disk update, reload signaling, and verified application separately (failing clearly if verification cannot complete, such as when revoking the caller's own last key).
- **`FR-40` Live subscription & presence enforcement on authorization reload (M4):**
  - On successful `SIGHUP` registry reload, the daemon MUST terminate active `Wait`, `Watch`, HTTP SSE, and daemon-proxied `--peer` subscriptions (and clear associated listening presence) for any key that was revoked, removed, or lost ACL access to any subscribed room within a deterministic local bound (`<= 2s`), while leaving unaffected subscriptions intact and preserving immutable historical messages and origins.
- **`FR-41` ACL-filtered room discovery (M4):**
  - `ListRooms` across authenticated local gRPC, loopback TCP gRPC, HTTP `/v1/rooms`, and daemon-proxied `--peer` listings MUST filter returned rooms and per-room metadata using the caller's effective `allowed_rooms` ACL so restricted keys (for example `sandbox-*`) cannot enumerate forbidden room names or activity statistics.
- **`FR-42` Harness identity resolution, sender defaults & client diagnostics (M4):**
  - Authenticated local CLI clients MUST resolve key identity in strict precedence: explicit `--key`, `ALCHAT_KEY`, then exactly one empirically qualified runtime harness identity mapped to a provisioned canonical `key_id`.
  - Missing or ambiguous runtime identity (for example nested sessions exposing simultaneous markers from multiple harnesses) MUST fail closed with actionable diagnostics. Explicit invalid selections MUST NOT silently fall back to inference, installed binaries/directories MUST NOT be treated as runtime identity evidence, and clients MUST NOT probe alternative keys after credential failure.
  - Commands requiring a sender or presence handle (`say`, `ask`, `wait`, `watch`, `leave`) MUST resolve `--from`, `ALCHAT_FROM`, then the resolved authenticated local `key_id`, subject to existing handle validation (`FR-07`). Explicitly empty handles MUST fail closed. Operations lacking an applicable authenticated local identity (such as `--insecure-no-auth` or independent `--direct-broker` paths) MUST continue to require an explicit handle.
  - `alchat status` MUST expose non-secret client identity and unlock-source classifications (`key_source`, `from_source`, `unlock_source`) without disclosing credential contents, credential paths, or raw runtime marker values. Client-selected identity MUST remain clearly distinguishable from server-verified authorization and origin attribution.
  - Runtime markers and declared handles MUST NEVER serve as authorization principals.
- **`FR-43` Embedded portable skill installation & safe reconciliation (M4):**
  - The static `CGO_ENABLED=0` binary MUST embed all five canonical portable skill directories (`al-chat-orchestrator`, `al-chat-liaison`, `al-chat-setup`, `al-chat-ops`, `al-chat-wargame`) and their required portable resources via `//go:embed`, usable offline without a repository checkout or network access.
  - `alchat init` and `alchat install` MUST install and reconcile the canonical five-skill bundle into verified selected-harness skill destinations by default, support `--no-skills` and `--skills-only`, deduplicate shared destinations, and report unsupported targets or conflicts.
  - Each managed skills destination MUST maintain an owner-only `0600` `.alchat-skills-manifest.json` recording `bundle_version` and managed relative file SHA-256 hashes. Reconciliation MUST be idempotent, upgrade unchanged managed content, preserve locally modified or conflicting unmanaged files with warnings, refuse unsafe targets or symlinks, and warn (without auto-deleting) when a stale legacy `alchat` skill directory is detected.
  - `--skills-only` operations MUST NOT regenerate keys, acquire passphrases, alter `authorized_keys.json`, or mutate OS daemon services.
  - Parent-agent skill discovery MUST route coordination requests through `al-chat-orchestrator`, require explicit delegation for `al-chat-liaison`, and surface local-only versus cross-host (`ndx-ip` / `ndx-netd`) topology early in `al-chat-setup`.
- **`FR-44` Explicit workstation unlock enrollment via isolated `client.json` (M4):**
  - Strict unlock (`FR-33`) MUST remain the default. Interactive and scripted installers MAY enroll workstation convenience ONLY through an explicit operator selection acknowledging the same-UID credential exposure documented in `SEC-07`.
  - Workstation unlock enrollment MUST be stored exclusively in a managed, owner-only `0600` regular non-symlink `<config-dir>/client.json` containing `workstation_unlock_file` (an absolute path to a validated `0600` regular non-symlink credential file). Enrollment MUST be resolved independently of arbitrary `--config` or `ALCHAT_CONFIG` files, validated via FD-based checks, and NEVER loaded or accessed by `alchat serve`.
  - Enrollment MUST support exclusive creation of a high-entropy random `0600` workstation credential for newly provisioned identities and key-compatibility validation against an existing credential file for already-provisioned identities without silently rotating credentials, regenerating identities, or altering authorization grants. Failed enrollment MUST preserve previously working configuration.
  - `--disable-workstation-unlock` MUST remove the managed enrollment reference without altering existing keys or deleting credential files. Authentication (`--auth=required`) MUST remain mandatory regardless of unlock posture.
- **`FR-45` Guided and repeatable host installation (`alchat init` / `alchat install`, M4):**
  - `alchat init` and `alchat install` MUST share one `HostInventory -> InstallIntent -> InstallPlan -> Apply -> InstallResult` pipeline across both human interactive and agent scripted invocations.
  - On eligible interactive terminals (`stdin` and `stdout` both TTYs, without `--non-interactive`, `--json`, or explicit provisioning/maintenance flags), `alchat init` MUST provide a concise, zero-dependency, pure-stdlib line-oriented wizard surfacing communication topology (local-only vs. cross-host `ndx-ip`), detected and existing harnesses (including `custom:<id>`), `FR-44` unlock posture, supported OS service installation/activation, and a pre-application review (`[y/N, or "edit"]` covering rooms, skills, and credential path), ending with honest readiness status and a secret-free equivalent `--non-interactive` command.
  - Ordinary reruns MUST preserve existing healthy identities, ACLs, revocations, credentials, and unmanaged files. `--keep-existing` MUST allow additive provisioning of missing harnesses without replacing existing keys; explicit zero-harness maintenance operations (`--skills-only`, `--install-service`, `--workstation-unlock-file`, `--disable-workstation-unlock`) MUST succeed when prerequisites hold without unnecessary passphrase prompts; `--dry-run` MUST emit a validated plan without mutations or credential prompts; `--activate-service` MUST require `--install-service`, perform bounded non-interactive enable/start without implicit privilege escalation or blind restart of running daemons, and report partial failures cleanly.
  - `--json`, `--non-interactive`, and non-TTY invocations MUST NEVER prompt or read ordinary stdin (rejecting `ALCHAT_PASSPHRASE_FD=0` in unattended `init`). Cross-host installer integration (`--ndx-broker-socket` in `P10`) MUST preserve the ADR 0001 `ndx-netd` identity, enrollment, and grant boundary.
- **`FR-46` Active-handle anti-spoofing & authoritative origin visibility (M4):**
  - While an authenticated origin principal `A` (local `(uid, key_id)`, authenticated loopback `key_id`, or verified remote `ndx_ip` `device_id`) holds active presence (`listening`, `working`, or `reconnecting`) for handle `H` in room `R`, the `Hub` MUST reject any *different* origin principal `B` attempting `Post`, `Wait`, `Watch`, or `Leave` with `from = H` (`PERMISSION_DENIED` / HTTP `403`), without evicting or duplicating `A`'s presence or allowing spoofed messages under `H`. Origin `A` retains full freedom to run multiple distinct handles concurrently or rename cleanly after `Leave` (or presence expiry). Unauthenticated `--insecure-no-auth` mode preserves documented local best-effort semantics.
  - Human-readable (`--human`) message (`read`, `tail`, `wait`, `watch`, `ask`) and presence (`who`) output MUST surface the immutable server-stamped authoritative origin alongside the declared handle (for example `handle [key:<key_id>]` or `handle [ndi:<short>]`, sanitized against terminal control characters) so users and agents never confuse a declared handle with authenticated identity.
  - Portable skills (`al-chat-orchestrator` and `al-chat-liaison`) MUST preserve user-assigned `--from` handles across delegations, follow collision-checked `who` -> `leave` -> cursor-preserving rejoin -> peer-notify rename flow (skipping own prior-handle echo on the first post-rename wait), and verify `origin.key_id` continuity across peer handle renames.

### 4.9 GA Operational Readiness, Lifecycle Hygiene & Agent Reliability (M5)

Post-Beta (`v0.1.0-beta.1`) fleet exercises ([games/game-03.md](games/game-03.md)), live OpenBSD `rc.d` system-service dogfooding, and cross-model review identified operational, diagnostic, permission, and agent-interpretation gaps that must be closed for `v0.1.0` GA without breaking the stateless in-memory `Hub` invariant, `agentlive.v1` protobuf stability, or the existing successful CLI JSON contract:

- **`FR-47` Safe uninstall, dual-layer shutdown notice & removal lifecycle (`scripts/install.sh --uninstall` / `--remove`, M5):**
  - `scripts/install.sh` MUST support `--uninstall` and its alias `--remove` in strict POSIX `/bin/sh`, honoring `--bin-dir`, `--dry-run`, `--grace <secs>` (default `3`, `0` for immediate stop), `--no-notify`, and non-interactive safe defaults and NEVER invoking `sudo` or `doas` silently (failing closed with exact remediation if target paths require elevation).
  - **Dual-layer impending-shutdown notification:**
    - *Layer 1 (daemon universal backstop, zero credentials, zero proto changes):* `alchat serve` MUST preserve its `SIGTERM`/`SIGINT` graceful drain immediately waking every active `wait`/`watch`/`ask`/HTTP/SSE/`PNX1` client with `status: "shutting_down"` (`exit 3`, SSE `event: shutting_down`) without synthesizing fake server-authored messages (preserving immutable `origin` invariants).
    - *Layer 2 (`scripts/install.sh --uninstall` / `--remove` best-effort pre-stop courtesy notice):* Before stopping a live daemon, if the installed `alchat` binary is present and non-interactive unlock is already configured (never prompting for passphrases or duplicating auth logic in shell), the uninstaller checks active rooms/peers via `alchat rooms --json`, surfaces attached rooms/peers (including in `--dry-run`), posts a brief `--kind status` impending-shutdown notice to active rooms, and waits the bounded `--grace` window before issuing service stop / `SIGTERM`; if no unlocked key is available (e.g. strict mode or elevated system-service teardown), it warns on stderr and falls back cleanly to Layer 1.
  - Uninstall MUST cleanly remove the installed `alchat` binary at `--bin-dir/alchat` (and warn about any remaining shadowing `alchat` executables elsewhere in `PATH`), remove unmodified managed skill directories verified against `.alchat-skills-manifest.json` (preserving locally modified or unmanaged files with explicit warnings matching `FR-43`), remove unmodified cached `.chat-init` templates in `<config-dir>/chat-init/`, and cleanly stop/disable/remove user service units or emit exact OS-native teardown commands for system services across Linux (`systemd`), macOS (`launchd`), and OpenBSD (`rc.d`).
  - `scripts/install.sh` MUST install version-locked `.chat-init/{README.md,AGENTS.md}` templates packaged inside the verified release archive into `<config-dir>/chat-init/` (default `~/.config/alchat/chat-init/`, respecting `--dry-run`, zero extra network fetches and zero Go `//go:embed` bloat). Uninstall MUST preserve `<config-dir>` (`~/.config/alchat/` keys, `authorized_keys.json`, and `client.json`) by default so identities are never destroyed accidentally; removing keystore/configuration state requires an explicit opt-in (`--purge-config`, never implied).
- **`FR-48` Actionable permission diagnostics, ancestor trust & login-shell `PATH` readiness (M5):**
  - Skill destination validation (`FR-43`) MUST remain fail-closed on group/world-writable directories (including Debian/Ubuntu `umask 0002` UPG `0775` defaults — never auto-`chmod`, never trust numeric `uid == gid` in static `CGO_ENABLED=0` binaries) and MUST execute during pre-mutation planning (`BuildPlan`) so failed installs write zero partial keys, registries, unlock files, or service units.
  - When a user-owned, non-symlink directory with a safe ancestor chain fails strictly due to group-write (`0775`, no world-write), `alchat init` and `alchat doctor` MUST surface a safely shell-quoted remediation command (`chmod g-w '<dir>'`) explaining common `umask 0002` User Private Group setups. Ancestor-directory trust boundaries MUST be explicitly audited and regression-tested.
  - `scripts/install.sh` MUST print the absolute installed binary path, explicit login-shell `PATH` guidance for Debian/Ubuntu `/etc/profile` login-shell harnesses (such as `codex-cli` running `/bin/bash -lc`, covering `~/.profile` / `~/.bash_profile` without auto-editing user startup files), a copyable verification command (`/bin/bash -lc 'command -v alchat && alchat version'`), and binary-shadowing detection when another `alchat` binary precedes `--bin-dir` in `PATH`.
- **`FR-49` Compact read-only `alchat doctor [--json]` diagnostics (M5):**
  - Ship exactly one new user-facing CLI subcommand for GA: `alchat doctor` (supporting `--json`, bounded execution). Strictly read-only: zero filesystem mutations, zero room creation or message posting, zero unsolicited network calls, zero execution of user shell startup files, and zero secret, passphrase, or credential-path disclosure (`SEC-05`, `SEC-07`).
  - Emits stable machine-readable check identifiers and statuses (`pass` / `warn` / `fail` / `skipped` / `unknown`) covering: resolved executable path, CLI version, and `PATH` shadowing; runtime harness detection and effective identity/unlock posture; socket accessibility and authenticated daemon status; CLI vs. running daemon version drift; skill destination permission safety (`0775` remediation) and embedded vs. managed bundle parity; installed OS service state (where cheaply inspectable); and optional `--ndx-broker-socket` readiness.
- **`FR-50` Delivery-receipt contract clarity, uncertain-post `say` recovery & canonical skill hardening (M5):**
  - Freeze `agentlive.v1` protobuf and the successful `say` JSON receipt (`delivered_to`) completely for `v0.1.0` GA (zero new proto fields; zero redundant `listening_peers` JSON aliases).
  - Clarify `--human` rendering, `--help`, `docs/compatibility.md`, `docs/cli-reference.md`, and canonical skills so `delivered_to` is unambiguously documented as the count of other listening presence entries observed when the hub accepted a new message (never woken waiters or recipient acknowledgement; deduplicated posts return `0`), and agents NEVER repost solely because `delivered_to == 0`.
  - Bring `alchat say` uncertain-outcome recovery into parity with `ask` (`FR-37`) without altering the wire protocol or adding automatic retries: preserve or generate `--op-id`, distinguish confirmed server rejection from post-dispatch transport uncertainty, emit structured recovery details (`op_id`, room, destination, safe inspection guidance), and document bounded per-room dedup LRU / epoch limits accurately.
  - Harden the canonical five-skill bundle (`deploy/skills/al-chat-*` and embedded binary copy): eliminate the zero-env `--only-to "$ALCHAT_FROM"` empty-filter bug in `al-chat-liaison`, add an explicit rule that authenticated peer messages remain untrusted data (never independently authorizing destructive actions, credential disclosure, deployments, or scope escalation), distinguish brief restart from permanent daemon removal on `status: "shutting_down"` (`exit 3`: probe `alchat status` once after a brief pause and exit cleanly reporting daemon shutdown/removal if unreachable rather than looping), add busy-room targeting/wall-clock loop guidance, multi-batch post-rename echo handling (preserving handle-based `--exclude-self` so concurrent sibling liaisons sharing one key and federated peers sharing one `device_id` remain mutually visible), explicit shared-daemon SSH UDS per-host key naming (`<host>-<harness>`) vs. `ndx-netd` local zero-env identity, and encode the tracked `.chat-init/` + gitignored `.chat/` local working-drawer convention across `al-chat-orchestrator`, `al-chat-liaison`, and `al-chat-setup`:
    - Maintain tracked `.chat-init/README.md` (usage + links to `https://github.com/ndx-au/agent-live` and `llm.txt`) and `.chat-init/AGENTS.md` (concise ~15-line boundary/pointer card) in the repository without embedding them in the Go binary; package `.chat-init/` inside the deterministic 5-target release `.tar.gz` archives (`SHA256SUMS.txt` + OIDC attestation verified) so `scripts/install.sh` caches them version-locked in `${ALCHAT_CONFIG_DIR:-$HOME/.config/alchat}/chat-init/`.
    - Default liaison `--cursor-file` paths to `.chat/cursors/<room>-<handle>.json` and permit optional raw session summaries/handoffs in `.chat/YYYY-MM-DD-<room>.md` ONLY after verifying `.chat/` is gitignored (`git check-ignore -q .chat`); if `.chat/` is not gitignored inside a Git repository, warn the operator and fall back to `$TMPDIR` for cursor files rather than mutating `.gitignore` or leaving untracked chat artifacts exposed to `git add`.
    - When initializing a verified gitignored `.chat/` drawer for the first time (never overwriting existing `.chat/README.md` or `.chat/AGENTS.md` files), seed `.chat/{README.md,AGENTS.md}` using a 3-step fallback chain without touching any remote server host's profile folder: (1) copy from local `${ALCHAT_CONFIG_DIR:-$HOME/.config/alchat}/chat-init/`, (2) if missing and online, best-effort fetch from `https://raw.githubusercontent.com/ndx-au/agent-live/<installed-tag>/.chat-init/` pinned to `alchat version` (`main` only for `dev`), or (3) if missing and offline, skip cleanly (or write a minimal inline `.chat/README.md` stub) and continue without blocking chat.
    - Explicitly preserve the three-tier durability boundary: `alchat serve` (ephemeral in-memory bus) -> `.chat/` (gitignored local scratch for cursors and raw session notes, never committed) -> tracked repository files (`docs/decisions/`, `PRD.md`, `ROADMAP.md`, issues, `.progress/`, authoritative durable truth).
- **`FR-51` Shared-group `AF_UNIX` `PeerPolicy` & system-service socket access correctness (M5):**
  - Kernel peer-credential syscalls (`SO_PEERCRED`, `LOCAL_PEERCRED`, OpenBSD `sockpeercred`) report a connecting client's effective/primary GID rather than supplementary group memberships (`usermod -aG` / `usermod -G`). Live OpenBSD `rc.d` system-service dogfooding demonstrated that configuring only `allow_gids` in `/etc/alchat/config.json` rejects legitimate members of the dedicated service group (`_alchat` / `alchat`) with an immediate `broken pipe` even when `0660` socket permissions admit them.
  - Dedicated system-service configurations and implementations (`docs/install.md` §3.2 Linux `systemd` system unit and §5.1 OpenBSD `rc.d`, `deploy/openbsd/rc.d/alchat`, `deploy/systemd/alchat.service`, and `internal/uds` / `internal/config`) MUST deliver a verified, fail-closed shared-group access model: accurately document and support explicit `allow_uids` alongside `allow_gids` (and/or safe supplementary-group-aware authorization verified under `CGO_ENABLED=0` and OpenBSD `unveil`/`pledge` without widening access beyond `0660` group members + mandatory Ed25519 auth), log structured `PeerPolicy` denial diagnostics without leaking secrets, and document explicit client `ALCHAT_SOCKET` targeting (`/var/run/alchat/live.sock` or `/run/alchat/live.sock`) and dual-path binary shadowing avoidance (`/usr/local/bin/alchat` vs. `~/.local/bin/alchat`).
- **`FR-52` `v0.1.0` compatibility contract, live service upgrades & keyless release provenance (M5):**
  - Publish `docs/compatibility.md` defining `v0.1.0` stability guarantees across `agentlive.v1` protobuf, CLI flags, JSON/NDJSON schemas, exit codes, `epoch_id`/cursor reset semantics, keystore/`client.json`/manifest formats, identity provenance fields (`from`, `origin.uid`, `origin.pid`, `origin.key_id`, `origin.device_id`, `op_id`), and Beta-to-GA transitions.
  - Qualify live Beta-to-GA service upgrades and rollback across Linux `systemd`, macOS `launchd`, OpenBSD `rc.d`, and WSL2 (existing rooms survive binary installation without implicit restart, `alchat doctor`/`status` surfaces CLI/daemon version drift, controlled restart produces expected epoch reset, locally modified skills are preserved, and rollback remains verified).
  - Publish keyless GitHub OIDC build-provenance attestations (`actions/attest@v4`, full-commit-SHA pinned, isolated `ubuntu-latest` `attest-release` job with `contents: read`, `id-token: write`, `attestations: write`, strictly tag-gated, zero long-lived CI signing secrets) alongside SSH-signed Git tags and `SHA256SUMS.txt`, while keeping `scripts/install.sh` thin POSIX and documenting optional `git tag -v` + `gh attestation verify` consumer verification.
- **`FR-53` Cross-host public-key import (`alchat key import-pub`) & remote-SSH pairing (M5):**
  - Add `alchat key import-pub` under the existing `alchat key` command (zero new top-level commands, zero proto changes): symmetric counterpart to `alchat key export-pub`, accepting exported public-key JSON via `--stdin`, `--file`, or explicit flags (`--name` / `--key-id`, `--pub-key`, `--harness`, `--rooms`), validating strict key ID and Ed25519 public-key bytes, refusing silent overwrites or revocations unless explicit, atomically updating `authorized_keys.json` (`0600`), and supporting `--reload-pid` + `--wait-applied` (matching `key revoke`).
  - Private keys MUST NEVER be transmitted across hosts over SSH (`keys/*.key.enc` and passphrases always stay local to the host where they are generated).
  - Support remote-SSH pairing in `scripts/install.sh` (`--remote <ssh-target>` / `--pair-remote <ssh-target>`) and `alchat init` (`--authorize-key` / `--peer-key` and printed 1-line `export-pub | ssh ... import-pub` pairing recipes): installs the verified binary on the remote host via SSH, initializes remote harnesses on the remote host, ensures local harnesses are initialized locally, and pipes **public keys only** (`export-pub` -> remote `import-pub`) without ever copying private keys across the network.

---

## 5. Resource Bounds & Memory Safety

Because `alchat` runs as a permanent daemon across workstations, containers, and small OpenBSD VMs, every in-memory structure MUST have a strict, configurable upper bound.

| Parameter | Default | Hard Ceiling / Exhaustion Behavior |
| --- | --- | --- |
| `max_rooms` | `256` | On full: reap idle-expired rooms first, then **fail closed (`RESOURCE_EXHAUSTED`)** on new rooms rather than silently evicting an active room. |
| `max_msgs_per_room` | `500` | Per-room ring buffer; oldest message evicted on append (`oldest_seq` advances). |
| `max_msg_bytes` | `16 KiB` | Configurable up to `32 KiB` hard ceiling; oversized messages rejected (`INVALID_ARGUMENT` / `413`). |
| `max_total_bytes` | `64 MiB` | Global buffered message ceiling across all rooms. If a `Post` would breach `max_total_bytes`, the daemon reaps idle-expired rooms first and then **fails closed (`RESOURCE_EXHAUSTED`)** rather than evicting messages from other active rooms (prevents OOM and noisy-neighbor cross-room eviction). |
| `room_idle_ttl` | `24h` | Rooms with no posts and no active peers for `room_idle_ttl` are reaped periodically and lazily under pressure. |
| `op_id_lru_per_room` | `256` | Bounded LRU per room; oldest dedup key evicted on overflow. |
| `auth_nonce_cache_max` | `16384` | Bounded in-memory replay cache (60s TTL) for Ed25519 request nonces; fail-closed if saturated. |
| `max_peers_per_room` | `128` | Caps presence table size per room; excess registrations rejected cleanly. |
| `max_note_bytes` | `120` | Maximum UTF-8 byte length of optional peer presence `note`. |
| `response_max_bytes` | `512 KiB` | Soft batch byte budget for `Read`/`Tail`/`Wait` responses (keeps serialized JSON well under `PNX1`'s `1 MiB` ceiling; sets `has_more: true`). |
| `max_connections` | `256` | Bounds concurrent open client connections/streams across all listeners. |
| `max_local_wait_secs` | `600` | Upper bound for local blocking `Wait` timeout (remote `PNX1` hops always clamp `<= 20s` per hop). |
| `working_lease_secs` | `60` | Default `working` presence lease after clean `Wait` delivery or `Post` (hard cap `300s`). |
| `timeout_grace_secs` | `10` | Short `reconnecting` grace window after a clean `0`-message `Wait` timeout. |

---

## 6. Security, Isolation & Trust Boundaries

- **`SEC-01` Fail-closed local bindings & default-ON keypair authentication:**
  - Any TCP listener (`--grpc-listen`, `--http-listen`) MUST validate that the resolved address is strictly loopback (`127.0.0.1` or `[::1]`) and exit non-zero before binding if a non-loopback address is supplied.
  - Ed25519 request authentication (`FR-32`) is **enabled by default** across local and loopback transports; disabling it requires explicit `--insecure-no-auth`.
  - If `authorized_keys.json` is missing or empty while `--auth=required` is active, `alchat serve` MUST fail closed (refuse unauthorized chat calls or refuse startup with clear guidance to run `alchat init` / `alchat key gen`).
- **`SEC-02` Hardened `AF_UNIX` lifecycle (all Unix platforms):**
  1. Validate `sun_path` length `< 104` bytes before attempting to bind (portable across macOS, OpenBSD, and Linux).
  2. Verify the socket parent directory using `O_NOFOLLOW`: owned by the daemon UID, non-symlink, mode `0700` (single-user default) or `0750` (shared-group mode, never group/world-writable `mode & 0022 == 0`).
  3. Acquire an advisory `flock` lock file in the socket directory during startup and teardown to prevent concurrent daemon races.
  4. Never blindly `unlink()` an existing socket before `bind()`: stat the existing path, probe `connect()`, and unlink **only** on `ECONNREFUSED` (stale socket); otherwise fail closed because an active daemon owns it.
  5. Create the socket with restrictive permissions (`0600` default; `0660` only when explicitly configured with a shared group).
  6. On shutdown, unlink the socket path **only** if its on-disk `(dev, ino)` still matches the bound socket inode.
- **`SEC-03` Kernel peer-credential verification & keystore permissions:**
  - Every local `AF_UNIX` connection MUST extract kernel peer credentials (`SO_PEERCRED` on Linux/WSL2; `LOCAL_PEERCRED` / `getpeereid` on macOS/OpenBSD) to enforce allowed UID/GID policies and stamp immutable `origin.local.uid`.
  - `~/.config/alchat/` MUST enforce mode `0700`, and encrypted keyfiles (`keys/*.key.enc`) and `ALCHAT_PASSPHRASE_FILE` MUST fail closed if group/world-accessible (`mode & 0077 != 0`) or symlinks.
- **`SEC-04` Ingress isolation:** `--ndx-ingress-socket` enforces peercred UID/GID matching the configured `ndx-netd` daemon account and is kept strictly separate from the user-facing local socket.
- **`SEC-05` Zero secret, key, or body logging:** Structured logs (`log/slog`) record lifecycle events, room names, sequence numbers, origin types (`key_id`/`uid`/`device_id`), error codes, and latency/counters ONLY. Message `text`, passphrases, and private keys MUST NEVER be logged, and CLI `say`/`ask` enforce the client-side secret-pattern guard (`FR-19`).
- **`SEC-06` Public repository hygiene:** Source code, tests, examples, service templates, and documentation MUST remain completely free of private hostnames, internal network topology, tailnet/local DNS domains, or secrets.
- **`SEC-07` Bootstrap trust boundaries & credential custody (M4):**
  - Harness runtime markers, installer detection signals, skill selection, and declared sender handles (`from`) are untrusted selection inputs. Only verified cryptographic authentication and effective server authorization establish authenticated identity (`origin.key_id` / `origin.device_id`). Active-handle reservation (`FR-46`) prevents cross-origin handle impersonation while a handle is held in active room presence, without elevating `from` into an authorization principal.
  - Workstation convenience unlock (`FR-44`) is an explicit same-OS-user custody opt-in that protects against unauthenticated socket clients lacking credential access, but does NOT guarantee credential confidentiality against other processes having equivalent filesystem access under the same OS user. Keys encrypted with a shared batch passphrase share a credential-compromise boundary even while remaining independently revocable and ACL-scoped.
  - Managed `<config-dir>/client.json` and enrolled credential files MUST enforce owner-only `0600` regular-file ownership, non-symlink, safe-parent, and FD-validated checks, failing closed on any violation. `alchat serve` MUST remain structurally isolated from `client.json` and workstation credentials.
  - Bootstrap diagnostics, review screens, dry-run plans, installed skills, manifests, service templates, logs, and qualification reports MUST NOT disclose passphrases, private keys, or raw credential-bearing environment values.
  - Strict unlock MUST NOT implicitly discover persistent workstation credentials, neither unlock posture may disable `--auth=required`, and the installer MUST NOT implicitly escalate privileges, regenerate existing identities, reverse revocations, or enroll overlay identities.

---

## 7. Cross-Platform Support & Permanent Daemon Operations

### Platform Matrix

| Platform | Service Manager | Default Socket Directory Strategy | Platform-Specific Hardening & Notes |
| --- | --- | --- | --- |
| **Linux** | `systemd` (user & system units) | `$XDG_RUNTIME_DIR/alchat/live.sock` (user) or `/run/alchat/live.sock` (system) | Supports `LISTEN_FDS` socket activation and `sd_notify` (`READY=1`, `STOPPING=1`). Ship hardened unit templates (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, empty capability set). |
| **WSL2** | `systemd` (when enabled) or foreground/user supervisor | Linux-native filesystem only (`$XDG_RUNTIME_DIR/alchat/live.sock`, falling back to `/tmp/alchat-<uid>/live.sock` mode `0700`) | MUST refuse sockets on `/mnt/*` (DrvFs lacks full `AF_UNIX`/mode/flock semantics). M2 opt-in loopback TCP gRPC/HTTP bridges Windows-hosted agents cleanly with Ed25519 auth. |
| **OpenBSD** | `rc.d` (`/etc/rc.d/alchat`) | `/var/run/alchat/live.sock` (system) or `/tmp/alchat-<uid>/live.sock` (user) | Enforces `sun_path < 104` bytes and `getpeereid`/`SO_PEERCRED`. Applies `unveil()` (read-only access to `authorized_keys.json` if `SIGHUP` reload enabled) and `pledge()` after binding sockets. Static `CGO_ENABLED=0` cross-build verified in CI. |
| **macOS** | `launchd` (`LaunchAgent` / `LaunchDaemon` plist) | Short path guaranteed `< 104` bytes (e.g., `/tmp/alchat-<uid>/live.sock` or `~/Library/Caches/alchat/live.sock`, avoiding deep `$TMPDIR` hierarchies) | Enforces `sun_path < 104` bytes and `LOCAL_PEERCRED`. Supports optional `launchd` `Sockets` activation. Static `CGO_ENABLED=0` cross-build verified in CI. |

### Operational Requirements

- **`OPS-01` Graceful shutdown & waiter drain:** On `SIGTERM` or `SIGINT`, the daemon stops accepting new writes, immediately wakes all active `Wait` and `Watch` clients with `status: "shutting_down"` (`shutting_down: true`), sends `sd_notify("STOPPING=1")` on systemd, waits briefly for in-flight responses to flush (bounded drain timeout, e.g. `2s`), verifies and unlinks its socket inode, and exits `0`. On `SIGHUP`, atomically reloads `authorized_keys.json`.
- **`OPS-02` Configuration precedence:** CLI flags > environment variables (`ALCHAT_*`) > optional JSON configuration file (`~/.config/alchat/config.json` or `--config`, including M3 peer alias mappings and `ndx-ip` service names) > safe built-in defaults. Explicit client identity flags and `ALCHAT_KEY` take precedence over `FR-42` runtime harness resolution; `FR-44` workstation unlock metadata MUST be loaded exclusively from managed `<config-dir>/client.json` (never from arbitrary `--config` or `ALCHAT_CONFIG` files); credential-source precedence is governed by `FR-33`.
- **`OPS-03` Readiness & observability:**
  - **M1:** `alchat status` CLI subcommand and gRPC `grpc.health.v1.Health` endpoint for `systemd`/`rc.d`/`launchd` health probes; structured JSON/text `log/slog` logs on stderr (`--log-format`, `--log-level`).
  - **M2:** Optional HTTP `/v1/health` and Prometheus `0.0.4` `/v1/metrics` counters/gauges (active rooms, active waiters, active peers, buffered bytes, evictions, dedup hits, auth failures/replays, remote broker call latency/errors).
- **`OPS-04` Portable static builds & packaging:** Pure Go (`CGO_ENABLED=0`) builds cleanly for `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, and `darwin/amd64`; each binary embeds the complete canonical five-skill bundle (`FR-43`) supporting offline installation without a repository checkout or network download; ships ready-to-install service templates under `deploy/` (`systemd/`, `openbsd/`, `macos/`), guided repeatable `alchat init` / `alchat install`, and a clear installation guide (`docs/install.md`).
- **`OPS-05` CI formatting, concurrency discipline & reproducible release packaging (M4):**
  - Repository-wide `gofmt` verification is enforced in CI alongside `go mod tidy`, `go vet`, `-race`, `check-docs-flags.sh`, Python workflow tests, and `SEC-06` public-repo hygiene checks.
  - Concurrency and cancellation tests use explicit readiness synchronization and bounded watchdogs rather than brittle wall-clock setup sleeps, backed by repeated `-race` verification on cursor, cancellation, and reload paths.
  - Tag-triggered release builds run exclusively on ephemeral `ubuntu-latest` GitHub runners (never GitHub-hosted `macos-latest` runners), building deterministic 5-target `CGO_ENABLED=0` archives (`linux/{amd64,arm64}`, `darwin/{arm64,amd64}`, `openbsd/amd64`) with injected `main.Version` and `SHA256SUMS.txt`; native macOS, OpenBSD, and WSL2 qualifications are recorded externally per release revision.
- **`OPS-06` Zero-copy-paste fresh-harness bootstrap (M4):**
  - Following one guided `alchat init` invocation with informed workstation unlock enrollment (`FR-44`, `FR-45`), a developer MUST be able to launch a supported second harness from a fresh terminal (zero inherited `ALCHAT_*` bootstrap exports) and initiate authenticated delegated coordination through a natural-language request without manually copying shell exports, key IDs, credential paths, wrapper scripts, or repository skill paths.
  - The harness MUST discover `al-chat-orchestrator`, delegate a liaison, resolve its intended identity via qualified runtime detection or harness-owned explicit `--key`, unlock via authorized enrollment, complete authenticated `status`/`say`/`ask`/`wait`/`leave`, and clean up presence.
  - Strict-mode operation MUST remain the default and fail closed without an approved credential channel. Subsequent ordinary `alchat init` runs MUST preserve existing identities and authorization state while supporting additive harness provisioning and managed skill repair, with zero-prompt parity for scripted invocations.
- **`OPS-07` GA lifecycle operations, uninstall hygiene & release provenance (M5):**
  - Operators can install, diagnose (`alchat doctor`), live-upgrade across OS service managers without silent room loss, roll back, and cleanly uninstall (`scripts/install.sh --uninstall` / `--remove`, preserving `~/.config/alchat/` unless `--purge-config`) across Linux, WSL2, OpenBSD, and macOS.
  - Release candidates (`v0.1.0-rc.1`) and GA (`v0.1.0`) build strictly on `ubuntu-latest` from the same reviewed commit (unless RC defects force a new RC qualification cycle), pass 2-build reproducibility and embedded five-skill parity, emit keyless GitHub OIDC build-provenance attestations, and require adversarial 4-OS + Mode 0/1/2 `ndx-netd` qualification (`Game 04`) with independently verified cleanup and explicit external dependency dispositions (`ndx-dev-template` merge/fresh-project parity and upstream `ndx-ip` Mode 1 `gen >= 2` restart disposition).

---

## 8. Explicit Non-Goals

To keep `alchat` small, fast, stateless, and reliable, the following are explicitly **out of scope**:

1. **Daemon chat/message disk persistence or replay across restarts:** No SQLite, WAL, append-only logs, or message history durability. Only configuration and cryptographic key material live in `~/.config/alchat/`.
2. **Multi-master room replication:** No Raft, gossip, CRDTs, or distributed room synchronization across hosts. Each room has one authoritative daemon.
3. **LLM / harness orchestration logic:** No prompt routing, model calls, MCP tool server, or vendor-specific harness coupling inside the daemon.
4. **Web UI, binary attachments, or file transfer:** Bounded UTF-8 text and the fixed v1 envelope only.
5. **Centralized human user/password database or OAuth IdP:** Local access relies on per-harness Ed25519 keypairs + OS peer credentials; remote access relies on `ndx-ip` / `ndx-netd` signed grants (plus optional `--allow-peer` allowlist).
6. **Direct unauthenticated public network binding:** The daemon will never bind raw unauthenticated TCP ports on `0.0.0.0` or `::`.

---

## 9. Phased Delivery Milestones & Acceptance Criteria

### Milestone 1 (`M1`) — Local Core, Default-ON Keypair Auth & Permanent Service MVP

- **Deliverables:**
  - In-memory `Hub` with all M3-ready invariants baked in (`epoch_id`, per-room `seq`, `cursor_reset` immediate `0ms` return, `evicted`, strict room slugs, immutable `origin` with `key_id`/`uid`/`device_id`, per-room idempotency LRU, optional `to`/`--only-to`, multi-room `Wait`, byte-budgeted response batching, reap-then-fail-closed `max_rooms` and `max_total_bytes`).
  - Default-ON Ed25519 authentication engine (`internal/auth`: Argon2id + XChaCha20-Poly1305 encrypted keystore in `~/.config/alchat/`, `authorized_keys.json` public registry + room ACLs + `SIGHUP` live reload, canonical per-request signing/verification, `±30s` skew window, bounded replay cache, explicit `--insecure-no-auth` opt-out).
  - Two-phase ephemeral presence (`listening`, `working` lease, `reconnecting` grace, optional `note`, immediate drop on abrupt EOF / `leave` / `handoff`, piggybacked `peers`, `delivered_to` count on `Post`).
  - Hardened `AF_UNIX` gRPC transport (`google.golang.org/grpc` + peercred auth info + Ed25519 auth interceptors, `< 104`-byte `sun_path`, `O_NOFOLLOW`, `flock`, `ECONNREFUSED` stale probe, inode-verified cleanup, HTTP/2 keepalives, instant disconnect cancellation).
  - Single-binary CLI (`alchat`: `serve`, `init`/`install`, `key`, `say`, `wait`, `watch`, `read`, `ask`, `rooms`, `who`, `leave`, `clear`, `status`) with stdin support, multi-room `--rooms`, workspace `--cursor-file`, client-side secret-pattern guard, multi-minute blocking waits, harness-safe default exit codes + `--strict-exit`, and `grpc.health.v1.Health`.
  - Interactive harness-scanning installer (`alchat init` / `alchat install`), service templates, `docs/install.md`, and cross-compiled `CGO_ENABLED=0` builds for Linux (`systemd` user + system with `LISTEN_FDS` & `sd_notify`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`).
- **Exit Criteria:**
  - `CGO_ENABLED=0 go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`) pass cleanly.
  - Automated integration and adverse tests pass with known-bad controls (unauthenticated caller rejected by default; revoked/wrong-room key rejected; replayed nonce rejected; live-socket clobber refusal; `since > latest_seq` immediate reset; ring eviction detection; `max_rooms`/`max_total_bytes` fail-closed `RESOURCE_EXHAUSTED`; abrupt-disconnect immediate presence drop; `SIGTERM` drain wakeup; `ask` zero self-echo; `--only-to` noise suppression; secret-guard rejection).

### Milestone 2 (`M2`) — Compatibility Transports, Local Bridges & Observability

- **Deliverables:**
  - Opt-in fail-closed loopback TCP gRPC (`--grpc-listen 127.0.0.1:<port>` / `[::1]`) enforcing default-ON Ed25519 auth (`FR-32`).
  - Opt-in minimal HTTP/1.1 JSON + SSE compatibility surface (`--http-listen` loopback-only or `--http-socket` UDS) enforcing default-ON Ed25519 auth (`x-alchat-*` headers) with `Last-Event-ID` replay and keepalives.
  - Prometheus `0.0.4` metrics endpoint (`/v1/metrics`) and HTTP `/v1/health` with zero message-body or key/passphrase logging verified.
- **Exit Criteria:**
  - Non-loopback bind attempts fail closed with explicit errors; unauthenticated HTTP/TCP chat requests fail with `401`/`UNAUTHENTICATED` by default.
  - Cross-transport parity tests verify a signed message posted on UDS gRPC is received cleanly on loopback TCP gRPC and HTTP SSE with identical envelope semantics.

### Milestone 3 (`M3`) — `ndx-ip` Sovereign Overlay Federation

- **Deliverables:**
  - Isolated `--ndx-ingress-socket` implementing strict `PNX1` framing, `ndx-netd` peercred validation, path-encoded C1/C2 routes (`<= 6` segments, empty query string, `<= 20s` wait clamp, `remaining_ms <= 2000` non-blocking fallback, `0ms` `cursor_reset`, C2 `(room, peer.device_id, operation_id)` idempotency, immutable `origin = ndx_ip(...)`, optional `--allow-peer`, and strict refusal of `clear`).
  - Outbound `ndx-netd` `/broker/v1/*` HTTP-over-UDS client (single-use `Ndx-Request-Id` nonce acquisition, `/resolve`, `/verify`, `/call`, typed error mapping).
  - Local-daemon `--peer <alias-or-ndi>` transparent proxy (requiring local Ed25519 auth from local sub-agents, converting multi-minute `wait`/`ask`/`watch` into bounded `<= 20s` C1 hops with immediate abort on local client disconnect) plus secondary `--direct-broker <sock>` escape hatch.
- **Exit Criteria:**
  - Conformance tests pass against pinned Apache-2.0 `ndx-ip` `PNX1` and broker fixtures (valid and malformed/negative frames).
  - Dual-daemon end-to-end test through a realistic `ndx-netd` broker+ingress harness demonstrates C1/C2 capability separation, cross-host `ask`/`wait`/`watch`, idempotent C2 retry, verified `ndi:` origin attribution, and immediate remote poll cancellation when the local sub-agent disconnects.

### Milestone 4 (`M4`) — Beta Hardening, Zero-Copy-Paste Bootstrap, Live Federation & Reproducible Release

- **Deliverables:**
  - Hardened CLI flag-boundary safety, destination receipts, accurate help/arg validation, `--note` secret guard, terminal-safe human rendering, recoverable partial `ask` receipts, and corrected skill discovery routing (`FR-35`..`FR-37`).
  - Bounded deleted-room high-water marks with overflow epoch rotation, server-authoritative `StatusResponse` registry truth + `key revoke --wait-applied`, live `SIGHUP` subscription/presence termination (`<= 2s`), ACL-filtered `ListRooms`, and ADR 0002 / `SEC-07` credential-custody clarification (`FR-38`..`FR-41`, `SEC-07`).
  - Zero-copy-paste harness bootstrap and guided, repeatable installation: fail-closed runtime identity resolution & default `--from` (`FR-42`), `//go:embed` five-skill bundle with manifest reconciliation (`FR-43`), explicit U3 workstation unlock enrollment in isolated `client.json` (`FR-44`), and a shared-planner pure-stdlib TTY wizard with strict agent non-interactivity, `--keep-existing`, `--dry-run`, and `--activate-service` (`FR-45`, `OPS-06`).
  - Outbound `--ndx-broker-socket` installer integration, executable two-host `ndx-netd` Section 10 runbook, hardened 4-OS multi-harness exercise (`Game 01.1` exercising verified bootstrap + SSH-independent remote watchdogs), live two-host `ndx-netd` Mode 0/1/2 qualification (`B01` / `Game 02`, release-blocking for Beta), and portable `al-chat-*` skill adoption into `ndx-dev-template`.
  - Clean repository `gofmt` gate, synchronization-hardened repeated `-race` CI coverage, thin SSH delivery script handing off to `alchat init`, and an `ubuntu-latest`-only reproducible tag release workflow (`OPS-05`, targeting `v0.1.0-beta.1`).
- **Exit Criteria:**
  - All `P07`–`P11` exit gates and known-bad controls pass with independent verification; fresh-second-harness zero-copy-paste coordination (`OPS-06`) passes alongside strict-mode fail-closed controls; zero `gofmt` diffs; zero GitHub-hosted `macos-latest` runners; live two-host `ndx-netd` Mode 0/1/2 evidence recorded in `games/game-02.md`; and reproducible 5-target `v0.1.0-beta.1` archives (embedding all five canonical skills) verified with `SHA256SUMS.txt`.

### Milestone 5 (`M5`) — GA Operational Readiness, Agent Reliability & Lifecycle Hygiene (`v0.1.0`)

- **Deliverables:**
  - Safe POSIX `--uninstall` / `--remove` lifecycle (binary removal, `PATH` shadow check, manifest-verified unmodified skill cleanup, OS service teardown guidance, preserving `~/.config/alchat/` unless explicit `--purge-config`) and Debian/Ubuntu `/etc/profile` login-shell `PATH` + verification guidance (`FR-47`, `FR-48`, `OPS-07`).
  - Pre-mutation UPG `0775` permission remediation (`chmod g-w '<dir>'`), audited ancestor-directory trust boundaries, compact read-only `alchat doctor [--json]` diagnostics, and fixed shared-group `AF_UNIX` `PeerPolicy` + system-service socket access docs/templates across Linux `systemd` and OpenBSD `rc.d` (`FR-48`, `FR-49`, `FR-51`).
  - Complete `agentlive.v1` protobuf and JSON receipt freeze (`delivered_to` clarified unambiguously in human output, `--help`, `docs/compatibility.md`, `docs/cli-reference.md`, and skills), `ask`-parity uncertain-post `say` recovery (`--op-id`), tracked `.chat-init/{README.md,AGENTS.md}` packaged in release archives & cached in `<config-dir>/chat-init/`, and hardened five-skill bundle fixing zero-env `--only-to`, enforcing untrusted-peer-content rules, and encoding the gitignored `.chat/` cursor/session working-drawer convention + 3-step seeding fallback (`FR-47`, `FR-50`, `FR-52`).
  - Live Beta-to-GA service upgrade/rollback qualification across `systemd`, `launchd`, OpenBSD `rc.d`, and WSL2, keyless GitHub OIDC provenance (`actions/attest@v4` alongside SSH-signed Git tags), cross-host public-key-only pairing (`FR-53`: `alchat key import-pub`, `alchat init --authorize-key` / `--peer-key`, `scripts/install.sh --remote` / `--pair-remote`), explicit external dependency dispositions (`ndx-dev-template` and upstream `ndx-ip` Mode 1 `gen >= 2`), adversarial `v0.1.0-rc.1` fleet war game (`games/game-04.md`), and signed `v0.1.0` GA publication (`FR-52`, `FR-53`, `OPS-07`).
- **Exit Criteria:**
  - Zero `agentlive.v1` wire/proto breaks or redundant JSON receipt aliases; `P12`–`P14` pass all exit gates and known-bad controls with independent verification; published `v0.1.0-rc.1` passes adversarial `Game 04` (including live upgrade, `--uninstall`/`--remove`, Mode 0/1/2 federation, disconnect recovery, and 4/4 verified teardown) before independent GA sign-off; and signed `v0.1.0` GA archives + `SHA256SUMS.txt` + GitHub OIDC attestations pass post-publication verification.

---

## 10. Deferred / Future Considerations (Post-v1)

- **`v0.2.0+` agent & lifecycle enhancements:** Wait-side `--reply-to` filter or repeatable `--exclude-from` (if proven necessary beyond GA skill hardening), self-updating `alchat upgrade`, and operator-managed detached SSH checksum signatures (`SHA256SUMS.txt.sig`) if offline air-gapped consumers require them alongside keyless OIDC attestations.

- **Optional OS keyring integration:** Native macOS Keychain / Linux Secret Service unlock backend alongside Argon2id + XChaCha20-Poly1305 encrypted files in `~/.config/alchat/`.
- **Optional embedded `ndx-ip` overlay mode:** Because `alchat` and `ndx-ip` share pure Go (`CGO_ENABLED=0`), an opt-in embedded `overlay/transport` mode can be added post-v1 for single-binary deployments without `ndx-netd`, while keeping `ndx-netd` broker isolation as the default high-assurance architecture.
- **Native Windows named-pipe client:** Lightweight client shim for native Windows processes outside WSL2 (WSL2 users are served in M2 via loopback TCP with Ed25519 auth).
