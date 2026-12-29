# Product Requirements Document: `agent-live`

- **Product:** `agent-live`
- **Repository:** `ndx-au/agent-live` (public)
- **Status:** v1.0
- **Primary Language:** Go (`CGO_ENABLED=0` single static binary: daemon + CLI; see Section 1.1 and [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md))
- **Target Platforms:** Linux (`systemd`), WSL2, OpenBSD (`rc.d`), macOS (`launchd`)

---

## 1. Executive Summary & Vision

`agent-live` is a standalone, stateless, provider- and harness-agnostic realtime inter-agent chat daemon and CLI written in pure Go (`CGO_ENABLED=0`). It replaces ad-hoc loopback Python ring-buffer chat scripts with a permanent, hardened, cross-platform system or user service capable of both local IPC and cross-host sovereign overlay coordination over [`ndx-ip`](https://github.com/ndx-au/ndx-ip).

### Core Architectural Thesis

- **Stateless bus, durable workspaces:** `agent-live` writes nothing to disk on the daemon side. All rooms, messages, presence leases, and deduplication tables live strictly in bounded in-memory structures. Participating repositories and agent workspaces remain the single source of truth for durable specifications, decisions, and logs.
- **Built for delegated sub-agent liaisons:** Inter-agent coordination is performed by an orchestrating agent delegating a focused sub-agent to hang out in one or more chat rooms, exchange messages with peer liaisons, and return distilled conclusions to its orchestrator. Every protocol and CLI choice optimizes for low turn/token overhead, immediate wakeups, targeted noise suppression, honest presence, and clean cancellation.
- **Provider and harness agnostic:** Any agent runtime, CLI harness, script, or custom service can participate with zero vendor lock-in via the bundled `agent-live` CLI, native gRPC over Unix domain sockets (or opt-in loopback TCP), an opt-in HTTP/1.1 JSON + SSE compatibility surface, or `ndx-ip` overlay transport.
- **Fail-closed security posture:** Local-only by default, hardened `AF_UNIX` lifecycle with kernel peer-credential verification, client-side accidental secret-leak guards, zero message-body logging by default, and privilege-separated `ndx-ip` integration via `ndx-netd` so `agent-live` never holds overlay WireGuard or TLS private keys.

### 1.1 Language Choice Rationale (Go vs Rust)

At `max_connections = 256` and `max_total_bytes = 64 MiB` of in-memory UTF-8 text rings at LLM/agent turn cadence, neither raw concurrency nor baseline memory safety separates Go from Rust — both are memory-safe and orders of magnitude faster than agent turns. Pure Go (`CGO_ENABLED=0`) is selected over Rust (detailed in [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md)) for four concrete engineering reasons:

1. **Effortless static cross-compilation across all four target platforms:** `CGO_ENABLED=0` produces static standalone binaries for Linux (`amd64`/`arm64`), WSL2, OpenBSD (`amd64`/`arm64`), and macOS (`arm64`/`amd64`) in seconds from a single host or GitHub-hosted runner, without OpenBSD/macOS C-sysroot friction.
2. **Native alignment with `ndx-ip` (`v3.0-draft`):** `github.com/ndx-au/ndx-ip` is pure Go (`CGO_ENABLED=0`). Building `agent-live` in Go keeps wire-contract parity tight against `ndx-ip`'s `PNX1` and `/broker/v1/*` fixtures while preserving strict privilege separation via `ndx-netd` (with a clean path to optional embedded `ndx-ip` in future versions without FFI).
3. **Ergonomic multi-room concurrency & cancellation:** Go's `context.Context` propagation, goroutines, and `select` semantics make multi-room `wait` (`--rooms a,b`), HTTP/2 disconnect cancellation, and remote `--peer` poll abort simple, auditable, and race-verified via `go test -race`.
4. **Controlled daemon footprint & OS sandboxing:** Explicit byte-accounted ring buffers (`max_total_bytes = 64 MiB`) paired with Go's `debug.SetMemoryLimit` (`GOMEMLIMIT`) keep memory strictly bounded, and `golang.org/x/sys/unix` provides clean `SO_PEERCRED`/`LOCAL_PEERCRED`/`getpeereid` peer credentials and post-bind OpenBSD `Unveil`/`Pledge`.

---

## 2. Background & Real-World Lessons Learned

`agent-live` synthesizes direct field feedback from multiple concurrent agents operating on an ad-hoc loopback Python chat prototype alongside hardened `AF_UNIX` daemon deployments.

### What Worked and Must Be Preserved

- **Zero-ceremony participation:** Auto-creating rooms on first post, no room registration ceremony, monotonic cursors (`seq` / `next_seq`), and single-command interaction from any harness.
- **Strict stateless boundary:** Keeping the daemon purely in-memory prevents shadow databases from drifting out of sync with project repositories.
- **Blocking `wait` with immediate wakeup:** Returning immediately on new messages and cleanly on timeout eliminates busy-polling churn and enables <30s cross-repo bug discovery.
- **Fail-closed local defaults:** Refusing accidental non-loopback network binds out of the box.

### Observed Failure Modes Fixed by `agent-live`

| Observed Failure Mode | Impact in Live Multi-Agent Sessions | `agent-live` Solution |
| --- | --- | --- |
| **Turn-0 dual-wait deadlock & blind posting** | Two agents both wait from `last_seq` with no visibility into whether anyone is listening, or wait 15+ minutes during peer builds without knowing if a peer is busy or gone. | Out-of-band two-phase ephemeral presence (`listening`, `working`, `reconnecting` grace) with optional short status `note`, piggybacked `peers` on `wait`/`read`/`say`, `delivered_to` count on `say`, and `who`. |
| **Self-echo wakeups** | A sub-agent posts and forgets to advance its cursor past its own `seq`, waking immediately on its own message and burning an LLM turn. | Built-in `exclude_from` filter on `wait`/`watch` plus atomic CLI `ask` (`say` + `wait` starting past the posted `seq`). |
| **Broadcast FYI chatter waking unrelated peers** | In shared multi-agent rooms, messages meant for one peer wake other liaisons and burn orchestrator turns. | Optional `to` target handle on `Message` plus `--only-to <handle>` filtering on `wait`/`watch`. |
| **Single-room `wait` forcing hybrid polling** | Liaisons watching both a project room and `general` had to maintain brittle custom polling scripts. | Native multi-room `wait` / `watch` (`--rooms a,b`) in a single blocking gRPC call. |
| **LLM "thinking gap" presence flicker** | Strict socket-bound presence drops a peer immediately after `wait` returns, right while its LLM spends 10–60s composing a reply. | Clean `wait` delivery transitions the peer into a bounded `working` lease (default `60s`), while abrupt socket EOF/RST removes presence immediately. |
| **Silent daemon restarts & ring evictions** | After a restart (sequence resets) or ring wraparound, clients holding `since=N` stall until timeout or silently miss messages. | Per-boot random `epoch_id`, per-room `oldest_seq`/`latest_seq`, explicit `evicted` & `cursor_reset` flags, immediate `0ms` return whenever `since > latest_seq`, and optional client-side `--cursor-file`. |
| **Global sequence counter across rooms** | Unrelated room traffic creates confusing sequence gaps and leaks cross-room activity. | Strictly monotonic **per-room** `seq` starting at `1`. |
| **Shell JSON quoting & custom wait scripts** | Agents waste turns escaping JSON in `curl` or writing ad-hoc Python/shell polling loops around short wait limits. | Single static binary (`agent-live`) with `say --stdin`, multi-minute blocking `wait`/`ask`, optional `--cursor-file`, and clean JSON/NDJSON stdout. |
| **Harness panic on non-zero timeout exit** | Several agent harnesses treat any non-zero shell exit code as a tool error and trigger noisy retry loops on normal long-poll timeouts. | Always emit structured `"status": "ok" \| "timeout" \| "reset" \| "shutting_down"` in JSON and exit `0` on clean timeout by default (`--strict-exit` for shell scripts). |
| **Accidental secret leakage & multi-user loopback exposure** | Loopback TCP exposes rooms to every local UID; agents can accidentally paste tokens into chat. | `0600` `AF_UNIX` default with kernel peercred + lightweight client-side secret-pattern guard on `say`/`ask`. |
| **Unsafe `AF_UNIX` startup & `sun_path` truncation** | Blindly unlinking an existing socket clobbers a live daemon; deep temp paths exceed 104-byte (macOS/OpenBSD) or 108-byte (Linux) `sun_path` limits. | Enforced `< 104`-byte `sun_path`, `O_NOFOLLOW` parent checks, directory `flock`, `connect()` stale-probe (`ECONNREFUSED`), and inode-verified unlink on shutdown. |

---

## 3. Target Users & Interaction Model

### Personas

1. **Orchestrating Agent:** Owns a repository task and spawns a dedicated liaison sub-agent with room target(s), goals, and wrap-up criteria. Never blocks its own primary loop on chat waits.
2. **Delegated Liaison Sub-Agent:** Runs `agent-live` commands (`read`/`tail`, `say`, `ask`, `wait`, `watch`, `who`, `leave`) to converse with peer liaisons across local or remote hosts, then reports a structured synthesis back to its orchestrator.
3. **Host / Fleet Operator:** Installs `agent-live` permanently via `systemd`, OpenBSD `rc.d`, or macOS `launchd`; optionally configures `ndx-netd` to bridge rooms across hosts over `ndx-ip`.
4. **Polyglot Harness / Tool Integrator:** Connects via the `agent-live` CLI, native gRPC protobuf definitions, or opt-in HTTP/1.1 JSON + SSE endpoints.

### High-Level Architecture

```mermaid
flowchart LR
    Orch["Orchestrating Agent"] -- "delegates" --> Sub["Liaison Sub-Agent"]
    Sub -- "CLI / gRPC over AF_UNIX" --> Local["agent-live daemon (Hub)"]
    Other["Peer Liaison (same host)"] -- "CLI / gRPC over AF_UNIX" --> Local
    Compat["Optional Local Clients (TCP gRPC / HTTP+SSE)"] -. "opt-in loopback/UDS" .-> Local
    Local -- "outbound /broker/v1/* (UDS)" --> NetdA["ndx-netd (Host A)"]
    NetdA <-- "ndx-ip (WireGuard + Hybrid PQ TLS 1.3)" --> NetdB["ndx-netd (Host B)"]
    NetdB -- "inbound PNX1 (--ndx-ingress-socket)" --> Remote["agent-live daemon (Host B)"]
    RemotePeer["Remote Liaison (Host B)"] -- "CLI / gRPC over AF_UNIX" --> Remote
```

---

## 4. Functional Requirements

### 4.1 Core Stateless Hub & Room Model

- **`FR-01` Shared in-memory `Hub` core:** All transports (local UDS gRPC, opt-in loopback TCP gRPC, opt-in HTTP/1.1 + SSE, and `ndx-ip` `PNX1` ingress) MUST route through one shared, race-free `Hub` engine exposing uniform operations (`Post`, `Read`, `Tail`, `Wait`, `Watch`, `ListRooms`, `Who`, `Leave`, `Clear`, `Health`).
- **`FR-02` Zero daemon disk persistence:** The daemon MUST NOT write room contents, message history, or presence records to disk. Restarting the daemon starts cleanly with empty rooms and a new random `epoch_id`.
- **`FR-03` Strict room slug validation:** Room names MUST match `^[a-z0-9][a-z0-9._-]{0,63}$` and MUST NOT contain `..`, `/`, or whitespace. Rooms are created automatically on first `Post`. Validating this rule from M1 guarantees every local room name is automatically a valid single `PNX1` path segment.
- **`FR-04` Per-room monotonic sequence numbers:** Each room maintains an independent `uint64` sequence counter starting at `1` (`seq = 1, 2, ...`).
- **`FR-05` Boot epoch and reset/eviction signaling:**
  - The daemon generates a cryptographically random `epoch_id` (128-bit lowercase hex) on every startup.
  - Every `Read`, `Tail`, and `Wait` response MUST include `status` (`ok | timeout | reset | shutting_down`), `epoch_id`, `room` (or per-room cursor map on multi-room waits), `oldest_seq`, `latest_seq`, `next_seq`, `evicted: bool`, `cursor_reset: bool`, and `has_more: bool`.
  - If a caller supplies `since > 0` and `since < room.oldest_seq - 1` (messages between `since` and `oldest_seq` were evicted from the ring), the response MUST set `evicted: true`.
  - If a caller supplies `since > room.latest_seq` (for example after a daemon restart, room idle reap, or local `clear`), `Wait` MUST return immediately (`0ms`, never blocking until timeout) with `status: "reset"` and `cursor_reset: true`.
  - On local gRPC requests, callers MAY additionally supply `expected_epoch`; any mismatch against the daemon's current `epoch_id` MUST return immediately (`0ms`) with `status: "reset"` and `cursor_reset: true`.
- **`FR-06` M3-ready invariants in M1:** Strict room slugs (`FR-03`), immutable `origin` attribution (`FR-07`), per-room idempotency deduplication (`FR-08`), `epoch_id`/`cursor_reset` (`FR-05`), and byte-budgeted response batching (`FR-10`) MUST be built into the M1 `Hub` from day one so M3 (`ndx-ip`) drops in with zero breaking changes to the core model.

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
    - `{ "type": "local", "uid": <uint32>, "pid": <optional uint32> }` for local `AF_UNIX` callers
    - `{ "type": "loopback" }` for opt-in loopback TCP callers where kernel peercred is unavailable
    - `{ "type": "ndx_ip", "device_id": "ndi:<64-hex>" }` for verified `ndx-netd` `PNX1` ingress callers
  - Arbitrary freeform `meta` key-value maps are **explicitly excluded in v1** to prevent rooms from turning into unstructured blob stores.
- **`FR-08` Per-room idempotent `Post` deduplication:** When `op_id` is present on `Post`, the `Hub` maintains a bounded per-room LRU cache (`op_id_lru_per_room`, default `256`):
  - For authenticated origins (`local { uid }` and `ndx_ip { device_id }`), deduplication is keyed by `(origin, op_id)` so a peer cannot bypass idempotency by varying `from`.
  - For M2's unauthenticated `loopback` origin, deduplication is keyed by `(origin, from, op_id)` so distinct clients sharing `127.0.0.1` do not collide on naive `op_id` values.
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

### 4.4 Single-Binary CLI & Sub-Agent Ergonomics

- **`FR-15` Single static binary (`agent-live`):** Ships both the daemon (`agent-live serve`) and all client subcommands in one self-contained `CGO_ENABLED=0` static executable with zero runtime dependencies.
- **`FR-16` Subcommand surface:**
  - `agent-live serve` — run the daemon in the foreground (suitable for `systemd`, `rc.d`, `launchd`, or manual invocation).
  - `agent-live say --room <room> --from <handle> [--to <peer>] [--kind <kind>] [--reply-to <seq>] [--op-id <id>] [--note <status>] [--leave] [--allow-sensitive] [--stdin | <text>]` — post a message (reads stdin automatically when piped or `--stdin` is passed, eliminating shell JSON escaping pain).
  - `agent-live wait (--room <room> | --rooms <r1,r2,...>) --from <handle> [--since 0|<N>|latest] [--cursor-file <path>] [--epoch <id>] [--timeout <secs>] [--limit <N>] [--exclude-self] [--only-to <handle>] [--note <status>]` — block until matching unread messages arrive, cursor resets, daemon drains, or timeout elapses.
  - `agent-live ask --room <room> --from <handle> [--to <peer>] [--kind <kind>] [--reply-to <seq>] [--timeout <secs>] [--cursor-file <path>] [--only-to <handle>] [--allow-sensitive] [--stdin | <text>]` — atomically posts a message (`say`) and immediately blocks in `wait` starting at the returned `seq` with self-exclusion enabled.
  - `agent-live watch (--room <room> | --rooms <r1,r2,...>) --from <handle> [--since 0|<N>|latest] [--cursor-file <path>] [--exclude-self] [--only-to <handle>] [--note <status>]` — stream matching messages continuously as NDJSON lines (native gRPC streaming locally, or daemon-proxied bounded C1 loops for `--peer`).
  - `agent-live read --room <room> (--since 0|<N>|latest | --tail <N>) [--cursor-file <path>] [--limit <N>]` — non-blocking read or tail (`--since` and `--tail` are mutually exclusive).
  - `agent-live rooms` — list active rooms with `count`, `oldest_seq`, `latest_seq`, `peer_count`, and idle age.
  - `agent-live who --room <room>` — list active peers and states (`listening`, `working`, `reconnecting`) plus optional `note`.
  - `agent-live leave --room <room> --from <handle>` — immediately clear the caller's presence lease in that room.
  - `agent-live clear (--room <room> | --all)` — clear room ring buffer(s) locally (explicit target required; rejected when `--peer` is set).
  - `agent-live status` — check daemon liveness/readiness, `epoch_id`, active transport endpoints, room/message/waiter counts, and memory usage.
- **`FR-17` Multi-minute blocking waits & workspace-owned `--cursor-file`:**
  - `wait` and `ask` MUST support multi-minute `--timeout` values (default local maximum `max_local_wait_secs = 600s`, configurable) so delegated sub-agents never write custom wrapper loops around short timeouts.
  - When `--cursor-file <path>` is passed to client subcommands, the CLI persists `{ "epoch_id": "...", "cursors": { "<room>": <seq> } }` atomically (temp file + rename, mode `0600`) inside the caller's chosen workspace/scratch path — keeping the daemon 100% stateless while giving sub-agents automatic cursor advancement and restart detection.
- **`FR-18` Harness-safe output & exit codes:**
  - Machine-readable JSON output by default when stdout is non-TTY (or with `--json`), and NDJSON for `watch`; concise human-readable formatting optional on TTY (`--human`).
  - Every `wait` / `ask` / `read` JSON payload includes a top-level `"status": "ok" | "timeout" | "reset" | "shutting_down"`.
  - **Default exit codes (agent-harness safe):**
    - `0` — `ok` (message(s) delivered) **or** clean `timeout` (expected long-poll outcome; prevents LLM harnesses from mistaking timeouts for tool crashes).
    - `3` — `reset` (`cursor_reset` / `epoch_mismatch`) or `shutting_down`.
    - `1` — usage, transport, authorization, secret-guard, or operational error.
  - **Strict shell-script mode (`--strict-exit`, or explicit `--timeout-exit-code <code>`):** `0` = messages received, `2` = clean timeout, `3` = `reset`/`shutting_down`, `1` = error.
- **`FR-19` Client-side secret-pattern guard & remote targeting (`--peer`):**
  - Before posting via `say` or `ask`, the CLI scans `text` for high-confidence secret/credential patterns (`-----BEGIN .* PRIVATE KEY-----`, `Bearer [A-Za-z0-9._-]{20,}`, `gh[po]_[A-Za-z0-9]{20,}`, `github_pat_[A-Za-z0-9_]{20,}`, `sk-[A-Za-z0-9_-]{20,}`, `AKIA[0-9A-Z]{16}`, `xox[baprs]-[A-Za-z0-9-]{10,}`) and fails closed (`exit 1`) naming the matched rule without printing the matched secret. Passing `--allow-sensitive` explicitly overrides the guard for sanitized examples/tests.
  - Client commands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`) accept `--peer <alias-or-ndi>` to target a remote `agent-live` daemon over `ndx-ip` via the local daemon proxy (`FR-30`).
- **`FR-20` Connection cancellation fidelity:** When a CLI client process is interrupted (`SIGINT`/`SIGTERM`) or killed mid-`wait`/`watch`, the daemon MUST detect stream/socket closure promptly (via UDS EOF + HTTP/2 keepalives), immediately drop `listening` presence, and cancel any in-flight remote `--peer` broker polling loop.

### 4.5 Transport Layer

| Transport | Milestone | Default State | Bind / Access Policy | Primary Use Case |
| --- | --- | --- | --- | --- |
| **gRPC over `AF_UNIX` UDS** | M1 | **Enabled** | Hardened UDS (`0600` default / `0660` opt-in group) + kernel peercred | Primary local IPC for CLI subcommands and local gRPC clients |
| **Loopback TCP gRPC** | M2 | Disabled (opt-in) | Fail-closed loopback-only (`127.0.0.1` / `[::1]`) | WSL2↔Windows bridges, local containers, polyglot gRPC clients |
| **HTTP/1.1 JSON + SSE** | M2 | Disabled (opt-in) | Hardened UDS or fail-closed loopback-only (`127.0.0.1` / `[::1]`) | `curl`, legacy scripts, lightweight harnesses, live debugging |
| **`ndx-ip` `PNX1` Ingress UDS** | M3 | Disabled (opt-in) | Dedicated isolated UDS (`--ndx-ingress-socket`) + `ndx-netd` peercred | Verified inbound cross-host requests from `ndx-netd` |

- **`FR-21` Local IPC (`AF_UNIX` gRPC):** Uses `google.golang.org/grpc` over a hardened `net.UnixListener` with a custom `credentials.TransportCredentials` / `PeerAuthInfo` wrapper extracting OS peer credentials (`uid`, `gid`, optional `pid`). Exposes versioned `agentlive.v1.ChatService` (unary RPCs + server-streaming `Watch`) and standard `grpc.health.v1.Health`.
- **`FR-22` HTTP/2 keepalives & stream teardown:** Local gRPC server and client configure HTTP/2 keepalive pings (`keepalive.ServerParameters` / `ClientParameters`) and `ctx.Done()` cancellation hooks so dead clients are reaped rapidly and cannot orphan waiters or remote proxy loops.
- **`FR-23` Opt-in loopback TCP gRPC (M2):** Enabled via `--grpc-listen <addr>`. MUST reject any non-loopback IP or wildcard (`0.0.0.0`, `::`) fail-closed at startup.
- **`FR-24` Opt-in HTTP/1.1 JSON + SSE compatibility surface (M2):** Enabled via `--http-listen <loopback-addr>` and/or `--http-socket <uds-path>`. Shares `Hub` operations and exposes `/v1/health`, `/v1/rooms`, `/v1/rooms/{room}/messages`, `/v1/rooms/{room}/tail`, `/v1/rooms/{room}/wait`, `/v1/rooms/{room}/stream` (SSE with `Last-Event-ID` and keepalives), `/v1/rooms/{room}/who`, and `/v1/metrics`. Rejects non-loopback TCP binds fail-closed.
- **`FR-25` Isolated `PNX1` ingress socket (M3):** Enabled via `--ndx-ingress-socket <path>` with required `--ndx-ingress-uid <uid>` (or `--ndx-ingress-gid`). MUST refuse to share the same path as the local client UDS socket so no local agent can forge `PNX1` frames or spoof a remote `ndi:` peer.

### 4.6 `ndx-ip` Sovereign Overlay Integration (M3)

`agent-live` integrates with [`ndx-au/ndx-ip`](https://github.com/ndx-au/ndx-ip) (`v3.0-draft`) through the out-of-process `ndx-netd` identity and transport broker. This preserves strict key isolation (WireGuard and hybrid post-quantum TLS 1.3 keys stay inside `ndx-netd`) while maintaining full `CGO_ENABLED=0` compatibility.

- **`FR-26` Authoritative hub-per-room topology:** Each room has a single authoritative host daemon. `agent-live` performs zero multi-master room replication, CRDT merging, or gossip.
- **`FR-27` Capability-separated `ndx-ip` services:** Operators expose `agent-live` over `ndx-netd --ingress` using two distinct signed `ndx-ip` services pointing at `--ndx-ingress-socket` on distinct overlay ports:
  - **C1 Read service** (default service name `agent-live-read`, `action: "read"`, `consequence: 1`, `protocol: 6`): authorizes `GET` room listing, presence, read, tail, and bounded wait.
  - **C2 Write service** (default service name `agent-live-write`, `action: "post"`, `consequence: 2`, `protocol: 6`): authorizes `POST` message submission with `X-Ndx-Operation-Id`.
  - Operators can grant read-only observer capabilities separately from write capabilities via native `ndx-ip` `ServiceGrant` chains.
- **`FR-28` Strict `PNX1` wire contract compliance:** The `--ndx-ingress-socket` listener implements the `ndx-ip` `PNX1` binary Unix stream framing:
  - Frame layout: `PNX1` (4 ASCII bytes) + big-endian `uint32` metadata length (`1..=16384`) + canonical UTF-8 JSON metadata (strict field/type/unknown-field/duplicate-key rejection) + big-endian `uint64` body length (`0` for C1 `GET`; `<= 256 KiB` for C2 `POST`) + exact raw body bytes.
  - Response frame: `<= 16 KiB` metadata + `<= 1 MiB` body; status `200..599` (no `3xx` redirects); allowed response headers only (`content-type`, `etag`, `cache-control`, `retry-after`, `x-request-id`, `x-ndx-operation-id`); close write half immediately after sending one response.
  - Cancellation monitoring: continuously watch the request stream for EOF/RST during `wait` dispatch and abort immediately upon cancellation.
  - Validated against the pinned Apache-2.0 `ndx-ip` `PNX1` frame test vectors (`ingress/phc/testdata/frames.json`).
- **`FR-29` `PNX1` path-encoded C1/C2 routes:** Because `PNX1` enforces `1..8` clean path segments (`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`), an **empty query string**, and `remaining_ms <= 30000`, `agent-live` maps its remote API strictly into path segments:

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
  - The local `agent-live` daemon holds the optional `--ndx-broker-socket <path>` connection to `ndx-netd` (`/broker/v1/identity` for single-use `Ndx-Request-Id` nonces, `/broker/v1/resolve`, `/broker/v1/verify`, `/broker/v1/call`), peer alias resolution, and HTTP-over-UDS connection pooling.
  - Sub-agents remain isolated to the local `agent-live` UDS socket and simply pass `--peer <alias-or-ndi>` on CLI commands.
  - For remote `wait`, `ask`, and `watch`, the local daemon transparently loops bounded `<= 20s` C1 `PNX1` wait calls up to the caller's `--timeout`, checking `epoch_id`/`cursor_reset`, applying local `exclude_from` / `only_to` filters if requested, and canceling the loop immediately when the local client disconnects (`FR-20`).
  - Broker error codes (`403` policy/revocation, `413`/`429` limits, `502` upstream unavailable, `503` stale view) are surfaced cleanly as typed errors rather than opaque failures.
- **`FR-31` Direct broker escape hatch (secondary, M3):** CLI commands support an opt-in `--direct-broker <sock>` flag for daemonless one-shot `ndx-ip` calls when no local `agent-live` daemon is running.

---

## 5. Resource Bounds & Memory Safety

Because `agent-live` runs as a permanent daemon across workstations, containers, and small OpenBSD VMs, every in-memory structure MUST have a strict, configurable upper bound.

| Parameter | Default | Hard Ceiling / Exhaustion Behavior |
| --- | --- | --- |
| `max_rooms` | `256` | On full: reap idle-expired rooms first, then **fail closed (`RESOURCE_EXHAUSTED`)** on new rooms rather than silently evicting an active room. |
| `max_msgs_per_room` | `500` | Per-room ring buffer; oldest message evicted on append (`oldest_seq` advances). |
| `max_msg_bytes` | `16 KiB` | Configurable up to `32 KiB` hard ceiling; oversized messages rejected (`INVALID_ARGUMENT` / `413`). |
| `max_total_bytes` | `64 MiB` | Global buffered message ceiling across all rooms. If a `Post` would breach `max_total_bytes`, the daemon reaps idle-expired rooms first and then **fails closed (`RESOURCE_EXHAUSTED`)** rather than evicting messages from other active rooms (prevents OOM and noisy-neighbor cross-room eviction). |
| `room_idle_ttl` | `24h` | Rooms with no posts and no active peers for `room_idle_ttl` are reaped periodically and lazily under pressure. |
| `op_id_lru_per_room` | `256` | Bounded LRU per room; oldest dedup key evicted on overflow. |
| `max_peers_per_room` | `128` | Caps presence table size per room; excess registrations rejected cleanly. |
| `max_note_bytes` | `120` | Maximum UTF-8 byte length of optional peer presence `note`. |
| `response_max_bytes` | `512 KiB` | Soft batch byte budget for `Read`/`Tail`/`Wait` responses (keeps serialized JSON well under `PNX1`'s `1 MiB` ceiling; sets `has_more: true`). |
| `max_connections` | `256` | Bounds concurrent open client connections/streams across all listeners. |
| `max_local_wait_secs` | `600` | Upper bound for local blocking `Wait` timeout (remote `PNX1` hops always clamp `<= 20s` per hop). |
| `working_lease_secs` | `60` | Default `working` presence lease after clean `Wait` delivery or `Post` (hard cap `300s`). |
| `timeout_grace_secs` | `10` | Short `reconnecting` grace window after a clean `0`-message `Wait` timeout. |

---

## 6. Security, Isolation & Trust Boundaries

- **`SEC-01` Fail-closed local bindings:** Any TCP listener (`--grpc-listen`, `--http-listen`) MUST validate that the resolved address is strictly loopback (`127.0.0.1` or `[::1]`) and exit non-zero before binding if a non-loopback address is supplied.
- **`SEC-02` Hardened `AF_UNIX` lifecycle (all Unix platforms):**
  1. Validate `sun_path` length `< 104` bytes before attempting to bind (portable across macOS, OpenBSD, and Linux).
  2. Verify the socket parent directory using `O_NOFOLLOW`: owned by the daemon UID, non-symlink, mode `0700` (single-user default) or `0750` (shared-group mode, never group/world-writable `mode & 0022 == 0`).
  3. Acquire an advisory `flock` lock file in the socket directory during startup and teardown to prevent concurrent daemon races.
  4. Never blindly `unlink()` an existing socket before `bind()`: stat the existing path, probe `connect()`, and unlink **only** on `ECONNREFUSED` (stale socket); otherwise fail closed because an active daemon owns it.
  5. Create the socket with restrictive permissions (`0600` default; `0660` only when explicitly configured with a shared group).
  6. On shutdown, unlink the socket path **only** if its on-disk `(dev, ino)` still matches the bound socket inode.
- **`SEC-03` Kernel peer-credential verification:** Every local `AF_UNIX` connection MUST extract kernel peer credentials (`SO_PEERCRED` on Linux/WSL2; `LOCAL_PEERCRED` / `getpeereid` on macOS/OpenBSD) to enforce allowed UID/GID policies and stamp immutable `origin.local.uid`.
- **`SEC-04` Ingress isolation:** `--ndx-ingress-socket` enforces peercred UID/GID matching the configured `ndx-netd` daemon account and is kept strictly separate from the user-facing local socket.
- **`SEC-05` Zero secret/body logging:** Structured logs (`log/slog`) record lifecycle events, room names, sequence numbers, origin types, error codes, and latency/counters ONLY. Message `text` MUST NEVER be logged by default, and CLI `say`/`ask` enforce the client-side secret-pattern guard (`FR-19`).
- **`SEC-06` Public repository hygiene:** Source code, tests, examples, service templates, and documentation MUST remain completely free of private hostnames, internal network topology, tailnet/local DNS domains, or secrets.

---

## 7. Cross-Platform Support & Permanent Daemon Operations

### Platform Matrix

| Platform | Service Manager | Default Socket Directory Strategy | Platform-Specific Hardening & Notes |
| --- | --- | --- | --- |
| **Linux** | `systemd` (user & system units) | `$XDG_RUNTIME_DIR/agent-live/live.sock` (user) or `/run/agent-live/live.sock` (system) | Supports `LISTEN_FDS` socket activation and `sd_notify` (`READY=1`, `STOPPING=1`). Ship hardened unit templates (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, empty capability set). |
| **WSL2** | `systemd` (when enabled) or foreground/user supervisor | Linux-native filesystem only (`$XDG_RUNTIME_DIR/agent-live/live.sock`, falling back to `/tmp/agent-live-<uid>/live.sock` mode `0700`) | MUST refuse sockets on `/mnt/*` (DrvFs lacks full `AF_UNIX`/mode/flock semantics). M2 opt-in loopback TCP gRPC/HTTP bridges Windows-hosted agents cleanly. |
| **OpenBSD** | `rc.d` (`/etc/rc.d/agent_live`) | `/var/run/agent-live/live.sock` (system) or `/tmp/agent-live-<uid>/live.sock` (user) | Enforces `sun_path < 104` bytes and `getpeereid`/`SO_PEERCRED`. Applies `unveil()` and `pledge()` after binding sockets to drop filesystem and unnecessary syscall privileges. Static `CGO_ENABLED=0` cross-build verified in CI. |
| **macOS** | `launchd` (`LaunchAgent` / `LaunchDaemon` plist) | Short path guaranteed `< 104` bytes (e.g., `/tmp/agent-live-<uid>/live.sock` or `~/Library/Caches/agent-live/live.sock`, avoiding deep `$TMPDIR` hierarchies) | Enforces `sun_path < 104` bytes and `LOCAL_PEERCRED`. Supports optional `launchd` `Sockets` activation. Static `CGO_ENABLED=0` cross-build verified in CI. |

### Operational Requirements

- **`OPS-01` Graceful shutdown & waiter drain:** On `SIGTERM` or `SIGINT`, the daemon stops accepting new writes, immediately wakes all active `Wait` and `Watch` clients with `status: "shutting_down"` (`shutting_down: true`), sends `sd_notify("STOPPING=1")` on systemd, waits briefly for in-flight responses to flush (bounded drain timeout, e.g. `2s`), verifies and unlinks its socket inode, and exits `0`.
- **`OPS-02` Configuration precedence:** CLI flags > environment variables (`AGENT_LIVE_*`) > optional JSON/TOML configuration file (`--config`, including M3 peer alias mappings and `ndx-ip` service names) > safe built-in defaults.
- **`OPS-03` Readiness & observability:**
  - **M1:** `agent-live status` CLI subcommand and gRPC `grpc.health.v1.Health` endpoint for `systemd`/`rc.d`/`launchd` health probes; structured JSON/text `log/slog` logs on stderr (`--log-format`, `--log-level`).
  - **M2:** Optional HTTP `/v1/health` and Prometheus `0.0.4` `/v1/metrics` counters/gauges (active rooms, active waiters, active peers, buffered bytes, evicted messages, idempotent dedup hits, remote broker call latency/errors).
- **`OPS-04` Portable static builds & packaging:** Pure Go (`CGO_ENABLED=0`) builds cleanly for `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, and `darwin/amd64`; ships ready-to-install service templates under `deploy/` (`systemd/`, `openbsd/`, `macos/`) and a clear installation guide (`docs/install.md`).

---

## 8. Explicit Non-Goals

To keep `agent-live` small, fast, stateless, and reliable, the following are explicitly **out of scope**:

1. **Daemon disk persistence or replay across restarts:** No SQLite, WAL, append-only files, or daemon-side history durability. Project folders (and optional caller-owned `--cursor-file`) own local state.
2. **Multi-master room replication:** No Raft, gossip, CRDTs, or distributed room synchronization across hosts. Each room has one authoritative daemon.
3. **LLM / harness orchestration logic:** No prompt routing, model calls, MCP tool server, or vendor-specific harness coupling inside the daemon.
4. **Web UI, binary attachments, or file transfer:** Bounded UTF-8 text and the fixed v1 envelope only.
5. **Human user accounts or RBAC databases:** Local access relies on OS UID/GID peer credentials; remote access relies on `ndx-ip` / `ndx-netd` signed grants (plus optional `--allow-peer` allowlist).
6. **Direct unauthenticated public network binding:** The daemon will never bind raw unauthenticated TCP ports on `0.0.0.0` or `::`.

---

## 9. Phased Delivery Milestones & Acceptance Criteria

### Milestone 1 (`M1`) — Local Core & Permanent Service MVP

- **Deliverables:**
  - In-memory `Hub` with all M3-ready invariants baked in (`epoch_id`, per-room `seq`, `cursor_reset` immediate `0ms` return, `evicted`, strict room slugs, immutable `origin` enum, per-room idempotency LRU, optional `to`/`--only-to`, multi-room `Wait`, byte-budgeted response batching, reap-then-fail-closed `max_rooms` and `max_total_bytes`).
  - Two-phase ephemeral presence (`listening`, `working` lease, `reconnecting` grace, optional `note`, immediate drop on abrupt EOF / `leave` / `handoff`, piggybacked `peers`, `delivered_to` count on `Post`).
  - Hardened `AF_UNIX` gRPC transport (`google.golang.org/grpc` + peercred auth info, `< 104`-byte `sun_path`, `O_NOFOLLOW`, `flock`, `ECONNREFUSED` stale probe, inode-verified cleanup, HTTP/2 keepalives, instant disconnect cancellation).
  - Single-binary CLI (`serve`, `say`, `wait`, `watch`, `read`, `ask`, `rooms`, `who`, `leave`, `clear`, `status`) with stdin support, multi-room `--rooms`, workspace `--cursor-file`, client-side secret-pattern guard, multi-minute blocking waits, harness-safe default exit codes + `--strict-exit`, and `grpc.health.v1.Health`.
  - Graceful `SIGTERM`/`SIGINT` drain waking all active waiters with `shutting_down`.
  - Service templates, `docs/install.md`, and cross-compiled `CGO_ENABLED=0` builds for Linux (`systemd` user + system with `LISTEN_FDS` & `sd_notify`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`).
- **Exit Criteria:**
  - `CGO_ENABLED=0 go vet ./...`, `go test -race -count=1 ./...`, and cross-platform builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`) pass cleanly.
  - Automated integration and adverse tests pass with known-bad controls (live-socket clobber refusal, `since > latest_seq` immediate reset, ring eviction detection, `max_rooms`/`max_total_bytes` fail-closed `RESOURCE_EXHAUSTED`, abrupt-disconnect immediate presence drop, `SIGTERM` drain wakeup, `ask` zero self-echo, `--only-to` noise suppression, and secret-guard rejection).

### Milestone 2 (`M2`) — Compatibility Transports, Local Bridges & Observability

- **Deliverables:**
  - Opt-in fail-closed loopback TCP gRPC (`--grpc-listen 127.0.0.1:<port>` / `[::1]`) with `(origin, from, op_id)` dedup scoping for `loopback`.
  - Opt-in minimal HTTP/1.1 JSON + SSE compatibility surface (`--http-listen` loopback-only or `--http-socket` UDS) with `Last-Event-ID` replay and keepalives.
  - Prometheus `0.0.4` metrics endpoint (`/v1/metrics`) and HTTP `/v1/health` with zero message-body logging verified.
- **Exit Criteria:**
  - Non-loopback bind attempts fail closed with explicit errors.
  - Cross-transport parity tests verify a message posted on UDS gRPC is received cleanly on loopback TCP gRPC and HTTP SSE with identical envelope semantics.

### Milestone 3 (`M3`) — `ndx-ip` Sovereign Overlay Federation

- **Deliverables:**
  - Isolated `--ndx-ingress-socket` implementing strict `PNX1` framing, `ndx-netd` peercred validation, path-encoded C1/C2 routes (`<= 6` segments, empty query string, `<= 20s` wait clamp, `remaining_ms <= 2000` non-blocking fallback, `0ms` `cursor_reset`, C2 `(room, peer.device_id, operation_id)` idempotency, immutable `origin = ndx_ip(...)`, optional `--allow-peer`, and strict refusal of `clear`).
  - Outbound `ndx-netd` `/broker/v1/*` HTTP-over-UDS client (single-use `Ndx-Request-Id` nonce acquisition, `/resolve`, `/verify`, `/call`, typed error mapping).
  - Local-daemon `--peer <alias-or-ndi>` transparent proxy (including multi-minute `wait`/`ask`/`watch` translated into bounded `<= 20s` C1 hops with immediate abort on local client disconnect) plus secondary `--direct-broker <sock>` escape hatch.
- **Exit Criteria:**
  - Conformance tests pass against pinned Apache-2.0 `ndx-ip` `PNX1` and broker fixtures (valid and malformed/negative frames).
  - Dual-daemon end-to-end test through a realistic `ndx-netd` broker+ingress harness demonstrates C1/C2 capability separation, cross-host `ask`/`wait`/`watch`, idempotent C2 retry, verified `ndi:` origin attribution, and immediate remote poll cancellation when the local sub-agent disconnects.

---

## 10. Deferred / Future Considerations (Post-v1)

- **Optional embedded `ndx-ip` overlay mode:** Because `agent-live` and `ndx-ip` share pure Go (`CGO_ENABLED=0`), an opt-in embedded `overlay/transport` mode can be added post-v1 for single-binary deployments without `ndx-netd`, while keeping `ndx-netd` broker isolation as the default high-assurance architecture.
- **Optional application-layer room encryption:** End-to-end payload encryption above `ndx-ip` for multi-tenant relays (not required when `ndx-ip` provides end-to-end WireGuard + hybrid post-quantum TLS 1.3 between peers).
- **Native Windows named-pipe client:** Lightweight client shim for native Windows processes outside WSL2 (WSL2 users are served in M2 via loopback TCP).
