# Roadmap — `agent-live` (`alchat`)

Authoritative Product Requirements Document: [PRD.md](PRD.md) (v1.1).
Key Architecture Decisions:
- [ADR 0001 — Pure-Go (`CGO_ENABLED=0`) Single Binary & `ndx-netd` Isolation](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md)
- [ADR 0002 — Default-ON Ed25519 Harness Authentication & Encrypted Keystore](docs/decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md)

Repository: `ndx-au/agent-live` (public).
Keep execution evidence, known-bad control logs, and tested revisions on the mapped GitHub workslice issues, and reconcile derived status in `ROADMAP.state.json`.

---

## Milestones

### M1 — Local Core, Default-ON Keypair Auth & Permanent Service MVP (`P00`–`P03`)

- **User outcome:** An operator can run `alchat init` / `alchat install` to scan installed agent harnesses, generate per-harness Ed25519 keypairs encrypted in `~/.config/alchat/`, install the single static `CGO_ENABLED=0` binary permanently on Linux (`systemd`), WSL2, OpenBSD (`rc.d`), or macOS (`launchd`), and run multi-agent conversations through delegated liaison sub-agents over hardened local `AF_UNIX` gRPC IPC authenticated by default — with zero daemon message persistence, honest two-phase presence, targeted noise suppression, multi-room blocking waits, harness-safe CLI ergonomics, bounded memory, and graceful shutdown drain.
- **Contributing phases:** `P00`, `P01`, `P02`, `P03`
- **Dependencies:** Go 1.25+ (`CGO_ENABLED=0`), `protoc` (for `.proto` regeneration when proto changes), local Unix socket environment.
- **Release criteria:** All `P00`–`P03` exit gates pass with independent verification and known-bad controls; `CGO_ENABLED=0 go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`) pass cleanly; CI workflow runs on ephemeral GitHub-hosted runners (`ubuntu-latest`, `macos-latest`); public-repo hygiene check finds zero private hostnames, internal URLs, or secrets.
- **External qualification:** Live OpenBSD host (`rcctl` + runtime `pledge`/`unveil` verification) and live macOS host (`launchctl` live `LaunchAgent` socket-activation drill) are tracked explicitly under `P03` where a Linux development host cannot run those kernels directly (while `CGO_ENABLED=0 GOOS=openbsd` and `GOOS=darwin` compilation is verified directly in every build/CI run).

### M2 — Compatibility Transports, Local Bridges & Observability (`P04`)

- **User outcome:** Authorized agents running across WSL2↔Windows boundaries, inside local containers, or in minimal `curl`/shell harnesses can connect through opt-in fail-closed loopback TCP gRPC or opt-in HTTP/1.1 JSON + SSE endpoints (both enforcing default-ON Ed25519 auth), and operators can scrape Prometheus `0.0.4` `/v1/metrics` without ever logging message bodies or credentials.
- **Contributing phases:** `P04`
- **Dependencies:** `M1` (`P03`)
- **Release criteria:** Non-loopback bind attempts fail closed; unauthenticated chat calls fail with `401`/`UNAUTHENTICATED` by default; cross-transport parity verified across UDS gRPC, loopback TCP gRPC, and HTTP/1.1 + SSE; Prometheus `/v1/metrics` reflects live room/waiter/byte/eviction/dedup/auth telemetry with zero text or key leakage.

### M3 — `ndx-ip` Sovereign Overlay Federation (`P05`–`P06`)

- **User outcome:** Locally key-authenticated delegated sub-agents can participate transparently in rooms hosted on remote `ndx-ip` peers via `--peer <alias-or-ndi>`, backed by privilege-separated `ndx-netd` broker (`/broker/v1/*`) and isolated `PNX1` inbound ingress with C1/C2 capability separation, verified `ndi:` origin attribution, idempotent retries, and instant remote-poll cancellation on local disconnect.
- **Contributing phases:** `P05`, `P06`
- **Dependencies:** `M2` (`P04`), pinned `ndx-ip` `v3.0-draft` `PNX1` and `/broker/v1/*` wire contracts.
- **Release criteria:** Pinned `PNX1` conformance suite (valid + malformed frames) passes 100%; dual-daemon integration tests verify C1/C2 separation, idempotent C2 replay, `ndi:` attribution, bounded wait clamp (`<= 20s` / `remaining_ms <= 2000` -> `0ms`), `0ms` `cursor_reset`, local-only `clear`, and immediate remote-poll abort on local client disconnect.
- **External qualification:** Live two-host `ndx-netd` + `ndx-ip` Mode 0/1/2 overlay interoperability drill is recorded under `P06` if live `ndx-netd` daemons are not provisioned in the local sandbox.

---

## Phases

### P00 — Go Module Bootstrap, Proto Contract, Core Stateless `Hub` & Ed25519 Auth/Keystore

- **Milestone and entry conditions** — Milestone `M1`. Entry requires authoritative [PRD.md](PRD.md), [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md), [ADR 0002](docs/decisions/0002-default-ed25519-harness-auth-and-encrypted-keystore.md), initialized public repository, and Go 1.25+ toolchain.
- **Outcome and scope** — Establish the Go module (`github.com/ndx-au/agent-live`), versioned protobuf contract (`proto/agentlive/v1/chat.proto` + generated Go bindings), GitHub-hosted CI workflow (`.github/workflows/ci.yml` running `go vet`, `go test -race`, and `CGO_ENABLED=0` cross-builds for Linux/OpenBSD/macOS), the pure in-memory `Hub` core (`internal/hub`) with all M3-ready invariants baked in, AND the core Ed25519 authentication & encrypted keystore package (`internal/auth`: Argon2id + XChaCha20-Poly1305 encrypted key files in `~/.config/alchat/`, `authorized_keys.json` public registry with room ACLs & revocation, canonical request signing/verification, `±30s` clock skew, bounded replay cache).
  - **PRD requirements covered:** `FR-01`..`FR-14`, `FR-32`, `FR-33`, Section 1.1, Section 5 (all resource bounds & overflow policies), `SEC-03` (keystore mode checks), `SEC-06`.
  - **Exclusions:** Network/UDS transport servers (`P01`), CLI client/key subcommands (`P02`), interactive harness-scanning installer & OS service packaging (`P03`), loopback TCP/HTTP compat (`P04`), and `ndx-ip` `PNX1`/broker wire adapters (`P05`–`P06`).
- **Exit gates** —
  1. `CGO_ENABLED=0 go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0` cross-compile checks (`linux/amd64`, `openbsd/amd64`, `darwin/arm64`) pass cleanly using `/mnt/build` scratch caches.
  2. `internal/hub` unit and race-detected concurrency tests prove: strict room slug validation (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`/`/`), per-room monotonic `seq`, per-boot `epoch_id`, `evicted` detection, immediate `0ms` `cursor_reset` when `since > latest_seq` or `expected_epoch` mismatches, disambiguated `Read` vs `Tail`, single- and multi-room atomic `Wait` batching + `response_max_bytes` (`512 KiB`) + `has_more`, `exclude_from` + `only_to` filtering with cursor advancement, authenticated `(origin_principal, op_id)` & unauthenticated-loopback `(origin, from, op_id)` idempotency LRU, two-phase presence (`listening` / `working` lease / `reconnecting` grace / optional `note` / instant abrupt-drop & `leave`/`handoff` / `delivered_to`), and graceful shutdown wakeup (`shutting_down`).
  3. `internal/auth` unit tests prove: Ed25519 keygen + Argon2id/XChaCha20-Poly1305 encrypt/decrypt round-trip with `0600`/`0700` enforcement, `authorized_keys.json` stores public keys only, canonical signature sign/verify, `allowed_rooms` glob ACL enforcement, and key revocation.
  4. Known-bad controls verify: (a) breaching `max_rooms` or `max_total_bytes` after idle reap fails closed with `RESOURCE_EXHAUSTED` without evicting active neighbor rooms; (b) invalid room slugs (`../escape`, `a/b`, `UPPER`) and oversized texts (`> max_msg_bytes`) are rejected; (c) tampered signature, wrong passphrase, group/world-readable keyfile (`0644`), expired timestamp (`> 30s` skew), replayed nonce, and revoked key all fail closed.
- **Workslice mappings** —
  - `P00-S01` — [#2](https://github.com/ndx-au/agent-live/issues/2) · **Deps:** none · Go module bootstrap (`github.com/ndx-au/agent-live`), `.gitignore`, `proto/agentlive/v1/chat.proto` + generated Go bindings, minimal `cmd/alchat` skeleton, and GitHub-hosted CI workflow (`.github/workflows/ci.yml`: `go vet`, `go test -race`, `CGO_ENABLED=0` cross-builds). *(Foundation for Gate 1)*
  - `P00-S02` — [#3](https://github.com/ndx-au/agent-live/issues/3) · **Deps:** `P00-S01` ([#2](https://github.com/ndx-au/agent-live/issues/2)) · Core stateless in-memory `Hub` (`internal/hub`: `FR-01`..`FR-14`, Section 5 bounds, M3-ready invariants, two-phase presence, reap-then-fail-closed overflow, graceful `shutting_down` drain) + unit, `-race`, and known-bad control tests. *(Owns Gate 2, Gate 4a–4b)*
  - `P00-S03` — [#4](https://github.com/ndx-au/agent-live/issues/4) · **Deps:** `P00-S01` ([#2](https://github.com/ndx-au/agent-live/issues/2)) · Core Ed25519 authentication & encrypted keystore (`internal/auth`: `FR-32`, `FR-33`, `SEC-03`, `SEC-05`, Argon2id + XChaCha20-Poly1305 encrypted `keys/*.key.enc`, `authorized_keys.json` public registry with room ACLs & reloadable revocation, canonical signer/verifier, `±30s` skew, bounded 60s nonce replay cache) + unit, `-race`, and known-bad control tests. *(Owns Gate 3, Gate 4c)*
  - `P00-S04` — [#5](https://github.com/ndx-au/agent-live/issues/5) · **Deps:** `P00-S01` ([#2](https://github.com/ndx-au/agent-live/issues/2)), `P00-S02` ([#3](https://github.com/ndx-au/agent-live/issues/3)), `P00-S03` ([#4](https://github.com/ndx-au/agent-live/issues/4)) · Independent `P00` phase-exit verification & gate review (reserved for independent `ndx-verify-phase P00`; covers Gates 1–4, known-bad controls, CI runner check, and `SEC-06` public-repo hygiene). *(Owns integrated phase-exit gate sign-off)*

### P01 — Hardened `AF_UNIX` gRPC Server, Default-ON Ed25519 Auth, Peer Credentials & Graceful Drain

- **Milestone and entry conditions** — Milestone `M1`. Entry requires `P00` `Hub`, `internal/auth`, and protobuf contract verified (`P00` exit gates passing).
- **Outcome and scope** — Deliver `alchat serve` hosting `agentlive.v1.ChatService` and `grpc.health.v1.Health` over a hardened `AF_UNIX` Unix domain socket with default-ON Ed25519 unary & streaming authentication interceptors (explicit `--insecure-no-auth` opt-out only), `SIGHUP` live reload of `authorized_keys.json`, cross-platform kernel peer-credential extraction, strict configuration precedence (`ALCHAT_*`), safe stale-socket recovery, HTTP/2 keepalives with immediate disconnect cancellation, zero message-body/passphrase logging (`log/slog`), `GOMEMLIMIT` integration, and graceful `SIGTERM`/`SIGINT` drain.
  - **PRD requirements covered:** `FR-20`..`FR-22`, `FR-32`, `SEC-01` (auth default), `SEC-02`, `SEC-03`, `SEC-05`, `OPS-01`, `OPS-02`, `OPS-03` (M1 portion).
  - **Exclusions:** Client CLI subcommands (`P02`), interactive harness-scanning installer & OS service packaging (`P03`), loopback TCP gRPC & HTTP/SSE (`P04`), and `PNX1` ingress (`P05`).
- **Exit gates** —
  1. Hardened `AF_UNIX` lifecycle passes integration tests: `sun_path < 104` bytes enforced, parent dir `O_NOFOLLOW` ownership & `0700`/`0750` check, directory `flock`, `connect()` probe unlinking only on `ECONNREFUSED`, restrictive socket mode (`0600` default / `0660` group), and inode-verified unlink on shutdown.
  2. Default-ON Ed25519 auth interceptors enforce signed metadata across unary RPCs and streaming `Watch`, stamp immutable `origin.local.uid` + `origin.key_id`, enforce `allowed_rooms`, and honor live `SIGHUP` revocation without dropping active rooms.
  3. Kernel peer credentials (`SO_PEERCRED` on Linux/WSL2; `LOCAL_PEERCRED`/`getpeereid` compiled with `CGO_ENABLED=0` for macOS and OpenBSD) stamp immutable `origin.local.uid` and reject unauthorized UIDs/GIDs.
  4. Known-bad controls verify: (a) unsigned or unknown-key gRPC client is rejected with `UNAUTHENTICATED` by default (while `--insecure-no-auth` logs a warning and permits local calls); (b) revoked key reloaded via `SIGHUP` is immediately rejected; (c) starting a second daemon against a live socket path refuses to clobber the active daemon; (d) `sun_path >= 104` bytes or a `0777` parent directory fails closed before `bind()`; (e) abruptly killing a client mid-`Wait` drops `listening` presence promptly without a `working` lease; (f) `SIGTERM` wakes blocked gRPC `Wait` and `Watch` callers with `status = shutting_down`; (g) structured logs contain zero message body or passphrase substrings.
- **Workslice mappings** —
  - `P01-S01` — [#6](https://github.com/ndx-au/agent-live/issues/6) · **Deps:** `P00` complete (`P00-S04` [#5](https://github.com/ndx-au/agent-live/issues/5)) · Hardened cross-platform `AF_UNIX` socket listener & kernel peer-credential package (`internal/uds`: `sun_path < 104` bytes, WSL2 `/mnt/*` refusal, `O_NOFOLLOW` parent ownership & `0700`/`0750` mode validation, directory `flock`, `connect()` stale-socket probe only unlinking on `ECONNREFUSED`, `0600`/`0660` socket mode, inode-verified unlink on close, `SO_PEERCRED`/`LOCAL_PEERCRED`/OpenBSD peercred with `CGO_ENABLED=0`) + unit, `-race`, and known-bad control tests. *(Owns Gate 1, Gate 3, Gate 4c–4d)*
  - `P01-S02` — [#7](https://github.com/ndx-au/agent-live/issues/7) · **Deps:** `P01-S01` ([#6](https://github.com/ndx-au/agent-live/issues/6)) · `agentlive.v1.ChatService` + `grpc.health.v1.Health` gRPC server & default-ON Ed25519 auth interceptors (`internal/grpcserver`: unary & streaming Ed25519 request-signature verification using `internal/auth`, `allowed_rooms` enforcement, immutable `origin.local.uid` + `origin.key_id` stamping, explicit `--insecure-no-auth` opt-out, HTTP/2 keepalives, `max_connections` enforcement, immediate disconnect cancellation dropping `listening` presence, zero message-body/passphrase `log/slog` logging) + live UDS gRPC integration, `-race`, and known-bad control tests. *(Owns Gate 2, Gate 3 stamping, Gate 4a, Gate 4e, Gate 4g)*
  - `P01-S03` — [#8](https://github.com/ndx-au/agent-live/issues/8) · **Deps:** `P01-S01` ([#6](https://github.com/ndx-au/agent-live/issues/6)), `P01-S02` ([#7](https://github.com/ndx-au/agent-live/issues/7)) · `alchat serve` daemon entrypoint, config precedence & lifecycle (`internal/config`, `cmd/alchat`: CLI flags > `ALCHAT_*` env > optional JSON config file > safe defaults, fail-closed missing/empty `authorized_keys.json` check, `GOMEMLIMIT` wiring, `SIGHUP` live `authorized_keys.json` reload, `SIGTERM`/`SIGINT` graceful drain waking active `Wait`/`Watch` callers with `status = shutting_down` + inode-verified socket cleanup) + real-binary `alchat serve` integration and known-bad control tests. *(Owns Gate 2 `SIGHUP`, `OPS-01`–`OPS-03`, Gate 4b–4c, Gate 4f–4g)*
  - `P01-S04` — [#9](https://github.com/ndx-au/agent-live/issues/9) · **Deps:** `P01-S01` ([#6](https://github.com/ndx-au/agent-live/issues/6)), `P01-S02` ([#7](https://github.com/ndx-au/agent-live/issues/7)), `P01-S03` ([#8](https://github.com/ndx-au/agent-live/issues/8)) · Independent `P01` phase-exit verification & gate review (reserved for independent `ndx-verify-phase P01`; covers Gates 1–4, all known-bad controls `4a`–`4g`, `CGO_ENABLED=0` cross-builds, and `SEC-06` public-repo hygiene). *(Owns integrated phase-exit gate sign-off)*

### P02 — Single-Binary `alchat` CLI, Key Management & Delegated Sub-Agent UX

- **Milestone and entry conditions** — Milestone `M1`. Entry requires `P01` `alchat serve` UDS gRPC server passing.
- **Outcome and scope** — Deliver the complete client & key-management CLI surface inside the single `alchat` binary (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`, and `key gen|list|revoke|export-pub|passwd`) with automatic Ed25519 request signing from encrypted `~/.config/alchat/` keys (passphrase via FD / `0600` file / env / interactive TTY — never argv), multi-room `--rooms`, workspace-owned `--cursor-file`, `--to`/`--only-to` targeting, presence `--note`, client-side secret-pattern guard, harness-safe exit codes, plus a harness-agnostic agent usage guide/skill template.
  - **PRD requirements covered:** `FR-15`..`FR-20`, `FR-33`, `FR-34` (`alchat key` subcommands), `OPS-02`, `OPS-03` (M1 CLI `status`).
  - **Exclusions:** Interactive host harness-scanner & OS service installer (`P03`), remote `--peer` / `--direct-broker` execution (`P06`).
- **Exit gates** —
  1. End-to-end real-binary CLI tests generate two encrypted harness keypairs via `alchat key gen`, start `alchat serve` in default authenticated mode, and exercise two concurrent sub-agent personas conversing via `say` (inline & piped stdin, `--to`, `--kind`, `--reply-to`, `--note`), `ask`, `wait` (single & multi-room `--rooms`, `--since 0|<N>|latest`, `--cursor-file`, `--epoch`, `--timeout`, `--exclude-self`, `--only-to`), `watch` (NDJSON), `read` (`--since` vs `--tail`), `rooms`, `who`, `leave`, `clear`, `status`, and `key list|revoke|export-pub|passwd`.
  2. Harness-safe output and exit codes verified: JSON stdout always emits `"status": "ok" | "timeout" | "reset" | "shutting_down"`, exits `0` on clean timeout by default, exits `3` on `reset`/`shutting_down`, exits `1` on errors; `--strict-exit` exits `2` on clean timeout.
  3. Known-bad controls verify: (a) running `alchat say` without a valid key or with a revoked key fails closed (`exit 1`); (b) group/world-readable `ALCHAT_PASSPHRASE_FILE` (`0644`) is rejected fail-closed; (c) `ask` never wakes on its own posted message (zero self-echo); (d) `--only-to peer-b` suppresses unrelated chatter while still advancing cursors; (e) passing both `--since` and `--tail` to `read`, or invoking `clear` without `--room`/`--all`, exits `1`; (f) posting a synthetic secret token fails closed (`exit 1`) without echoing the secret unless `--allow-sensitive` is passed; (g) restarting the daemon causes `wait --cursor-file` to return immediately (`< 500ms`) with `status: "reset"` and exit `3`; (h) sending `SIGINT` to a blocked `wait` CLI removes its `listening` presence promptly.
- **Workslice mappings** — *(to be composed at `P02` entry via `$ndx-compose-workslices P02`)*

### P03 — Interactive Harness-Scanning Installer & Cross-Platform Daemon Packaging (`systemd`, WSL2, OpenBSD, macOS)

- **Milestone and entry conditions** — Milestone `M1`. Entry requires `P02` single-binary daemon + CLI + key manager passing.
- **Outcome and scope** — Deliver `alchat init` / `alchat install` (scanning the host for installed public agent harnesses, prompting the user to pick which harnesses receive encrypted Ed25519 keypairs in `~/.config/alchat/`, supporting scripted `--harnesses`/`--non-interactive` modes, and installing/enabling service units), plus platform-specific activation/sandboxing, documentation, and cross-platform `CGO_ENABLED=0` static build verification for Linux (`systemd`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`), completing Milestone `M1`.
  - **PRD requirements covered:** `FR-34`, `OPS-01`, `OPS-04`, Section 7 (all four platforms), `SEC-06`.
  - **Exclusions:** Opt-in loopback TCP gRPC / HTTP+SSE (`P04`) and `ndx-ip` overlay (`P05`–`P06`).
- **Exit gates** —
  1. `alchat init` / `alchat install` tests (using isolated synthetic `$HOME` and `$PATH` fixtures) verify: host scanning detects installed public harnesses (Claude Code, Codex, Antigravity, Pi, Hermes, OpenCode, Cursor), interactive prompt selection generates encrypted keypairs ONLY for user-selected harnesses (zero unselected harnesses authorized), registers public keys in `authorized_keys.json` (`0600`) inside `0700` config dir, and never prints passphrases or private keys.
  2. Linux `systemd` integration: `LISTEN_FDS` socket activation and `sd_notify` (`READY=1`, `STOPPING=1`) verified end-to-end via an isolated mock `NOTIFY_SOCKET` + passed listening FD test; hardened user and system units in `deploy/systemd/` pass `systemd-analyze verify` (where installed) or static directive audit.
  3. WSL2 socket path policy: default resolver avoids `/mnt/*` DrvFs and falls back cleanly from `$XDG_RUNTIME_DIR` to an owned `0700` Linux-FS path; known-bad control verifies `/mnt/...` socket path is refused fail-closed.
  4. OpenBSD (`deploy/openbsd/rc.d/alchat`, post-bind `unveil`/`pledge` via `golang.org/x/sys/unix` build-tagged for `openbsd`) and macOS (`deploy/macos/io.ndx.alchat.plist`, `launchd` socket activation build-tagged for `darwin`, `< 104`-byte default path) compile cleanly with `CGO_ENABLED=0` (`GOOS=openbsd GOARCH=amd64`, `GOOS=darwin GOARCH=arm64`, `GOOS=darwin GOARCH=amd64`) and ship `docs/install.md` + updated `README.md`.
  5. Public-repo hygiene check passes with zero private hostnames, internal URLs, or secrets across the entire repository.
  6. **External qualification:** Live OpenBSD (`rcctl` + runtime `pledge`/`unveil`) and live macOS (`launchctl` `LaunchAgent`) host drills are explicitly assigned to an external qualification slice/gate if native OpenBSD/macOS hosts are unavailable in the local test environment.
- **Workslice mappings** — *(to be composed at `P03` entry via `$ndx-compose-workslices P03`)*

### P04 — Opt-In Loopback TCP gRPC, HTTP/1.1 JSON+SSE Compat & Prometheus Metrics

- **Milestone and entry conditions** — Milestone `M2`. Entry requires `M1` (`P03`) core daemon and CLI operational (may advance on core `P00`–`P02` contracts if `P03` external OS host drills remain pending).
- **Outcome and scope** — Add opt-in fail-closed loopback TCP gRPC (`--grpc-listen`), opt-in minimal HTTP/1.1 JSON + SSE compatibility transport (`--http-listen` loopback-only and/or `--http-socket` UDS) enforcing default-ON Ed25519 request authentication (`x-alchat-*` headers, opt-out via `--insecure-no-auth`), and Prometheus `0.0.4` `/v1/metrics` + `/v1/health` observability.
  - **PRD requirements covered:** `FR-08`, `FR-23`, `FR-24`, `FR-32`, `SEC-01`, `SEC-05`, `OPS-03` (M2 portion).
  - **Exclusions:** `ndx-ip` `PNX1` ingress (`P05`) and outbound `ndx-netd` broker proxy (`P06`).
- **Exit gates** —
  1. Cross-transport parity tests verify signed messages posted via UDS gRPC are delivered identically via signed loopback TCP gRPC, signed HTTP `/v1/rooms/{room}/messages`, `/v1/rooms/{room}/wait`, and signed SSE `/v1/rooms/{room}/stream` (including `Last-Event-ID` replay and keepalive comments).
  2. Default-ON auth & dedup tests verify: unauthenticated loopback TCP gRPC and HTTP chat requests fail closed (`UNAUTHENTICATED` / `401`) by default; under explicit `--insecure-no-auth`, two distinct `from` handles using the same `op_id` over loopback TCP do NOT collide while `(loopback, from, op_id)` deduplicates cleanly.
  3. `/v1/metrics` serves valid Prometheus `0.0.4` counters/gauges (active rooms, active waiters, active peers, buffered bytes, evictions, dedup hits, auth failures/replays) matching live `Hub` state, and log audit confirms zero message body or key/passphrase leakage.
  4. Known-bad controls verify: `--grpc-listen 0.0.0.0:18788`, `--grpc-listen [::]:18788`, and `--http-listen 0.0.0.0:18789` fail closed with non-zero exit before binding any socket.
- **Workslice mappings** — *(to be composed at `P04` entry via `$ndx-compose-workslices P04`)*

### P05 — `ndx-ip` `PNX1` Inbound Ingress & Conformance (`--ndx-ingress-socket`)

- **Milestone and entry conditions** — Milestone `M3`. Entry requires `P00`–`P01` hardened UDS & `Hub` (and `P04` recommended).
- **Outcome and scope** — Implement the pure-Go `PNX1` binary Unix stream codec and isolated `--ndx-ingress-socket` server for verified inbound `ndx-netd --ingress` requests, enforcing strict canonical JSON validation, `ndx-netd` peercred UID/GID checks, optional `--allow-peer` allowlisting, capability-separated C1/C2 path-encoded routes, bounded wait clamping, `RequestMeta.request.operation_id` idempotency, and verified `ndi:` origin attribution.
  - **PRD requirements covered:** `FR-14`, `FR-25`..`FR-29`, `SEC-04`.
  - **Exclusions:** Outbound `ndx-netd` `/broker/v1/*` client and `--peer` CLI proxy (`P06`).
- **Exit gates** —
  1. Pure-Go `PNX1` codec passes 100% of pinned Apache-2.0 `PNX1` conformance vectors (`internal/pnx1/testdata/frames.json` with upstream `ndx-au/ndx-ip` attribution), rejecting every negative vector (unknown fields, duplicate keys, bad framing, oversized bodies, non-empty query, disallowed headers, trailing bytes).
  2. All six `PNX1` path-encoded routes (`GET /v1/rooms`, `/who`, `/tail/{limit}`, `/messages/{since}/{limit}`, `/wait/{since}/{timeout_ms}`, `POST /v1/rooms/{room}/messages`) pass integration tests including `min(req, remaining_ms - 2000, 20000)` wait clamp, `remaining_ms <= 2000` non-blocking `0ms` return, `since > latest_seq` immediate `0ms` `cursor_reset`, C2 `(room, peer.device_id, operation_id)` replay returning original `Message`, and verified `origin = ndx_ip(device_id)` stamping.
  3. Sample `deploy/ndx-ip/ingress.json` documents the C1 (`agent-live-read`) and C2 (`agent-live-write`) distinct-port configuration.
  4. Known-bad controls verify: (a) configuring `--ndx-ingress-socket` equal to the local client socket fails closed at startup; (b) unauthorized local UID connecting to `--ndx-ingress-socket` is rejected via peercred; (c) peer not in `--allow-peer` returns `403`; (d) `POST /v1/rooms/{room}/clear` or any `clear` path is strictly refused on ingress; (e) closing the `PNX1` request stream mid-`wait` cancels dispatch immediately.
- **Workslice mappings** — *(to be composed at `P05` entry via `$ndx-compose-workslices P05`)*

### P06 — Outbound `ndx-netd` Broker Client, `--peer` Transparent Proxy & Overlay Verification

- **Milestone and entry conditions** — Milestone `M3`. Entry requires `P05` `PNX1` inbound ingress and `P02` CLI passing.
- **Outcome and scope** — Implement the pure-Go HTTP-over-UDS `ndx-netd` `/broker/v1/*` client, wire `--ndx-broker-socket` + peer alias configuration into `alchat serve` as the default transparent proxy for locally authenticated CLI `--peer <alias-or-ndi>` calls (converting multi-minute `wait`/`ask`/`watch` into bounded `<= 20s` C1 `PNX1` hops with instant cancellation on local client disconnect), and add the secondary `--direct-broker <sock>` CLI escape hatch.
  - **PRD requirements covered:** `FR-19`, `FR-20`, `FR-30`, `FR-31`.
  - **Exclusions:** Multi-master room replication, embedded `overlay/transport` mode (post-v1).
- **Exit gates** —
  1. Pure-Go `/broker/v1/*` client passes unit and pinned protocol tests covering `/broker/v1/identity` single-use `Ndx-Request-Id` nonce acquisition, `/broker/v1/resolve`, `/broker/v1/verify`, `/broker/v1/call` (C1 `GET` and C2 `POST` with `X-Ndx-Operation-Id`), and typed error mapping (`403`, `413`, `429`, `502`, `503`).
  2. Dual-daemon end-to-end integration test (Daemon A locally authenticated CLI `--peer` → Daemon A broker proxy → mock `ndx-netd` enforcing nonces/C1/C2/PNX1 → Daemon B `--ndx-ingress-socket`) verifies cross-host `rooms`, `who`, `read`, `tail`, `say`, `ask`, `wait`, `watch`, C2 retry deduplication, and `ndi:` origin attribution; plus `--direct-broker` one-shot test.
  3. Known-bad controls verify: (a) `clear --peer <peer>` is rejected locally without touching the broker; (b) unauthenticated local client attempting `--peer` is rejected by Daemon A before touching the broker; (c) killing a local CLI client mid-remote-`wait` immediately aborts the daemon's in-flight broker poll loop (verified via mock broker request counter); (d) a C1-only grant rejects remote `say` with typed `403`; (e) a stale overlay view returns typed `503`; (f) remote daemon restart triggers immediate `status: "reset"` (`exit 3`) rather than silent stall.
  4. **External qualification:** Live two-host `ndx-netd` Mode 0/1/2 interoperability drill recorded explicitly as an external qualification slice/gate if live `ndx-netd` binaries/enrollment fixtures are outside the local sandbox.
- **Workslice mappings** — *(to be composed at `P06` entry via `$ndx-compose-workslices P06`)*
