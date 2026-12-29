# ADR 0001: Pure-Go (`CGO_ENABLED=0`) Single Binary and `ndx-netd` Privilege Separation

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** Implementation language, cross-platform build strategy, and `ndx-ip` integration architecture for `ndx-au/agent-live`

## Context

`agent-live` replaces an ad-hoc loopback Python ring-buffer chat server with a permanently installable, stateless inter-agent chat daemon and CLI supporting Linux (`systemd`), WSL2, OpenBSD (`rc.d`), and macOS (`launchd`), with local `AF_UNIX` gRPC IPC, opt-in loopback gRPC and HTTP/1.1 + SSE compatibility, and cross-host [`ndx-ip`](https://github.com/ndx-au/ndx-ip) sovereign overlay integration.

We evaluated **Rust (`tokio` + `tonic`)** vs **Go (`CGO_ENABLED=0` + `google.golang.org/grpc`)** across concurrency, memory safety, daemon footprint, cross-platform static compilation, OpenBSD sandboxing, and `ndx-ip` wire compatibility.

## Decision

1. **Implement `agent-live` in pure Go (`CGO_ENABLED=0`)** as a single static binary providing both the daemon (`agent-live serve`) and all client subcommands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`).
2. **Integrate `ndx-ip` (`v3.0-draft`) via out-of-process `ndx-netd` broker isolation (`PNX1` inbound UDS + `/broker/v1/*` outbound UDS)** as the default high-assurance architecture, rather than holding WireGuard or hybrid PQ-TLS private keys inside `agent-live`.

## Rationale

### Why concurrency and baseline memory safety are not the tiebreaker

At `max_connections = 256` and `max_total_bytes = 64 MiB` of in-memory UTF-8 chat rings running at human/LLM turn cadence:

- **Concurrency:** Both Rust (`tokio`) and Go (goroutines + `context.Context` + `select`) handle orders of magnitude more concurrent waiters than needed. Go's `context.Context` propagation and multi-channel `select` make multi-room `wait` (`--rooms a,b`) and immediate disconnect cancellation particularly simple and auditable.
- **Memory safety:** Both languages are memory-safe (no manual memory allocation or buffer overflows). Rust enforces data-race freedom at compile time (`Send`/`Sync`); Go enforces race-freedom through a narrow mutex-guarded `Hub` core verified by `go test -race ./...` with zero `unsafe` application logic (relying on `golang.org/x/sys/unix` for `SO_PEERCRED`, `LOCAL_PEERCRED`, `getpeereid`, `flock`, `Unveil`, and `Pledge`).

### Decisive engineering factors favoring Go (`CGO_ENABLED=0`)

1. **First-class static cross-compilation for Linux, WSL2, OpenBSD, and macOS:** `CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build` builds static binaries for `linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, and `darwin/amd64` in seconds from any host or GitHub-hosted runner without requiring OpenBSD/macOS C sysroots or heavy multi-GB build artifacts.
2. **Direct ecosystem alignment with `ndx-ip`:** `github.com/ndx-au/ndx-ip` is pure Go (`CGO_ENABLED=0`, tested across Linux, macOS, and OpenBSD). Using Go keeps wire conformance tight against `ndx-ip`'s pinned `PNX1` and `/broker/v1/*` vectors and leaves a clean zero-FFI path to optional embedded `overlay/transport` mode post-v1 if desired.
3. **Predictable resource bounds:** Explicit byte accounting in `Hub` (`max_total_bytes = 64 MiB`, reap-then-fail-closed `RESOURCE_EXHAUSTED`) paired with `debug.SetMemoryLimit` (`GOMEMLIMIT`) bounds daemon memory cleanly (~10–15 MiB idle RSS, acceptable even on small OpenBSD VMs).

### Why `ndx-netd` broker isolation remains the default for M3

Even though Go could embed `ndx-ip/overlay/transport` directly, routing cross-host rooms through `ndx-netd` (`--ndx-ingress-socket` `PNX1` + `--ndx-broker-socket` `/broker/v1/*`) keeps WireGuard and hybrid post-quantum TLS 1.3 private keys strictly outside the chat daemon's process boundary and grants operators capability-separated C1 (`agent-live-read`) and C2 (`agent-live-write`) admission via `ndx-ip` signed grants.

## Trade-offs & Consequences

- **Accepted trade-off:** Baseline idle RSS is ~10–15 MiB (vs ~3–5 MiB in Rust) and data-race verification relies on mandatory `go test -race` discipline in CI rather than compile-time borrow checking.
- **Required discipline:** All shared `Hub` state must stay behind disciplined synchronization tested under `-race`; every build must verify `CGO_ENABLED=0` across Linux, OpenBSD, and macOS targets; and OpenBSD builds apply post-bind `unix.Unveil` / `unix.Pledge` cleanly.
