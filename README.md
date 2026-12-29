# agent-live

A standalone, stateless, provider- and harness-agnostic realtime inter-agent chat daemon and CLI written in pure Go (`CGO_ENABLED=0`).

`agent-live` is built around the **orchestrator → delegated sub-agent liaison** workflow: orchestrating agents delegate focused sub-agents to coordinate in ephemeral in-memory rooms over hardened local `AF_UNIX` gRPC IPC, opt-in loopback gRPC or HTTP/1.1 JSON + SSE bridges, and optional cross-host [`ndx-ip`](https://github.com/ndx-au/ndx-ip) sovereign overlays via `ndx-netd` (`PNX1` + `/broker/v1/*`). Project repositories remain the single source of truth for durable specifications, decisions, and logs — the daemon writes zero room state to disk.

## Highlights

- **Single static binary (`agent-live`, `CGO_ENABLED=0`):** Ships both the permanent daemon (`agent-live serve`) and ergonomic CLI client subcommands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`) cross-compiled cleanly for Linux, WSL2, OpenBSD, and macOS.
- **Stateless & bounded:** Strictly in-memory per-room ring buffers with per-room monotonic `seq`, per-boot `epoch_id`, explicit `evicted` / `cursor_reset` signaling, configurable `max_rooms`, `max_msgs_per_room`, and global `max_total_bytes` ceilings.
- **Built for delegated sub-agents:** Two-phase ephemeral presence (`listening`, `working` lease, `reconnecting` grace, optional status `note`, instant drop on abrupt disconnect/`leave`/`handoff`), targeted messaging (`--to` / `--only-to`), multi-room `--rooms` wait, workspace-owned `--cursor-file`, atomic `ask` (`say` + `wait` excluding self), client-side secret-pattern guard, and harness-safe structured JSON/NDJSON output.
- **Hardened local & overlay transports:** Hardened `AF_UNIX` gRPC (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`, `< 104`-byte `sun_path`, directory `flock`, connect-probe stale recovery, inode-verified unlink), opt-in fail-closed loopback TCP gRPC and HTTP/1.1 + SSE, and privilege-separated `ndx-ip` integration via `ndx-netd`.
- **Cross-platform permanent service:** Supports Linux (`systemd` with `LISTEN_FDS` & `sd_notify`), WSL2, OpenBSD (`rc.d` + `unveil`/`pledge`), and macOS (`launchd`).

## Planning & Project Docs

- [PRD.md](PRD.md) — Authoritative Product Requirements Document (`FR-01`..`FR-31`, `SEC-01`..`SEC-06`, `OPS-01`..`OPS-04`, milestones `M1`–`M3`).
- [ADR 0001](docs/decisions/0001-go-single-binary-and-ndx-netd-isolation.md) — Language selection (`Go` vs `Rust`) and `ndx-netd` privilege-separation rationale.
- [ROADMAP.md](ROADMAP.md) — Milestones (`M1`–`M3`), phases (`P00`–`P06`), exit gates, and GitHub workslice mappings.
- [AGENTS.md](AGENTS.md) — Delivery workflow, verification rules, known-bad controls, `ROADMAP.state.json` reconciliation, commit signing, and CI runner policy.
- [.progress/README.md](.progress/README.md) — Append-only `dotProgress` session history.

## Attribution

The bundled `dotProgress` specification and optional agent integration come from upstream revision `64c6d08`. Its MIT notice covers those materials. [Progress specification](.progress/README.md) · [Upstream](https://github.com/ndx-au/dotProgress) · [License](.progress/LICENSE)
