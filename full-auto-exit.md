# Full-Auto Exit Report

- **Repository:** `ndx-au/agent-live` (`main`)
- **Started UTC:** `2026-12-29T23:48:19Z` · **Finished UTC:** `2026-12-30T07:55:00Z`
- **Start revision:** `033398b6bc3843636548a755d9a01fca2188cfd0` · **End revision:** `e7d6454d1177dae09a98893fb18b291b39b407f7` *(plus post-gate docs/skill/war-game log additions on `main`)*
- **Overall outcome:** `ALL_CLEAN`
- **Phases:** `7` clean · `0` partial · `0` blocked · `0` unplanned

## Phase outcome matrix

| Phase | Milestone | Status | Fix passes used | Slices closed / total | Retained fix ledger | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `P00` | `M1` | `PHASE_CLEAN` | 1 | 4 / 4 (`#2`–`#5`) | *(deleted)* | Go module, `agentlive.v1` protobuf, stateless `Hub`, Argon2id + XChaCha20-Poly1305 keystore, Ed25519 auth/replay verification, `ubuntu-latest` CI. Cleared Pass 2 (`068f75e`). |
| `P01` | `M1` | `PHASE_CLEAN` | 1 | 4 / 4 (`#6`–`#9`) | *(deleted)* | Hardened `AF_UNIX` listener (`< 104`B, `O_NOFOLLOW`, `flock`, peercred across Linux/Darwin/OpenBSD), gRPC server interceptors (`--insecure-no-auth` opt-out), strict config, `alchat serve`. Cleared Pass 2 (`5c0c823`). |
| `P02` | `M1` | `PHASE_CLEAN` | 1 | 4 / 4 (`#10`–`#13`) | *(deleted)* | Complete single-binary CLI (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`, `key`), `--rooms`, atomic `--cursor-file`, 7-rule secret guard, exit codes `0`/`1`/`2`/`3`. Cleared Pass 2 (`b10c6bc`). |
| `P03` | `M1` | `PHASE_CLEAN` | 2 | 4 / 4 (`#14`–`#17`) | *(deleted)* | Interactive harness scanner (`alchat init`/`install`), systemd/`launchd`/`rc.d` templates, WSL2 `/mnt/*` DrvFs refusal, OpenBSD `unveil`/`pledge`, native Linux/Darwin/OpenBSD/WSL2 qualifications (`#16`). Cleared Pass 3 (`d41c64d`). |
| `P04` | `M2` | `PHASE_CLEAN` | 1 | 4 / 4 (`#18`–`#21`) | *(deleted)* | Opt-in loopback TCP gRPC (`--grpc-listen`), HTTP/1.1 + SSE compat (`--http-listen`/`--http-socket`), Prometheus `0.0.4` `/v1/metrics`, per-socket `.lock` isolation (`internal/uds`). Cleared Pass 2 (`b1b27f9`). |
| `P05` | `M3` | `PHASE_CLEAN` | 0 | 3 / 3 (`#22`–`#24`) | *(deleted)* | Pure-Go `PNX1` codec + 34/34 pinned `ndx-ip` vectors, isolated `--ndx-ingress-socket` server, `deploy/ndx-ip/ingress.json`, real-binary C1/C2 E2E. Cleared Pass 1 (`ba9b27a`). |
| `P06` | `M3` | `PHASE_CLEAN` | 2 | 3 / 3 (`#25`–`#27`) | *(deleted)* | Pure-Go `/broker/v1/*` client + 28/28 pinned `ndx-ip` vectors, `--peer` proxy & `--direct-broker`, multi-room `--peer` `Wait`/`Watch` cursor safety, dual-daemon mock-`ndx-netd` E2E (`3a`–`3f` + `SEC-05`). Cleared Pass 3 (`e7d6454d`, CI run `52702627016` green). |

- **Additional tracked deliverable:** Issue `#28` (closed `completed`) — portable `al-chat-*` skillset, user documentation suite, and automated doc/flag consistency verifier (`scripts/check-docs-flags.sh`, `tests/test_docs_flags.py`). Followed post-gate by `deploy/skills/al-chat-wargame/SKILL.md` and `games/game-01.md`.

## Native Multi-OS Qualification Summary

- **Linux `amd64`:** Full 14-package `-race` test suite, `CGO_ENABLED=0` static builds, `ubuntu-latest` GitHub Actions CI (`52702627016`), and multi-harness war game (`games/game-01.md`).
- **Apple Silicon `darwin/arm64`:** Native `go test -race -count=1 ./...` (`14/14` packages PASS), `plutil -lint`, signed real-binary smoke (`#16`), and SSH-tunneled war-game participation (`macos-codex`, `exit 0`).
- **OpenBSD 8.0 `amd64`:** Native `CGO_ENABLED=0 go test -count=1 ./...` (`14/14` packages PASS), live `init`/`serve`/`unveil`/`pledge`/`SIGHUP`/`SIGTERM` smoke (`ksh -n`, `#16`), and authenticated SSH-tunneled `alchat status --json` preflight (`games/game-01.md`).
- **Windows 11 WSL2 (`linux/amd64`):** Native `(umask 0022 && go test -race -count=1 ./...)` (`14/14` packages PASS), `/mnt/*` DrvFs fail-closed refusal, `systemd` unit render, UDS + loopback TCP gRPC + HTTP/1.1 + `SIGHUP` revocation + `SIGTERM` smoke (`#16`), and live war-game chat (`wsl2-codex`, `exit 0`).

## Unresolvable blockers & deferred items

- **B01** (`External qualification` — unwaived external gate, non-blocking for `ALL_CLEAN` code/unit exit)
  - **Scope:** `P06` Gate 4 · Slices/Issues: `P06-S03` (`#27`)
  - **Details:** Live multi-host interoperability against enrolled `ndx-netd` Mode 0 / Mode 1 / Mode 2 overlays (WireGuard UDP + hybrid ML-KEM TLS 1.3 + live `ndx-ipd` grants/revocations) requires site genesis, node enrollment, and signed bundles/directories provisioned outside an isolated test sandbox.
  - **Work completed around it:** Verified all 34 pinned `PNX1` inbound vectors (`internal/pnx1`), all 28 pinned `/broker/v1/*` outbound vectors (`internal/brokerclient`), real dual-daemon `alchat` E2E over UDS mock-`ndx-netd` (`3a`–`3f` + `SEC-05`), native `alchat` runs across Linux/macOS/OpenBSD/WSL2, documented exact operator setup & unwaived Gate 4 qualification steps in [docs/install.md](docs/install.md) Section 10, and executed a 4-OS multi-harness exercise in [games/game-01.md](games/game-01.md).
  - **Action required to unblock:** Execute the live multi-host `ndx-netd` Mode 0/1/2 drill (`ndxctl init`/`enroll`/`grant`/`bundle build` + `ndx-netd serve` on two or more hosts + `alchat ... --peer` / `--ndx-ingress-socket`) per [docs/install.md](docs/install.md) Section 10 and record the outcome as `games/game-02.md`.

## Retained `phase-fix-Pxx.md` files

- `None — all phases clean.`

## Recommended resume / next steps

1. **Execute Gate 4 live `ndx-netd` overlay war game (`game-02`):** Provision enrolled `ndx-netd` Mode 0/1/2 nodes with `ndxctl` across your test hosts and verify cross-host `alchat say`/`wait`/`ask --peer` + `--ndx-ingress-socket` per [docs/install.md](docs/install.md) Section 10.
2. **Integrate `al-chat-*` skills into `ndx-dev-template`:** Now that `ndx-au/agent-live` `M1`–`M3` are `ALL_CLEAN`, port `deploy/skills/al-chat-*` (and updated `alchat` workflow references) into `ndx-dev-template`.
3. **Tag a release (`v1.0.0` or candidate) once Gate 4 (`game-02`) passes live `ndx-netd` checks.**
