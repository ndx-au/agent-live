# Phase Fix Ledger — P06

- **Phase:** `P06` — Outbound `ndx-netd` Broker Client, `--peer` Transparent Proxy & Overlay Verification
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T06:10:00Z
- **Reviewed revision:** `4fea2d48b8beb494a99ed2928c25e91ea546b75a` (`main`, code rev `3380f408cf3dd0a24e85933ab6432b9e2f53bd3f`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 4 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P06-S01` | `#25` | CLOSED (`completed`) | `e1920a7` / `4fea2d4` | PASS | Pure-Go `/broker/v1/*` client (`internal/brokerclient`), 28/28 pinned `protocol.json` vectors, `PIN.txt` Apache-2.0 attribution, nonce lifecycle, `ctx` cancel, `2 MiB`/`1 MiB` limits, and typed errors verified. |
| `P06-S02` | `#26` | OPEN (`reopened`) | `3380f40` / `4fea2d4` | FAIL | Dual-daemon mock-`ndx-netd` E2E, `3a`–`3f`, `SEC-05`, and Gate 4 doc pass locally, but CI run `52691427240` fails (`F01`), `ALCHAT_DIRECT_BROKER` env is missing (`F02`), multi-room `--peer` `Wait`/`Watch` starves later rooms & drops cursors (`F03`), and `docs/cli-reference.md` has stale M1 text (`F04`). |
| `P06-S03` | `#27` | OPEN | `4fea2d4` | PENDING | Blocked on `F01`–`F04` (`#26`). |

## Open findings

- [ ] **F01** (`Blocker`) — **Slice:** `P06-S02` (`#26`, inherited from `internal/pnx1/server_test.go:1227`) · **Ref:** `internal/pnx1/server_test.go:1227`, `.github/workflows/ci.yml:75`
  - **First seen:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`) · **Last checked:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`)
  - **Defect:** GitHub Actions CI (`test-and-build` on `ubuntu-latest`) fails on `main` at `4fea2d4` (run `52691427240`, `https://github.com/ndx-au/agent-live/actions/runs/52691427240`; and prior runs `52690674645`, `52689231993`, `52687928114`) in step `Public repository hygiene check` because `internal/pnx1/server_test.go:1227` embeds literal private-domain suffix tokens in its test assertion slice (`for _, forbidden := range []string{...}`), triggering `.github/workflows/ci.yml:75`.
  - **Reproduce:**
    Run the `Public repository hygiene check` regex command from `.github/workflows/ci.yml:75` against the repository (`git grep -nE ... -- . ':!PRD.md' ':!.github/workflows/ci.yml'`).
  - **Expected vs observed:**
    - Expected: The hygiene check exits `0` and `ubuntu-latest` CI `test-and-build` succeeds (`conclusion: success`).
    - Observed: `git grep` matches `internal/pnx1/server_test.go:1227`, causing `.github/workflows/ci.yml` to fail (`Public repository hygiene check`, `exit 1`) and CI run `52691427240` to finish with `conclusion: failure`.
  - **Required to close:** Construct the two domain-suffix canary strings in `internal/pnx1/server_test.go:1227` via string concatenation (e.g., `"." + "lan"` and `"." + "ts." + "net"` or equivalent split) so they do not match the CI `git grep` pattern, verify the CI hygiene `git grep` finds zero hits, push to `main`, and verify `ubuntu-latest` CI completes with `conclusion: success`.

- [ ] **F02** (`Major`) — **Slice:** `P06-S02` (`#26`) · **Ref:** `internal/cli/client_config.go:109-111,226-318`
  - **First seen:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`) · **Last checked:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`)
  - **Defect:** `ALCHAT_DIRECT_BROKER` environment variable explicitly specified in `#26` (`P06-S02`) Scope (`Add secondary opt-in --direct-broker <sock> flag (and ALCHAT_DIRECT_BROKER env) on say, wait, ask, watch, read, rooms, and who`) is not implemented in `resolveClientConfig` (`internal/cli/client_config.go`).
  - **Reproduce:**
    ```bash
    git grep -n ALCHAT_DIRECT_BROKER
    ```
    Or invoke `ALCHAT_DIRECT_BROKER=/path/to/broker.sock alchat rooms --peer peer-b` without `--direct-broker`.
  - **Expected vs observed:**
    - Expected: `resolveClientConfig` reads `ALCHAT_DIRECT_BROKER` at Layer 2 (`CLI --direct-broker > ALCHAT_DIRECT_BROKER > defaults`), validates via `uds.ValidateSocketPath`, and requires `--peer` fail-closed.
    - Observed: Zero references to `ALCHAT_DIRECT_BROKER` exist in the repository; the env var is ignored and `alchat` attempts to dial the local daemon socket instead.
  - **Required to close:** Implement `ALCHAT_DIRECT_BROKER` resolution and validation in `internal/cli/client_config.go`, add unit and real-binary E2E/known-bad control tests (including `ALCHAT_DIRECT_BROKER` without `--peer` failing closed), and verify `go test -race -count=1 ./...` passes.

- [ ] **F03** (`Major`) — **Slice:** `P06-S02` (`#26`) · **Ref:** `internal/grpcserver/proxy.go:698-815,847-855`
  - **First seen:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`) · **Last checked:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`)
  - **Defect:** Multi-room `--peer` `Wait` (`--rooms r1,r2`) has two bugs: (1) sequential blocking (`hopMS = min(rem, 2000)` at lines `707-713`) allows a quiet `states[0]` to consume the entire timeout budget when `timeout <= 2s`, returning `timeout` (`rem <= 0`) without ever polling `states[1]` even when `states[1]` already has unread messages (and `Watch` at lines `847-850` blocks `2000ms` on quiet `states[0]` before checking `states[1]`); (2) `WaitResponse.Cursors` copies only single-room `resp.Cursors` (empty in `PNX1` responses) and `buildWaitTimeoutResponse` omits `Cursors`, discarding `NextSeq` advances in other rooms when filtered messages (`--exclude-self`/`--only-to`) were skipped.
  - **Reproduce:** Call `BrokerProxy.Wait` with `Rooms: [{Room: "quiet-a", Since: 0}, {Room: "ready-b", Since: 0}]` and `TimeoutMs: 1500` when `"ready-b"` already holds `seq=1`, or with `"quiet-a"` holding a self-filtered message and `"ready-b"` timing out.
  - **Expected vs observed:**
    - Expected: Multi-room `Wait` (and `Watch`) polls every room non-blockingly first before blocking (or shares budget fairly across rooms) so buffered messages in later rooms are delivered immediately, and `WaitResponse.Cursors` reports updated `NextSeq` for all tracked `states` on both `OK` and `TIMEOUT`.
    - Observed: `"ready-b"` is starved (`timeout` with 0 messages) when `timeout <= 2s`, and multi-room cursor updates for non-returning rooms are lost.
  - **Required to close:** Fix `BrokerProxy.Wait` and `BrokerProxy.Watch` in `internal/grpcserver/proxy.go` to sweep all rooms non-blockingly first and populate `WaitResponse.Cursors` across all tracked `states` on multi-room `OK`/`TIMEOUT` responses; add unit/E2E tests verifying multi-room `--peer` `Wait` and `--cursor-file` cursor advancement.

- [ ] **F04** (`Minor`) — **Slice:** `P06-S02` (`#26`) · **Ref:** `docs/cli-reference.md:158,299-305`
  - **First seen:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`) · **Last checked:** Pass 1 (`4fea2d48b8beb494a99ed2928c25e91ea546b75a`)
  - **Defect:** `docs/cli-reference.md` still describes `--peer` as `"Reserved for M3 remote federation (present on all chat commands except leave; fails closed in M1; permanently rejected on clear)"` (line `158`) and lists `--peer` and `--direct-broker` under `## 7. Planned (Post-M1 Milestones)` as `"not yet enabled in M1"` (lines `299-305`), while omitting shipped `M2`/`M3` flags and environment variables (`--ndx-broker-socket`, `--ndx-read-service`, `--ndx-write-service`, `--peer-alias`, `--direct-broker`, `ALCHAT_NDX_*`, `ALCHAT_PEERS`, `ALCHAT_DIRECT_BROKER`).
  - **Reproduce:** Compare `docs/cli-reference.md:158,299-305` with `alchat serve --help` and `alchat say --help`.
  - **Expected vs observed:**
    - Expected: CLI reference documentation accurately reflects shipped `M3` behavior and flags.
    - Observed: Stale `M1`-era `"Reserved for M3"` and `"not yet enabled in M1"` statements remain.
  - **Required to close:** Update `docs/cli-reference.md` to match shipped `M2`/`M3` flags and env vars and verify `scripts/check-docs-flags.sh` and `python3 -m unittest discover -s tests` pass cleanly.

## Verified fixed (awaiting full phase clearance)

_(None yet — Pass 1)_

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Gate 1 (`internal/brokerclient` & 28 pinned vectors) | `go test -v -count=1 ./internal/brokerclient` (28/28 `protocol.json`, `PIN.txt` SHA-256 `eac7ef1169...`, 15 error codes, live UDS `/identity`+`/resolve`+`/verify`+`/call`+`/diagnostics`) | All 12 invalid `protocol.json` vectors + isolated scratch challenges: static reused nonce (`Client.Call`) & C1 non-empty body bypass (`Call.Validate`) | Expected exit `1` on static nonce & C1 body bypass; observed `rc=1` on both (`TestControlSingleUseNonceAndEmptyNonceRejection`, `TestControlClientSideValidationZeroBrokerHits` failed as expected) | PASS |
| Gate 2 (Dual-daemon E2E & `--direct-broker`) | `go test -race -count=1 ./cmd/alchat` (`TestP06DualDaemonMockNDXNetdE2EAndKnownBadControls`: `say`+C2 dedup+`ndi:`, `rooms`, `who`, `read`, `tail`, `ask`, `wait`, `watch` NDJSON, `--direct-broker` one-shot) | `--direct-broker` without `--peer` (`exit 1`); `ALCHAT_DIRECT_BROKER` env & multi-room `--peer` `Wait` audit | `ALCHAT_DIRECT_BROKER` env omitted (`F02`); multi-room `--peer` `Wait` starves room 2 & drops cursors (`F03`) | FAIL (`F02`, `F03`) |
| Gate 3 (Known-bad `3a`–`3f` & `SEC-05`) | `TestP06DualDaemonMockNDXNetdE2EAndKnownBadControls` (`3a`–`3f`, `SEC-05` zero-body/zero-passphrase across Daemon A & B) | Isolated scratch challenges: `3a` `clear --peer` bypass, `3b` auth-before-proxy bypass, `3c` `Wait` `ctx` bypass, `3e` `503 STALE` bypass, `3f` `cursor_reset` bypass | Expected all 5 challenges to fail (`rc != 0`); observed `rc=1` on all 5 | PASS |
| Gate 4 (External live two-host `ndx-netd`) | `command -v ndx-netd` absent in sandbox; unwaived external qualification recorded in `docs/install.md` Section 10 | Verified no fake live two-host pass claimed | Explicit unwaived external qualification disposition documented | PASS (External Qual) |
| Build, Vet, CI, Docs & `SEC-06` | `go mod tidy`, 4-OS `CGO_ENABLED=0 go vet`, 5-target `CGO_ENABLED=0` cross-builds, `(umask 0022 && go test -race -count=1 ./...)` (14/14), `scripts/check-docs-flags.sh` (13 files / 18 cmds), `python3 -m unittest` (11/11), NDX Agent SSH signatures | `ubuntu-latest` CI run `52691427240` on `4fea2d4` + `docs/cli-reference.md` audit | Expected green CI & matching CLI docs; observed CI failed on `internal/pnx1/server_test.go:1227` (`F01`) and stale `M1` text in `docs/cli-reference.md` (`F04`) | FAIL (`F01`, `F04`) |
