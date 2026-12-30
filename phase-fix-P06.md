# Phase Fix Ledger — P06

- **Phase:** `P06` — Outbound `ndx-netd` Broker Client, `--peer` Transparent Proxy & Overlay Verification
- **Pass:** 2
- **Reviewed UTC:** 2026-12-30T06:51:55Z
- **Reviewed revision:** `ae45bd4a9be63817a6f113cc5cb5054b1c17f7ae` (post-exit CI checked on `19d282c7e15f8b4169297435ad4f7fd08609f93a`, `main`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 1 open · 4 verified fixed · 1 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P06-S01` | `#25` | OPEN (`reopened`) | `e1920a7` / `19d282c` | FAIL | Local `go test -race` passed at `ae45bd4`, but `ubuntu-latest` CI run `52697806600` on `19d282c` failed `TestControlMidCallCancellation/shorter_caller_deadline_aborts_promptly` (`internal/brokerclient/client_test.go:1090`, `F05`). |
| `P06-S02` | `#26` | CLOSED (`completed`) | `d6b5c01` / `ae45bd4` | PASS | `F01`–`F04` verified fixed in Pass 2 (`ALCHAT_DIRECT_BROKER`, multi-room `--peer` `Wait`/`Watch` non-blocking sweep & cursor retention, `docs/cli-reference.md`, `SEC-06` hygiene). |
| `P06-S03` | `#27` | OPEN (`reopened`) | `19d282c` | PENDING | Reopened pending `F05` fix on `#25` and green `ubuntu-latest` CI. |

## Open findings

- [ ] **F05** (`Major`) — **Slice:** `P06-S01` (`#25`) · **Ref:** `internal/brokerclient/client_test.go:1066-1091`
  - **First seen:** Pass 2 (`19d282c7e15f8b4169297435ad4f7fd08609f93a` / CI run `52697806600`) · **Last checked:** Pass 2 (`19d282c7e15f8b4169297435ad4f7fd08609f93a`)
  - **Defect:** `TestControlMidCallCancellation/shorter_caller_deadline_aborts_promptly` failed in `ubuntu-latest` CI (`test-and-build`, run `52697806600`, `https://github.com/ndx-au/agent-live/actions/runs/52697806600`). The subtest creates `context.WithTimeout(t.Context(), 50*time.Millisecond)` before calling `cli.Call(...)`, which must first complete `GET /broker/v1/identity` to acquire a single-use `Ndx-Request-Id` nonce before issuing `POST /broker/v1/call`. Under `-race` and `t.Parallel()` scheduling contention on `ubuntu-latest`, the `50ms` budget can expire before `POST /broker/v1/call` enters `mb.onCall`, so `cli.Call` returns `context.DeadlineExceeded` (`elapsed < 500ms`) while `serverCanceled` is never closed.
  - **Reproduce:**
    Run `go test -race -count=1 ./...` on loaded CI runners (or stress `go test -race -count=50 -run TestControlMidCallCancellation ./internal/brokerclient`).
  - **Expected vs observed:**
    - Expected: `TestControlMidCallCancellation/shorter_caller_deadline_aborts_promptly` reliably enters `mb.onCall`, aborts promptly on caller deadline, observes `serverCanceled`, and passes `ubuntu-latest` CI.
    - Observed: CI run `52697806600` failed at `internal/brokerclient/client_test.go:1090: mock broker did not observe deadline cancellation`.
  - **Required to close:** Fix `TestControlMidCallCancellation/shorter_caller_deadline_aborts_promptly` in `internal/brokerclient/client_test.go` so the deadline test deterministically guarantees `POST /broker/v1/call` reaches `mb.onCall` (or separates the `Identity` nonce acquisition from the `Call` deadline / uses sufficient margin + synchronization), verify with `go test -race -count=50 -run TestControlMidCallCancellation ./internal/brokerclient` and `go test -race -count=1 ./...`, push to `main`, and verify `ubuntu-latest` CI passes (`conclusion: success`).

## Verified fixed (awaiting full phase clearance)

- [x] **F01** — Verified fixed in Pass 2 at `ae45bd4a9be63817a6f113cc5cb5054b1c17f7ae`: `.github/workflows/ci.yml:75` hygiene `git grep` exits `0` with zero matches and `ubuntu-latest` CI run `52695026195` on `ae45bd4a` succeeded (`conclusion: success`).
- [x] **F02** — Verified fixed in Pass 2 at `ae45bd4a9be63817a6f113cc5cb5054b1c17f7ae`: `ALCHAT_DIRECT_BROKER` Layer 2 resolution, `uds.ValidateSocketPath` validation, and fail-closed `--peer`/`clear`/`leave`/`status` checks verified via unit, E2E, and isolated known-bad control challenge (`rc=1`).
- [x] **F03** — Verified fixed in Pass 2 at `ae45bd4a9be63817a6f113cc5cb5054b1c17f7ae`: multi-room `--peer` `Wait`/`Watch` initial non-blocking sweep, fair budget sharing, and `WaitResponse.Cursors` population verified via `TestBrokerProxyMultiRoomWaitAndWatchF03`, E2E, and isolated known-bad control challenges (`rc=1` on room-2 starvation and `TIMEOUT` cursor drop).
- [x] **F04** — Verified fixed in Pass 2 at `ae45bd4a9be63817a6f113cc5cb5054b1c17f7ae`: `docs/cli-reference.md` documents shipped `M2`/`M3` flags & env vars with zero stale `M1` statements; `scripts/check-docs-flags.sh` (`13` files / `18` subcommands) and `python3 -m unittest discover -s tests -v` (`11/11`) pass.

## Exit gate & known-bad control log (Pass 2)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Gate 1 (`internal/brokerclient` & 28 pinned vectors) | Local `go test -race -count=1 ./...` passed at `ae45bd4`, but `ubuntu-latest` CI run `52697806600` on `19d282c` failed `TestControlMidCallCancellation/shorter_caller_deadline_aborts_promptly` | `client_test.go:1090` timing race under CI `-race` load (`F05`) | Expected green CI; observed `client_test.go:1090: mock broker did not observe deadline cancellation` | FAIL (`F05`) |
| Gate 2 (Dual-daemon E2E, `ALCHAT_DIRECT_BROKER` & multi-room `Wait`/`Watch`) | `go test -race -count=1 ./cmd/alchat ./internal/cli ./internal/grpcserver` PASS at `ae45bd4` | Isolated scratch challenges (`F02` missing `ALCHAT_DIRECT_BROKER`, `F03` room-2 starvation, `F03` `TIMEOUT` cursor drop) | Expected all 3 seeded challenges to fail (`rc=1`); observed `rc=1` on all 3 | PASS |
| Gate 3 (Known-bad `3a`–`3f` & `SEC-05`) | `TestP06DualDaemonMockNDXNetdE2EAndKnownBadControls` PASS in full `go test -race` suite | Verified in Pass 1 + full Pass 2 run | Pass 2 full suite clean on `3a`–`3f` & `SEC-05` | PASS |
| Gate 4 (External live two-host `ndx-netd`) | Explicit unwaived external qualification recorded in `docs/install.md` Section 10 | Verified no fake live two-host pass claimed | Explicit unwaived external qualification disposition documented | PASS (External Qual) |
| Build, Vet, CI, Docs & `SEC-06` | `go mod tidy` (0 diff), 4-OS `CGO_ENABLED=0 go vet -p 2`, 5-target `CGO_ENABLED=0` cross-builds, `scripts/check-docs-flags.sh`, `python3 -m unittest` (11/11), `SEC-06` `git grep` (0 hits), CI `52695026195` (`ae45bd4`) PASS; CI `52697806600` (`19d282c`) FAIL (`F05`) | `ubuntu-latest` CI `test-and-build` on `19d282c` | Expected green CI on final push; observed failure in `internal/brokerclient` (`F05`) | FAIL (`F05`) |
