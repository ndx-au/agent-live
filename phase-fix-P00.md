# Phase Fix Ledger — P00

- **Phase:** `P00` — Go Module Bootstrap, Proto Contract, Core Stateless `Hub` & Ed25519 Auth/Keystore
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T00:19:37Z
- **Reviewed revision:** `619b726503262b76d77b7d03c9d5bb6eed694bca` (`main`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 4 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P00-S01` | `#2` | CLOSED (`completed`) | `7487290` / `619b726` | PASS | `go mod tidy` zero diff, `./scripts/gen-proto.sh --check` pass, `CGO_ENABLED=0 go vet`, 5-target cross-builds, `.github/workflows/ci.yml` ephemeral `ubuntu-latest` + least-privilege permissions, 6/6 Python tests, `SEC-06` hygiene clean |
| `P00-S02` | `#3` | OPEN (`reopened`) | `af77f47` / `619b726` | FAIL | Reopened in Pass 1 (`F01` Blocker, `F04` Minor) — see [comment](https://github.com/ndx-au/agent-live/issues/3#issuecomment-8204536310) |
| `P00-S03` | `#4` | OPEN (`reopened`) | `434ed70` / `619b726` | FAIL | Reopened in Pass 1 (`F02` Blocker + CI run `52643105991` failure, `F03` Blocker) — see [comment](https://github.com/ndx-au/agent-live/issues/4#issuecomment-8204537395) |
| `P00-S04` | `#5` | OPEN | `619b726` | FAIL | Independent gate-review slice held open pending resolution of `F01`–`F04` and Pass 2 re-verification — see [comment](https://github.com/ndx-au/agent-live/issues/5#issuecomment-8204537880) |

## Open findings

- [ ] **F01** (`Blocker`) — **Slice:** `P00-S02` (`#3`) · **Ref:** `internal/hub/hub.go:600-616` (`collectBatchLocked`)
  - **First seen:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`) · **Last checked:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`)
  - **Defect:** When a candidate message exceeds `h.cfg.ResponseMaxBytes` (`len(batch) > 0 && usedBytes+c.size > h.cfg.ResponseMaxBytes`), `collectBatchLocked` sets `roomHasMore[c.msg.Room] = true` and executes `continue` instead of halting further additions for that room (or stopping batch assembly). When a later message in the same room is smaller and fits inside the remaining byte budget, `collectBatchLocked` skips the larger message, appends the later message out of order, and advances `lastReturnedPerRoom[room]` / `next_seq` past the skipped message. Both `Hub.Wait` and `Hub.Watch` permanently and silently drop the skipped message, violating `FR-04`, `FR-10`, and `P00` Exit Gate 2.
  - **Reproduce:** Configure `hub.Config{ResponseMaxBytes: 550}` and post 3 messages to room `"mixed"`: `seq 1` (150-byte text, `accountingBytes() == 326`), `seq 2` (150-byte text, `accountingBytes() == 326`), `seq 3` (`"tiny-msg-3"`, `accountingBytes() == 186`). Paginate `Hub.Wait(since=0, timeout=0)` following `next_seq`, or stream via `Hub.Watch(since=0)`.
  - **Expected vs observed:** Expected `Wait` to deliver `[1]` (`next_seq=1, has_more=true`), `[2]` (`next_seq=2, has_more=true`), `[3]` (`next_seq=3, has_more=false`), and `Watch` to emit `[1, 2, 3]` in order. Observed `Wait` step 0 returned `seqs=[1 3], next_seq=3, has_more=true` and step 1 returned `status=timeout, seqs=[], next_seq=3`; `Watch` emitted `[1, 3]` and permanently dropped `seq 2`.
  - **Required to close:** Once `limit` or `ResponseMaxBytes` defers a candidate, stop adding any subsequent messages to `batch` (mark `roomHasMore[c.msg.Room] = true` for all remaining candidates so global arrival order and per-room monotonic cursor integrity are strictly preserved). Add deterministic mixed-size regression tests covering single-room and multi-room `Hub.Wait` pagination and `Hub.Watch` streaming.

- [ ] **F02** (`Blocker`) — **Slice:** `P00-S03` (`#4`) · **Ref:** `internal/auth/signing.go:222-224,368-387` & `internal/auth/auth_test.go:623-695` (`NewVerifier`, `VerifyRequest`, `TestVerifierConcurrencyAndLiveReloadRace`)
  - **First seen:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`) · **Last checked:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`)
  - **Defect:** Two coupled replay-protection flaws:
    1. Under default `DefaultSkewWindow = 30s` and `DefaultNonceTTL = 60s`, `VerifyRequest` accepts timestamps inclusively where `|now.UnixMilli() - tsMS| <= 30000`, while replay-cache pruning deletes entries when `!now.Before(exp)` (`now >= acceptedAt + 60s`). A valid signed request with `ts = t0 + 30s` accepted at `t0` is pruned from `nonceCache` at `t0 + 60.000s` (or sub-millisecond later while `UnixMilli()` is still `t0 + 60000`), when `|now.UnixMilli() - tsMS| == 30000 <= 30000` still passes clock-skew checks — allowing the exact same signed request to be **accepted a second time**.
    2. `NewVerifier` permits `NonceTTL < 2*SkewWindow`. `TestVerifierConcurrencyAndLiveReloadRace` configures `SkewWindow: 30s, NonceTTL: 5s` while advancing the fake clock `+1s/ms`, causing real replay-check failures in GitHub Actions CI run [`52643105991`](https://github.com/ndx-au/agent-live/actions/runs/52643105991) and locally under `-race -count=25`.
  - **Reproduce:**
    1. With default `VerifierConfig{Clock: fakeClock}`, verify a request signed at `ts = base + 30s` when `clock == base`; advance `clock` to `base + 60s` and call `VerifyRequest` again with the identical request.
    2. Run `go test -race -count=25 -run TestVerifierConcurrencyAndLiveReloadRace ./internal/auth/...`.
  - **Expected vs observed:** Expected replay rejection (`ErrReplayDetected` or `ErrClockSkew`) across the entire lifetime of any valid timestamp, and deterministic `-race` test execution. Observed default-config boundary probe **accepted the exact replay** (`err == nil`), and `TestVerifierConcurrencyAndLiveReloadRace` failed with `auth_test.go:669: expected error on concurrent replay` in both CI run `52643105991` and local `-race -count=25`.
  - **Required to close:** Reject `cfg.NonceTTL < 2*cfg.SkewWindow` in `NewVerifier` (`ErrInvalidArgument`); retain each accepted `(key_id, nonce)` until strictly past the last millisecond `tsMS` can pass clock-skew validation (`max(now.Add(v.nonceTTL), time.UnixMilli(tsMS + v.skewWindow.Milliseconds() + 1))`, aligned with `UnixMilli` skew evaluation); update `TestVerifierConcurrencyAndLiveReloadRace` to use valid `NonceTTL >= 2*SkewWindow` settings; add regression tests covering default `ts = base + 30s` replayed at `base + 60s` and `base + 60s + 500µs`, and verify `go test -race -count=50 ./internal/auth/...` passes cleanly.

- [ ] **F03** (`Blocker`) — **Slice:** `P00-S03` (`#4`) · **Ref:** `internal/auth/signing.go:329-339` (`VerifyRequest`)
  - **First seen:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`) · **Last checked:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`)
  - **Defect:** `VerifyRequest` computes `skewMS := now.UnixMilli() - tsMS; if skewMS < 0 { skewMS = -skewMS }` in signed `int64`. When `tsMS = now.UnixMilli() - math.MinInt64` (e.g. `-9223370238222775808`), `now.UnixMilli() - tsMS` wraps to `math.MinInt64`, `-math.MinInt64` remains `math.MinInt64` (negative), and `skewMS > v.skewWindow.Milliseconds()` evaluates to `false`, completely bypassing the `±30s` clock-skew check (`FR-32`).
  - **Reproduce:** Sign a request with `x-alchat-ts = strconv.FormatInt(now.UnixMilli() - math.MinInt64, 10)` and call `verifier.VerifyRequest(...)`.
  - **Expected vs observed:** Expected `ErrClockSkew` (wrapped in `ErrUnauthenticated`). Observed `VerifyRequest` bypassed the clock-skew check and returned `err == nil` with a verified `Principal` for `ts=-9223370238222775808`.
  - **Required to close:** Replace subtraction/negation with overflow-safe range comparison (e.g. reject `tsMS < 0`, and check `tsMS < nowMS - maxSkewMS || tsMS > nowMS + maxSkewMS` with overflow-safe guards). Add Gate 4(c) regression tests for `nowMS - math.MinInt64`, `math.MinInt64`, `math.MaxInt64`, and negative timestamps.

- [ ] **F04** (`Minor`) — **Slice:** `P00-S02` (`#3`) · **Ref:** `internal/hub/hub.go:981-1042` (`Wait` `case <-timer.C()`)
  - **First seen:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`) · **Last checked:** Pass `1` (`619b726503262b76d77b7d03c9d5bb6eed694bca`)
  - **Defect:** Unlike `case <-w.notify` (`internal/hub/hub.go:933-951`), `case <-timer.C()` does not call `h.buildResetCursorsLocked(roomNames, curSince, false, tNow)` before `collectBatchLocked`. If `Hub.Clear` deletes a watched room concurrently with timer expiry and `select` chooses `timer.C()`, `Wait` returns `StatusTimeout` with stale `NextSeq = curSince[name]` (`> 0`) instead of `StatusReset` (`CursorReset: true`, `NextSeq: 0`).
  - **Reproduce:** Start a `Wait(since=1)` on a room with 1 message, invoke `Hub.Clear`, and advance the fake timer before the waiter handles `w.notify` (or force `timer.C()` selection after `Clear`).
  - **Expected vs observed:** Expected `StatusReset` with `CursorReset: true` and `NextSeq: 0`. Observed `case <-timer.C()` lacks the `buildResetCursorsLocked` check and falls through to `StatusTimeout` with stale `NextSeq: 1`.
  - **Required to close:** Check `h.buildResetCursorsLocked(roomNames, curSince, false, tNow)` in `case <-timer.C()` right after `h.shuttingDown` (mirroring `case <-w.notify`), and add a deterministic unit test covering `Clear` concurrent with timer expiry.

## Verified fixed (awaiting full phase clearance)

*(None yet — Pass 1 baseline.)*

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Gate 1 (Build, vet, race, proto, cross-builds, CI, hygiene) | `go mod tidy` zero diff; `./scripts/gen-proto.sh --check` PASS; `CGO_ENABLED=0 go vet ./...` PASS; 5-target `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`) PASS; `python3 -m unittest` 6/6 PASS; `SEC-06` hygiene clean; `.github/workflows/ci.yml` ephemeral `ubuntu-latest` + least-privilege permissions verified | (a) Seeded `fmt.Sprintf("%d", "not-an-int")` in scratch `cmd/alchat/seeded_bad_vet.go` -> `go vet` failed non-zero (`CTRL_G1_VET_RC=1`). (b) Stress `go test -race -count=25 ./internal/auth/...` + CI run `52643105991` -> **FAIL** on `TestVerifierConcurrencyAndLiveReloadRace` (`auth_test.go:669`) | Seeded vet control caught cleanly; `-race` reliability failed on `F02` | **FAIL** (`F02`) |
| Gate 2 (`internal/hub` invariants & concurrency) | Existing `go test -v -race -count=1 ./internal/hub/...` PASS; zero `os`/fs imports (`go list -f '{{.Imports}}' ./internal/hub`) | Adversarial mixed-size batch probe (`ResponseMaxBytes=550`, 150B/150B/10B) in scratch copy | Expected `[1 2 3]`; observed `Wait` returned `[1 3]` (`next_seq=3`) and `Watch` emitted `[1 3]`, silently losing `seq 2` (`F01`) | **FAIL** (`F01`, `F04`) |
| Gate 3 (`internal/auth` keystore, registry, signing) | Single-run `go test -v -race -count=1 ./internal/auth/...` PASS; Argon2id/XChaCha20-Poly1305 `0700`/`0600` & public-only `authorized_keys.json` verified | Adversarial default-config boundary replay (`ts=base+30s` at `base+60s`) & `ts = nowMS - math.MinInt64` probes in scratch copy | Expected `ErrReplayDetected` and `ErrClockSkew`; observed both accepted (`err == nil`, `F02` & `F03`) | **FAIL** (`F02`, `F03`) |
| Gate 4a (`max_rooms` / `max_total_bytes` fail-closed) | `TestKnownBadControlsBoundsReapThenFailClosed` PASS | Seeded `max_total_bytes` fail-closed check bypass in scratch `internal/hub/hub.go` | Expected test failure; observed `FAIL` (`expected ErrResourceExhausted on max_total_bytes breach, got <nil>`, `CTRL_G4A_BYTES_RC=1`) | **PASS** |
| Gate 4b (Invalid room slugs & oversized/empty text) | `TestEpochAndValidation` PASS | Seeded `..` slug rejection bypass in scratch `internal/hub/types.go` | Expected test failure; observed `FAIL` (`Post(room="a..b"): got err=<nil>`, `CTRL_G4B_SLUG_RC=1`) | **PASS** |
| Gate 4c (Tampered sig, mode `0644`, skew, replay, revoked key) | `TestKnownBadControlsGate4c` PASS; seeded Ed25519 sig bypass (`CTRL_G4C_SIG_RC=1`) & `0644` mode bypass (`CTRL_G4C_MODE_RC=1`) both caught cleanly | Adversarial default-60s replay (`F02`) and `MinInt64` skew overflow (`F03`) probes | Expected fail closed; observed both accepted (`err == nil`) | **FAIL** (`F02`, `F03`) |
