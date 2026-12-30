# Phase Fix Ledger — P04

- **Phase:** `P04` — Opt-In Loopback TCP gRPC, HTTP/1.1 JSON+SSE Compat & Prometheus Metrics
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T05:15:52Z
- **Reviewed revision:** `a678ce32dc4fd35ff0f631844262212e29b4435c` (`main`, code rev `f8f4ecadd2d6452651203d9c5f2001053726c397`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 1 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P04-S01` | `#18` | OPEN (`reopened`) | `80b4687` / `a678ce3` | FAIL | `internal/metrics/metrics_test.go:644-645` fails on `ubuntu-latest` CI (`umask 0022`); CI run `52684250452` failed. Reopened `#18`. |
| `P04-S02` | `#19` | CLOSED (`completed`) | `7bac4ea` / `a678ce3` | PASS | `internal/httpcompat` unit + SSE tests, `401` unauth rejection, loopback-only validation, and `Last-Event-ID` replay verified. |
| `P04-S03` | `#20` | CLOSED (`completed`) | `f8f4eca` / `a678ce3` | PASS | Multi-transport `alchat serve` wiring, `p04_e2e_test.go`, `serve_m2_test.go`, `LockFileName` coexistence, `SIGHUP`/`SIGTERM` drain, and live known-bad controls verified. |
| `P04-S04` | `#21` | OPEN | `a678ce3` | PENDING | Blocked on `F01` (`#18`). |

## Open findings

- [ ] **F01** (`Major`) — **Slice:** `P04-S01` (`#18`) · **Ref:** `internal/metrics/metrics_test.go:644-645`
  - **First seen:** Pass 1 (`a678ce32dc4fd35ff0f631844262212e29b4435c`) · **Last checked:** Pass 1 (`a678ce32dc4fd35ff0f631844262212e29b4435c`)
  - **Defect:** `TestKnownBadControlsTransportValidationAndSEC05ZeroLeakage` passes `t.TempDir()` directly to `auth.SaveEncryptedKey(t.TempDir(), kp, []byte(passSentinel))` without ensuring `0700` permissions. Under `ubuntu-latest` (`umask 0022`), `t.TempDir()` is created with mode `0755`, which `auth.SaveEncryptedKey` rejects fail-closed (`SEC-03`), causing GitHub Actions CI run `52684250452` (`https://github.com/ndx-au/agent-live/actions/runs/52684250452`) to fail.
  - **Reproduce:**
    ```bash
    (umask 0022 && go test -count=1 ./internal/metrics -run TestKnownBadControlsTransportValidationAndSEC05ZeroLeakage)
    ```
  - **Expected vs observed:**
    - Expected: The test creates or `chmod 0700`s its temporary keystore directory so it passes under both `umask 0077` and `umask 0022`, and `ubuntu-latest` CI passes.
    - Observed: `metrics_test.go:645: SaveEncryptedKey: insecure file or directory permissions: directory "..." has mode 0755, must not allow group/other access` (`FAIL github.com/ndx-au/agent-live/internal/metrics`).
  - **Required to close:** Fix `internal/metrics/metrics_test.go:644-645` to `os.Chmod(cfgDir, 0o700)` before calling `auth.SaveEncryptedKey`, verify `(umask 0022 && go test -race -count=1 ./internal/metrics)` and `go test -race -count=1 ./...` pass, push to `main`, and verify `ubuntu-latest` CI passes cleanly.

## Verified fixed (awaiting full phase clearance)

_(None yet — Pass 1)_

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Gate 1 (Cross-transport parity) | `go test -race -count=1 ./...` (`internal/httpcompat`, `internal/grpcserver`, `cmd/alchat/p04_e2e_test.go`) | Signed UDS/loopback gRPC + HTTP/SSE parity & `Last-Event-ID` replay | Unauthenticated HTTP/gRPC rejected before reaching `Hub` | PASS |
| Gate 2 (Default-ON auth & loopback dedup) | Real-binary `alchat serve` HTTP `401` on `GET /v1/rooms` & `POST /v1/rooms/test-room/messages`; `--insecure-no-auth` `agent-a`/`agent-b` shared `op_id` (`seq=1,2`, retry `deduplicated=true, seq=1`) | Unauthenticated HTTP chat calls without `x-alchat-*` headers; distinct `from` with same `op_id` under `--insecure-no-auth` | Expected `401` & non-colliding `seq=1,2`; observed `401` & `seq=1,2` (`deduplicated=true` on `agent-a` retry) | PASS |
| Gate 3 (`/v1/metrics` & `SEC-05` zero-body) | Real-binary `GET /v1/metrics` (`text/plain; version=0.0.4; charset=utf-8`) reports `alchat_auth_failures_total 2`, `alchat_active_rooms 1`, `alchat_buffered_messages 2`, `alchat_dedup_hits_total 1`, all 4 transports | Seeded `SECRET_BODY_ALPHA_999` & `pass1234` in `Post` + keystore unlock; `umask 0022` CI run `52684250452` | Expected zero body/passphrase in metrics/stderr and green CI; metrics/stderr clean, but `metrics_test.go:645` failed on `ubuntu-latest` (`umask 0022`) | FAIL (`F01`) |
| Gate 4 (Non-loopback fail-closed) | Real-binary `alchat serve --grpc-listen 127.0.0.1:<port> --http-listen 127.0.0.1:<port> --http-socket <same-dir>` + `alchat status` + `LockFileName` coexistence (`.live.sock.lock`, `.http.sock.lock`) | `--grpc-listen` / `--http-listen` with `0.0.0.0`, `[::]`, `192.0.2.1` | Expected exit `1` before socket bind; observed exit `1` (`non-loopback address rejected`) for all 6 invocations | PASS |
| Build, Vet, CI & Hygiene | `go mod tidy`, `CGO_ENABLED=0 go vet` (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`), 5-target `CGO_ENABLED=0` builds, `python3 -m unittest` (11/11), `SEC-06` grep, `ubuntu-latest` CI runner check, NDX Agent SSH signatures | `ubuntu-latest` CI run `52684250452` on `a678ce3` | Expected green CI; observed CI failure in `internal/metrics` (`F01`) | FAIL (`F01`) |
