# Phase Fix Ledger — P02

- **Phase:** `P02` — Single-Binary `alchat` CLI, Key Management & Delegated Sub-Agent UX
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T02:32:16Z
- **Reviewed revision:** `a96f006faedd73a483fb1993efbf5c8122317715` (`main`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 5 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P02-S01` | `#10` | OPEN (`reopened`) | `333828c1a38eb2617b346f73ad81df4391d3b563` | FAIL | Reopened in Pass 1 for `F04` (`Minor`) |
| `P02-S02` | `#11` | OPEN (`reopened`) | `eae181edc796afb3aa7af9821a640f117e9ae05c` | FAIL | Reopened in Pass 1 for `F01` (`Major`), `F02` (`Major`), `F03` (`Major`), `F05` (`Minor`) |
| `P02-S03` | `#12` | CLOSED (`completed`) | `08fa4342e3cf25f23a1169c5cc82943db850a6f4` | PASS | All 37 unique flags in `docs/subagent-workflow.md` & 18 in `deploy/skills/alchat/SKILL.md` match real compiled `alchat` (`unknown=[]`); `SEC-06` hygiene clean |
| `P02-S04` | `#13` | OPEN | `a96f006faedd73a483fb1993efbf5c8122317715` | FAIL | Independent Pass 1 gate review; blocked awaiting resolution of `F01`–`F05` |

## Open findings

- [ ] **F01** (`Major`) — **Slice:** `P02-S02` (`#11`) · **Ref:** `internal/cli/chat.go:918-947`, `internal/cli/chat.go:570-585`, `internal/cli/chat.go:752-772`, `internal/cli/chat.go:1117-1135`
  - **First seen:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`) · **Last checked:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`)
  - **Defect:** `alchat watch --cursor-file` permanently loses unread backlog messages on mid-batch interruption (`SIGINT`, crash, or consumer pipe close such as `| head -n 1`) due to two compounding bugs: (1) `RunWatch` prefers `ev.GetCursor().GetNextSeq()` over `ev.GetMessage().GetSeq()`, and `Hub.Watch` attaches the batch-end `next_seq` to every event in a multi-message batch — so emitting `seq=1` of a 5-message backlog immediately overwrites `--cursor-file` with `5`; (2) `RunWatch` (and likewise `RunWait`, `RunAsk`, `RunRead`) calls `persistCursorProgress` **before** writing output to `ioCfg.Stdout`, so a broken pipe or write failure still advances `--cursor-file` past unemitted messages.
  - **Reproduce:** Post 5 messages (`seq=1..5`) to room `wroom`, then run `alchat watch --room wroom --from watcher --since 0 --cursor-file wcur.json | head -n 1` and inspect `wcur.json`.
  - **Expected vs observed:** Expected `wcur.json` to persist `"wroom": 1` (only after stdout write succeeds) so resuming delivers `2..5`. Observed: `head -n 1` received only `seq=1` (`msg-1`), yet `wcur.json` recorded `{"cursors": {"wroom": 5}}`, permanently skipping messages `2..5`.
  - **Required to close:** Persist `--cursor-file` only **after** stdout write succeeds in `RunWatch`, `RunWait`, `RunAsk`, and `RunRead`. In `RunWatch`, when `ev.GetMessage() != nil` and `msg.GetSeq() > 0`, advance the room cursor to `msg.GetSeq()` (falling back to `cs.GetNextSeq()` only for cursor-only events where `ev.GetMessage() == nil`). Add real-binary and unit regression tests proving mid-batch `watch` stop preserves `"room": 1` and resuming delivers `2..N`, and failed stdout writes leave `--cursor-file` unchanged.

- [ ] **F02** (`Major`) — **Slice:** `P02-S02` (`#11`) · **Ref:** `internal/cli/client_config.go:166-205`
  - **First seen:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`) · **Last checked:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`)
  - **Defect:** Client authentication configuration precedence (`CLI > ALCHAT_* > config.json > defaults`, `OPS-02`, `FR-32`, `docs/subagent-workflow.md` §3) fails silently when `ALCHAT_KEY` is set in Layer 2: (1) if `config.json` sets `"insecure_no_auth": true` (Layer 1) and the environment sets `ALCHAT_KEY=<key_id>` (Layer 2), `resolveClientConfig` sets `res.keyID = envKey` without clearing `res.insecureNoAuth = false` (unlike Layer 3 `--key`), so `alchat` silently ignores `ALCHAT_KEY` and sends unsigned requests; (2) setting both `ALCHAT_KEY=<key_id>` and `ALCHAT_INSECURE_NO_AUTH=true` in the environment does not fail closed (unlike `--key` + `--insecure-no-auth` and `ALCHAT_AUTH=required` + `ALCHAT_INSECURE_NO_AUTH=true`).
  - **Reproduce:** With a default-auth daemon running and `client.json` containing `{"insecure_no_auth": true, "socket": "<sock>", "config_dir": "<cfg>"}`: (a) run `ALCHAT_CONFIG=client.json ALCHAT_KEY=alice ALCHAT_PASSPHRASE_FILE=<pass> alchat status`; (b) run `ALCHAT_CONFIG_DIR=<cfg> ALCHAT_SOCKET=<sock> ALCHAT_KEY=alice ALCHAT_INSECURE_NO_AUTH=true alchat status`.
  - **Expected vs observed:** Expected (a) `ALCHAT_KEY=alice` overrides `config.json`'s `insecure_no_auth: true` and authenticates (`exit 0`), and (b) `ALCHAT_KEY` + `ALCHAT_INSECURE_NO_AUTH=true` fails closed with an explicit conflict error before dialing (`exit 1`). Observed: both silently skipped signing and dialed unauthenticated (`rpc error: code = Unauthenticated desc = unauthenticated: missing required x-alchat-* authentication headers`).
  - **Required to close:** In `resolveClientConfig` Layer 2, fail closed if both `ALCHAT_KEY` (non-empty) and `ALCHAT_INSECURE_NO_AUTH=true` are set, and clear `res.insecureNoAuth = false` when `ALCHAT_KEY` is set (preserving Layer 3 `--insecure-no-auth` override of env `ALCHAT_KEY`). Add unit and real-binary tests.

- [ ] **F03** (`Major`) — **Slice:** `P02-S02` (`#11`) · **Ref:** `internal/cli/chat.go:556`, `internal/cli/chat.go:740`, `internal/cli/chat.go:1051`, `internal/cli/chat.go:1094`
  - **First seen:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`) · **Last checked:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`)
  - **Defect:** Unchecked `uint`/`int` to `uint32` narrowing conversions on `--limit` (`wait`, `ask`, `read`) and `--tail` (`read`) silently wrap modulo `2^32` on 64-bit platforms instead of failing closed.
  - **Reproduce:** Against a 5-message room `wroom`, run `alchat read --room wroom --tail 4294967296`, `alchat read --room wroom --since 0 --limit 4294967297`, and `alchat wait --room wroom --from peer-a --since 0 --limit 4294967297 --timeout 100ms`.
  - **Expected vs observed:** Expected `exit 1` with a range error on overflow. Observed: all three exited `0` (`--tail 4294967296` wrapped to `0` and returned all 5 messages; `--limit 4294967297` wrapped to `1` and returned 1 message).
  - **Required to close:** Bounds-check `--limit` (`wait`, `ask`, `read`) and `--tail` (`read`) against `math.MaxInt32` and fail closed (`exit 1`) on overflow; add unit tests.

- [ ] **F04** (`Minor`) — **Slice:** `P02-S01` (`#10`) · **Ref:** `internal/cli/passphrase.go:167-178`, `internal/cli/cursor.go:60-85`
  - **First seen:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`) · **Last checked:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`)
  - **Defect:** (1) `ResolveNewPassphrase` matches `errors.Is(err, auth.ErrInsecurePermissions)` before `auth.ErrSymlinkRejected` and reconstructs `fmt.Errorf("%w: %s", auth.ErrInsecurePermissions, msg)`, dropping `auth.ErrSymlinkRejected` from the error chain on symlink `ALCHAT_NEW_PASSPHRASE_FILE` (making the `ErrSymlinkRejected` branch dead code for `readSecureFile`), duplicating the `"insecure file or directory permissions:"` error prefix, and dropping `auth.ErrInvalidArgument` on invalid `ALCHAT_NEW_PASSPHRASE_FD`. (2) `LoadCursorFile` only checks `ModeSymlink` after `os.Lstat` and opens the path without `unix.O_NONBLOCK`, causing `LoadCursorFile` to block indefinitely on a FIFO / named pipe instead of failing closed immediately.
  - **Reproduce:** (1) Call `ResolveNewPassphrase` with `ALCHAT_NEW_PASSPHRASE_FILE` pointing to a symlink to a `0600` file -> `errors.Is(err, auth.ErrSymlinkRejected)` is `false`; (2) `mkfifo -m 0600 cursor.fifo && timeout 2s alchat read --room dev --cursor-file cursor.fifo --insecure-no-auth --socket none.sock`.
  - **Expected vs observed:** Expected (1) `errors.Is(err, auth.ErrSymlinkRejected) == true` with clean single-prefix diagnostic, and (2) immediate `exit 1` rejecting non-regular FIFO. Observed: (1) `isSymlink=false` with duplicated prefix; (2) hung until killed by `timeout` (`exit 124`).
  - **Required to close:** Wrap the underlying error cleanly in `ResolveNewPassphrase` (preserving `Unwrap() error` so every wrapped sentinel matches without duplicated prefixes); reject `!fi.Mode().IsRegular()` after `os.Lstat` and pass `unix.O_NONBLOCK` to `unix.Open` in `LoadCursorFile`; add unit tests for both.

- [ ] **F05** (`Minor`) — **Slice:** `P02-S02` (`#11`) · **Ref:** `cmd/alchat/cli_e2e_test.go:822-879` (Gate `3g` known-bad control)
  - **First seen:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`) · **Last checked:** Pass 1 (`a96f006faedd73a483fb1993efbf5c8122317715`)
  - **Defect:** In `TestCLIKnownBadControls3aThrough3h/3g_daemon_restart_cursor_reset`, Daemon 2 has `latest_seq=0` in `reset-room` while `resetCursor` has `since=1`. Seeding a defect that disables `expectedEpoch = cf.EpochID` in `internal/cli/chat.go:527` still lets `3g` PASS because `since (1) > latest_seq (0)` masks the broken epoch propagation. When another peer posts 1+ messages after restart (`latest_seq >= since`), only `expected_epoch` detects the restart.
  - **Reproduce:** Disable `expectedEpoch = cf.EpochID` in `internal/cli/chat.go:527` in an isolated scratch copy and run `go test -count=1 ./cmd/alchat -run TestCLIKnownBadControls3aThrough3h/3g_daemon_restart_cursor_reset`.
  - **Expected vs observed:** Expected `3g` to FAIL when cursor-file epoch propagation is broken. Observed: `PASS` (`KBC_D1_EXIT=0`, `5.873s`).
  - **Required to close:** Strengthen `3g` in `cmd/alchat/cli_e2e_test.go` to also verify the post-restart case where a new message (`seq=1 == saved since`) exists on Daemon 2 before `alchat wait --cursor-file` runs, proving `expected_epoch` alone triggers immediate `< 500ms` `status: "reset"` (`exit 3`) with cursor file untouched.

## Verified fixed (awaiting full phase clearance)

*(None yet — Pass 1 baseline.)*

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Clean-room build, vet, race, CI & hygiene | `CGO_ENABLED=0 go vet ./...` (Linux, `openbsd/amd64`, `darwin/arm64`), `go test -race -count=1 ./...` (8/8 pkgs), 5-target `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`), `python3 -m unittest discover -s tests` (6/6), CI run `52661519199` green on `a96f006`, `SEC-06` hygiene clean, all `P02` git SSH signatures `G` (`NDX Agent <agents@ndx.video>`) | N/A (baseline gate) | All baseline checks passed at `a96f006` | PASS |
| Gate 1 (Two-liaison real-binary CLI & key lifecycle) | `TestCLITwoLiaisonFullAuthenticatedE2E` & `TestKeySubcommandsRealBinaryAndSIGHUPReload` pass under `-race`; all 16 subcommands and `watch` `SIGINT` presence drop verified live | Live probes: (1) `watch --cursor-file \| head -n 1` on 5-message backlog; (2) `config.json` `insecure_no_auth: true` + `ALCHAT_KEY=alice` & `ALCHAT_KEY` + `ALCHAT_INSECURE_NO_AUTH=true`; (3) `--tail 4294967296` & `--limit 4294967297`; (4) FIFO `--cursor-file` & `ResolveNewPassphrase` symlink error chain | Probes exposed `F01` (`wcur.json` jumped to `5` after emitting only `seq=1`), `F02` (both silently sent unsigned RPCs), `F03` (`uint32` wraparound returned `exit 0`), and `F04` (`isSymlink=false`; FIFO hung until `timeout` `exit 124`) | FAIL (`F01`, `F02`, `F03`, `F04`) |
| Gate 2 (Harness-safe JSON/NDJSON & exit codes) | `TestTimeoutSinceRoomsExitCodesAndStdinParsing` & `TestCLITwoLiaisonFullAuthenticatedE2E` verify `status`, exit `0`/`2`/`3`/`1`/`42`, and `--human` | Seeded KBC C (change default clean timeout exit `0` -> `2` in `internal/cli/format.go`) in isolated scratch copy | Failed `TestTimeoutSinceRoomsExitCodesAndStdinParsing` (`exit 1`: `default timeout exit = 2, want 0`) | PASS |
| Gate 3 (`3a`–`3h` known-bad controls) | `TestCLIKnownBadControls3aThrough3h`, `TestSecretPatternGuardAllRulesAndKnownBad3f`, `TestPassphrasePrecedenceAndKnownBad3b`, plus independent live piped-stdin 14-case secret guard probe (`say` & `ask` x 7 patterns) all pass | Seeded KBC A (`3f`: disable `CheckSensitiveText`), KBC B (`3b`: disable `0077` mode check), KBC D1 (`3g`: disable `expectedEpoch = cf.EpochID`), KBC D2 (`3g`: overwrite cursor file on reset), KBC E (`3c`: remove self-exclusion in `RunAsk`) | KBC A (`exit 1`), KBC B (`exit 1`), KBC D2 (`exit 1`), KBC E (`exit 1`, self-echo caught) all failed decisively; **KBC D1 still passed (`exit 0`)**, exposing `F05` | FAIL (`F05`) |
| `P02-S03` Docs & Skill Accuracy + `SEC-06` | `docs/subagent-workflow.md` (37 unique flags, 72 bash-block flags) & `deploy/skills/alchat/SKILL.md` (18 unique flags, 37 bash-block flags) verified against compiled `alchat <subcmd> --help` (`unknown=[]`); `SEC-06` scan clean | Prose & code-block flag cross-check + extended `SEC-06` grep | Zero unknown flags, zero JSON field drift, zero hygiene hits | PASS |
