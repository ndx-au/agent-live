# Phase Fix Ledger — P01

- **Phase:** `P01` — Hardened `AF_UNIX` gRPC Server, Default-ON Ed25519 Auth, Peer Credentials & Graceful Drain
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T01:26:33Z
- **Reviewed revision:** `8669027a70e2c4eb85090f1b3a715dea3ea5eb4a` (`main`; latest code revision `ff93cd7b7c8c0fe8f8dda8914f0ba57a3cde78c9`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 5 open (3 Major, 2 Minor) · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P01-S01` | `#6` | OPEN (reopened) | `42390ac` | FAIL | Reopened for `F03` (`Major`, TOCTOU path-based `os.Chmod`/`os.Chown` on `os.ErrExist` in `ensureAndOpenSecureParentDir`) and `F04` (`Minor`, OpenBSD `SO_PEERCRED` missing fail-closed sentinel/`rawPID <= 0` guard). |
| `P01-S02` | `#7` | OPEN (reopened) | `98ffb51` (stale vs `ff93cd7`) | FAIL | Reopened for `F01` (`Major`, `Clear(all=true)` room ACL bypass via `wildcardRoomProbe` heuristic) and `F05` (`Minor`, `isHealthMethod` returns ahead of `!hasCred` peercred guard); also refresh `#7` evidence after post-closure `ff93cd7` edit to `internal/grpcserver/server.go`. |
| `P01-S03` | `#8` | OPEN (reopened) | `ff93cd7` | FAIL | Reopened for `F02` (`Major`, `--auth=REQUIRED --insecure-no-auth` case-sensitive conflict bypass and empty `--config-dir ""` / JSON `{"config_dir": ""}` coerced to `"."` via `filepath.Clean("")`). |
| `P01-S04` | `#9` | OPEN | `8669027` | FAIL | Independent Pass 1 verification completed; blocked on `F01`–`F05` and re-closure of `#6`–`#8`. |

## Open findings

- [ ] **F01** (`Major`) — **Slice:** `P01-S02` (`#7`) · **Ref:** `internal/grpcserver/interceptors.go:23`, `internal/grpcserver/interceptors.go:120-124`
  - **First seen:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`) · **Last checked:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`)
  - **Defect:** `Clear(all=true)` enforces wildcard room authorization via a 5-string heuristic probe (`wildcardRoomProbe = []string{"*", "00", "aa", "zz", "_"}`) passed into `AuthorizedKey.PermitsRooms` rather than checking explicit wildcard room access directly. A restricted key whose `allowed_rooms` matches those 5 strings (for example `["[0az_*]*"]` or `["0*", "a*", "z*", "_*", "\\*"]`) is denied `Read("secret-room")` with `PermissionDenied`, yet bypasses the `Clear(all=true)` check and deletes every room including `"secret-room"`. In addition, commit `ff93cd7` modified `internal/grpcserver/server.go` after `#7` closed at `98ffb51`, leaving `#7`'s tested revision stale.
  - **Reproduce:** Register key `scoped` with `allowed_rooms: ["[0az_*]*"]` and `admin` with `allowed_rooms: ["*"]`; post to `"secret-room"` as `admin`; call `Read("secret-room")` as `scoped` (fails `PermissionDenied`); call `Clear(all=true)` as `scoped`.
  - **Expected vs observed:** Expected `Clear(all=true)` rejected with `codes.PermissionDenied`. Observed in isolated scratch test at `8669027`: `SCOPED_READ_SECRET_ROOM: code=PermissionDenied` followed by `SCOPED_CLEAR_ALL: code=OK resp=cleared_rooms:1 cleared_messages:1`.
  - **Required to close:** Replace `wildcardRoomProbe` with an explicit wildcard room capability check (e.g., `AuthorizedKey.HasWildcardRoom()` checking explicit wildcard patterns such as `"*"` / `"**"` via `auth.VerifyInput` or `auth.Principal`), add regression tests verifying `allowed_rooms: ["[0az_*]*"]` is rejected with `codes.PermissionDenied` on `Clear(all=true)` while `["*"]` succeeds, and record fresh verification evidence on `#7` at the post-fix revision.

- [ ] **F02** (`Major`) — **Slice:** `P01-S03` (`#8`) · **Ref:** `internal/config/config.go:237`, `internal/config/config.go:345-347`, `internal/config/config.go:629-631`
  - **First seen:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`) · **Last checked:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`)
  - **Defect:** Two fail-closed validation bugs in `LoadServeConfig`:
    1. Line 237 checks `strings.TrimSpace(cliAuth) == DefaultAuthModeRequired` (case-sensitive) while `applyAuthString` (line 817) and JSON/env conflict checks (lines 365, 483) are case-insensitive. Passing `--auth=REQUIRED --insecure-no-auth` bypasses line 237, passes `applyAuthString("REQUIRED")`, and is silently overridden by `if set["insecure-no-auth"]` (line 654), disabling Ed25519 authentication despite `--auth=REQUIRED`.
    2. `applyJSONConfig` (line 346) and `applyCLIConfig` (line 630) pass `strings.TrimSpace(...)` directly to `filepath.Clean(...)`. For empty/whitespace-only values (`--config-dir ""` or JSON `{"config_dir": ""}`), `filepath.Clean("")` returns `"."` (current working directory), defeating `Validate()`'s empty `ConfigDir` check (and for `--config-dir ""`, lines 248–256 first load `~/.config/alchat/config.json` before overwriting `ConfigDir` to `"."`).
  - **Reproduce:** Invoke `config.LoadServeConfig([]string{"--auth=REQUIRED", "--insecure-no-auth"}, opts)`, `config.LoadServeConfig([]string{"--config-dir", ""}, opts)`, and `config.LoadServeConfig([]string{"--config", path}, opts)` with JSON `{"config_dir": ""}`.
  - **Expected vs observed:** Expected all three calls to fail closed with an error. Observed in isolated scratch test at `8669027`: `--auth=REQUIRED --insecure-no-auth` returned `err=<nil>, InsecureNoAuth=true, AuthMode="insecure-no-auth"`; both empty `config_dir` inputs returned `err=<nil>, ConfigDir="."`.
  - **Required to close:** Use `strings.EqualFold` in line 237; fail closed on empty/whitespace-only explicit `--config-dir` (before `config.json` discovery) and empty/whitespace-only JSON `"config_dir"` before calling `filepath.Clean`; add unit tests in `internal/config/config_test.go` covering all three cases.

- [ ] **F03** (`Major`) — **Slice:** `P01-S01` (`#6`) · **Ref:** `internal/uds/listener.go:189-203`
  - **First seen:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`) · **Last checked:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`)
  - **Defect:** In `ensureAndOpenSecureParentDir`, when `os.Lstat(parentDir)` reports `os.ErrNotExist`, `os.Mkdir(parentDir, desiredMode)` ignores `os.ErrExist` and then unconditionally invokes path-based `os.Chmod(parentDir, desiredMode)` (and `os.Chown(parentDir, -1, int(*groupID))`) prior to opening `parentDir` with `O_NOFOLLOW`. If a concurrent process creates a symlink or permissive (`0777`) directory at `parentDir` between `Lstat` and `Mkdir`, `os.ErrExist` is ignored and path-based `os.Chmod`/`os.Chown` follows the symlink or mutates a pre-existing directory instead of failing closed (`SEC-02`).
  - **Reproduce:** Inspect `internal/uds/listener.go:189-203`; trigger the `Lstat(ENOENT)` -> external `Symlink`/`Mkdir(0777)` -> `Mkdir(EEXIST)` race where `os.Chmod(parentDir, desiredMode)` runs by path before `unix.Open(..., O_NOFOLLOW)`.
  - **Expected vs observed:** Expected directory creation to never `chmod`/`chown` by path or after `os.ErrExist`. Observed code executes path-based `os.Chmod`/`os.Chown` unconditionally in the missing-dir branch prior to `O_NOFOLLOW`.
  - **Required to close:** Record `created := (mkErr == nil)` (skip permission/group mutation when `os.ErrExist` occurs), open `parentDir` with `unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)` first, verify `Fstat` directory type and owner UID, and only when `created == true` apply `unix.Fchown`/`unix.Fchmod` on the verified FD before `validateParentDirStat`. Add regression coverage in `internal/uds/uds_test.go`.

- [ ] **F04** (`Minor`) — **Slice:** `P01-S01` (`#6`) · **Ref:** `internal/uds/peercred_openbsd.go:15-35`
  - **First seen:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`) · **Last checked:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`)
  - **Defect:** `extractPeerCredFD` uses `unix.GetsockoptIPv6Mreq(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)`, which allocates a zero-initialized `IPv6Mreq` and discards the returned `vallen`. Unlike `internal/uds/peercred_linux.go:18`, `peercred_openbsd.go` does not check `mreq == nil`, `uid == math.MaxUint32`, `gid == math.MaxUint32`, or `rawPID <= 0`. Because OpenBSD connected `AF_UNIX` peers always have `pid >= 1`, a zero-filled/truncated kernel response would silently decode as `UID: 0, GID: 0` (root).
  - **Reproduce:** Inspect `internal/uds/peercred_openbsd.go:15-35` compared to `internal/uds/peercred_linux.go:14-27`.
  - **Expected vs observed:** Expected fail-closed rejection on nil buffer, invalid `(uid_t)-1`/`(gid_t)-1` sentinels, or non-positive `pid`. Observed code accepts zeroed/sentinel values without error.
  - **Required to close:** Reject `mreq == nil || uid == math.MaxUint32 || gid == math.MaxUint32 || rawPID <= 0` fail-closed in `internal/uds/peercred_openbsd.go` and verify `CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 go vet ./...` and cross-build pass.

- [ ] **F05** (`Minor`) — **Slice:** `P01-S02` (`#7`) · **Ref:** `internal/grpcserver/interceptors.go:215-226`, `internal/grpcserver/interceptors.go:270-281`
  - **First seen:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`) · **Last checked:** Pass 1 (`8669027a70e2c4eb85090f1b3a715dea3ea5eb4a`)
  - **Defect:** Both `unaryAuthAndLogInterceptor` and `streamAuthAndLogInterceptor` short-circuit `if isHealthMethod(info.FullMethod)` before verifying `if !hasCred`. `FR-21` specifies that `grpc.health.v1.Health` stays unauthenticated only on peercred-verified local UDS; checking `!hasCred` first enforces that invariant at the interceptor layer as well as the transport credentials layer.
  - **Reproduce:** Invoke `unaryAuthAndLogInterceptor` or `streamAuthAndLogInterceptor` with `/grpc.health.v1.Health/Check` (or `/Watch`) on a context lacking `uds.AuthInfo`.
  - **Expected vs observed:** Expected `codes.Unauthenticated` when kernel peer credentials are missing. Observed code invokes `handler` without checking `hasCred`.
  - **Required to close:** Move `if !hasCred` ahead of `if isHealthMethod(info.FullMethod)` in both unary and stream interceptors and add a unit test asserting `/grpc.health.v1.Health/Check` without `PeerCred` in context fails with `codes.Unauthenticated`.

## Verified fixed (awaiting full phase clearance)

*(None yet — Pass 1 baseline.)*

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| Clean-room build, vet, race, CI & hygiene | `CGO_ENABLED=0 go vet ./...` (Linux, OpenBSD, Darwin), `go mod tidy` diff clean, `go test -v -race -count=1 ./...` (7/7 pkgs), 5-target `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `openbsd/amd64`, `darwin/arm64`, `darwin/amd64`), `python3 -m unittest discover -s tests` (6/6), `protoc` syntax check, CI run `52652489162` green, `SEC-06` hygiene clean, all `P01` git SSH signatures `G` (`agents@ndx.video`) | N/A (baseline gate) | All checks passed cleanly at `8669027` | PASS |
| Gate 1 (`AF_UNIX` lifecycle & `4c`, `4d`) | `internal/uds` (`-race`) & `cmd/alchat` real-binary tests pass `sun_path < 104`, WSL2 `/mnt/*`, `O_NOFOLLOW`, `flock`, `ECONNREFUSED`-only stale recovery, `0600`/`0660`, inode-verified unlink | Seeded KBC 1 (`MaxSunPathLen = 108`) & KBC 2 (skip parent dir mode check in `validateParentDirStat`) in isolated scratch copy; audited `ensureAndOpenSecureParentDir` | Seeded KBC 1 failed `TestValidateSocketPathAndSunPathLimits` (`len 104 got <nil>`); KBC 2 failed `TestParentDirValidation` (4 permissive-mode subtests); audit uncovered `F03` (TOCTOU `os.Chmod`/`os.Chown` on `os.ErrExist`) | FAIL (`F03`) |
| Gate 2 (Default-ON Ed25519 auth, ACLs, `SIGHUP`, `4a`, `4b`) | `internal/grpcserver` & `cmd/alchat` real-binary tests pass signed unary+`Watch`, default reject, `--insecure-no-auth` warning, `SIGHUP` revocation preserving active rooms | Seeded KBC 3 (bypass `verifyProtoRequest`) & KBC 5 (skip `verifier.Reload()` on `SIGHUP`); red-team probe with `allowed_rooms: ["[0az_*]*"]` on `Clear(all=true)` & `--auth=REQUIRED --insecure-no-auth` | Seeded KBC 3 failed `TestDefaultAuthControlsAndInsecureOptOut` (`unsigned Post got <nil>`); KBC 5 failed `TestServeRealBinaryFullLifecycleControls` (`revoked bob Read got <nil>`); red-team probes exposed `F01` (`Clear(all=true)` bypass), `F02` (uppercase auth conflict & empty `config_dir`), and `F05` (`Health` `!hasCred` ordering) | FAIL (`F01`, `F02`, `F05`) |
| Gate 3 (Kernel peercred & cross-compile) | Linux `SO_PEERCRED` verified live (`UID`, `GID`, `PID`); Darwin `LOCAL_PEERCRED` & OpenBSD `SO_PEERCRED` pass `CGO_ENABLED=0` vet & cross-build | Seeded KBC 4 (skip `c.policy.Allows(cred)` in `ServerHandshake`); audited `peercred_openbsd.go` | Seeded KBC 4 failed `TestPeerCredAndGRPCServerCredentials` (denied UID allowed); audit uncovered `F04` (OpenBSD missing zero/sentinel/`rawPID <= 0` guard) | FAIL (`F04`) |
| Gate 4 (`4e`, `4f`, `4g` — disconnect, `SIGTERM`, `slog`) | `TestAbruptClientDisconnectDropsPresenceImmediately`, `TestShutdownWakesWaitAndWatchAndUpdatesHealth`, `TestServeRealBinaryFullLifecycleControls`, `TestZeroSecretAndBodyLogAudit` all pass | Seeded KBC 6 (skip `s.hub.Shutdown()` in `Server.Shutdown`) & KBC 7 (log `pr.GetMessage().GetText()` in unary interceptor) | Seeded KBC 6 failed `TestShutdownWakesWaitAndWatchAndUpdatesHealth` (2.006s forced drain > 1s); KBC 7 failed `TestZeroSecretAndBodyLogAudit` (`SEC-05 VIOLATION: SYNTH_MSG_BODY_SENTINEL_7f9a2c4e leaked`) | PASS |
