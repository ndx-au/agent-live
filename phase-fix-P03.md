# Phase Fix Ledger — P03

- **Phase:** `P03` — Interactive Harness-Scanning Installer & Cross-Platform Daemon Packaging (`systemd`, WSL2, OpenBSD, macOS)
- **Pass:** 1
- **Reviewed UTC:** 2026-12-30T03:45:16Z
- **Reviewed revision:** `8513958df41fa971a583324a36ce649fd1fd77e1` (`main`, code revision `dec9ae1d2f78994a8120ef7aa6d052ef703134e8`)
- **Verdict:** `NEEDS_FIXES`
- **Summary:** 2 open · 0 verified fixed · 0 regressed

## Slice audit

| Slice | Issue | GitHub state | Tested rev | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `P03-S01` | `#14` | OPEN (reopened) | `dec9ae1d2f78994a8120ef7aa6d052ef703134e8` | FAIL | Core scanning, selective provisioning, permissions, passphrase channels, zero secret echo, and live auth pass; reopened for `F01` (relative `--config-dir` rendered verbatim into OS service units & snippets) and `F02` (`--all-detected` without `--non-interactive` silently exits `0` with 0 keys and writes unbootable service unit). |
| `P03-S02` | `#15` | CLOSED (`completed`) | `dec9ae1d2f78994a8120ef7aa6d052ef703134e8` | PASS | Independently verified Gates 2–5: `LISTEN_FDS` + `sd_notify` (filesystem & abstract `@...`), `systemd-analyze verify --man=no` on all 4 `deploy/systemd/*` units, WSL2 `/mnt/*` avoidance & fail-closed refusal (including live & dangling symlinks outside `/mnt`), OpenBSD `unveil`/`pledge` + `rc.d`, macOS `launchd` + plist, 5-target `CGO_ENABLED=0` static builds, `docs/install.md` & `README.md` parity, `ubuntu-latest`-only CI, and `SEC-06` hygiene. |
| `P03-S03` | `#16` | CLOSED (`completed`) | `dec9ae1d2f78994a8120ef7aa6d052ef703134e8` | PASS | Independently reproduced on native Apple Silicon `darwin/arm64` host (macOS `27.3`, `go1.27.5 darwin/arm64`): `CGO_ENABLED=0 go vet ./...`, 10/10 `go test -race -count=1 ./...`, `plutil -lint` positive + malformed negative control, rendered plist `plutil -lint`, `< 104`-byte `/tmp/alchat-<uid>/live.sock` bind avoiding `/var/folders/`, real `LOCAL_PEERCRED` + `LOCAL_PEERPID`, unsigned rejection, 104-byte known-bad control, `SIGTERM` cleanup, zero log leak; OpenBSD cross-compile/test-compile/static `rc.d` & explicit external qualification record verified with strict `SEC-06` sanitization. |
| `P03-S04` | `#17` | OPEN | `8513958df41fa971a583324a36ce649fd1fd77e1` | FAIL | Held open pending Pass 2 re-verification after `F01` and `F02` are fixed on `#14`. |

## Open findings

- [ ] **F01** (`Major`) — **Slice:** `P03-S01` (`#14`) · **Ref:** `internal/installer/installer.go:135,322-330`, `internal/installer/service.go:95-115,242-391`
  - **First seen:** Pass `1` (`8513958df41fa971a583324a36ce649fd1fd77e1`) · **Last checked:** Pass `1` (`8513958df41fa971a583324a36ce649fd1fd77e1`)
  - **Defect:** When `alchat init --install-service` (or `alchat install --install-service`) receives a relative `--config-dir` (or relative `ALCHAT_CONFIG_DIR`), `auth.ResolveConfigDir` returns `filepath.Clean(override)` without resolving it to an absolute path, and neither `installer.Run` nor `DefaultServiceInstaller.Install` canonicalizes paths via `filepath.Abs`. Consequently, the rendered Linux `systemd` unit (`ExecStart=`), macOS `launchd` plist (`ProgramArguments`), OpenBSD `rc.d` script (`daemon_flags`), and per-harness `UsageSnippet` (`ALCHAT_CONFIG_DIR=...`) embed the unresolved relative path (e.g., `--config-dir relcfg`). Because `systemd`, `launchd`, and OpenBSD `rc.d` run daemons from `/` (or `$HOME` / `/var/empty`) rather than the caller's shell CWD, any service unit generated from a relative `--config-dir` fails immediately at daemon startup (`failed to load relcfg/authorized_keys.json`). The same defect occurs if a relative `BinaryPath` or non-specifier `SocketPath` is passed to `DefaultServiceInstaller.Install`.
  - **Reproduce:**
    ```bash
    mkdir -p "$SCRATCH/work" "$SCRATCH/svc"
    (cd "$SCRATCH/work" && ALCHAT_PASSPHRASE_FILE="$PASSFILE" alchat init --non-interactive --harnesses claude-code --config-dir ./relcfg --install-service --service-scope user --service-dir "$SCRATCH/svc")
    grep '^ExecStart=' "$SCRATCH/svc/alchat.service"
    ```
  - **Expected vs observed:**
    - **Expected:** `config_dir` (and any non-empty `BinaryPath` / non-`%`-specifier `SocketPath`) is resolved to an absolute path (e.g. `<scratch>/work/relcfg`) before writing service units and formatting `UsageSnippet` / `Result` paths.
    - **Observed:** `alchat init` returned `"config_dir":"relcfg"`, `"status_command":"ALCHAT_KEY=claude-code ALCHAT_CONFIG_DIR=relcfg alchat status"`, and wrote `ExecStart=<scratch>/bin/alchat serve --config-dir relcfg --socket %t/alchat/live.sock --log-format json`.
  - **Required to close:** Resolve `configDir` via `filepath.Abs` in `installer.Run` (and canonicalize `ConfigDir`, `BinaryPath`, and non-`%`-specifier `SocketPath` to absolute paths in `DefaultServiceInstaller.Install`), plus add unit and real-binary tests proving relative `--config-dir` produces absolute paths across `systemd`, `launchd`, OpenBSD `rc.d`, and `UsageSnippet`.

- [ ] **F02** (`Minor`) — **Slice:** `P03-S01` (`#14`) · **Ref:** `internal/installer/installer.go:166-188`
  - **First seen:** Pass `1` (`8513958df41fa971a583324a36ce649fd1fd77e1`) · **Last checked:** Pass `1` (`8513958df41fa971a583324a36ce649fd1fd77e1`)
  - **Defect:** `scriptedSelection := opts.AllDetected || len(explicitTargets) > 0` bypasses `PromptSelection` even when `opts.NonInteractive` is `false`, yet the empty-selection guard on line 183 checks `if opts.NonInteractive && len(selected) == 0`. As a result, running `alchat init --all-detected` (without `--non-interactive`) on a host with 0 detected harnesses silently exits `0` (`"status":"ok"`, `"selected_harnesses":[]`, `"provisioned":[]`) without writing `authorized_keys.json` — and when `--install-service` is also passed, writes an unbootable OS service unit pointing at the missing `authorized_keys.json`.
  - **Reproduce:**
    ```bash
    HOME="$EMPTY_HOME" PATH="$EMPTY_BIN" ALCHAT_PASSPHRASE_FILE="$PASSFILE" \
      alchat init --all-detected --config-dir "$SCRATCH/empty-cfg" --install-service --service-scope user --service-dir "$SCRATCH/svc"
    echo "exit_code=$?"
    test -e "$SCRATCH/empty-cfg/authorized_keys.json" && echo yes || echo no
    test -e "$SCRATCH/svc/alchat.service" && echo yes || echo no
    ```
  - **Expected vs observed:**
    - **Expected:** Explicit `--all-detected` finding 0 harnesses fails closed (`exit 1`, `ErrNoHarnessesSelected`) before creating any keystore artifacts or writing any service unit, consistently regardless of `--non-interactive`.
    - **Observed:** Exited `0` with `"selected_harnesses":[],"provisioned":[]`, `authorized_keys.json` absent (`no`), and `alchat.service` written (`yes`) pointing at the uninitialized `--config-dir`.
  - **Required to close:** Enforce `ErrNoHarnessesSelected` whenever explicit `--all-detected` yields 0 selected harnesses (even when `--non-interactive` is not set) before touching disk or installing any service unit, and add unit + real-binary regression tests covering `--all-detected` (with and without `--install-service`) on a 0-harness host.

## Verified fixed (awaiting full phase clearance)

*(None yet — Pass 1)*

## Exit gate & known-bad control log (Pass 1)

| Gate | Passing check | Known-bad control | Expected vs observed failure | Result |
| --- | --- | --- | --- | --- |
| **Gate 1 (`alchat init` / `install`)** | 7-harness synthetic `$HOME`/`$PATH` scan, interactive & scripted selective provisioning (`0700`/`0600`), `ALCHAT_PASSPHRASE_FD`/`0600` file/env/mock TTY, zero secret echo, non-TTY JSON stdout purity, live `alchat serve` auth, `systemd-analyze verify` on user/system units, and native `darwin/arm64` `plutil -lint` passed. | Seeded `KBC-A` (mutate `installer.go` to authorize all detected harnesses instead of `explicitTargets`); plus real-binary relative `--config-dir ./relcfg --install-service` (`F01`) and `--all-detected --install-service` on 0-harness host (`F02`). | `KBC-A` failed `internal/installer` tests (`FAIL` as expected); however `F01` embedded relative `--config-dir relcfg` into `ExecStart=` and `F02` exited `0` writing a service unit without `authorized_keys.json`. | **FAIL** (`F01`, `F02`) |
| **Gate 2 (Linux `systemd`)** | Real-binary `LISTEN_FDS=1` + mock `NOTIFY_SOCKET` (filesystem & abstract `@...`) received `READY=1`, served authenticated gRPC over FD `3`, emitted `STOPPING=1` + `shutting_down` on `SIGTERM`, preserved externally managed socket; all 4 `deploy/systemd/*` units passed `systemd-analyze verify --man=no`. | Seeded `KBC-B` (allow `LISTEN_FDS > 1` in `activate_unix.go`) and `KBC-D` (remove `NoNewPrivileges=yes` from `deploy/systemd/alchat.service`). | Both `KBC-B` and `KBC-D` failed `internal/platform` tests decisively (`FAIL` as expected). | **PASS** |
| **Gate 3 (WSL2 socket policy)** | Default resolver avoids `/mnt/*`, relative, overlong (`>= 104`), and `/var/folders/*` paths, falling back to `/tmp/alchat-<uid>/live.sock`. | Seeded `KBC-C` (bypass `IsWSLDrvFSPath` in `uds/path.go`); live real-binary `WSL_DISTRO_NAME=Ubuntu alchat serve` against `/mnt/c/temp/live.sock`, live symlink `/tmp/... -> /mnt`, and dangling symlink `/tmp/... -> /mnt/c/nonexistent`. | `KBC-C` failed `internal/uds` tests (`FAIL` as expected); all live `/mnt/*` & symlink probes exited `1` with `ErrWSLDrvFS` before disk writes. | **PASS** |
| **Gate 4 (OpenBSD, macOS, 5-target cross-builds & docs)** | `go mod tidy` zero diff; 4-target `CGO_ENABLED=0 go vet ./...`; 10/10 `go test -race -count=1 ./...` on Linux `amd64` and native `darwin/arm64`; 5-target `CGO_ENABLED=0` static builds + OpenBSD `platform`/`uds` test binaries; `docs/install.md` & `README.md` flag parity; 6/6 Python workflow tests. | Real-binary `sun_path` boundary (`len=103` bound & cleaned vs `len=104` rejected without creating parent dir) on Linux and native `darwin/arm64`; malformed plist `plutil -lint` on native `darwin/arm64`. | `len=104` exited `1` with zero parent dir created on both OSes; malformed plist exited non-zero under `plutil -lint` (`Close tag on line 83 does not match open tag dict`). | **PASS** |
| **Gate 5 (`SEC-06` hygiene & `ubuntu-latest` CI)** | `.github/workflows/ci.yml` uses `runs-on: ubuntu-latest` exclusively (CI runs `52670706017` & `52671849806` green); full repo, git history, and GitHub issues `#14`–`#17` clean; all `P03` commits verified `G` SSH-signed by `NDX Agent <agents@ndx.video>`. | Grep audit across tracked files, commit messages, workflows (`macos-`/`windows-`), and issues `#14`–`#17` for private hostnames, domains, tailnet IPs, local paths, and private key headers. | Zero `SEC-06` or runner-policy violations detected. | **PASS** |
| **Gate 6 (Native `darwin/arm64` & OpenBSD external qualification)** | Independent native Apple Silicon `darwin/arm64` run (macOS `27.3`, `go1.27.5 darwin/arm64`) passed `go vet`, 10/10 `go test -race`, `plutil -lint`, default `< 104`-byte `/tmp/alchat-<uid>/live.sock` bind avoiding `/var/folders/`, real `LOCAL_PEERCRED` + `LOCAL_PEERPID`, and `SIGTERM` cleanup; live OpenBSD `rcctl` + `unveil`/`pledge` explicitly recorded as external qualification on `#16`. | Native `darwin/arm64` unsigned client rejection, `len=104` socket refusal, malformed plist `plutil -lint`, and XNU `SO_ACCEPTCONN` `ENOPROTOOPT` probe. | Unsigned client exited `1`; `len=104` exited `1` with zero parent dir created; malformed plist rejected; XNU `ENOPROTOOPT` confirmed (`OSError(42)`). | **PASS** |
