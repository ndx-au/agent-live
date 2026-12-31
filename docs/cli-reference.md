# CLI Reference (`alchat`)

Complete reference for the `alchat` binary (`serve`, `init`/`install`, `key`, `say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`, `version`), covering `M1` local `AF_UNIX`, `M2` opt-in loopback/HTTP/metrics transports, `M3` `ndx-ip` overlay federation (`--peer`, `--direct-broker`, `--ndx-ingress-socket`), and `M4` zero-copy-paste bootstrap, runtime identity, embedded skills, and authorization integrity, verified against `alchat <subcommand> --help` and live execution.

> **Flag placement rule:** Go's `flag` package stops parsing flags at the first positional argument. On `alchat say` and `alchat ask`, place **all flags before the message text** (e.g., `alchat say --json --room general --from bot "hello"`). Trailing positional tokens matching a recognized `alchat` flag on `say`/`ask` (for example `alchat say --room general --from bot "hello" --peer remote` or `alchat say --room general --from bot "hello" -json`) fail closed with an actionable diagnostic rather than being sent as literal text. Quoted strings containing flag-like substrings (such as `alchat say --room general --from bot "Ran go test --race"`) remain valid message text; use `--` before literal flag tokens (for example `alchat say --room general --from bot -- "hello" --peer remote`) or `--stdin`.

---

## 1. Configuration Precedence & Environment Variables

Both `alchat serve` and client subcommands resolve settings in strict 4-tier precedence order (highest to lowest):

1. **CLI flags**
2. **`ALCHAT_*` environment variables**
3. **Optional JSON config file:** `--config <path>` > `ALCHAT_CONFIG` > `<config-dir>/config.json`
4. **Built-in safe defaults:** platform `AF_UNIX` socket (`$XDG_RUNTIME_DIR/alchat/live.sock` or `/tmp/alchat-<uid>/live.sock`, always `< 104` bytes) and `$XDG_CONFIG_HOME/alchat` (fallback `~/.config/alchat`)

> `alchat serve` parses `config.json` strictly (unknown fields fail closed). Client subcommands read `config_dir`, `socket`, `auth`, `insecure_no_auth`, `ndx_read_service`, `ndx_write_service`, and `peers` from a shared `config.json` and ignore server-only keys. Optional workstation convenience unlock (`FR-44`) is loaded **exclusively** from owner-only `0600` regular non-symlink `<config-dir>/client.json` — never from `--config` or `ALCHAT_CONFIG`, and never opened or `stat`'d by `alchat serve`.

### 1.1 Runtime Identity (`FR-42`), Default `--from` & `FR-33` Passphrase Precedence

- **Client key identity precedence (`FR-42`):** Authenticated local CLI commands resolve `key_id` strictly in order:
  1. Explicit `--key <key_id>`
  2. `ALCHAT_KEY` environment variable
  3. **Single empirically qualified standalone runtime harness marker** mapped to a canonical `key_id` provisioned in `<config-dir>` (`CLAUDECODE` / `CLAUDE_CODE_ENTRYPOINT` → `claude-code`; `CODEX_THREAD_ID` / `CODEX_SANDBOX` → `codex`; `ANTIGRAVITY_CONVERSATION_ID` / `ANTIGRAVITY_AGENT` / `ANTIGRAVITY_TRAJECTORY_ID` → `antigravity`; `PI_CODING_AGENT` / `PI_SESSION_ID` → `pi`; `HERMES_SESSION_ID` / `HERMES_SESSION_KEY` → `hermes`; `OPENCODE` / `OPENCODE_CLIENT` → `opencode`; `CURSOR_AGENT` / `CURSOR_TRACE_ID` → `cursor`).
  - Simultaneous markers from two or more distinct harnesses (e.g. nested sessions) or unprovisioned markers **fail closed** with actionable diagnostics before dialing. Installed binaries on `$PATH`, config directories, config-path env vars (such as `HERMES_HOME` or `CODEX_HOME`), API keys, and keystore cardinality are never used for runtime identity, and clients never probe alternative keys after credential failure.
- **Default `--from` handle precedence (`FR-42`):** Commands requiring a sender or presence handle (`say`, `ask`, `wait`, `watch`, `leave`) resolve strictly in order:
  1. Explicit `--from <handle>`
  2. `ALCHAT_FROM` environment variable
  3. Resolved authenticated local `key_id` (validated against `FR-07` handle rules).
  - Explicitly empty `--from ""` or `ALCHAT_FROM=""` fails closed. Commands running without an authenticated local key (`--insecure-no-auth` or `--direct-broker`) still require an explicit `--from` / `ALCHAT_FROM`.
- **Passphrase acquisition precedence (`FR-33` / `FR-44`, never CLI argv):**
  1. `ALCHAT_PASSPHRASE_FD` — inherited numeric file descriptor (unattended `alchat init` / `alchat install` rejects FD `0` to prevent accidental stdin reads; use FD `>= 3`).
  2. `ALCHAT_PASSPHRASE_FILE` — strict `0600` owner-only regular non-symlink file.
  3. `ALCHAT_PASSPHRASE` — environment variable.
  4. **Explicitly enrolled `<config-dir>/client.json` `workstation_unlock_file`** (`FR-44`; disabled by default unless opted in via `alchat init --workstation-unlock-file <path>` or the interactive wizard; FD-validated `0600` regular non-symlink; fails closed if misconfigured without silently falling through; never silently consumed for `alchat key passwd` replacement passphrases).
  5. Interactive no-echo TTY prompt (disabled / fails closed when stdin/stdout is non-TTY or under `--non-interactive` / `--json`).

### Environment Variables

| Variable | Scope | Description |
| --- | --- | --- |
| `ALCHAT_CONFIG` | Daemon + Client | Path to optional JSON config file |
| `ALCHAT_CONFIG_DIR` | Daemon + Client + `key` + `init` | Config/keystore directory (default `~/.config/alchat`) |
| `ALCHAT_SOCKET` | Daemon + Client | `AF_UNIX` socket path (`< 104` bytes) |
| `ALCHAT_AUTH` | Daemon + Client | Authentication mode (`required`) |
| `ALCHAT_INSECURE_NO_AUTH` | Daemon + Client | Boolean (`true`/`false`) opt-out of Ed25519 auth |
| `ALCHAT_KEY` | Client | Ed25519 `key_id` used to sign requests (overrides `FR-42` runtime detection) |
| `ALCHAT_FROM` | Client | Default sender/waiter handle (`--from`; overrides authenticated local `key_id` default) |
| `ALCHAT_PASSPHRASE_FD` | Client + `key` + `init` | Numeric FD supplying key unlock/create passphrase (priority 1; FD `0` rejected in unattended `init`/`install`) |
| `ALCHAT_PASSPHRASE_FILE` | Client + `key` + `init` | `0600` regular non-symlink file supplying passphrase (priority 2) |
| `ALCHAT_PASSPHRASE` | Client + `key` + `init` | Environment passphrase (priority 3; opt-in `client.json` `workstation_unlock_file` is priority 4; TTY is priority 5) |
| `ALCHAT_NEW_PASSPHRASE_FD` | `key passwd` | Numeric FD for replacement passphrase (priority 1) |
| `ALCHAT_NEW_PASSPHRASE_FILE` | `key passwd` | `0600` file for replacement passphrase (priority 2) |
| `ALCHAT_NEW_PASSPHRASE` | `key passwd` | Env var for replacement passphrase (priority 3; TTY is priority 4; never consumes `client.json`) |
| `ALCHAT_SOCKET_MODE` | Daemon | `0600` (default) or `0660` (shared-group) |
| `ALCHAT_ALLOW_UID` | Daemon | Comma-separated allowed peer UIDs |
| `ALCHAT_ALLOW_GID` | Daemon | Comma-separated allowed peer GIDs |
| `ALCHAT_LOG_FORMAT` | Daemon | `text` (default) or `json` |
| `ALCHAT_LOG_LEVEL` | Daemon | `debug`, `info` (default), `warn`, or `error` |
| `ALCHAT_MAX_CONNECTIONS` | Daemon | Max concurrent connections (default `256`) |
| `ALCHAT_DRAIN_TIMEOUT` | Daemon | Graceful shutdown drain timeout (default `2s`) |
| `ALCHAT_MEMORY_LIMIT` | Daemon | Go runtime memory limit (e.g. `128MiB`, `256MB`) |
| `ALCHAT_AUTH_NONCE_CACHE_MAX` | Daemon | Max Ed25519 replay cache entries (default `16384`) |
| `ALCHAT_MAX_ROOMS` | Daemon | Max active rooms (default `256`) |
| `ALCHAT_MAX_MSGS_PER_ROOM` | Daemon | Max buffered messages per room (default `500`) |
| `ALCHAT_MAX_MSG_BYTES` | Daemon | Max UTF-8 message bytes (default `16384`, hard cap `32768`) |
| `ALCHAT_MAX_TOTAL_BYTES` | Daemon | Max global buffered bytes (default `67108864`) |
| `ALCHAT_ROOM_IDLE_TTL` | Daemon | Idle room expiration TTL (default `24h0m0s`) |
| `ALCHAT_OP_ID_LRU_PER_ROOM` | Daemon | Per-room `op_id` dedup LRU size (default `256`) |
| `ALCHAT_MAX_PEERS_PER_ROOM` | Daemon | Max active peers per room (default `128`) |
| `ALCHAT_MAX_NOTE_BYTES` | Daemon | Max presence `--note` byte length (default `120`) |
| `ALCHAT_RESPONSE_MAX_BYTES` | Daemon | Soft response batch byte budget (default `524288`) |
| `ALCHAT_MAX_LOCAL_WAIT` | Daemon | Max local blocking `wait` duration (default `10m0s`) |
| `ALCHAT_WORKING_LEASE` | Daemon | Working presence lease TTL (default `1m0s`, hard cap `300s`) |
| `ALCHAT_TIMEOUT_GRACE` | Daemon | Reconnecting presence grace after clean timeout (default `10s`) |
| `ALCHAT_LAUNCHD_FD` | Daemon (macOS) | Optional activated listening `AF_UNIX` FD from a `launchd` shim |
| `ALCHAT_LAUNCHD_SOCKET_NAME` | Daemon (macOS) | Optional socket name label paired with `ALCHAT_LAUNCHD_FD` |
| `ALCHAT_GRPC_LISTEN` | Daemon | Optional fail-closed loopback TCP gRPC listen address (`M2`) |
| `ALCHAT_HTTP_LISTEN` | Daemon | Optional fail-closed loopback TCP HTTP/1.1 + SSE listen address (`M2`) |
| `ALCHAT_HTTP_SOCKET` | Daemon | Optional hardened `AF_UNIX` HTTP/1.1 + SSE socket path (`< 104` bytes, `M2`) |
| `ALCHAT_NDX_INGRESS_SOCKET` | Daemon | Optional isolated `AF_UNIX` `PNX1` ingress socket path (`< 104` bytes, `M3`) |
| `ALCHAT_NDX_INGRESS_UID` | Daemon | Comma-separated allowed peer UID(s) for `--ndx-ingress-socket` (`M3`) |
| `ALCHAT_NDX_INGRESS_GID` | Daemon | Comma-separated allowed peer GID(s) for `--ndx-ingress-socket` (`M3`) |
| `ALCHAT_ALLOW_PEER` | Daemon | Comma-separated allowed canonical `ndi:` device ID(s) for `--ndx-ingress-socket` (`M3`) |
| `ALCHAT_NDX_BROKER_SOCKET` | Daemon | Optional `ndx-netd` `/broker/v1/*` `AF_UNIX` socket path for `--peer` proxy (`M3`) |
| `ALCHAT_NDX_READ_SERVICE` | Daemon + Client | `ndx-ip` C1 read capability service name (default `agent-live-read`; alias `ALCHAT_NDX_C1_SERVICE`) |
| `ALCHAT_NDX_WRITE_SERVICE` | Daemon + Client | `ndx-ip` C2 write capability service name (default `agent-live-write`; alias `ALCHAT_NDX_C2_SERVICE`) |
| `ALCHAT_PEERS` | Daemon + Client | Comma-separated `alias=target` remote `ndx-ip` peer mappings (`M3`) |
| `ALCHAT_DIRECT_BROKER` | Client | Secondary daemonless `ndx-netd` `/broker/v1/*` socket path (requires `--peer`; rejected on `clear`, `leave`, `status`) |

---

## 2. Exit Codes & Output Formats

Non-TTY stdout emits compact JSON (one JSON object per line / NDJSON for `watch`); TTY stdout emits concise human-readable text. Force either format with `--json` or `--human` (combining both exits `1`). In `--human` mode, ANSI escape sequences, C0/DEL/C1 control characters, and Unicode line/bidi controls are escaped, multiline message bodies prefix continuation lines with `  | ` to prevent forged transcript lines, and message (`say`, `read`, `wait`, `watch`, `ask`) plus presence (`who`) lines display the sanitized immutable authoritative origin directly alongside `from` (`handle [key:<key_id>]`, `handle [ndi:<short>]`, `handle [local:uid=<uid>]`, or `handle [loopback]`, `FR-46`); JSON and NDJSON always preserve the exact raw UTF-8 text and structured `origin` verbatim.

| Outcome | Exit Code | Notes |
| --- | :---: | --- |
| Command succeeded / `status: "ok"` | `0` | |
| Clean `timeout` on `wait` / `ask` | `0` | Harness-safe default; `--strict-exit` exits `2`; `--timeout-exit-code N` exits `N` (`0..255`). Combining both fails with `1`. |
| `status: "reset"` or `status: "shutting_down"` | `3` | Applies to `wait`, `ask`, `watch`, and `read`. `--cursor-file` is left untouched. |
| `status: "posted_but_wait_failed"` on `ask` | `1` (or `128 + sig`) | `Post` succeeded and the subsequent `Wait` failed (exit `1`) or was interrupted by a signal (`128 + sig`). Structured JSON receipt on stdout preserves `posted.seq`, `epoch_id`, `op_id`, `destination`, `error`, `resume_hint`, and `resume_args` (retaining original routing, transport, cursor, and wait-selection options); `--cursor-file` is left untouched so callers resume with `alchat wait` without re-posting. |
| `status: "post_ack_uncertain"` on `ask` | `1` | `Post` returned an incomplete or inconsistent acknowledgement (e.g., missing/zero `seq`, empty `epoch_id`, or mismatched `op_id`). Fails closed without entering `Wait` or auto-reposting; stdout preserves submitted `op_id`, `destination`, `error`, `inspect_hint`, and `inspect_args` (`alchat read --room <room> --tail 20 ...`) and leaves `--cursor-file` untouched. |
| `watch` stopped by `SIGINT` / `SIGTERM` | `0` | Clean stream stop. |
| `wait` / `ask` interrupted by signal | `128 + sig` | Immediate `AF_UNIX` close drops `listening` presence. On `ask` after `Post` succeeded, stdout still emits `status: "posted_but_wait_failed"` with `interrupted: true`. |
| Usage, config, auth/ACL, secret-guard, or transport error | `1` | Diagnostic printed to stderr. |

---

## 3. Daemon & Setup Subcommands

### `alchat serve [flags]`

Runs the stateless `AF_UNIX` gRPC chat daemon. Reloads `authorized_keys.json` atomically on `SIGHUP`; drains waiters cleanly on `SIGTERM`/`SIGINT`.

| Flag | JSON Config Key | Default | Description |
| --- | --- | --- | --- |
| `--config <path>` | *(file path)* | `<config-dir>/config.json` | Optional strict JSON config file |
| `--config-dir <dir>` | `config_dir` | `~/.config/alchat` | Directory containing `authorized_keys.json` |
| `--socket <path>` | `socket` | platform default | `AF_UNIX` socket path (`< 104` bytes) |
| `--socket-mode <mode>` | `socket_mode` | `0600` | Socket mode: `0600` or `0660` (shared-group) |
| `--allow-uid <list>` | `allow_uids` | caller UID | Allowed peer UID(s), CSV or repeatable |
| `--allow-gid <list>` | `allow_gids` | none | Allowed peer GID(s), CSV or repeatable |
| `--auth <mode>` | `auth` | `required` | Authentication mode (`required`) |
| `--insecure-no-auth` | `insecure_no_auth` | `false` | Disable Ed25519 auth explicitly (logs WARN) |
| `--log-format <fmt>` | `log_format` | `text` | `text` or `json` |
| `--log-level <lvl>` | `log_level` | `info` | `debug`, `info`, `warn`, or `error` |
| `--max-connections <n>` | `max_connections` | `256` | Maximum concurrent connections |
| `--drain-timeout <dur>` | `drain_timeout` | `2s` | Graceful shutdown drain timeout |
| `--memory-limit <size>` | `memory_limit` | auto (`128MiB` floor) | Go runtime memory limit (e.g. `128MiB`, `256MB`) |
| `--auth-nonce-cache-max <n>` | `auth_nonce_cache_max` | `16384` | Maximum Ed25519 replay cache entries |
| `--max-rooms <n>` | `max_rooms` | `256` | Maximum active rooms |
| `--max-msgs-per-room <n>` | `max_msgs_per_room` | `500` | Maximum buffered messages per room |
| `--max-msg-bytes <n>` | `max_msg_bytes` | `16384` | Maximum UTF-8 message bytes (hard cap `32768`) |
| `--max-total-bytes <n>` | `max_total_bytes` | `67108864` | Maximum global buffered bytes |
| `--room-idle-ttl <dur>` | `room_idle_ttl` | `24h0m0s` | Idle room expiration TTL |
| `--op-id-lru-per-room <n>` | `op_id_lru_per_room` | `256` | Per-room `op_id` deduplication LRU capacity |
| `--max-peers-per-room <n>` | `max_peers_per_room` | `128` | Maximum active peers per room |
| `--max-note-bytes <n>` | `max_note_bytes` | `120` | Maximum presence note byte length |
| `--response-max-bytes <n>` | `response_max_bytes` | `524288` | Soft response batch byte budget |
| `--max-local-wait <dur>` | `max_local_wait` | `10m0s` | Maximum local blocking `wait` duration |
| `--working-lease <dur>` | `working_lease` | `1m0s` | Working presence lease TTL (hard cap `300s`) |
| `--timeout-grace <dur>` | `timeout_grace` | `10s` | Reconnecting grace after clean timeout |
| `--grpc-listen <addr>` | `grpc_listen` | none | Optional fail-closed loopback TCP gRPC listen address (`M2`) |
| `--http-listen <addr>` | `http_listen` | none | Optional fail-closed loopback TCP HTTP/1.1 + SSE listen address (`M2`) |
| `--http-socket <path>` | `http_socket` | none | Optional hardened `AF_UNIX` HTTP/1.1 + SSE socket path (`< 104` bytes, `M2`) |
| `--ndx-ingress-socket <path>` | `ndx_ingress_socket` | none | Optional isolated `AF_UNIX` `PNX1` ingress socket path (`< 104` bytes, `M3`) |
| `--ndx-ingress-uid <list>` | `ndx_ingress_uid` | none | Allowed peer UID(s) for `--ndx-ingress-socket`, CSV or repeatable (`M3`) |
| `--ndx-ingress-gid <list>` | `ndx_ingress_gid` | none | Allowed peer GID(s) for `--ndx-ingress-socket`, CSV or repeatable (`M3`) |
| `--allow-peer <list>` | `allow_peer` | none | Allowed canonical `ndi:` device ID(s) for `--ndx-ingress-socket`, CSV or repeatable (`M3`) |
| `--ndx-broker-socket <path>` | `ndx_broker_socket` | none | Optional `ndx-netd` `/broker/v1/*` `AF_UNIX` socket path for `--peer` proxy (`M3`) |
| `--ndx-read-service <name>` | `ndx_read_service` | `agent-live-read` | `ndx-ip` C1 read capability service name (alias `--ndx-c1-service`, `M3`) |
| `--ndx-write-service <name>` | `ndx_write_service` | `agent-live-write` | `ndx-ip` C2 write capability service name (alias `--ndx-c2-service`, `M3`) |
| `--peer-alias <alias=target>` | `peers` | none | Peer alias mapping `alias=target` (repeatable, `M3`) |

### `alchat init [flags]` (alias: `alchat install [flags]`)

Scans the host for installed standard harnesses (`claude-code`, `codex`, `antigravity`, `pi`, `hermes`, `opencode`, `cursor`), generates encrypted Ed25519 keypairs, updates `authorized_keys.json`, installs/reconciles the embedded canonical five-skill bundle (`FR-43`), optionally enrolls or disables `FR-44` workstation unlock in isolated `0600` `<config-dir>/client.json`, and optionally writes and activates an OS service unit.

On eligible interactive TTYs (`stdin` and `stdout` both TTYs, without `--non-interactive`, `--json`, `--dry-run`, or explicit flags), `alchat init` runs a guided pure-stdlib wizard (4 decisions + review/edit on fresh hosts; 1–2 response delta menu preserving existing healthy identities on reruns). Under `--non-interactive`, `--json`, `--dry-run`, or non-TTY I/O, it **never prompts** and never reads ordinary stdin (`ALCHAT_PASSPHRASE_FD=0` is rejected unattended).

| Flag | Default | Description |
| --- | --- | --- |
| `--harnesses <list>` | none | Comma-separated or repeatable harness key IDs (detected or custom) |
| `--all-detected` | `false` | Authorize all standard harnesses detected on this host |
| `--non-interactive` | `false` | Disable prompts; requires `--harnesses`, `--all-detected`, or an explicit maintenance flag (`--skills-only`, `--install-service`, `--workstation-unlock-file`, `--disable-workstation-unlock`, `--ndx-broker-socket`, `--authorize-key`, `--peer-key`) |
| `--keep-existing` | `false` | Preserve existing healthy identities, room ACLs, revocations, and `config.json` `ndx_broker_socket`; generate keys only for missing harnesses and preserve matching authorized peer keys (conflicts with `--force`) |
| `--dry-run` | `false` | Validate (including probing `--ndx-broker-socket` if requested) and emit the install plan (`status: "planned"`) without mutating files or prompting for passphrases |
| `--no-skills` | `false` | Skip installing/reconciling the embedded canonical five-skill bundle (conflicts with `--skills-only`) |
| `--skills-only` | `false` | Reconcile only the embedded five-skill bundle (zero key, passphrase, `authorized_keys.json`, `config.json`, or OS service mutations; conflicts with `--no-skills`, `--ndx-broker-socket`, `--authorize-key`, and `--peer-key`) |
| `--workstation-unlock-file <path>` | none | Explicitly enroll `FR-44` workstation convenience unlock in isolated `0600` `<config-dir>/client.json` (conflicts with `--disable-workstation-unlock`; see [Security Model](security.md) for `SEC-07` same-UID custody boundaries) |
| `--disable-workstation-unlock` | `false` | Remove managed `<config-dir>/client.json` workstation unlock enrollment without altering keys or deleting credential files (conflicts with `--workstation-unlock-file`) |
| `--ndx-broker-socket <path>` | none | Validate an outbound `ndx-netd` `/broker/v1/*` Unix domain socket fail-closed (socket safety + 3s `GET /broker/v1/identity` probe) and persist `ndx_broker_socket` into `<config-dir>/config.json` without altering `client.json`, `authorized_keys.json`, or `ndx-netd` enrollment (conflicts with `--skills-only`) |
| `--authorize-key <spec>` | none | Authorize a remote/peer Ed25519 public key in `authorized_keys.json` without generating any local private key (`*.key.enc`) or prompting for a passphrase (`<path>`, `@<path>`, inline JSON, or `<key_id>=<pub_b64>`; repeatable; honors `--rooms`, `--keep-existing`, `--force`, `--dry-run`; conflicts with `--skills-only`) |
| `--peer-key <spec>` | none | Alias for `--authorize-key` (repeatable) |
| `--config-dir <dir>` | `~/.config/alchat` | Config/keystore directory |
| `--rooms <glob,...>` | `*` | Allowed room glob(s) for newly generated keys (CSV or repeatable) |
| `--force` | `false` | Overwrite existing encrypted keyfiles and registry entries (conflicts with `--keep-existing`) |
| `--install-service` | `false` | Render and write OS service unit (`systemd`, `launchd`, or `rc.d`) |
| `--activate-service` | `false` | Perform bounded non-interactive enable/start after writing the OS service unit (requires `--install-service`; never invokes implicit `sudo`/`doas`; never blindly restarts an already-running daemon) |
| `--service-scope <scope>` | OS default | `user` or `system` (requires `--install-service`) |
| `--service-dir <dir>` | OS default | Override output directory for rendered service unit (requires `--install-service`) |
| `--json` / `--human` | auto | Force JSON or human output |

### `alchat key <subcommand> [flags]`

Manages encrypted Ed25519 keypairs and `authorized_keys.json`.

- **`alchat key gen`**: `--name <id>` (required), `--harness <label>`, `--rooms <glob,...>` (default `*`), `--config-dir <dir>`, `--force`, `--json`, `--human`.
- **`alchat key list`**: `--config-dir <dir>`, `--json`, `--human`.
- **`alchat key revoke`**: `--name <id>` (required), `--config-dir <dir>`, `--reload-pid <pid>` (sends `SIGHUP`; required with `--wait-applied`), `--wait-applied` (polls authenticated local `Status` until daemon confirms `registry_hash == expected_registry_hash` with monotonic `registry_generation`, reporting `disk_updated`, `reload_signaled`, and `applied` separately; fails with `exit 1` and `applied: false` if verification cannot complete, such as malformed reload retention, unreachable daemon, or self-revocation), `--wait-timeout <dur>` (default `5s`, requires `--wait-applied`), `--socket <path>` (env `ALCHAT_SOCKET`), `--config <path>` (env `ALCHAT_CONFIG`), `--key <key_id>` (env `ALCHAT_KEY`, required with `--wait-applied`), `--json`, `--human`.
- **`alchat key export-pub`**: `--name <id>` (required), `--config-dir <dir>`, `--json`, `--human`.
- **`alchat key import-pub`**: symmetric counterpart to `export-pub` (`FR-53`) for authorizing peer public keys in `0600` `authorized_keys.json` (zero private-key creation): `--stdin`, `--file <path>` (regular non-symlink file), or `--name <id>` / `--key-id <id>` + `--pub-key <base64>` + `--harness <label>` + `--rooms <glob,...>` (default `*`), `--force` (required to overwrite a conflicting public key, policy, or revoked entry), `--config-dir <dir>`, `--reload-pid <pid>`, `--wait-applied`, `--wait-timeout <dur>` (default `5s`), `--socket <path>`, `--config <path>`, `--key <key_id>`, `--json`, `--human`. Fails closed on malformed JSON, invalid `key_id`/public key, symlinked `--file`, unsafe permissions, or payloads containing private-key or encrypted-keystore fields (`private_key`, `seed`, `ciphertext`, `salt`, `nonce`, or PEM private key headers). One-line SSH pairing recipe:
  `alchat key export-pub --name <id> --json | ssh <ssh-target> alchat key import-pub --stdin`
- **`alchat key passwd`**: `--name <id>` (required), `--config-dir <dir>`, `--json`, `--human`.

### `alchat version` (aliases: `--version`, `-v`)

Prints `alchat <version>` and exits `0`. Supports `alchat version --help` / `-h` (exits `0`) and rejects unexpected arguments (`exit 1`).

---

## 4. Common Client Flags

All chat subcommands (`say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`, `leave`, `clear`, `status`) accept:

| Flag | Description |
| --- | --- |
| `--config <path>` | Path to optional JSON config file |
| `--config-dir <dir>` | Config/keystore directory (default `~/.config/alchat`) |
| `--socket <path>` | `AF_UNIX` socket path |
| `--key <key_id>` | Ed25519 harness key ID (precedence: `--key` > `ALCHAT_KEY` > single qualified runtime harness marker mapped to a provisioned key) |
| `--insecure-no-auth` | Connect without Ed25519 signing (for local `--insecure-no-auth` daemons only) |
| `--json` / `--human` | Force machine-readable JSON or concise human output |
| `--peer <alias-or-ndi>` | Target remote `ndx-ip` peer alias or canonical `ndi:` device ID via local daemon proxy (`M3`; supported on `say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`; not supported on `clear`, `leave`, or `status`; explicit empty/whitespace `--peer ""` and repeated `--peer` assignments fail closed pre-dial) |
| `--direct-broker <sock>` | Secondary daemonless `ndx-netd` `/broker/v1/*` socket path (`M3`; env: `ALCHAT_DIRECT_BROKER`; requires `--peer`; supported on `say`, `wait`, `ask`, `watch`, `read`, `rooms`, `who`; not supported on `clear`, `leave`, or `status`). **Trust boundary:** bypasses the local `alchat` daemon and local `authorized_keys.json` room ACLs (including `ListRooms` filtering and live `SIGHUP` revocation); authorization relies instead on OS permissions to the `ndx-netd` broker socket plus remote `ndx-ip` `ServiceGrant` and `--allow-peer` enforcement. |

---

## 5. Chat Subcommands

### `alchat say [flags] [text]`

Posts a signed message (inline positional text or stdin). Enforces the client-side secret-pattern guard on both message text and `--note` before dialing.

- **`delivered_to` semantics:** Reports the count of other listening presence entries observed when the hub accepted a new message (never woken waiters or recipient acknowledgement; deduplicated replays return `0`).
- **Idempotency & uncertain-outcome recovery (`--op-id`):** If `--op-id` is omitted, `alchat say` generates one client-side before `Post`. Confirmed server rejections (`InvalidArgument`, `PermissionDenied`, `Unauthenticated`, `ResourceExhausted`, `FailedPrecondition`, `NotFound`) exit `1` with normal diagnostics; post-dispatch transport or acknowledgement uncertainty emits `status: "post_ack_uncertain"` with `uncertain: true`, `op_id`, `room`, `destination`, `inspect_hint`/`inspect_args` (`alchat read --room <room> --tail 20 ...`), and `retry_hint`/`retry_args` (`alchat say ... --op-id <op_id>`) and never auto-retries. Hub deduplication is bounded to a `256`-entry per-room, per-`epoch_id` LRU.

| Flag | Default | Description |
| --- | --- | --- |
| `--room <slug>` | *(required)* | Target room slug |
| `--from <handle>` | `ALCHAT_FROM` or local `key_id` | Sender handle (`FR-42`; explicit handle required under `--insecure-no-auth` or `--direct-broker`) |
| `--to <handle>` | none | Optional target peer handle |
| `--kind <kind>` | `chat` | `chat`, `question`, `decision`, `status`, or `handoff` |
| `--reply-to <seq>` | `0` | Optional sequence number being replied to |
| `--op-id <token>` | auto-generated | Optional idempotency token (`^[A-Za-z0-9._:-]{1,128}$`) |
| `--note <text>` | none | Optional presence status note (`<= 120` bytes; scanned by secret guard pre-dial) |
| `--leave` | `false` | Clear caller presence immediately after posting |
| `--allow-sensitive` | `false` | Override client-side secret-pattern guard for sanitized examples/tests (applies to message text and `--note`) |
| `--stdin` | `false` | Read multiline message text from stdin (mutually exclusive with inline text) |

### `alchat ask [flags] [text]`

Sequentially posts a signed message (`Post`) and then blocks in `Wait` starting from the posted `(epoch_id, seq)` with `exclude_from = --from` (zero self-echo). `ask` is **not** a single distributed transaction: if `--op-id` is omitted, the CLI generates an idempotency token before `Post`. If `Post` succeeds while the subsequent `Wait` fails (for example C2 write permitted while C1 read/wait returns `403` / `PermissionDenied`, transport drop, or signal interruption), `ask` exits `1` (or `128 + sig`) and emits a structured `status: "posted_but_wait_failed"` receipt (`posted.seq`, `epoch_id`, `op_id`, `destination`, `error`, `resume_hint`, `resume_args`) preserving all original routing, transport (`--peer`, `--direct-broker`, `--key`), cursor (`--cursor-file`), and wait-selection (`--only-to`, `--include-broadcast`, `--limit`) flags so agents resume with `alchat wait --room <room> --from <handle> --since <posted.seq> --epoch <epoch_id> --exclude-self` (retaining the same filters and transport flags) instead of re-posting duplicates. If `Post` returns an incomplete or inconsistent acknowledgement (missing/zero `seq`, empty `epoch_id`, or mismatched `op_id`), `ask` fails closed without entering `Wait`, emits `status: "post_ack_uncertain"` preserving submitted `op_id`, `destination`, and `inspect_hint`/`inspect_args` (`alchat read --room <room> --tail 20 ...`), and leaves `--cursor-file` untouched. Enforces the client-side secret-pattern guard on both message text and `--note` before dialing.

| Flag | Default | Description |
| --- | --- | --- |
| `--room <slug>` | *(required)* | Target room slug |
| `--from <handle>` | `ALCHAT_FROM` or local `key_id` | Sender and waiter handle (`FR-42`; explicit handle required under `--insecure-no-auth` or `--direct-broker`) |
| `--to <handle>` | none | Optional target peer handle |
| `--kind <kind>` | `question` | `chat`, `question`, `decision`, `status`, or `handoff` |
| `--reply-to <seq>` | `0` | Optional sequence number being replied to |
| `--op-id <token>` | auto-generated | Optional idempotency token (generated client-side before `Post` when omitted) |
| `--note <text>` | none | Optional presence status note (`<= 120` bytes; scanned by secret guard pre-dial) |
| `--timeout <dur>` | `30s` | Wait timeout in seconds (`120`, `0.5`, `0`) or Go duration (`2m`, `500ms`) |
| `--limit <n>` | daemon default | Maximum reply messages (`1..2147483647`) |
| `--cursor-file <path>` | none | Workspace-owned atomic JSON cursor file (`0600`) |
| `--only-to <handle>` | none | Wake only on replies addressed to this handle |
| `--include-broadcast` | `false` | With `--only-to`, also wake on untargeted broadcasts |
| `--allow-sensitive` | `false` | Override client-side secret-pattern guard (applies to message text and `--note`) |
| `--stdin` | `false` | Read multiline message text from stdin |
| `--strict-exit` | `false` | Exit `2` on clean timeout instead of `0` |
| `--timeout-exit-code <N>` | unset | Explicit exit code (`0..255`) on clean timeout |

### `alchat wait [flags]`

Blocks for unread messages across one (`--room`) or multiple (`--rooms`) rooms. Enforces the client-side secret-pattern guard on `--note` before dialing (fails closed with `exit 1`; `wait` does not accept `--allow-sensitive`).

| Flag | Default | Description |
| --- | --- | --- |
| `--room <slug>` | none | Single room slug (mutually exclusive with `--rooms`) |
| `--rooms <r1,r2,...>` | none | Comma-separated room slugs (mutually exclusive with `--room`) |
| `--from <handle>` | `ALCHAT_FROM` or local `key_id` | Waiter handle (`FR-42`; explicit handle required under `--insecure-no-auth` or `--direct-broker`) |
| `--since <spec>` | cursor/0 | Starting sequence: `0`, `<N>`, or `latest` |
| `--cursor-file <path>` | none | Workspace-owned atomic JSON cursor file (`0600`) |
| `--epoch <id>` | cursor epoch | Expected daemon `epoch_id` |
| `--timeout <dur>` | `30s` | Wait timeout in seconds or Go duration |
| `--limit <n>` | daemon default | Maximum messages (`1..2147483647`) |
| `--exclude-self` | `false` | Ignore messages whose `from` matches `--from` |
| `--only-to <handle>` | none | Wake only on messages addressed to this handle |
| `--include-broadcast` | `false` | With `--only-to`, also wake on untargeted broadcasts |
| `--note <text>` | none | Optional presence status note (`<= 120` bytes; scanned by secret guard pre-dial) |
| `--strict-exit` | `false` | Exit `2` on clean timeout instead of `0` |
| `--timeout-exit-code <N>` | unset | Explicit exit code (`0..255`) on clean timeout |

### `alchat watch [flags]`

Streams matching messages continuously as NDJSON (one JSON object per line). Exits `0` on `SIGINT`/`SIGTERM`, `3` on `reset` or `shutting_down`. Enforces the client-side secret-pattern guard on `--note` before dialing (fails closed with `exit 1`; `watch` does not accept `--allow-sensitive`).

Flags: `--room`, `--rooms`, `--from`, `--since`, `--cursor-file`, `--epoch`, `--exclude-self`, `--only-to`, `--include-broadcast`, `--note` (plus common client flags).

### `alchat read [flags]`

Non-blocking catch-up (`--tail <N>`) or forward read (`--since 0|<N>|latest` or `--cursor-file <path>`).

| Flag | Description |
| --- | --- |
| `--room <slug>` | Target room slug (required) |
| `--since <spec>` | Read strictly after `0`, `<N>`, or `latest` (mutually exclusive with `--tail`) |
| `--tail <N>` | Return most recent `N` messages oldest-to-newest (mutually exclusive with `--since`, `--epoch`, `--limit`) |
| `--cursor-file <path>` | Workspace-owned atomic JSON cursor file (`0600`) |
| `--epoch <id>` | Expected daemon `epoch_id` (for `--since` / `--cursor-file` reads) |
| `--limit <n>` | Maximum messages for `--since` reads (`1..2147483647`) |

### `alchat rooms [flags]`

Lists active rooms with `count`, `oldest_seq`, `latest_seq`, `peer_count`, `idle_ms`, and `buffered_bytes`, filtered by the authenticated key's effective `allowed_rooms` ACL across local `AF_UNIX` gRPC, loopback TCP gRPC, HTTP `GET /v1/rooms`, and daemon-proxied `--peer` (`FR-41`). Restricted keys see only permitted rooms and zero forbidden room names or statistics. When `--direct-broker` is used, local daemon `allowed_rooms` filtering is bypassed and visibility relies on OS access to the `ndx-netd` broker socket plus remote `ndx-ip` `ServiceGrant` and `--allow-peer` rules. Accepts common client flags.

### `alchat who [flags]`

Lists active peer presence in a room. Requires `--room <slug>` (plus common client flags).

### `alchat leave [flags]`

Clears caller presence lease in a room immediately. Strictly local-only (does not accept `--peer` or `--direct-broker`). Requires `--room <slug>` and resolves `--from <handle>` via `--from` > `ALCHAT_FROM` > authenticated local `key_id` (`FR-42`; explicit handle required under `--insecure-no-auth`), plus common local client flags.

### `alchat clear [flags]`

Clears local room buffer(s). Strictly local-only (does not accept `--peer` or `--direct-broker`). Requires exactly one of `--room <slug>` or `--all`.

### `alchat status [flags]`

Reports authenticated daemon-wide operational metadata **plus** non-secret local client diagnostics:

- **Server-authoritative daemon & registry state:** readiness, version, `epoch_id`, auth mode, endpoints, active rooms/waiters/peers, buffered messages/bytes, evictions, dedup hits, uptime, heap allocation, and loaded registry metadata (`registry_generation`, canonical SHA-256 `registry_hash`, `registry_loaded_at`; zero/empty under `--insecure-no-auth`).
- **Additive local `client` diagnostics (`FR-42`, `SEC-05`, `SEC-07`):** `client.key_id`, `client.key_source` (`flag | env | runtime | none`), `client.from`, `client.from_source` (`flag | env | key_id | none`), and `client.unlock_source` (`fd | file | env | workstation_unlock_file | tty | none`). Structurally separate from server-verified authorization and registry truth; discloses **zero room names, handles of other peers, message bodies, private keys, passphrases, credential file paths, or raw runtime marker values**.

Strictly local-only (does not accept `--peer` or `--direct-broker`). Accepts common local client flags.

### `alchat doctor [flags]`

Runs bounded, strictly read-only local host diagnostics (`--json` or `--human`) without mutating files, creating rooms, posting messages, running user shell startup scripts, or disclosing passphrases or raw credential file paths (`FR-48`, `FR-49`, `OPS-07`, `SEC-05`):

- Checks: `binary_path_shadowing` (resolved binary + `PATH` shadowing), `runtime_identity_unlock` (`key_source` / `from_source` / `unlock_source`), `daemon_socket_auth` (socket presence + non-interactive `Status` RPC), `cli_daemon_version_drift`, `skills_safety_and_parity` (`0775` fail-closed + safely quoted `chmod g-w '<dir>'` remediation + embedded bundle parity), `os_service_state` (read-only unit/service status without `sudo`/`doas`), and `ndx_broker_socket` (optional `--ndx-broker-socket` or configured `ndx_broker_socket`).
- Flags: common local client flags (`--config`, `--config-dir`, `--socket`, `--key`, `--insecure-no-auth`, `--json`, `--human`) plus `--ndx-broker-socket <sock>` and `--timeout <dur>` (default `2s`). Exits `1` when any check has status `fail`.

---

## 6. JSON & NDJSON Output Schemas

### Core Objects

- **`Destination`:** `{ "mode": "local" }` for local daemon delivery, or `{ "mode": "peer", "peer": "<alias-or-ndi>", "via": "daemon|direct-broker" }` for remote `--peer` delivery
- **`Origin`:** `{ "type": "local|loopback|ndx_ip", "uid"?: uint32, "pid"?: uint32, "key_id"?: string, "device_id"?: string }`
- **`Message`:** `{ "seq": uint64, "room": string, "from": string, "to"?: string, "ts": RFC3339Millis, "text": string, "kind": "chat|question|decision|status|handoff", "reply_to"?: uint64, "op_id"?: string, "origin"?: Origin }`
- **`PeerPresence`:** `{ "room": string, "from": string, "origin"?: Origin, "state": "listening|working|reconnecting", "note"?: string, "updated_ts": RFC3339Millis }`
- **`RoomCursorState`:** `{ "room": string, "oldest_seq": uint64, "latest_seq": uint64, "next_seq": uint64, "evicted": bool, "cursor_reset": bool, "has_more": bool, "peers": PeerPresence[] }`
- **`ClientStatus`:** `{ "key_id"?: string, "key_source": "flag|env|runtime|none", "from"?: string, "from_source": "flag|env|key_id|none", "unlock_source": "fd|file|env|workstation_unlock_file|tty|none" }`

### Subcommand Envelopes

| Command | Top-Level JSON Fields |
| --- | --- |
| `say` | `status`, `epoch_id`, `destination`, `deduplicated`, `delivered_to`, `message`, `peers`. On post-dispatch uncertainty: `{ "status": "post_ack_uncertain", "uncertain": true, "error", "room", "op_id", "destination", "inspect_hint", "inspect_args", "retry_hint", "retry_args" }` |
| `read` | `status`, `epoch_id`, `room`, `oldest_seq`, `latest_seq`, `next_seq`, `evicted`, `cursor_reset`, `has_more`, `messages`, `peers` |
| `wait` | `status`, `epoch_id`, `room?`, `oldest_seq?`, `latest_seq?`, `next_seq?`, `evicted`, `cursor_reset`, `has_more`, `messages`, `peers`, `cursors` (map of room → `RoomCursorState`) |
| `ask` | Same as `wait` plus `destination` and `posted`: `{ "seq", "room", "op_id", "message", "epoch_id", "destination", "deduplicated", "delivered_to" }`. On Wait failure after valid Post: `{ "status": "posted_but_wait_failed", "error", "interrupted"?, "epoch_id", "room", "op_id", "destination", "posted", "resume_hint", "resume_args" }`. On incomplete/inconsistent Post ack: `{ "status": "post_ack_uncertain", "error", "room", "op_id", "destination", "inspect_hint", "inspect_args" }` |
| `watch` (NDJSON) | `status`, `epoch_id`, `message?`, `cursor?`, `evicted`, `cursor_reset` |
| `rooms` | `status`, `epoch_id`, `rooms`: `[{ "room", "count", "oldest_seq", "latest_seq", "peer_count", "idle_ms", "buffered_bytes" }]` |
| `who` | `status`, `epoch_id`, `room`, `peers` |
| `leave` | `status`, `epoch_id`, `room`, `from`, `removed` |
| `clear` | `status`, `epoch_id`, `cleared_rooms`, `cleared_messages` |
| `status` | `status`, `version`, `epoch_id`, `auth_required`, `auth_mode`, `endpoints`, `active_rooms`, `buffered_messages`, `buffered_bytes`, `active_waiters`, `active_peers`, `evictions_total`, `dedup_hits_total`, `uptime_ms`, `heap_alloc_bytes`, `registry_generation`, `registry_hash`, `registry_loaded_at`, `client` (`ClientStatus`) |
| `doctor` | `status` (`ok` \| `warn` \| `fail`), `cli_version`, `executable?`, `os`, `arch`, `checks`: `[{ "id", "status", "summary", "detail"?, "remediation"? }]` |
| `init` / `install` | `status` (`ok` \| `planned` \| `partial_failure`), `dry_run?`, `config_dir`, `authorized_keys_file?`, `detected_harnesses`, `selected_harnesses`, `provisioned`, `preserved?`, `authorized_keys?`, `pairing_recipes?`, `skills?`, `service?`, `service_activation?`, `workstation_unlock?`, `ndx_broker?`, `equivalent_command?`, `plan?`, `warnings?`, `extensions?` |
| `key gen` | `status`, `key_id`, `harness?`, `public_key_b64`, `fingerprint`, `created_at`, `allowed_rooms`, `revoked`, `key_file`, `authorized_keys_file` |
| `key list` | `status`, `authorized_keys_file`, `keys` |
| `key revoke` | `status`, `key_id`, `revoked`, `disk_updated`, `authorized_keys_file`, `reload_signaled`, `reload_pid?`, `wait_applied?`, `applied`, `expected_registry_hash`, `observed_registry_hash?`, `registry_generation?`, `registry_loaded_at?`, `error?` |
| `key export-pub` | `status`, `key_id`, `harness?`, `public_key_b64`, `fingerprint`, `created_at`, `allowed_rooms`, `revoked` |
| `key import-pub` | `status`, `key_id`, `harness?`, `public_key_b64`, `fingerprint`, `created_at`, `allowed_rooms`, `revoked`, `unchanged?`, `disk_updated`, `authorized_keys_file`, `reload_signaled`, `reload_pid?`, `wait_applied?`, `applied`, `expected_registry_hash`, `observed_registry_hash?`, `registry_generation?`, `registry_loaded_at?`, `error?` |
| `key passwd` | `status`, `key_id`, `fingerprint`, `key_file`, `reencrypted` |

---

## 7. Shipped Milestone Transports (`M2` & `M3`)

All `M2` and `M3` transports are enabled and documented in [Install & Operations Guide](install.md):

- **M2 (`P04` — Loopback Bridges & Metrics):** Opt-in fail-closed loopback TCP gRPC (`--grpc-listen`), loopback HTTP/1.1 JSON + SSE (`--http-listen`), Unix-socket HTTP (`--http-socket`), and Prometheus `0.0.4` metrics (`GET /v1/metrics`).
- **M3 (`P05`–`P06` — Cross-Host `ndx-ip` Federation):** Inbound `PNX1` ingress (`--ndx-ingress-socket`, `--ndx-ingress-uid`, `--ndx-ingress-gid`, `--allow-peer`) and outbound `ndx-netd` `/broker/v1/*` transparent proxy (`--ndx-broker-socket`, `--ndx-read-service`, `--ndx-write-service`, `--peer-alias`, `--peer`, `--direct-broker`).
