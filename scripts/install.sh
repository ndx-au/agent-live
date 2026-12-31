#!/bin/sh
# Thin, portable POSIX /bin/sh remote-SSH installer & safe uninstaller for alchat (agent-live).
#
# Responsibility boundary (FR-34, FR-43, FR-45, FR-47, FR-48, FR-50, OPS-04..07, SEC-06..07):
#   Install:
#     1. Fetch or read release archive + SHA256SUMS.txt
#     2. Strictly verify SHA-256 digest before extraction or installation (fail closed)
#     3. Atomically install the static alchat binary into --bin-dir (no silent sudo/doas)
#     4. Cache version-locked .chat-init/{README.md,AGENTS.md} into <config-dir>/chat-init/
#     5. Surface absolute path, Debian /etc/profile login-shell PATH guidance, and
#        preceding binary shadowing warnings, then hand off directly to `alchat init "$@"`
#   Uninstall (--uninstall / --remove):
#     1. Fail closed without silent sudo/doas if binary path is unwritable
#     2. Layer 2 best-effort pre-stop room/peer notice (non-interactive unlock only,
#        never prompting for passphrases) + bounded --grace, falling back cleanly
#        to Layer 1 daemon SIGTERM shutting_down drain
#     3. Stop/remove user OS services or emit OS-native system-service teardown commands
#     4. Remove --bin-dir/alchat, unmodified <config-dir>/chat-init/, and unmodified
#        manifest-tracked skills (preserving local modifications and legacy alchat/)
#     5. Preserve <config-dir> keys/registries/client config unless --purge-config
#
# Zero wizard, keygen, passphrase, or cryptographic signing logic lives here.

set -eu

DEFAULT_REPO="ndx-au/agent-live"
SELF_SCRIPT=$0
VERSION=""
VERSION_SET=0
FROM_DIR=""
FROM_DIR_SET=0
BIN_DIR=""
BIN_DIR_SET=0
CONFIG_DIR=""
CONFIG_DIR_SET=0
REPO="$DEFAULT_REPO"
REPO_SET=0
REMOTE_TARGET=""
REMOTE_SET=0
PAIR_REMOTE_TARGET=""
PAIR_REMOTE_SET=0
BINARY_ONLY=0
DRY_RUN=0
UNINSTALL=0
GRACE="3"
GRACE_SET=0
NO_NOTIFY=0
PURGE_CONFIG=0

STAGE_DIR=""
INSTALL_TMP=""
TARGET_OS=""
TARGET_ARCH=""
TARGET_PLATFORM=""
EXPECTED_SHA256=""
ACTUAL_SHA256=""
ARCHIVE_SHA256=""
SHADOW_PRECEDING=""
SHADOW_TRAILING=""
ARCHIVE_STEM=""
ARCHIVE_NAME=""
EXTRACT_DIR=""
EXTRACTED_BIN=""
INSTALLED_BIN=""
ABS_BIN_DIR=""
IN_PATH=0

usage() {
    cat <<'EOF'
Usage:
  Install / Upgrade (local):
    sh install.sh --version <tag> [installer options] [--] [alchat init flags...]

  Remote Install / Public-Key-Only Pairing over SSH:
    sh install.sh --remote <ssh-target> --version <tag> [installer options] [--] [alchat init flags...]
    sh install.sh --pair-remote <ssh-target> --version <tag> [installer options] [--] [alchat init flags...]

  Uninstall / Remove:
    sh install.sh --uninstall [uninstall options]
    sh install.sh --remove [uninstall options]

Thin portable POSIX installer and uninstaller for alchat (agent-live).
Downloads (or reads from --from-dir) a release archive, verifies SHA256SUMS.txt
before extraction, installs the alchat binary atomically, caches version-locked
.chat-init templates into <config-dir>/chat-init/, and hands off to `alchat init`.

Install options (parsed before `--`):
  --version <tag>          Pinned release tag (e.g. v0.1.0). Required for install;
                           rejects 'dev' and unsafe characters.
  --remote <ssh-target>    Install SHA-256 verified binary and run `alchat init`
                           on <ssh-target> over SSH without copying local
                           encrypted private keys or passphrases.
  --pair-remote <target>   Install/verify binary on <target>, initialize remote
                           and local harnesses, and exchange public keys ONLY
                           (`alchat key export-pub` -> `alchat key import-pub`)
                           with zero private-key or passphrase transfer over SSH.
  --from-dir <dir>         Install offline from a local directory containing
                           alchat_<tag>_<os>_<arch>.tar.gz and SHA256SUMS.txt.
  --bin-dir <dir>          Target directory for the alchat binary
                           (default: $HOME/.local/bin). Never invokes sudo/doas
                           silently; fails closed with remediation if unwritable.
  --config-dir <dir>       Config/cache directory (default: ${ALCHAT_CONFIG_DIR:-$HOME/.config/alchat}).
  --repo <owner/repo>      GitHub repository for release downloads
                           (default: ndx-au/agent-live).
  --binary-only            Verify and install the alchat binary (and .chat-init cache)
                           without running `alchat init` (local or --remote only).
  --dry-run                Preview install, remote pairing, or uninstall actions
                           without mutating disk or dialing ssh.
  -h, --help               Show this help message and exit.
  --                       Stop parsing installer options and forward all remaining
                           arguments verbatim to `alchat init`.

Uninstall options (`--uninstall` or `--remove` alias):
  --uninstall, --remove    Remove installed binary, unmodified cached .chat-init/,
                           unmodified manifest-tracked skills, and user OS service
                           units while preserving <config-dir> keys/config by default.
  --bin-dir <dir>          Binary directory to remove alchat from (default: $HOME/.local/bin).
  --config-dir <dir>       Config directory (default: ${ALCHAT_CONFIG_DIR:-$HOME/.config/alchat}).
  --grace <secs>           Seconds to wait after Layer 2 pre-stop notice (default: 3; 0 = immediate).
  --no-notify              Skip Layer 2 pre-stop notice (rely on Layer 1 SIGTERM shutting_down).
  --purge-config           Explicitly delete <config-dir> (keys, registries, client config).
                           NEVER implied by --uninstall or --remove.
  --dry-run                Show active rooms/peers (when reachable) and planned removals
                           without deleting files or stopping services.

Examples:
  # Interactive SSH TTY install + guided `alchat init`
  sh install.sh --version v0.1.0

  # Unattended scripted install from verified local/copied artifacts
  sh install.sh --version v0.1.0 --from-dir ./release -- \
    --non-interactive --harnesses codex --json

  # Remote SSH install + non-interactive remote harness init (zero local key copy)
  sh install.sh --remote alice@host-b --version v0.1.0 -- \
    --non-interactive --all-detected --keep-existing --json

  # Pair local host and remote SSH host using public keys ONLY
  sh install.sh --pair-remote alice@host-b --version v0.1.0 -- \
    --non-interactive --all-detected --keep-existing

  # Preview uninstall cleanly without modifying files
  sh install.sh --uninstall --dry-run

  # Uninstall binary/skills/user-service while preserving ~/.config/alchat/
  sh install.sh --uninstall
EOF
}

die() {
    printf 'alchat-install: error: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'alchat-install: warning: %s\n' "$1" >&2
}

cleanup() {
    if [ -n "${INSTALL_TMP:-}" ]; then
        if [ -e "$INSTALL_TMP" ] || [ -L "$INSTALL_TMP" ]; then
            rm -f "$INSTALL_TMP" 2>/dev/null || true
        fi
        INSTALL_TMP=""
    fi
    if [ -n "${STAGE_DIR:-}" ]; then
        if [ -d "$STAGE_DIR" ]; then
            rm -rf "$STAGE_DIR" 2>/dev/null || true
        fi
        STAGE_DIR=""
    fi
}

on_signal() {
    cleanup
    exit 130
}

trap cleanup EXIT
trap on_signal INT TERM

validate_version() {
    _ver=$1
    case "$_ver" in
        ""|[Dd][Ee][Vv]|-*|.*|*..*|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
            die "invalid --version tag '$_ver': must be a pinned release tag (not 'dev', no path separators or unsafe characters)"
            ;;
    esac
}

validate_repo() {
    _repo=$1
    case "$_repo" in
        */*/*)
            die "invalid --repo '$_repo': expected <owner>/<repo>"
            ;;
        */*)
            ;;
        *)
            die "invalid --repo '$_repo': expected <owner>/<repo>"
            ;;
    esac
    _owner=${_repo%%/*}
    _name=${_repo#*/}
    case "$_owner" in
        ""|.|..|*..*|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-]*)
            die "invalid --repo '$_repo': invalid owner component"
            ;;
    esac
    case "$_name" in
        ""|.|..|*..*|*[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-]*)
            die "invalid --repo '$_repo': invalid repository component"
            ;;
    esac
}

validate_grace() {
    _g=$1
    case "$_g" in
        ""|*[!0123456789]*)
            die "invalid --grace '$_g': must be a non-negative integer"
            ;;
    esac
}

check_no_newlines() {
    _val=$1
    _label=$2
    _nl=$(printf '\n_')
    _nl=${_nl%_}
    case "$_val" in
        *"$_nl"*) die "$_label must not contain newline characters" ;;
    esac
}

validate_ssh_target() {
    _target=$1
    check_no_newlines "$_target" "ssh target"
    [ -n "$_target" ] || die "SSH target must be non-empty"
    case "$_target" in
        -*)
            die "invalid SSH target '$_target': must not start with '-'"
            ;;
        .|..|*..*)
            die "invalid SSH target '$_target': unsafe path sequence"
            ;;
        *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@:-]*)
            die "invalid SSH target '$_target': contains unsafe characters or whitespace"
            ;;
    esac
    case "$_target" in
        *@*)
            _user=${_target%%@*}
            _host=${_target#*@}
            if [ -z "$_user" ] || [ -z "$_host" ]; then
                die "invalid SSH target '$_target': expected <user>@<host>"
            fi
            case "$_host" in
                *@*) die "invalid SSH target '$_target': multiple '@' characters" ;;
            esac
            case "$_user" in
                -*|*:*) die "invalid SSH target '$_target': invalid user component" ;;
            esac
            case "$_host" in
                -*|.|..) die "invalid SSH target '$_target': invalid host component" ;;
            esac
            ;;
    esac
}

shell_quote() {
    printf "'"
    printf '%s' "$1" | sed "s/'/'\\\\''/g"
    printf "'"
}

map_target_platform() {
    _raw_os=$1
    _raw_arch=$2

    case "$_raw_os" in
        Linux)   TARGET_OS="linux" ;;
        Darwin)  TARGET_OS="darwin" ;;
        OpenBSD) TARGET_OS="openbsd" ;;
        *)
            die "unsupported operating system: $_raw_os (supported: Linux, Darwin, OpenBSD)"
            ;;
    esac

    case "$_raw_arch" in
        x86_64|amd64)  TARGET_ARCH="amd64" ;;
        arm64|aarch64) TARGET_ARCH="arm64" ;;
        *)
            die "unsupported CPU architecture: $_raw_arch (supported: x86_64/amd64, arm64/aarch64)"
            ;;
    esac

    TARGET_PLATFORM="${TARGET_OS}_${TARGET_ARCH}"
    case "$TARGET_PLATFORM" in
        linux_amd64|linux_arm64|darwin_arm64|darwin_amd64|openbsd_amd64)
            ;;
        *)
            die "unsupported release target: $TARGET_PLATFORM (supported: linux_amd64, linux_arm64, darwin_arm64, darwin_amd64, openbsd_amd64)"
            ;;
    esac
}

detect_target() {
    _raw_os=$(uname -s 2>/dev/null || printf '%s' "unknown")
    _raw_arch=$(uname -m 2>/dev/null || printf '%s' "unknown")
    map_target_platform "$_raw_os" "$_raw_arch"
}

download_file() {
    _url=$1
    _dest=$2

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 -o "$_dest" "$_url" || \
            die "failed to download $_url via curl"
        return 0
    fi

    if command -v wget >/dev/null 2>&1; then
        if wget --help 2>&1 | grep -q -- '--https-only'; then
            wget -q --https-only --secure-protocol=TLSv1_2 -O "$_dest" "$_url" || \
                die "failed to download $_url via wget"
        else
            wget -q -O "$_dest" "$_url" || \
                die "failed to download $_url via wget"
        fi
        return 0
    fi

    if [ "$TARGET_OS" = "openbsd" ] && command -v ftp >/dev/null 2>&1; then
        ftp -V -o "$_dest" "$_url" || \
            die "failed to download $_url via ftp"
        return 0
    fi

    die "no supported HTTPS downloader found (install curl or wget, or copy artifacts locally and use --from-dir)"
}

lookup_expected_sha256() {
    _sums_file=$1
    _target_name=$2
    _found_count=0
    _found_hash=""
    _cr=$(printf '\r')
    _tab=$(printf '\t')

    if [ ! -f "$_sums_file" ] || [ ! -r "$_sums_file" ]; then
        die "checksum verification failed: missing or unreadable SHA256SUMS.txt"
    fi

    while IFS= read -r _line || [ -n "$_line" ]; do
        _line=${_line%"$_cr"}
        while :; do
            case "$_line" in
                " "*)     _line=${_line#" "} ;;
                "$_tab"*) _line=${_line#"$_tab"} ;;
                *) break ;;
            esac
        done
        case "$_line" in
            ""|\#*) continue ;;
        esac

        _hash=${_line%%" "*}
        _hash=${_hash%%"$_tab"*}
        _file=${_line#"$_hash"}

        case "$_file" in
            " "*|"$_tab"*) ;;
            *) continue ;;
        esac

        while :; do
            case "$_file" in
                " "*)     _file=${_file#" "} ;;
                "$_tab"*) _file=${_file#"$_tab"} ;;
                *) break ;;
            esac
        done

        # Strip optional binary-mode '*' marker emitted by sha256sum/shasum.
        case "$_file" in
            "*"*) _file=${_file#"*"} ;;
        esac

        if [ "$_file" = "$_target_name" ]; then
            _found_count=$((_found_count + 1))
            _found_hash=$_hash
        fi
    done < "$_sums_file"

    if [ "$_found_count" -eq 0 ]; then
        die "checksum verification failed: no SHA256SUMS.txt entry for '$_target_name'"
    fi
    if [ "$_found_count" -gt 1 ]; then
        die "checksum verification failed: duplicate SHA256SUMS.txt entries for '$_target_name'"
    fi

    _found_hash=$(printf '%s' "$_found_hash" | tr 'ABCDEF' 'abcdef')
    case "$_found_hash" in
        *[!0123456789abcdef]*)
            die "checksum verification failed: malformed SHA-256 digest in SHA256SUMS.txt for '$_target_name'"
            ;;
    esac
    if [ "${#_found_hash}" -ne 64 ]; then
        die "checksum verification failed: invalid SHA-256 digest length in SHA256SUMS.txt for '$_target_name'"
    fi

    EXPECTED_SHA256=$_found_hash
}

compute_sha256() {
    _dir=$1
    _base=$2
    _out=""
    _tab=$(printf '\t')

    if command -v sha256sum >/dev/null 2>&1; then
        _out=$(cd "$_dir" && sha256sum "$_base") || die "sha256sum failed on $_base"
    elif command -v shasum >/dev/null 2>&1; then
        _out=$(cd "$_dir" && shasum -a 256 "$_base") || die "shasum -a 256 failed on $_base"
    elif command -v sha256 >/dev/null 2>&1; then
        if _out=$(cd "$_dir" && sha256 -q "$_base" 2>/dev/null); then
            :
        elif _out=$(cd "$_dir" && sha256 -r "$_base" 2>/dev/null); then
            :
        else
            die "sha256 failed on $_base"
        fi
    else
        die "no supported SHA-256 tool found (need sha256sum, shasum, or OpenBSD sha256)"
    fi

    _actual=${_out%%" "*}
    _actual=${_actual%%"$_tab"*}
    _actual=$(printf '%s' "$_actual" | tr 'ABCDEF' 'abcdef')
    case "$_actual" in
        *[!0123456789abcdef]*)
            die "checksum verification failed: unexpected digest format from SHA-256 tool"
            ;;
    esac
    if [ "${#_actual}" -ne 64 ]; then
        die "checksum verification failed: unexpected digest length from SHA-256 tool"
    fi

    ACTUAL_SHA256=$_actual
}

path_contains_dir() {
    _needle=$1
    _haystack=${PATH:-}
    case ":${_haystack}:" in
        *":${_needle}:"*|*":${_needle}/:"*) return 0 ;;
        *) return 1 ;;
    esac
}

# Scan PATH for other `alchat` executables, separating those that precede
# $1 (shadowing it) from those that follow it.
scan_path_shadows() {
    _target_dir=${1%/}
    [ -n "$_target_dir" ] || _target_dir="/"
    SHADOW_PRECEDING=""
    SHADOW_TRAILING=""
    _seen_target=0
    _seen_paths="|"
    _old_ifs=$IFS
    IFS=:
    for _entry in ${PATH:-}; do
        [ -n "$_entry" ] || _entry="."
        _clean=${_entry%/}
        [ -n "$_clean" ] || _clean="/"
        if [ -d "$_clean" ]; then
            _abs=$(cd "$_clean" 2>/dev/null && pwd) || _abs=$_clean
            case "$_abs" in
                /) ;;
                *) _abs=${_abs%/} ;;
            esac
        else
            _abs=$_clean
        fi
        if [ "$_abs" = "$_target_dir" ]; then
            _seen_target=1
            continue
        fi
        if [ "$_abs" = "/" ]; then
            _cand="/alchat"
        else
            _cand="${_abs}/alchat"
        fi
        if [ -f "$_cand" ] && [ -x "$_cand" ]; then
            case "$_seen_paths" in
                *"|${_cand}|"*) continue ;;
            esac
            _seen_paths="${_seen_paths}${_cand}|"
            if [ "$_seen_target" -eq 0 ]; then
                if [ -z "$SHADOW_PRECEDING" ]; then
                    SHADOW_PRECEDING=$_cand
                else
                    SHADOW_PRECEDING="${SHADOW_PRECEDING}, ${_cand}"
                fi
            else
                if [ -z "$SHADOW_TRAILING" ]; then
                    SHADOW_TRAILING=$_cand
                else
                    SHADOW_TRAILING="${SHADOW_TRAILING}, ${_cand}"
                fi
            fi
        fi
    done
    IFS=$_old_ifs
}

fail_unwritable_bin_dir() {
    _bad_dir=$1
    _from_hint=""
    if [ "$FROM_DIR_SET" -eq 1 ]; then
        _from_hint=" --from-dir \"$FROM_DIR\""
    fi
    cat >&2 <<EOF
alchat-install: error: target bin directory is not writable: ${_bad_dir}
alchat-install never invokes sudo or doas automatically.

Choose one of these safe options:
  1. Install to your user-writable bin directory (recommended):
       sh install.sh --version ${VERSION}${_from_hint} --bin-dir "\$HOME/.local/bin"
  2. Or install only the verified binary into ${_bad_dir} with explicit elevation,
     then run alchat init as your normal user:
       sudo sh install.sh --version ${VERSION}${_from_hint} --bin-dir "${_bad_dir}" --binary-only && "${_bad_dir}/alchat" init
       doas sh install.sh --version ${VERSION}${_from_hint} --bin-dir "${_bad_dir}" --binary-only && "${_bad_dir}/alchat" init
EOF
    exit 1
}

fail_unwritable_uninstall_dir() {
    _bad_dir=$1
    cat >&2 <<EOF
alchat-uninstall: error: target bin directory is not writable: ${_bad_dir}
alchat-uninstall never invokes sudo or doas automatically.

Run with explicit elevation for system directories, for example:
  sudo sh scripts/install.sh --uninstall --bin-dir "${_bad_dir}" --config-dir "${CONFIG_DIR}"
  doas sh scripts/install.sh --uninstall --bin-dir "${_bad_dir}" --config-dir "${CONFIG_DIR}"
EOF
    exit 1
}

resolve_default_config_dir() {
    if [ "$CONFIG_DIR_SET" -eq 1 ]; then
        return 0
    fi
    if [ -n "${ALCHAT_CONFIG_DIR:-}" ]; then
        CONFIG_DIR=$ALCHAT_CONFIG_DIR
        return 0
    fi
    if [ -n "${HOME:-}" ]; then
        case "$HOME" in
            /) CONFIG_DIR="/.config/alchat" ;;
            *) CONFIG_DIR="${HOME%/}/.config/alchat" ;;
        esac
    fi
}

# Read recorded sha256 for a file inside <config-dir>/chat-init/.manifest.sha256.
lookup_chat_init_manifest_hash() {
    _manifest=$1
    _fname=$2
    [ -f "$_manifest" ] && [ ! -L "$_manifest" ] || return 1
    _cr=$(printf '\r')
    while IFS= read -r _mline || [ -n "$_mline" ]; do
        _mline=${_mline%"$_cr"}
        case "$_mline" in
            ""|\#*) continue ;;
        esac
        _mh=${_mline%%"  "*}
        _mf=${_mline#*"  "}
        if [ "$_mf" = "$_fname" ]; then
            printf '%s' "$_mh"
            return 0
        fi
    done < "$_manifest"
    return 1
}

# Cache .chat-init/{README.md,AGENTS.md} from the verified release archive into
# <config-dir>/chat-init/, preserving any locally modified files.
cache_chat_init_templates() {
    _src_dir=$1
    _cfg_dir=$2

    [ -n "$_cfg_dir" ] || return 0
    [ -d "$_src_dir" ] || return 0
    [ -f "${_src_dir}/README.md" ] && [ -f "${_src_dir}/AGENTS.md" ] || return 0

    if [ -L "$_cfg_dir" ]; then
        warn "config directory is a symlink, skipping .chat-init cache: $_cfg_dir"
        return 0
    fi
    if [ -e "$_cfg_dir" ] && [ ! -d "$_cfg_dir" ]; then
        warn "config path is not a directory, skipping .chat-init cache: $_cfg_dir"
        return 0
    fi
    if [ ! -d "$_cfg_dir" ]; then
        mkdir -p "$_cfg_dir" 2>/dev/null || {
            warn "cannot create config directory for .chat-init cache: $_cfg_dir"
            return 0
        }
        chmod 0700 "$_cfg_dir" 2>/dev/null || true
    fi

    _dst_dir="${_cfg_dir%/}/chat-init"
    if [ -L "$_dst_dir" ] || { [ -e "$_dst_dir" ] && [ ! -d "$_dst_dir" ]; }; then
        warn "unsafe chat-init cache path, skipping: $_dst_dir"
        return 0
    fi
    if [ ! -d "$_dst_dir" ]; then
        mkdir -p "$_dst_dir" 2>/dev/null || {
            warn "cannot create chat-init cache directory: $_dst_dir"
            return 0
        }
        chmod 0755 "$_dst_dir" 2>/dev/null || true
    fi

    _manifest="${_dst_dir}/.manifest.sha256"
    _new_manifest=""
    for _tmpl in README.md AGENTS.md; do
        _src_file="${_src_dir}/${_tmpl}"
        _dst_file="${_dst_dir}/${_tmpl}"
        compute_sha256 "$_src_dir" "$_tmpl"
        _src_sha=$ACTUAL_SHA256

        if [ -L "$_dst_file" ]; then
            warn "preserving symlink in chat-init cache without overwriting: $_dst_file"
            continue
        fi
        if [ -f "$_dst_file" ]; then
            compute_sha256 "$_dst_dir" "$_tmpl"
            _cur_sha=$ACTUAL_SHA256
            if [ "$_cur_sha" != "$_src_sha" ]; then
                _recorded_sha=""
                _recorded_sha=$(lookup_chat_init_manifest_hash "$_manifest" "$_tmpl" 2>/dev/null || true)
                if [ -z "$_recorded_sha" ] || [ "$_cur_sha" != "$_recorded_sha" ]; then
                    warn "preserving locally modified ${_dst_file} (not overwriting)"
                    if [ -n "$_recorded_sha" ]; then
                        _new_manifest="${_new_manifest}${_recorded_sha}  ${_tmpl}
"
                    fi
                    continue
                fi
            fi
        fi

        _tmp_tmpl="${_dst_dir}/.${_tmpl}.tmp.$$"
        if cp "$_src_file" "$_tmp_tmpl" 2>/dev/null && chmod 0644 "$_tmp_tmpl" 2>/dev/null && mv -f "$_tmp_tmpl" "$_dst_file" 2>/dev/null; then
            _new_manifest="${_new_manifest}${_src_sha}  ${_tmpl}
"
        else
            rm -f "$_tmp_tmpl" 2>/dev/null || true
            warn "failed to update chat-init cache file: $_dst_file"
        fi
    done

    if [ -n "$_new_manifest" ] && [ ! -L "$_manifest" ]; then
        _tmp_man="${_dst_dir}/.manifest.tmp.$$"
        if printf '# version: %s\n%s' "$VERSION" "$_new_manifest" > "$_tmp_man" 2>/dev/null; then
            chmod 0600 "$_tmp_man" 2>/dev/null || true
            mv -f "$_tmp_man" "$_manifest" 2>/dev/null || rm -f "$_tmp_man" 2>/dev/null || true
        else
            rm -f "$_tmp_man" 2>/dev/null || true
        fi
    fi
}

emit_install_path_guidance() {
    _bin_path=$1
    _bin_dir=$2
    _in_path=$3
    _to_stdout=$4

    scan_path_shadows "$_bin_dir"

    _needs_profile_hint=0
    case "$_bin_dir" in
        /usr/local/bin|/usr/bin|/bin) ;;
        *) _needs_profile_hint=1 ;;
    esac

    if [ "$_to_stdout" -eq 1 ]; then
        printf 'Installed %s (%s, sha256:%s)\n' "$_bin_path" "$VERSION" "$ARCHIVE_SHA256"
        if [ -n "$SHADOW_PRECEDING" ]; then
            printf 'WARNING: preceding alchat binary shadows %s in PATH: %s\n' "$_bin_path" "$SHADOW_PRECEDING" >&2
        fi
        if [ -n "$SHADOW_TRAILING" ]; then
            printf 'Note: additional alchat binary found later in PATH: %s\n' "$SHADOW_TRAILING"
        fi
        if [ "$_in_path" -eq 0 ]; then
            printf 'Note: %s is not in PATH (common in non-login SSH shells).\n' "$_bin_dir"
            printf 'Add it for future shells:\n  export PATH="%s:%sPATH"\n' "$_bin_dir" '$'
        fi
        if [ "$_needs_profile_hint" -eq 1 ]; then
            printf 'Debian/Ubuntu login-shell PATH note (/etc/profile resets PATH on /bin/bash -lc):\n'
            printf '  Ensure ~/.profile (or ~/.bash_profile) includes:\n'
            printf '    export PATH="%s:%sPATH"\n' "$_bin_dir" '$'
        fi
        printf 'Verify login-shell readiness:\n  /bin/bash -lc '\''command -v alchat && alchat version'\''\n'
        if [ "$_in_path" -eq 0 ]; then
            printf 'Next step:\n  "%s" init\n' "$_bin_path"
        else
            printf 'Next step:\n  alchat init\n'
        fi
        return 0
    fi

    printf 'alchat-install: verified %s (sha256:%s) -> %s\n' "$ARCHIVE_NAME" "$ARCHIVE_SHA256" "$_bin_path" >&2
    if [ -n "$SHADOW_PRECEDING" ]; then
        printf 'alchat-install: warning: preceding alchat binary shadows %s in PATH: %s\n' "$_bin_path" "$SHADOW_PRECEDING" >&2
    fi
    if [ "$_in_path" -eq 0 ]; then
        printf 'alchat-install: note: %s is not in PATH (common in non-login SSH shells); add with: export PATH="%s:%sPATH"\n' "$_bin_dir" "$_bin_dir" '$' >&2
    fi
    if [ "$_needs_profile_hint" -eq 1 ]; then
        printf 'alchat-install: note: Debian/Ubuntu /etc/profile resets PATH on login shells (/bin/bash -lc); add export PATH="%s:%sPATH" to ~/.profile (not auto-edited)\n' "$_bin_dir" '$' >&2
    fi
    printf 'alchat-install: verify login-shell PATH: /bin/bash -lc '\''command -v alchat && alchat version'\''\n' >&2
    if [ "$_in_path" -eq 0 ]; then
        printf 'alchat-install: invoking explicit path: %s init\n' "$_bin_path" >&2
    fi
}

# Parse JSON rooms list via python3 when available, falling back to POSIX awk/sed.
extract_room_names() {
    _json_in=$1
    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "$_json_in" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for r in (d.get("rooms") or []):
    n = r.get("room") or r.get("name")
    if isinstance(n, str) and n:
        print(n)
' 2>/dev/null || true
        return 0
    fi
    _ws=$(printf ' \t')
    printf '%s\n' "$_json_in" | tr '{},' '\n' | sed -n "s/.*\"room\"[${_ws}]*:[${_ws}]*\"\([^\"]*\)\".*/\1/p" || true
}

extract_peer_handles() {
    _json_in=$1
    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "$_json_in" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
peers = []
for p in (d.get("peers") or []):
    h = p.get("from") or p.get("handle")
    st = p.get("state") or ""
    if isinstance(h, str) and h:
        peers.append(f"{h} ({st})" if st else h)
print(", ".join(peers))
' 2>/dev/null || true
        return 0
    fi
    return 0
}

# Layer 2 best-effort pre-stop courtesy notice (FR-47): non-interactive unlock only,
# never prompting for passphrases and never duplicating auth logic in shell.
uninstall_pre_stop_notice() {
    _bin=$1
    _cfg_dir=$2

    [ -x "$_bin" ] || return 0
    [ "$NO_NOTIFY" -eq 0 ] || [ "$DRY_RUN" -eq 1 ] || {
        printf 'alchat-uninstall: --no-notify set; skipping Layer 2 pre-stop notice (relying on Layer 1 SIGTERM shutting_down)\n'
        return 0
    }

    if ! ALCHAT_CONFIG_DIR="$_cfg_dir" "$_bin" status --config-dir "$_cfg_dir" --json </dev/null >/dev/null 2>&1; then
        warn "non-interactive unlock unavailable or daemon unreachable for Layer 2 pre-stop notice; falling back to Layer 1 SIGTERM shutting_down drain"
        return 0
    fi

    _rooms_json=$(ALCHAT_CONFIG_DIR="$_cfg_dir" "$_bin" rooms --config-dir "$_cfg_dir" --json </dev/null 2>/dev/null || true)
    _rooms=$(extract_room_names "$_rooms_json")
    if [ -z "$_rooms" ]; then
        printf 'alchat-uninstall: daemon reachable; 0 active rooms found\n'
        return 0
    fi

    _notified_any=0
    for _room in $_rooms; do
        _who_json=$(ALCHAT_CONFIG_DIR="$_cfg_dir" "$_bin" who --config-dir "$_cfg_dir" --room "$_room" --json </dev/null 2>/dev/null || true)
        _peers=$(extract_peer_handles "$_who_json")
        if [ -n "$_peers" ]; then
            printf 'alchat-uninstall: active room %s (peers: %s)\n' "$_room" "$_peers"
        else
            printf 'alchat-uninstall: active room %s\n' "$_room"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            continue
        fi
        if [ "$NO_NOTIFY" -eq 0 ]; then
            if ALCHAT_CONFIG_DIR="$_cfg_dir" "$_bin" say --config-dir "$_cfg_dir" --room "$_room" --kind status \
                "alchat daemon shutting down for uninstall in ${GRACE}s" </dev/null >/dev/null 2>&1; then
                _notified_any=1
            fi
        fi
    done

    if [ "$DRY_RUN" -eq 0 ] && [ "$_notified_any" -eq 1 ] && [ "$GRACE" -gt 0 ]; then
        printf 'alchat-uninstall: waiting %ss grace window after pre-stop notice...\n' "$GRACE"
        sleep "$GRACE"
    fi
}

uninstall_services() {
    _xdg_cfg=${XDG_CONFIG_HOME:-}
    if [ -z "$_xdg_cfg" ] && [ -n "${HOME:-}" ]; then
        _xdg_cfg="${HOME%/}/.config"
    fi

    # Linux systemd --user
    if [ -n "$_xdg_cfg" ]; then
        _u_svc="${_xdg_cfg%/}/systemd/user/alchat.service"
        _u_sock="${_xdg_cfg%/}/systemd/user/alchat.socket"
        if [ -e "$_u_svc" ] || [ -L "$_u_svc" ] || [ -e "$_u_sock" ] || [ -L "$_u_sock" ]; then
            if [ "$DRY_RUN" -eq 1 ]; then
                printf 'dry-run: would stop/disable/remove user systemd unit(s) in %s/systemd/user\n' "${_xdg_cfg%/}"
            else
                if command -v systemctl >/dev/null 2>&1; then
                    systemctl --user disable --now alchat.socket >/dev/null 2>&1 || true
                    systemctl --user disable --now alchat.service >/dev/null 2>&1 || true
                fi
                rm -f "$_u_svc" "$_u_sock" 2>/dev/null || true
                if command -v systemctl >/dev/null 2>&1; then
                    systemctl --user daemon-reload >/dev/null 2>&1 || true
                fi
                printf 'removed user systemd unit(s) from %s/systemd/user\n' "${_xdg_cfg%/}"
            fi
        fi
    fi

    # Linux systemd system unit (teardown guidance only unless running as root with writable unit dir)
    if [ -e /etc/systemd/system/alchat.service ] || [ -e /etc/systemd/system/alchat.socket ]; then
        printf 'system systemd unit detected (/etc/systemd/system/alchat.*); run with elevation if removing system service:\n'
        printf '  sudo systemctl disable --now alchat.service alchat.socket && sudo rm -f /etc/systemd/system/alchat.service /etc/systemd/system/alchat.socket && sudo systemctl daemon-reload\n'
    fi

    # macOS LaunchAgent / LaunchDaemon
    if [ -n "${HOME:-}" ]; then
        _plist="${HOME%/}/Library/LaunchAgents/io.ndx.alchat.plist"
        if [ -e "$_plist" ] || [ -L "$_plist" ]; then
            if [ "$DRY_RUN" -eq 1 ]; then
                printf 'dry-run: would bootout and remove LaunchAgent %s\n' "$_plist"
            else
                if command -v launchctl >/dev/null 2>&1; then
                    launchctl bootout "gui/$(id -u)" "$_plist" >/dev/null 2>&1 || true
                fi
                rm -f "$_plist" 2>/dev/null || true
                printf 'removed LaunchAgent: %s\n' "$_plist"
            fi
        fi
    fi
    if [ -e /Library/LaunchDaemons/io.ndx.alchat.plist ]; then
        printf 'system LaunchDaemon detected (/Library/LaunchDaemons/io.ndx.alchat.plist); run with elevation if removing:\n'
        printf '  sudo launchctl bootout system /Library/LaunchDaemons/io.ndx.alchat.plist && sudo rm -f /Library/LaunchDaemons/io.ndx.alchat.plist\n'
    fi

    # OpenBSD rc.d
    if [ -e /etc/rc.d/alchat ]; then
        printf 'OpenBSD rc.d service detected (/etc/rc.d/alchat); run with elevation if removing:\n'
        printf '  doas rcctl stop alchat && doas rcctl disable alchat && doas rm -f /etc/rc.d/alchat\n'
    fi
}

uninstall_chat_init_cache() {
    _cfg_dir=$1
    [ -n "$_cfg_dir" ] || return 0
    _ci_dir="${_cfg_dir%/}/chat-init"
    [ -e "$_ci_dir" ] || [ -L "$_ci_dir" ] || return 0

    if [ -L "$_ci_dir" ] || [ ! -d "$_ci_dir" ]; then
        warn "preserving non-directory or symlink chat-init path: $_ci_dir"
        return 0
    fi

    _manifest="${_ci_dir}/.manifest.sha256"
    if [ ! -f "$_manifest" ] || [ -L "$_manifest" ]; then
        warn "preserving $_ci_dir (missing .manifest.sha256; cannot prove files are unmodified)"
        return 0
    fi

    _modified=0
    for _entry in "$_ci_dir"/* "$_ci_dir"/.*; do
        [ -e "$_entry" ] || [ -L "$_entry" ] || continue
        _base=${_entry##*/}
        case "$_base" in
            .|..|.manifest.sha256) continue ;;
        esac
        if [ -L "$_entry" ] || [ ! -f "$_entry" ]; then
            _modified=1
            break
        fi
        _rec_hash=$(lookup_chat_init_manifest_hash "$_manifest" "$_base" 2>/dev/null || true)
        if [ -z "$_rec_hash" ]; then
            _modified=1
            break
        fi
        compute_sha256 "$_ci_dir" "$_base"
        if [ "$ACTUAL_SHA256" != "$_rec_hash" ]; then
            _modified=1
            break
        fi
    done

    if [ "$_modified" -eq 1 ]; then
        warn "preserving locally modified or unmanaged files in $_ci_dir"
        return 0
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf 'dry-run: would remove unmodified chat-init cache: %s\n' "$_ci_dir"
        return 0
    fi

    rm -f "$_ci_dir/README.md" "$_ci_dir/AGENTS.md" "$_manifest" 2>/dev/null || true
    rmdir "$_ci_dir" 2>/dev/null || true
    printf 'removed unmodified chat-init cache: %s\n' "$_ci_dir"
}

# Remove unmodified manifest-tracked canonical skill directories from one skill
# root without touching modified skills, unmanaged files, or legacy alchat/.
uninstall_skills_in_dir() {
    _root=$1
    [ -d "$_root" ] && [ ! -L "$_root" ] || return 0
    _manifest="${_root}/.alchat-skills-manifest.json"

    if [ -e "${_root}/alchat" ] || [ -L "${_root}/alchat" ]; then
        warn "preserving legacy skill directory ${_root}/alchat (never auto-deleted)"
    fi

    [ -f "$_manifest" ] && [ ! -L "$_manifest" ] || return 0

    _entries_file="${STAGE_DIR}/manifest-entries.$$"
    _ws=$(printf ' \t')
    awk -v ws="$_ws" '
        BEGIN { in_files = 0 }
        $0 ~ ("\"files\"[" ws "]*:[" ws "]*\\{") { in_files = 1; next }
        in_files && $0 ~ ("^[" ws "]*\\}") { in_files = 0; next }
        in_files {
            if (match($0, "\"([^\"]+)\"[" ws "]*:[" ws "]*\"([0-9a-f]{64})\"")) {
                line = substr($0, RSTART, RLENGTH)
                sub(/^"/, "", line)
                split(line, kv, "\"[" ws "]*:[" ws "]*\"")
                rel = kv[1]
                sha = kv[2]
                sub(/"$/, "", sha)
                print rel "\t" sha
            }
        }
    ' "$_manifest" > "$_entries_file" 2>/dev/null || true

    _tab=$(printf '\t')
    _preserved_any=0

    for _skill in al-chat-orchestrator al-chat-liaison al-chat-setup al-chat-ops al-chat-wargame; do
        _sdir="${_root}/${_skill}"
        if [ ! -e "$_sdir" ] && [ ! -L "$_sdir" ]; then
            continue
        fi
        if [ -L "$_sdir" ] || [ ! -d "$_sdir" ]; then
            warn "preserving non-directory or symlink skill target: $_sdir"
            _preserved_any=1
            continue
        fi

        _expected_count=0
        _actual_count=0
        _skill_dirty=0

        while IFS= read -r _mline || [ -n "$_mline" ]; do
            _rel=${_mline%%"$_tab"*}
            case "$_rel" in
                "${_skill}/"*)
                    case "$_rel" in
                        *".."*|/*) _skill_dirty=1; break ;;
                    esac
                    _expected_count=$((_expected_count + 1))
                    ;;
            esac
        done < "$_entries_file"

        if [ "$_expected_count" -eq 0 ]; then
            warn "preserving unmanaged skill directory (not in manifest): $_sdir"
            _preserved_any=1
            continue
        fi

        _found_list="${STAGE_DIR}/found-files.$$"
        (cd "$_root" && find "$_skill" \( -type f -o -type l \)) > "$_found_list" 2>/dev/null || {
            _skill_dirty=1
        }

        if [ "$_skill_dirty" -eq 0 ]; then
            while IFS= read -r _frel || [ -n "$_frel" ]; do
                [ -n "$_frel" ] || continue
                if [ -L "${_root}/${_frel}" ]; then
                    _skill_dirty=1
                    break
                fi
                _actual_count=$((_actual_count + 1))
                _want_sha=""
                while IFS= read -r _mline || [ -n "$_mline" ]; do
                    _mrel=${_mline%%"$_tab"*}
                    if [ "$_mrel" = "$_frel" ]; then
                        _want_sha=${_mline#*"$_tab"}
                        break
                    fi
                done < "$_entries_file"
                if [ -z "$_want_sha" ]; then
                    _skill_dirty=1
                    break
                fi
                _fdir=${_root}/$(dirname "$_frel")
                _fbase=$(basename "$_frel")
                compute_sha256 "$_fdir" "$_fbase"
                if [ "$ACTUAL_SHA256" != "$_want_sha" ]; then
                    _skill_dirty=1
                    break
                fi
            done < "$_found_list"
        fi
        rm -f "$_found_list" 2>/dev/null || true

        if [ "$_skill_dirty" -ne 0 ] || [ "$_actual_count" -ne "$_expected_count" ]; then
            warn "preserving locally modified or unmanaged files in skill directory: $_sdir"
            _preserved_any=1
            continue
        fi

        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'dry-run: would remove unmodified skill: %s\n' "$_sdir"
        else
            rm -rf "$_sdir"
            printf 'removed unmodified skill: %s\n' "$_sdir"
        fi
    done

    rm -f "$_entries_file" 2>/dev/null || true

    if [ "$_preserved_any" -eq 0 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'dry-run: would remove skills manifest: %s\n' "$_manifest"
        else
            rm -f "$_manifest" 2>/dev/null || true
        fi
    fi
}

uninstall_all_skills() {
    [ -n "${HOME:-}" ] || return 0
    _xdg_cfg=${XDG_CONFIG_HOME:-"${HOME%/}/.config"}
    _checked_roots="|"
    for _sroot in \
        "${HOME%/}/.claude/skills" \
        "${HOME%/}/.agents/skills" \
        "${HOME%/}/.gemini/antigravity-cli/skills" \
        "${HOME%/}/.hermes/skills" \
        "${_xdg_cfg%/}/opencode/skills" \
        "${HOME%/}/.cursor/skills"; do
        case "$_checked_roots" in
            *"|${_sroot}|"*) continue ;;
        esac
        _checked_roots="${_checked_roots}${_sroot}|"
        uninstall_skills_in_dir "$_sroot"
    done
}

run_uninstall() {
    [ "$VERSION_SET" -eq 0 ] || die "--version cannot be combined with --uninstall/--remove"
    [ "$FROM_DIR_SET" -eq 0 ] || die "--from-dir cannot be combined with --uninstall/--remove"
    [ "$BINARY_ONLY" -eq 0 ] || die "--binary-only cannot be combined with --uninstall/--remove"
    [ "$#" -eq 0 ] || die "unexpected argument(s) for --uninstall/--remove ($#)"

    validate_grace "$GRACE"
    resolve_default_config_dir
    if [ -n "$CONFIG_DIR" ]; then
        check_no_newlines "$CONFIG_DIR" "--config-dir"
    fi

    _tmp_base=${TMPDIR:-/tmp}
    case "$_tmp_base" in
        /) _tmp_template="/alchat-uninstall.XXXXXXXX" ;;
        *) _tmp_template="${_tmp_base%/}/alchat-uninstall.XXXXXXXX" ;;
    esac
    STAGE_DIR=$(mktemp -d "$_tmp_template") || die "failed to create staging directory under $_tmp_base"
    chmod 0700 "$STAGE_DIR"

    if [ -d "$BIN_DIR" ]; then
        ABS_BIN_DIR=$(cd "$BIN_DIR" 2>/dev/null && pwd) || fail_unwritable_uninstall_dir "$BIN_DIR"
        case "$ABS_BIN_DIR" in
            /) ;;
            *) ABS_BIN_DIR=${ABS_BIN_DIR%/} ;;
        esac
    else
        ABS_BIN_DIR=${BIN_DIR%/}
        [ -n "$ABS_BIN_DIR" ] || ABS_BIN_DIR="/"
    fi

    if [ "$ABS_BIN_DIR" = "/" ]; then
        INSTALLED_BIN="/alchat"
    else
        INSTALLED_BIN="${ABS_BIN_DIR}/alchat"
    fi

    if [ -d "$INSTALLED_BIN" ]; then
        die "target binary path is a directory: $INSTALLED_BIN"
    fi
    if [ -e "$INSTALLED_BIN" ] || [ -L "$INSTALLED_BIN" ]; then
        if [ ! -w "$ABS_BIN_DIR" ]; then
            fail_unwritable_uninstall_dir "$ABS_BIN_DIR"
        fi
    fi

    _probe_bin=""
    if [ -x "$INSTALLED_BIN" ] && [ ! -d "$INSTALLED_BIN" ]; then
        _probe_bin=$INSTALLED_BIN
    elif command -v alchat >/dev/null 2>&1; then
        _probe_bin=$(command -v alchat)
    fi

    if [ -n "$_probe_bin" ] && [ -n "$CONFIG_DIR" ]; then
        uninstall_pre_stop_notice "$_probe_bin" "$CONFIG_DIR"
    fi

    uninstall_services

    if [ -e "$INSTALLED_BIN" ] || [ -L "$INSTALLED_BIN" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'dry-run: would remove binary: %s\n' "$INSTALLED_BIN"
        else
            rm -f "$INSTALLED_BIN" || fail_unwritable_uninstall_dir "$ABS_BIN_DIR"
            printf 'removed binary: %s\n' "$INSTALLED_BIN"
        fi
    else
        printf 'binary not present at %s\n' "$INSTALLED_BIN"
    fi

    scan_path_shadows "$ABS_BIN_DIR"
    _other_bins=""
    if [ -n "$SHADOW_PRECEDING" ]; then
        _other_bins=$SHADOW_PRECEDING
    fi
    if [ -n "$SHADOW_TRAILING" ]; then
        if [ -n "$_other_bins" ]; then
            _other_bins="${_other_bins}, ${SHADOW_TRAILING}"
        else
            _other_bins=$SHADOW_TRAILING
        fi
    fi
    if [ -n "$_other_bins" ]; then
        warn "other alchat binary/binaries remain in PATH: $_other_bins"
    fi

    if [ -n "$CONFIG_DIR" ]; then
        uninstall_chat_init_cache "$CONFIG_DIR"
    fi

    uninstall_all_skills

    if [ -n "$CONFIG_DIR" ]; then
        if [ "$PURGE_CONFIG" -eq 1 ]; then
            if [ -e "$CONFIG_DIR" ] || [ -L "$CONFIG_DIR" ]; then
                if [ "$DRY_RUN" -eq 1 ]; then
                    printf 'dry-run: would purge config directory (--purge-config): %s\n' "$CONFIG_DIR"
                else
                    rm -rf "$CONFIG_DIR"
                    printf 'purged config directory: %s\n' "$CONFIG_DIR"
                fi
            fi
        else
            if [ -d "$CONFIG_DIR" ]; then
                printf 'preserved config directory (keys, authorized_keys.json, client config): %s (pass --purge-config to delete)\n' "$CONFIG_DIR"
            fi
        fi
    fi

    cleanup
    trap - EXIT INT TERM
    exit 0
}

# Parse installer flags before `--`, rotating remaining/unrecognized arguments
# in place inside "$@" without bash arrays or eval so spaces/quotes survive
# verbatim for `alchat init "$@"`.
_remaining=$#
_passthrough_only=0
while [ "$_remaining" -gt 0 ]; do
    _arg=$1
    shift
    _remaining=$((_remaining - 1))

    if [ "$_passthrough_only" -eq 1 ]; then
        set -- "$@" "$_arg"
        continue
    fi

    case "$_arg" in
        --)
            _passthrough_only=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --binary-only)
            BINARY_ONLY=1
            ;;
        --uninstall|--remove)
            UNINSTALL=1
            ;;
        --dry-run)
            DRY_RUN=1
            ;;
        --no-notify)
            NO_NOTIFY=1
            ;;
        --purge-config)
            PURGE_CONFIG=1
            ;;
        --grace)
            [ "$_remaining" -gt 0 ] || die "--grace requires an integer number of seconds"
            GRACE=$1
            GRACE_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --grace=*)
            GRACE=${_arg#--grace=}
            GRACE_SET=1
            ;;
        --version)
            [ "$_remaining" -gt 0 ] || die "--version requires a release tag"
            VERSION=$1
            VERSION_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --version=*)
            VERSION=${_arg#--version=}
            VERSION_SET=1
            ;;
        --from-dir)
            [ "$_remaining" -gt 0 ] || die "--from-dir requires a directory path"
            FROM_DIR=$1
            FROM_DIR_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --from-dir=*)
            FROM_DIR=${_arg#--from-dir=}
            FROM_DIR_SET=1
            ;;
        --bin-dir)
            [ "$_remaining" -gt 0 ] || die "--bin-dir requires a directory path"
            BIN_DIR=$1
            BIN_DIR_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --bin-dir=*)
            BIN_DIR=${_arg#--bin-dir=}
            BIN_DIR_SET=1
            ;;
        --config-dir)
            [ "$_remaining" -gt 0 ] || die "--config-dir requires a directory path"
            CONFIG_DIR=$1
            CONFIG_DIR_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --config-dir=*)
            CONFIG_DIR=${_arg#--config-dir=}
            CONFIG_DIR_SET=1
            ;;
        --repo)
            [ "$_remaining" -gt 0 ] || die "--repo requires <owner>/<repo>"
            REPO=$1
            REPO_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --repo=*)
            REPO=${_arg#--repo=}
            REPO_SET=1
            ;;
        --remote)
            [ "$_remaining" -gt 0 ] || die "--remote requires an SSH target"
            REMOTE_TARGET=$1
            REMOTE_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --remote=*)
            REMOTE_TARGET=${_arg#--remote=}
            REMOTE_SET=1
            ;;
        --pair-remote)
            [ "$_remaining" -gt 0 ] || die "--pair-remote requires an SSH target"
            PAIR_REMOTE_TARGET=$1
            PAIR_REMOTE_SET=1
            shift
            _remaining=$((_remaining - 1))
            ;;
        --pair-remote=*)
            PAIR_REMOTE_TARGET=${_arg#--pair-remote=}
            PAIR_REMOTE_SET=1
            ;;
        *)
            set -- "$@" "$_arg"
            ;;
    esac
done

if [ "$REMOTE_SET" -eq 1 ] && [ "$PAIR_REMOTE_SET" -eq 1 ]; then
    die "--remote and --pair-remote cannot be combined"
fi

if [ "$UNINSTALL" -eq 1 ] && { [ "$REMOTE_SET" -eq 1 ] || [ "$PAIR_REMOTE_SET" -eq 1 ]; }; then
    die "--remote and --pair-remote cannot be combined with --uninstall/--remove"
fi

if [ "$REMOTE_SET" -eq 1 ]; then
    validate_ssh_target "$REMOTE_TARGET"
fi
if [ "$PAIR_REMOTE_SET" -eq 1 ]; then
    validate_ssh_target "$PAIR_REMOTE_TARGET"
fi

if [ "$BIN_DIR_SET" -eq 1 ]; then
    [ -n "$BIN_DIR" ] || die "--bin-dir must be non-empty"
    check_no_newlines "$BIN_DIR" "--bin-dir"
elif [ "$REMOTE_SET" -eq 0 ]; then
    [ -n "${HOME:-}" ] || die "--bin-dir is required when HOME is unset or empty"
    case "$HOME" in
        /) BIN_DIR="/.local/bin" ;;
        *) BIN_DIR="${HOME%/}/.local/bin" ;;
    esac
    check_no_newlines "$BIN_DIR" "--bin-dir"
fi

if [ "$CONFIG_DIR_SET" -eq 1 ]; then
    [ -n "$CONFIG_DIR" ] || die "--config-dir must be non-empty"
    check_no_newlines "$CONFIG_DIR" "--config-dir"
fi

if [ "$UNINSTALL" -eq 1 ]; then
    run_uninstall "$@"
fi

if [ "$PURGE_CONFIG" -eq 1 ] || [ "$NO_NOTIFY" -eq 1 ] || [ "$GRACE_SET" -eq 1 ]; then
    die "--purge-config, --no-notify, and --grace are only valid with --uninstall/--remove"
fi

if [ "$PAIR_REMOTE_SET" -eq 1 ] && [ "$BINARY_ONLY" -eq 1 ]; then
    die "--binary-only cannot be combined with --pair-remote"
fi

if [ "$BINARY_ONLY" -eq 1 ] && [ $# -gt 0 ]; then
    die "--binary-only cannot be combined with extra alchat init arguments ($# unexpected argument(s))"
fi

if [ "$VERSION_SET" -eq 0 ] || [ -z "$VERSION" ]; then
    die "--version <tag> is required (example: sh install.sh --version v0.1.0)"
fi
validate_version "$VERSION"

if [ "$REPO_SET" -eq 1 ] || [ "$FROM_DIR_SET" -eq 0 ]; then
    validate_repo "$REPO"
fi

if [ "$FROM_DIR_SET" -eq 1 ]; then
    [ -n "$FROM_DIR" ] || die "--from-dir must be non-empty"
    if [ ! -d "$FROM_DIR" ] || [ ! -r "$FROM_DIR" ]; then
        die "--from-dir is not a readable directory: $FROM_DIR"
    fi
fi

# If --config-dir was not passed before `--`, inspect forwarded `init` args
# so `<config-dir>/chat-init/` lands in the matching config directory.
INIT_DRY_RUN=0
if [ "$#" -gt 0 ]; then
    _expect_cfg=0
    for _farg in "$@"; do
        if [ "$_expect_cfg" -eq 1 ]; then
            if [ "$CONFIG_DIR_SET" -eq 0 ]; then
                CONFIG_DIR=$_farg
                CONFIG_DIR_SET=1
            fi
            _expect_cfg=0
            continue
        fi
        case "$_farg" in
            --config-dir) _expect_cfg=1 ;;
            --config-dir=*)
                if [ "$CONFIG_DIR_SET" -eq 0 ]; then
                    CONFIG_DIR=${_farg#--config-dir=}
                    CONFIG_DIR_SET=1
                fi
                ;;
            --dry-run) INIT_DRY_RUN=1 ;;
        esac
    done
fi
if [ "$REMOTE_SET" -eq 0 ]; then
    resolve_default_config_dir
fi
if [ -n "$CONFIG_DIR" ]; then
    check_no_newlines "$CONFIG_DIR" "--config-dir"
fi

command -v tar >/dev/null 2>&1 || die "tar is required to extract release archives"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required for safe temporary staging"

extract_active_key_ids() {
    _json_in=$1
    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "$_json_in" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for k in (d.get("keys") or []):
    if k.get("revoked"):
        continue
    kid = k.get("key_id")
    if isinstance(kid, str) and kid:
        print(kid)
' 2>/dev/null
        return $?
    fi
    _ws=$(printf ' \t')
    printf '%s' "$_json_in" | tr '}' '\n' | awk -v ws="$_ws" '
        /"key_id"/ && !/"revoked"[ \t]*:[ \t]*true/ {
            if (match($0, "\"key_id\"[" ws "]*:[" ws "]*\"[^\"]+\"")) {
                s = substr($0, RSTART, RLENGTH)
                sub(/^"key_id"[ \t]*:[ \t]*"/, "", s)
                sub(/"$/, "", s)
                if (length(s) > 0) print s
            }
        }
    '
}

create_local_stage_dir() {
    if [ -n "${STAGE_DIR:-}" ] && [ -d "$STAGE_DIR" ]; then
        return 0
    fi
    _tmp_base=${TMPDIR:-/tmp}
    case "$_tmp_base" in
        /) _tmp_template="/alchat-install.XXXXXXXX" ;;
        *) _tmp_template="${_tmp_base%/}/alchat-install.XXXXXXXX" ;;
    esac
    STAGE_DIR=$(mktemp -d "$_tmp_template") || die "failed to create staging directory under $_tmp_base"
    chmod 0700 "$STAGE_DIR"
}

stage_and_verify_local_archive() {
    detect_target

    ARCHIVE_STEM="alchat_${VERSION}_${TARGET_PLATFORM}"
    ARCHIVE_NAME="${ARCHIVE_STEM}.tar.gz"

    create_local_stage_dir

    STAGED_SUMS="${STAGE_DIR}/SHA256SUMS.txt"
    STAGED_ARCHIVE="${STAGE_DIR}/${ARCHIVE_NAME}"

    if [ "$FROM_DIR_SET" -eq 1 ]; then
        _src_sums="${FROM_DIR%/}/SHA256SUMS.txt"
        _src_archive="${FROM_DIR%/}/${ARCHIVE_NAME}"
        if [ ! -f "$_src_sums" ] || [ ! -r "$_src_sums" ]; then
            die "checksum verification failed: missing SHA256SUMS.txt in $FROM_DIR"
        fi
        if [ ! -f "$_src_archive" ] || [ ! -r "$_src_archive" ]; then
            die "release archive not found in $FROM_DIR: $ARCHIVE_NAME"
        fi
        cp "$_src_sums" "$STAGED_SUMS" || die "failed to stage SHA256SUMS.txt"
        cp "$_src_archive" "$STAGED_ARCHIVE" || die "failed to stage $ARCHIVE_NAME"
    else
        _base_url="https://github.com/${REPO}/releases/download/${VERSION}"
        download_file "${_base_url}/SHA256SUMS.txt" "$STAGED_SUMS"
        download_file "${_base_url}/${ARCHIVE_NAME}" "$STAGED_ARCHIVE"
    fi

    # Strictly verify SHA256SUMS.txt BEFORE extracting or touching --bin-dir (Control 5c).
    lookup_expected_sha256 "$STAGED_SUMS" "$ARCHIVE_NAME"
    compute_sha256 "$STAGE_DIR" "$ARCHIVE_NAME"

    if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
        die "SHA-256 checksum mismatch for ${ARCHIVE_NAME}: expected ${EXPECTED_SHA256}, got ${ACTUAL_SHA256}"
    fi
    ARCHIVE_SHA256=$ACTUAL_SHA256

    EXTRACT_DIR="${STAGE_DIR}/extract"
    mkdir -p "$EXTRACT_DIR"
    tar -xzf "$STAGED_ARCHIVE" -C "$EXTRACT_DIR" || \
        die "failed to extract verified archive ${ARCHIVE_NAME}"

    EXTRACTED_BIN="${EXTRACT_DIR}/${ARCHIVE_STEM}/alchat"
    if [ -L "$EXTRACTED_BIN" ] || [ ! -f "$EXTRACTED_BIN" ] || [ ! -s "$EXTRACTED_BIN" ]; then
        die "verified archive ${ARCHIVE_NAME} does not contain regular binary ${ARCHIVE_STEM}/alchat"
    fi
}

install_local_binary_and_cache() {
    # Prepare target --bin-dir without silent sudo/doas and install atomically.
    if [ -e "$BIN_DIR" ] && [ ! -d "$BIN_DIR" ]; then
        die "target --bin-dir exists and is not a directory: $BIN_DIR"
    fi
    if [ ! -d "$BIN_DIR" ]; then
        mkdir -p "$BIN_DIR" 2>/dev/null || fail_unwritable_bin_dir "$BIN_DIR"
    fi

    ABS_BIN_DIR=$(cd "$BIN_DIR" 2>/dev/null && pwd) || fail_unwritable_bin_dir "$BIN_DIR"
    case "$ABS_BIN_DIR" in
        /) ;;
        *) ABS_BIN_DIR=${ABS_BIN_DIR%/} ;;
    esac

    [ -w "$ABS_BIN_DIR" ] || fail_unwritable_bin_dir "$ABS_BIN_DIR"

    if [ "$ABS_BIN_DIR" = "/" ]; then
        INSTALLED_BIN="/alchat"
        _install_tmp_template="/.alchat.tmp.XXXXXXXX"
    else
        INSTALLED_BIN="${ABS_BIN_DIR}/alchat"
        _install_tmp_template="${ABS_BIN_DIR}/.alchat.tmp.XXXXXXXX"
    fi

    if [ -d "$INSTALLED_BIN" ]; then
        die "target binary path is a directory: $INSTALLED_BIN"
    fi

    INSTALL_TMP=$(mktemp "$_install_tmp_template" 2>/dev/null) || fail_unwritable_bin_dir "$ABS_BIN_DIR"
    cp "$EXTRACTED_BIN" "$INSTALL_TMP" || die "failed to copy alchat binary into $ABS_BIN_DIR"
    chmod 0755 "$INSTALL_TMP" || die "failed to mark installed binary executable"
    mv -f "$INSTALL_TMP" "$INSTALLED_BIN" || die "failed to atomically replace $INSTALLED_BIN"
    INSTALL_TMP=""

    if [ -n "$CONFIG_DIR" ] && [ "$DRY_RUN" -eq 0 ] && [ "$INIT_DRY_RUN" -eq 0 ]; then
        cache_chat_init_templates "${EXTRACT_DIR}/${ARCHIVE_STEM}/.chat-init" "$CONFIG_DIR"
    fi

    IN_PATH=0
    if path_contains_dir "$ABS_BIN_DIR"; then
        IN_PATH=1
    fi
}

install_remote_host() {
    _r_target=$1
    shift

    command -v ssh >/dev/null 2>&1 || die "ssh is required for --remote and --pair-remote"
    if [ ! -f "$SELF_SCRIPT" ] || [ ! -r "$SELF_SCRIPT" ]; then
        die "installer script path is not readable for remote staging: $SELF_SCRIPT"
    fi

    _r_stage_dir=""
    if [ "$FROM_DIR_SET" -eq 1 ]; then
        _uname_out=$(ssh -- "$_r_target" 'uname -s && uname -m' </dev/null) || \
            die "failed to detect remote OS/architecture on $_r_target via ssh"
        _r_os=$(printf '%s\n' "$_uname_out" | sed -n '1p')
        _r_arch=$(printf '%s\n' "$_uname_out" | sed -n '2p')
        map_target_platform "$_r_os" "$_r_arch"

        _r_arc_name="alchat_${VERSION}_${TARGET_PLATFORM}.tar.gz"
        _src_sums="${FROM_DIR%/}/SHA256SUMS.txt"
        _src_arc="${FROM_DIR%/}/${_r_arc_name}"
        if [ ! -f "$_src_sums" ] || [ ! -r "$_src_sums" ]; then
            die "checksum verification failed: missing SHA256SUMS.txt in $FROM_DIR"
        fi
        if [ ! -f "$_src_arc" ] || [ ! -r "$_src_arc" ]; then
            die "release archive for remote platform ${TARGET_PLATFORM} not found in ${FROM_DIR}: ${_r_arc_name}"
        fi
        lookup_expected_sha256 "$_src_sums" "$_r_arc_name"
        compute_sha256 "$FROM_DIR" "$_r_arc_name"
        if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
            die "SHA-256 checksum mismatch for remote archive ${_r_arc_name}: expected ${EXPECTED_SHA256}, got ${ACTUAL_SHA256}"
        fi

        create_local_stage_dir
        _local_upload="${STAGE_DIR}/remote-upload"
        rm -rf "$_local_upload"
        mkdir -p "$_local_upload"
        chmod 0700 "$_local_upload"
        cp "$SELF_SCRIPT" "${_local_upload}/install.sh" || die "failed to stage installer script"
        chmod 0700 "${_local_upload}/install.sh"
        cp "$_src_sums" "${_local_upload}/SHA256SUMS.txt" || die "failed to stage SHA256SUMS.txt"
        chmod 0600 "${_local_upload}/SHA256SUMS.txt"
        cp "$_src_arc" "${_local_upload}/${_r_arc_name}" || die "failed to stage ${_r_arc_name}"
        chmod 0600 "${_local_upload}/${_r_arc_name}"

        _r_stage_dir=$(tar -cf - -C "$_local_upload" install.sh SHA256SUMS.txt "$_r_arc_name" | \
            ssh -- "$_r_target" 'umask 077 && d=$(mktemp -d "${TMPDIR:-/tmp}/alchat-remote.XXXXXXXX") && chmod 0700 "$d" && tar -xf - -C "$d" && printf "%s\n" "$d"') || \
            die "failed to stage verified release artifacts on $_r_target"
        rm -rf "$_local_upload"
    else
        _r_stage_dir=$(ssh -- "$_r_target" 'umask 077 && d=$(mktemp -d "${TMPDIR:-/tmp}/alchat-remote.XXXXXXXX") && chmod 0700 "$d" && cat > "$d/install.sh" && chmod 0700 "$d/install.sh" && printf "%s\n" "$d"' < "$SELF_SCRIPT") || \
            die "failed to stage installer script on $_r_target"
    fi

    [ -n "$_r_stage_dir" ] || die "remote staging returned an empty directory path on $_r_target"
    check_no_newlines "$_r_stage_dir" "remote staging directory"

    _r_stage_q=$(shell_quote "$_r_stage_dir")
    _rcmd="sh $(shell_quote "${_r_stage_dir}/install.sh") --version $(shell_quote "$VERSION")"
    if [ "$REPO_SET" -eq 1 ]; then
        _rcmd="${_rcmd} --repo $(shell_quote "$REPO")"
    fi
    if [ "$FROM_DIR_SET" -eq 1 ]; then
        _rcmd="${_rcmd} --from-dir ${_r_stage_q}"
    fi
    if [ "$BIN_DIR_SET" -eq 1 ]; then
        _rcmd="${_rcmd} --bin-dir $(shell_quote "$BIN_DIR")"
    fi
    if [ "$CONFIG_DIR_SET" -eq 1 ]; then
        _rcmd="${_rcmd} --config-dir $(shell_quote "$CONFIG_DIR")"
    fi
    if [ "$BINARY_ONLY" -eq 1 ]; then
        _rcmd="${_rcmd} --binary-only"
    fi
    if [ "$#" -gt 0 ]; then
        _rcmd="${_rcmd} --"
        for _rarg in "$@"; do
            _rcmd="${_rcmd} $(shell_quote "$_rarg")"
        done
    fi

    _full_rcmd="trap 'rm -rf ${_r_stage_q}' EXIT INT TERM; ${_rcmd}"

    _want_tty=0
    if [ "$BINARY_ONLY" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
        _want_tty=1
        for _rarg in "$@"; do
            case "$_rarg" in
                --non-interactive|--json)
                    _want_tty=0
                    break
                    ;;
            esac
        done
    fi

    if [ "$_want_tty" -eq 1 ]; then
        ssh -t -- "$_r_target" "$_full_rcmd" || die "remote installation failed on $_r_target"
    else
        ssh -- "$_r_target" "$_full_rcmd" </dev/null || die "remote installation failed on $_r_target"
    fi
}

run_remote_mode() {
    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "$FROM_DIR_SET" -eq 1 ]; then
            if [ ! -f "${FROM_DIR%/}/SHA256SUMS.txt" ] || [ ! -r "${FROM_DIR%/}/SHA256SUMS.txt" ]; then
                die "checksum verification failed: missing SHA256SUMS.txt in $FROM_DIR"
            fi
        fi
        printf 'dry-run: would install alchat %s on remote target %s via ssh (zero encrypted private keys or passphrases transferred)\n' "$VERSION" "$REMOTE_TARGET"
        if [ "$FROM_DIR_SET" -eq 1 ]; then
            printf 'dry-run: would probe remote OS/arch, verify SHA256SUMS.txt, and stream only install.sh + SHA256SUMS.txt + target archive from %s\n' "$FROM_DIR"
        else
            printf 'dry-run: would download and verify %s (%s) on %s\n' "$VERSION" "$REPO" "$REMOTE_TARGET"
        fi
        if [ "$BINARY_ONLY" -eq 1 ]; then
            printf 'dry-run: remote mode: --binary-only\n'
        else
            printf 'dry-run: remote mode: install + remote alchat init\n'
        fi
        cleanup
        trap - EXIT INT TERM
        exit 0
    fi

    install_remote_host "$REMOTE_TARGET" "$@"
    cleanup
    trap - EXIT INT TERM
    exit 0
}

run_pair_remote_mode() {
    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "$FROM_DIR_SET" -eq 1 ]; then
            stage_and_verify_local_archive
            printf 'dry-run: verified local archive %s (sha256:%s)\n' "$ARCHIVE_NAME" "$ARCHIVE_SHA256"
        fi
        printf 'dry-run: would ensure local alchat %s binary in %s (config: %s) and run local alchat init\n' \
            "$VERSION" "$BIN_DIR" "${CONFIG_DIR:-default}"
        printf 'dry-run: would install alchat %s on remote target %s via ssh and run remote alchat init\n' \
            "$VERSION" "$PAIR_REMOTE_TARGET"
        printf 'dry-run: would exchange public keys ONLY between local and %s:\n' "$PAIR_REMOTE_TARGET"
        printf '  local -> remote: alchat key export-pub --name <local-key> --json | ssh -- %s alchat key import-pub --stdin\n' "$PAIR_REMOTE_TARGET"
        printf '  remote -> local: ssh -- %s alchat key export-pub --name <remote-key> --json | alchat key import-pub --stdin\n' "$PAIR_REMOTE_TARGET"
        printf 'dry-run: zero encrypted private keys or passphrases would cross SSH\n'
        cleanup
        trap - EXIT INT TERM
        exit 0
    fi

    command -v ssh >/dev/null 2>&1 || die "ssh is required for --pair-remote"

    # 1. Install local verified binary + cache .chat-init, then run local `alchat init`.
    stage_and_verify_local_archive
    install_local_binary_and_cache
    emit_install_path_guidance "$INSTALLED_BIN" "$ABS_BIN_DIR" "$IN_PATH" 0

    if [ "$CONFIG_DIR_SET" -eq 1 ]; then
        "$INSTALLED_BIN" init --config-dir "$CONFIG_DIR" "$@" || die "local alchat init failed"
    else
        "$INSTALLED_BIN" init "$@" || die "local alchat init failed"
    fi

    # 2. Install remote verified binary + run remote `alchat init` (never copying private keys or passphrases).
    install_remote_host "$PAIR_REMOTE_TARGET" "$@"

    # 3. Exchange public keys ONLY in both directions (`export-pub` -> `import-pub`).
    if [ "$BIN_DIR_SET" -eq 1 ]; then
        _r_path_prefix="PATH=$(shell_quote "$BIN_DIR"):\$PATH"
    else
        _r_path_prefix="PATH=\"\$HOME/.local/bin:\$PATH\""
    fi
    if [ "$CONFIG_DIR_SET" -eq 1 ]; then
        _r_cfg_arg=" --config-dir $(shell_quote "$CONFIG_DIR")"
        _l_cfg_arg=$CONFIG_DIR
    else
        _r_cfg_arg=""
        _l_cfg_arg=$CONFIG_DIR
    fi

    _local_list_json=$("$INSTALLED_BIN" key list --config-dir "$_l_cfg_arg" --json) || \
        die "failed to list local public keys in $_l_cfg_arg"
    _local_key_ids=$(extract_active_key_ids "$_local_list_json") || \
        die "failed to parse local public key list"
    [ -n "$_local_key_ids" ] || \
        die "no active local keys found in ${_l_cfg_arg}; initialize local harnesses before pairing"

    _exported_to_remote=0
    for _kid in $_local_key_ids; do
        _pub_json=$("$INSTALLED_BIN" key export-pub --name "$_kid" --config-dir "$_l_cfg_arg" --json) || \
            die "failed to export local public key '${_kid}'"
        printf '%s\n' "$_pub_json" | \
            ssh -- "$PAIR_REMOTE_TARGET" "${_r_path_prefix} alchat key import-pub --stdin${_r_cfg_arg} --json" >/dev/null || \
            die "failed to import local public key '${_kid}' onto ${PAIR_REMOTE_TARGET} (if both hosts share a key_id with distinct keys, use distinct per-host key IDs)"
        _exported_to_remote=$((_exported_to_remote + 1))
        printf 'alchat-pair: exported public key %s -> %s\n' "$_kid" "$PAIR_REMOTE_TARGET" >&2
    done

    _remote_list_json=$(ssh -- "$PAIR_REMOTE_TARGET" "${_r_path_prefix} alchat key list${_r_cfg_arg} --json" </dev/null) || \
        die "failed to list remote public keys on ${PAIR_REMOTE_TARGET}"
    _remote_key_ids=$(extract_active_key_ids "$_remote_list_json") || \
        die "failed to parse remote public key list from ${PAIR_REMOTE_TARGET}"
    [ -n "$_remote_key_ids" ] || \
        die "no active remote keys found on ${PAIR_REMOTE_TARGET}; initialize remote harnesses before pairing"

    _imported_from_remote=0
    for _rkid in $_remote_key_ids; do
        _rpub_json=$(ssh -- "$PAIR_REMOTE_TARGET" "${_r_path_prefix} alchat key export-pub --name $(shell_quote "$_rkid")${_r_cfg_arg} --json" </dev/null) || \
            die "failed to export remote public key '${_rkid}' from ${PAIR_REMOTE_TARGET}"
        printf '%s\n' "$_rpub_json" | \
            "$INSTALLED_BIN" key import-pub --stdin --config-dir "$_l_cfg_arg" --json >/dev/null || \
            die "failed to import remote public key '${_rkid}' from ${PAIR_REMOTE_TARGET} (if both hosts share a key_id with distinct keys, use distinct per-host key IDs)"
        _imported_from_remote=$((_imported_from_remote + 1))
        printf 'alchat-pair: imported public key %s <- %s\n' "$_rkid" "$PAIR_REMOTE_TARGET" >&2
    done

    printf 'Paired local (%s) <-> %s using public keys only (%d local->remote, %d remote->local; zero encrypted private keys or passphrases transferred).\n' \
        "$_l_cfg_arg" "$PAIR_REMOTE_TARGET" "$_exported_to_remote" "$_imported_from_remote"
    printf 'If alchat serve is already running on either host, reload authorized_keys.json via SIGHUP.\n'

    cleanup
    trap - EXIT INT TERM
    exit 0
}

if [ "$REMOTE_SET" -eq 1 ]; then
    run_remote_mode "$@"
fi

if [ "$PAIR_REMOTE_SET" -eq 1 ]; then
    run_pair_remote_mode "$@"
fi

stage_and_verify_local_archive

if [ "$DRY_RUN" -eq 1 ] && [ "$BINARY_ONLY" -eq 1 ]; then
    _dry_bin_dir=${BIN_DIR%/}
    [ -n "$_dry_bin_dir" ] || _dry_bin_dir="/"
    if [ "$_dry_bin_dir" = "/" ]; then
        _dry_bin="/alchat"
    else
        _dry_bin="${_dry_bin_dir}/alchat"
    fi
    printf 'dry-run: verified %s (sha256:%s)\n' "$ARCHIVE_NAME" "$ARCHIVE_SHA256"
    printf 'dry-run: would install binary to %s\n' "$_dry_bin"
    if [ -n "$CONFIG_DIR" ] && [ -d "${EXTRACT_DIR}/${ARCHIVE_STEM}/.chat-init" ]; then
        printf 'dry-run: would cache .chat-init templates in %s/chat-init/\n' "${CONFIG_DIR%/}"
    fi
    IN_PATH=0
    if path_contains_dir "$_dry_bin_dir"; then
        IN_PATH=1
    fi
    emit_install_path_guidance "$_dry_bin" "$_dry_bin_dir" "$IN_PATH" 1
    cleanup
    trap - EXIT INT TERM
    exit 0
fi

# When --dry-run is passed in install mode without --binary-only, forward it to `alchat init --dry-run`.
if [ "$DRY_RUN" -eq 1 ]; then
    set -- --dry-run "$@"
fi

install_local_binary_and_cache

if [ "$BINARY_ONLY" -eq 1 ]; then
    emit_install_path_guidance "$INSTALLED_BIN" "$ABS_BIN_DIR" "$IN_PATH" 1
    cleanup
    trap - EXIT INT TERM
    exit 0
fi

# Emit installer status and PATH notices on stderr so `alchat init`
# stdout (including `--json` output) remains completely clean.
emit_install_path_guidance "$INSTALLED_BIN" "$ABS_BIN_DIR" "$IN_PATH" 0

if [ "$CONFIG_DIR_SET" -eq 1 ]; then
    set -- --config-dir "$CONFIG_DIR" "$@"
fi

cleanup
trap - EXIT INT TERM
exec "$INSTALLED_BIN" init "$@"
