#!/bin/sh
# Thin, portable POSIX /bin/sh remote-SSH installer for alchat (agent-live).
#
# Responsibility boundary (FR-34, FR-43, FR-45, OPS-04..06, SEC-06..07):
#   1. Fetch or read release archive + SHA256SUMS.txt
#   2. Strictly verify SHA-256 digest before extraction or installation (fail closed)
#   3. Atomically install the static alchat binary into --bin-dir (no silent sudo/doas)
#   4. Handle non-login SSH PATH gaps and hand off directly to `alchat init "$@"`
#
# Zero wizard, keygen, skill-extraction, or config-writing logic lives here.

set -eu

DEFAULT_REPO="ndx-au/agent-live"
VERSION=""
VERSION_SET=0
FROM_DIR=""
FROM_DIR_SET=0
BIN_DIR=""
BIN_DIR_SET=0
REPO="$DEFAULT_REPO"
REPO_SET=0
BINARY_ONLY=0

STAGE_DIR=""
INSTALL_TMP=""
TARGET_OS=""
TARGET_ARCH=""
TARGET_PLATFORM=""
EXPECTED_SHA256=""
ACTUAL_SHA256=""

usage() {
    cat <<'EOF'
Usage:
  sh install.sh --version <tag> [installer options] [--] [alchat init flags...]

Thin portable POSIX installer for alchat (agent-live).
Downloads (or reads from --from-dir) a release archive, verifies SHA256SUMS.txt
before extraction, installs the alchat binary atomically, and hands off
directly to `alchat init`.

Installer options (parsed before `--`):
  --version <tag>     Pinned release tag (e.g. v0.1.0-beta.1). Required;
                      rejects 'dev' and unsafe characters.
  --from-dir <dir>    Install offline from a local directory containing
                      alchat_<tag>_<os>_<arch>.tar.gz and SHA256SUMS.txt.
  --bin-dir <dir>     Target directory for the alchat binary
                      (default: $HOME/.local/bin). Never invokes sudo/doas
                      silently; fails closed with remediation if unwritable.
  --repo <owner/repo> GitHub repository for release downloads
                      (default: ndx-au/agent-live).
  --binary-only       Verify and install the alchat binary without running
                      `alchat init`; print the exact next-step command.
  -h, --help          Show this help message and exit.
  --                  Stop parsing installer options and forward all remaining
                      arguments verbatim to `alchat init`.

Any unrecognized flags (or any arguments after `--`) are forwarded straight to
`alchat init`, supporting interactive SSH TTY setup, unattended scripts
(`--non-interactive --json`), and existing Alpha upgrades/repairs
(`--keep-existing`, `--skills-only`, etc.).

Examples:
  # Interactive SSH TTY install + guided `alchat init`
  sh install.sh --version v0.1.0-beta.1

  # Unattended scripted install from verified local/copied artifacts
  sh install.sh --version v0.1.0-beta.1 --from-dir ./release -- \
    --non-interactive --harnesses codex --json

  # Upgrade binary and preserve existing Alpha keys/config
  sh install.sh --version v0.1.0-beta.1 -- --non-interactive --keep-existing --harnesses codex

  # Binary-only install to a custom user bin directory
  sh install.sh --version v0.1.0-beta.1 --bin-dir "$HOME/.local/bin" --binary-only
EOF
}

die() {
    printf 'alchat-install: error: %s\n' "$1" >&2
    exit 1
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

detect_target() {
    _raw_os=$(uname -s 2>/dev/null || printf '%s' "unknown")
    _raw_arch=$(uname -m 2>/dev/null || printf '%s' "unknown")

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
        *)
            set -- "$@" "$_arg"
            ;;
    esac
done

if [ "$BINARY_ONLY" -eq 1 ] && [ $# -gt 0 ]; then
    die "--binary-only cannot be combined with extra alchat init arguments ($# unexpected argument(s))"
fi

if [ "$VERSION_SET" -eq 0 ] || [ -z "$VERSION" ]; then
    die "--version <tag> is required (example: sh install.sh --version v0.1.0-beta.1)"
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

if [ "$BIN_DIR_SET" -eq 1 ]; then
    [ -n "$BIN_DIR" ] || die "--bin-dir must be non-empty"
else
    [ -n "${HOME:-}" ] || die "--bin-dir is required when HOME is unset or empty"
    case "$HOME" in
        /) BIN_DIR="/.local/bin" ;;
        *) BIN_DIR="${HOME%/}/.local/bin" ;;
    esac
fi

_nl=$(printf '\n_')
_nl=${_nl%_}
case "$BIN_DIR" in
    *"$_nl"*) die "--bin-dir must not contain newline characters" ;;
esac

detect_target

command -v tar >/dev/null 2>&1 || die "tar is required to extract release archives"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required for safe temporary staging"

ARCHIVE_STEM="alchat_${VERSION}_${TARGET_PLATFORM}"
ARCHIVE_NAME="${ARCHIVE_STEM}.tar.gz"

_tmp_base=${TMPDIR:-/tmp}
case "$_tmp_base" in
    /) _tmp_template="/alchat-install.XXXXXXXX" ;;
    *) _tmp_template="${_tmp_base%/}/alchat-install.XXXXXXXX" ;;
esac
STAGE_DIR=$(mktemp -d "$_tmp_template") || die "failed to create staging directory under $_tmp_base"
chmod 0700 "$STAGE_DIR"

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

EXTRACT_DIR="${STAGE_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$STAGED_ARCHIVE" -C "$EXTRACT_DIR" || \
    die "failed to extract verified archive ${ARCHIVE_NAME}"

EXTRACTED_BIN="${EXTRACT_DIR}/${ARCHIVE_STEM}/alchat"
if [ -L "$EXTRACTED_BIN" ] || [ ! -f "$EXTRACTED_BIN" ] || [ ! -s "$EXTRACTED_BIN" ]; then
    die "verified archive ${ARCHIVE_NAME} does not contain regular binary ${ARCHIVE_STEM}/alchat"
fi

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

IN_PATH=0
if path_contains_dir "$ABS_BIN_DIR"; then
    IN_PATH=1
fi

if [ "$BINARY_ONLY" -eq 1 ]; then
    printf 'Installed %s (%s, sha256:%s)\n' "$INSTALLED_BIN" "$VERSION" "$ACTUAL_SHA256"
    if [ "$IN_PATH" -eq 0 ]; then
        printf 'Note: %s is not in PATH (common in non-login SSH shells).\n' "$ABS_BIN_DIR"
        printf 'Add it for future shells:\n  export PATH="%s:%sPATH"\n' "$ABS_BIN_DIR" '$'
        printf 'Next step:\n  "%s" init\n' "$INSTALLED_BIN"
    else
        printf 'Next step:\n  alchat init\n'
    fi
    cleanup
    trap - EXIT INT TERM
    exit 0
fi

# Emit installer status and non-login PATH notice on stderr so `alchat init`
# stdout (including `--json` output) remains completely clean.
printf 'alchat-install: verified %s (sha256:%s) -> %s\n' "$ARCHIVE_NAME" "$ACTUAL_SHA256" "$INSTALLED_BIN" >&2
if [ "$IN_PATH" -eq 0 ]; then
    printf 'alchat-install: note: %s is not in PATH (common in non-login SSH shells); add with: export PATH="%s:%sPATH"\n' "$ABS_BIN_DIR" "$ABS_BIN_DIR" '$' >&2
    printf 'alchat-install: invoking explicit path: %s init\n' "$INSTALLED_BIN" >&2
fi

cleanup
trap - EXIT INT TERM
exec "$INSTALLED_BIN" init "$@"
