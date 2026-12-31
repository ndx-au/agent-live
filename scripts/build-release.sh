#!/usr/bin/env bash
set -euo pipefail

# Reproducible 5-target CGO_ENABLED=0 release builder & verifier for alchat
# (PRD FR-34, FR-43, OPS-04, OPS-05, SEC-06; Known-Bad Control 5c).
#
# Targets (LC_ALL=C sorted order, matching v0.1.0-alpha.1 asset naming):
#   alchat_<tag>_darwin_amd64.tar.gz
#   alchat_<tag>_darwin_arm64.tar.gz
#   alchat_<tag>_linux_amd64.tar.gz
#   alchat_<tag>_linux_arm64.tar.gz
#   alchat_<tag>_openbsd_amd64.tar.gz
#   SHA256SUMS.txt

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP_BASE="${TMPDIR:-/tmp}"

TARGETS=(
  "darwin/amd64"
  "darwin/arm64"
  "linux/amd64"
  "linux/arm64"
  "openbsd/amd64"
)

VERSION=""
OUT_DIR=""
VERIFY_ARTIFACTS_DIR=""
SOURCE_DATE_EPOCH_ARG=""
SKILLS_REF_DIR=""
VERIFY_REPRODUCIBLE=0
VERIFY_SKILLS=0

SCRIPT_WORK_DIR=""

cleanup() {
  if [[ -n "$SCRIPT_WORK_DIR" && -e "$SCRIPT_WORK_DIR" ]]; then
    chmod -R u+w "$SCRIPT_WORK_DIR" 2>/dev/null || true
    rm -rf "$SCRIPT_WORK_DIR"
  fi
}
trap cleanup EXIT

init_work_dir() {
  if [[ -z "$SCRIPT_WORK_DIR" ]]; then
    mkdir -p "$TMP_BASE"
    SCRIPT_WORK_DIR="$(mktemp -d "${TMP_BASE%/}/alchat-release.XXXXXXXX")"
  fi
}

make_sub_dir() {
  local prefix="$1"
  mktemp -d "${SCRIPT_WORK_DIR}/${prefix}.XXXXXXXX"
}

usage() {
  cat <<'EOF'
Usage:
  Build mode:
    scripts/build-release.sh --version <vX.Y.Z[-pre][+meta]> --out-dir <dir> \
      [--source-date-epoch <unix-int>] [--verify-reproducible] [--verify-skills] \
      [--skills-ref-dir <dir>]

  Standalone artifact verification mode:
    scripts/build-release.sh --verify-artifacts <dir> --version <vX.Y.Z[-pre][+meta]> \
      [--skills-ref-dir <dir>]

Options:
  --version <tag>             Required semantic release tag (must match vMAJOR.MINOR.PATCH...;
                              rejects empty or "dev" fail-closed).
  --out-dir <dir>             Output directory for the 5 .tar.gz archives and SHA256SUMS.txt.
  --source-date-epoch <int>   Deterministic Unix timestamp (defaults to SOURCE_DATE_EPOCH or
                              git log -1 --format=%ct).
  --verify-reproducible       Run a second clean build in an isolated temp directory and assert
                              byte-for-byte identical SHA256SUMS.txt and archives.
  --verify-skills             Verify built artifacts (all 5 targets, SHA256SUMS.txt, non-dev
                              version, embedded 5-skill bundle parity across all 5 binaries,
                              and offline native extraction outside the repo).
  --verify-artifacts <dir>    Standalone fail-closed verification of an existing artifact dir.
  --skills-ref-dir <dir>      Reference deploy/skills directory (default: <repo>/deploy/skills).
  -h, --help                  Show this help message.
EOF
}

die() {
  printf 'build-release: ERROR: %s\n' "$*" >&2
  exit 1
}

die_usage() {
  printf 'build-release: ERROR: %s\n' "$*" >&2
  usage >&2
  exit 2
}

validate_version() {
  local v="$1"
  if [[ -z "$v" ]]; then
    die "release --version is required and must be non-empty (Control 5c)"
  fi
  if [[ "$v" == "dev" ]]; then
    die "release --version must not be 'dev' (Control 5c)"
  fi
  local semver_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  if [[ ! "$v" =~ $semver_re ]]; then
    die "invalid release --version '$v': must match semantic version tag vMAJOR.MINOR.PATCH[-prerelease][+build] (Control 5c)"
  fi
}

validate_epoch() {
  local e="$1"
  if [[ ! "$e" =~ ^[0-9]+$ ]]; then
    die "invalid --source-date-epoch '$e': must be a non-negative Unix integer"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        [[ $# -ge 2 ]] || die_usage "--version requires a value"
        VERSION="$2"
        shift 2
        ;;
      --version=*)
        VERSION="${1#*=}"
        shift
        ;;
      --out-dir)
        [[ $# -ge 2 ]] || die_usage "--out-dir requires a value"
        OUT_DIR="$2"
        shift 2
        ;;
      --out-dir=*)
        OUT_DIR="${1#*=}"
        shift
        ;;
      --verify-artifacts)
        [[ $# -ge 2 ]] || die_usage "--verify-artifacts requires a directory"
        VERIFY_ARTIFACTS_DIR="$2"
        shift 2
        ;;
      --verify-artifacts=*)
        VERIFY_ARTIFACTS_DIR="${1#*=}"
        shift
        ;;
      --source-date-epoch)
        [[ $# -ge 2 ]] || die_usage "--source-date-epoch requires an integer value"
        SOURCE_DATE_EPOCH_ARG="$2"
        shift 2
        ;;
      --source-date-epoch=*)
        SOURCE_DATE_EPOCH_ARG="${1#*=}"
        shift
        ;;
      --skills-ref-dir)
        [[ $# -ge 2 ]] || die_usage "--skills-ref-dir requires a directory"
        SKILLS_REF_DIR="$2"
        shift 2
        ;;
      --skills-ref-dir=*)
        SKILLS_REF_DIR="${1#*=}"
        shift
        ;;
      --verify-reproducible)
        VERIFY_REPRODUCIBLE=1
        shift
        ;;
      --verify-skills)
        VERIFY_SKILLS=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die_usage "unknown argument: $1"
        ;;
    esac
  done
}

stage_release_assets() {
  local repo_root="$1"
  local stage_dir="$2"

  python3 - "$repo_root" "$stage_dir" <<'PY'
import os
import shutil
import stat
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
stage_dir = Path(sys.argv[2]).resolve()

for top_file in ("README.md", "llm.txt", "LICENSE"):
    src = repo_root / top_file
    if src.exists():
        if src.is_symlink() or not src.is_file():
            raise SystemExit(f"unsafe top-level asset: {src}")
        dst = stage_dir / top_file
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o644)

chat_init_src = repo_root / ".chat-init"
if not chat_init_src.is_dir() or chat_init_src.is_symlink():
    raise SystemExit(f"missing or unsafe .chat-init directory: {chat_init_src}")
chat_init_dst = stage_dir / ".chat-init"
chat_init_dst.mkdir(parents=True, exist_ok=True)
os.chmod(chat_init_dst, 0o755)
for tmpl in ("README.md", "AGENTS.md"):
    src_t = chat_init_src / tmpl
    if src_t.is_symlink() or not src_t.is_file():
        raise SystemExit(f"missing or unsafe .chat-init template: {src_t}")
    dst_t = chat_init_dst / tmpl
    shutil.copyfile(src_t, dst_t)
    os.chmod(dst_t, 0o644)

deploy_src = repo_root / "deploy"
if not deploy_src.is_dir():
    raise SystemExit(f"missing deploy directory: {deploy_src}")

deploy_dst = stage_dir / "deploy"
deploy_dst.mkdir(parents=True, exist_ok=True)
os.chmod(deploy_dst, 0o755)

for dirpath, dirnames, filenames in os.walk(deploy_src, followlinks=False):
    dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
    filenames = sorted(filenames)
    cur_src = Path(dirpath)
    rel_dir = cur_src.relative_to(deploy_src)
    cur_dst = deploy_dst / rel_dir
    cur_dst.mkdir(parents=True, exist_ok=True)
    os.chmod(cur_dst, 0o755)

    for dname in dirnames:
        dpath = cur_src / dname
        if dpath.is_symlink():
            raise SystemExit(f"refusing symlink in deploy tree: {dpath}")

    for fname in filenames:
        if fname.startswith(".") or fname.endswith(".go"):
            continue
        fpath = cur_src / fname
        st = os.lstat(fpath)
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"refusing symlink in deploy tree: {fpath}")
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"refusing non-regular file in deploy tree: {fpath}")
        dst_file = cur_dst / fname
        shutil.copyfile(fpath, dst_file)
        rel_posix = (rel_dir / fname).as_posix()
        if rel_posix == "openbsd/rc.d/alchat" or fname.endswith(".sh"):
            os.chmod(dst_file, 0o755)
        else:
            os.chmod(dst_file, 0o644)
PY
}

build_once() {
  local version="$1"
  local out_dir="$2"
  local epoch="$3"
  local pass_label="$4"

  mkdir -p "$out_dir"
  local abs_out_dir
  abs_out_dir="$(cd "$out_dir" && pwd)"

  local work_dir
  work_dir="$(make_sub_dir "alchat-${pass_label}")"
  local pass_gocache="${work_dir}/gocache"
  local pass_gotmp="${work_dir}/gotmp"
  local stage_parent="${work_dir}/stage"
  mkdir -p "$pass_gocache" "$pass_gotmp" "$stage_parent"

  # Preserve existing module cache so clean GOCACHE builds remain offline-capable.
  local mod_cache
  mod_cache="${GOMODCACHE:-$(go env GOMODCACHE)}"

  local archives=()
  local target os arch pkg_name stage_dir archive_name

  for target in "${TARGETS[@]}"; do
    os="${target%/*}"
    arch="${target#*/}"
    pkg_name="alchat_${version}_${os}_${arch}"
    archive_name="${pkg_name}.tar.gz"
    stage_dir="${stage_parent}/${pkg_name}"

    mkdir -p "$stage_dir"
    chmod 0755 "$stage_dir"

    printf '[%s] Building %s/%s (%s)...\n' "$pass_label" "$os" "$arch" "$archive_name"
    (
      cd "$REPO_ROOT"
      TZ=UTC \
      LC_ALL=C \
      CGO_ENABLED=0 \
      GOOS="$os" \
      GOARCH="$arch" \
      GOCACHE="$pass_gocache" \
      GOTMPDIR="$pass_gotmp" \
      GOMODCACHE="$mod_cache" \
      go build \
        -trimpath \
        -buildvcs=false \
        -ldflags "-s -w -X main.Version=${version}" \
        -o "${stage_dir}/alchat" \
        ./cmd/alchat
    )
    chmod 0755 "${stage_dir}/alchat"

    stage_release_assets "$REPO_ROOT" "$stage_dir"

    # Normalize directory/file permissions and create deterministic gzipped tar archive.
    TZ=UTC LC_ALL=C tar \
      --format=gnu \
      --sort=name \
      --mtime="@${epoch}" \
      --owner=0 \
      --group=0 \
      --numeric-owner \
      -C "$stage_parent" \
      -cf - "$pkg_name" \
      | gzip -9 -n > "${abs_out_dir}/${archive_name}"

    archives+=("$archive_name")
  done

  (
    cd "$abs_out_dir"
    LC_ALL=C sha256sum "${archives[@]}" > SHA256SUMS.txt
  )

  printf '[%s] Wrote %d archives and SHA256SUMS.txt to %s\n' "$pass_label" "${#archives[@]}" "$abs_out_dir"
}

verify_artifacts() {
  local artifact_dir="$1"
  local version="$2"
  local skills_ref_dir="$3"

  validate_version "$version"

  [[ -d "$artifact_dir" ]] || die "artifact directory does not exist: $artifact_dir"
  [[ -d "$skills_ref_dir" ]] || die "reference skills directory does not exist: $skills_ref_dir"

  local abs_artifact_dir abs_skills_ref_dir verify_work_dir
  abs_artifact_dir="$(cd "$artifact_dir" && pwd)"
  abs_skills_ref_dir="$(cd "$skills_ref_dir" && pwd)"
  verify_work_dir="$(make_sub_dir "alchat-verify")"

  python3 - "$abs_artifact_dir" "$version" "$abs_skills_ref_dir" "$verify_work_dir" "${REPO_ROOT}/.chat-init" <<'PY'
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

artifact_dir = Path(sys.argv[1]).resolve()
version = sys.argv[2]
skills_ref_dir = Path(sys.argv[3]).resolve()
work_dir = Path(sys.argv[4]).resolve()
chat_init_ref_dir = Path(sys.argv[5]).resolve()

TARGETS = [
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("openbsd", "amd64"),
]

CANONICAL_SKILLS = [
    "al-chat-orchestrator",
    "al-chat-liaison",
    "al-chat-setup",
    "al-chat-ops",
    "al-chat-wargame",
]

EXPECTED_ARCHIVES = [f"alchat_{version}_{os_name}_{arch}.tar.gz" for os_name, arch in TARGETS]
EXPECTED_ARCHIVES_SORTED = sorted(EXPECTED_ARCHIVES)
if EXPECTED_ARCHIVES != EXPECTED_ARCHIVES_SORTED:
    raise SystemExit("internal error: expected archive list is not sorted")


def fail(msg: str) -> None:
    print(f"build-release: VERIFY FAILED: {msg}", file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_reference_skills(ref_dir: Path):
    """Load all five canonical portable skills and compute deploy/skills BundleVersion."""
    entries = []
    for skill in CANONICAL_SKILLS:
        sdir = ref_dir / skill
        if not sdir.is_dir() or sdir.is_symlink():
            fail(f"reference canonical skill directory missing or unsafe: {sdir}")
        has_skill_md = False
        for dirpath, dirnames, filenames in os.walk(sdir, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if not d.startswith(".") and not d.startswith("_")
            )
            for dname in dirnames:
                if (Path(dirpath) / dname).is_symlink():
                    fail(f"symlink not permitted in reference skills: {Path(dirpath) / dname}")
            for fname in sorted(filenames):
                if fname.startswith(".") or fname.startswith("_"):
                    continue
                fpath = Path(dirpath) / fname
                st = os.lstat(fpath)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    fail(f"non-regular file in reference skills: {fpath}")
                rel = fpath.relative_to(ref_dir).as_posix()
                data = fpath.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                if rel == f"{skill}/SKILL.md":
                    has_skill_md = True
                entries.append((rel, digest, data))
        if not has_skill_md:
            fail(f"reference canonical skill missing {skill}/SKILL.md")

    entries.sort(key=lambda item: item[0])
    bh = hashlib.sha256()
    for rel, digest, _ in entries:
        bh.update(rel.encode("utf-8"))
        bh.update(b"\x00")
        bh.update(digest.encode("ascii"))
        bh.update(b"\n")
    bundle_version = "sha256:" + bh.hexdigest()

    legacy_bytes = None
    legacy_path = ref_dir / "alchat" / "SKILL.md"
    if legacy_path.is_file() and not legacy_path.is_symlink():
        legacy_bytes = legacy_path.read_bytes()

    return entries, bundle_version, legacy_bytes


def verify_sha256sums() -> None:
    sums_path = artifact_dir / "SHA256SUMS.txt"
    if not sums_path.is_file() or sums_path.is_symlink():
        fail(f"missing or unsafe SHA256SUMS.txt in {artifact_dir}")

    # Check all 5 expected archives exist on disk first for clear missing-target diagnostics.
    missing_on_disk = [
        name
        for name in EXPECTED_ARCHIVES
        if not (artifact_dir / name).is_file() or (artifact_dir / name).is_symlink()
    ]
    if missing_on_disk:
        fail(f"missing target archive(s): {', '.join(missing_on_disk)}")

    raw_lines = sums_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        fail("SHA256SUMS.txt is empty")

    line_re = re.compile(r"^([0-9a-f]{64})  (alchat_[^/\s]+\.tar\.gz)$")
    parsed_names = []
    expected_hashes = {}
    for idx, line in enumerate(raw_lines, start=1):
        m = line_re.match(line)
        if not m:
            fail(f"malformed SHA256SUMS.txt line {idx}: {line!r}")
        digest, fname = m.group(1), m.group(2)
        if fname in expected_hashes:
            fail(f"duplicate entry in SHA256SUMS.txt: {fname}")
        parsed_names.append(fname)
        expected_hashes[fname] = digest

    if parsed_names != EXPECTED_ARCHIVES:
        missing_in_sums = sorted(set(EXPECTED_ARCHIVES) - set(parsed_names))
        extra_in_sums = sorted(set(parsed_names) - set(EXPECTED_ARCHIVES))
        fail(
            "SHA256SUMS.txt archive list mismatch "
            f"(missing={missing_in_sums}, extra={extra_in_sums}, got_order={parsed_names})"
        )

    for fname in EXPECTED_ARCHIVES:
        actual = sha256_file(artifact_dir / fname)
        expected = expected_hashes[fname]
        if actual != expected:
            fail(
                f"SHA256SUMS.txt checksum mismatch for {fname}: "
                f"expected {expected}, actual {actual}"
            )


def safe_extract_archive(archive_path: Path, pkg_name: str, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            fail(f"archive is empty: {archive_path.name}")
        for m in members:
            name = m.name.rstrip("/")
            if not name or name.startswith("/") or ".." in Path(name).parts:
                fail(f"unsafe tar member path {m.name!r} in {archive_path.name}")
            if name != pkg_name and not name.startswith(pkg_name + "/"):
                fail(
                    f"tar member {m.name!r} escapes expected root {pkg_name}/ in {archive_path.name}"
                )
            if m.issym() or m.islnk() or not (m.isdir() or m.isreg()):
                fail(f"disallowed non-regular tar member {m.name!r} in {archive_path.name}")
            if m.isreg() and name.endswith(".go"):
                fail(f"unexpected Go source file {m.name!r} packaged in {archive_path.name}")

        for m in members:
            target = (dest_dir / m.name).resolve()
            if dest_dir.resolve() not in target.parents and target != dest_dir.resolve():
                fail(f"tar extraction escape detected: {m.name!r}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, m.mode & 0o777 or 0o755)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src_f, target.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                os.chmod(target, m.mode & 0o777)

    pkg_root = dest_dir / pkg_name
    bin_path = pkg_root / "alchat"
    if not bin_path.is_file() or bin_path.is_symlink():
        fail(f"missing alchat binary in {archive_path.name}")
    if (os.stat(bin_path).st_mode & 0o111) == 0:
        fail(f"alchat binary is not executable in {archive_path.name}")
    return pkg_root


def verify_binary_format_and_buildinfo(
    bin_path: Path, bin_bytes: bytes, target_os: str, target_arch: str, go_bin: str | None
) -> None:
    if len(bin_bytes) < 64:
        fail(f"{target_os}/{target_arch}: binary suspiciously small ({len(bin_bytes)} bytes)")

    if target_os in ("linux", "openbsd"):
        if bin_bytes[:4] != b"\x7fELF":
            fail(f"{target_os}/{target_arch}: expected ELF magic, got {bin_bytes[:4]!r}")
        if bin_bytes[4] != 2 or bin_bytes[5] != 1:
            fail(f"{target_os}/{target_arch}: expected 64-bit little-endian ELF")
        e_machine = struct.unpack_from("<H", bin_bytes, 18)[0]
        expected_machine = 0x3E if target_arch == "amd64" else 0xB7
        if e_machine != expected_machine:
            fail(
                f"{target_os}/{target_arch}: unexpected ELF e_machine=0x{e_machine:x}, "
                f"expected 0x{expected_machine:x}"
            )
        if target_os == "openbsd" and b"OpenBSD\x00" not in bin_bytes:
            fail("openbsd/amd64: missing OpenBSD ELF note in binary")
    elif target_os == "darwin":
        if bin_bytes[:4] != b"\xcf\xfa\xed\xfe":
            fail(f"{target_os}/{target_arch}: expected 64-bit Mach-O magic, got {bin_bytes[:4]!r}")
        cputype = struct.unpack_from("<I", bin_bytes, 4)[0]
        expected_cpu = 0x01000007 if target_arch == "amd64" else 0x0100000C
        if cputype != expected_cpu:
            fail(
                f"{target_os}/{target_arch}: unexpected Mach-O cputype=0x{cputype:x}, "
                f"expected 0x{expected_cpu:x}"
            )
    else:
        fail(f"unsupported target OS: {target_os}")

    if go_bin:
        proc = subprocess.run(
            [go_bin, "version", "-m", str(bin_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            fail(f"{target_os}/{target_arch}: 'go version -m' failed: {proc.stderr.strip()}")
        out = proc.stdout
        for required_line in (
            "\tpath\tgithub.com/ndx-au/agent-live/cmd/alchat",
            "\tbuild\t-trimpath=true",
            "\tbuild\tCGO_ENABLED=0",
            f"\tbuild\tGOOS={target_os}",
            f"\tbuild\tGOARCH={target_arch}",
        ):
            if required_line not in out:
                fail(
                    f"{target_os}/{target_arch}: Go BuildInfo missing {required_line.strip()!r}"
                )


def detect_host_target() -> tuple[str, str]:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    arch_map = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }
    if mach not in arch_map:
        fail(f"unsupported host architecture for offline execution check: {mach}")
    return sys_name, arch_map[mach]


def verify_native_version(native_bin: Path) -> Path:
    offline_root = work_dir / "offline-exec"
    offline_bin_dir = offline_root / "bin"
    offline_work = offline_root / "work"
    offline_home = offline_root / "home"
    offline_tmp = offline_root / "tmp"
    for d in (offline_bin_dir, offline_work, offline_home, offline_tmp):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    offline_bin = offline_bin_dir / "alchat"
    shutil.copyfile(native_bin, offline_bin)
    os.chmod(offline_bin, 0o755)

    clean_env = {
        "HOME": str(offline_home),
        "PATH": "/usr/bin:/bin",
        "TMPDIR": str(offline_tmp),
        "LC_ALL": "C",
        "TZ": "UTC",
    }

    proc = subprocess.run(
        [str(offline_bin), "version"],
        cwd=offline_work,
        env=clean_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        fail(f"offline 'alchat version' failed (rc={proc.returncode}): {proc.stderr.strip()}")
    expected_out = f"alchat {version}\n"
    if proc.stdout != expected_out:
        fail(
            f"native binary version mismatch (Control 5c): got {proc.stdout!r}, "
            f"expected {expected_out!r}"
        )
    return offline_root


def verify_native_offline_skills_extraction(
    offline_root: Path, ref_entries, expected_bundle_version: str
) -> None:
    offline_bin = offline_root / "bin" / "alchat"
    offline_work = offline_root / "work"
    offline_home = offline_root / "home"
    offline_tmp = offline_root / "tmp"
    config_dir = offline_home / ".config" / "alchat"

    clean_env = {
        "HOME": str(offline_home),
        "PATH": "/usr/bin:/bin",
        "TMPDIR": str(offline_tmp),
        "LC_ALL": "C",
        "TZ": "UTC",
    }

    proc = subprocess.run(
        [
            str(offline_bin),
            "init",
            "--non-interactive",
            "--skills-only",
            "--harnesses",
            "codex",
            "--config-dir",
            str(config_dir),
            "--json",
        ],
        cwd=offline_work,
        env=clean_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        fail(
            "offline embedded skill extraction ('alchat init --non-interactive "
            f"--skills-only --harnesses codex --json') failed (rc={proc.returncode}): "
            f"stderr={proc.stderr.strip()!r} stdout={proc.stdout.strip()!r}"
        )

    try:
        json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        fail(f"offline 'alchat init --skills-only --json' emitted invalid JSON: {exc}")

    skills_dest = offline_home / ".agents" / "skills"
    if not skills_dest.is_dir():
        fail(f"offline '--skills-only' did not create expected destination {skills_dest}")

    # Verify legacy alchat/ skill directory was NOT installed.
    if (skills_dest / "alchat").exists():
        fail("offline '--skills-only' unexpectedly installed legacy 'alchat' skill directory")

    # Verify exact set of skill directories installed.
    installed_dirs = sorted(
        p.name for p in skills_dest.iterdir() if p.is_dir() and not p.name.startswith(".")
    )
    expected_dirs = sorted(CANONICAL_SKILLS)
    if installed_dirs != expected_dirs:
        fail(
            f"offline extracted skill directories mismatch: got {installed_dirs}, "
            f"expected {expected_dirs}"
        )

    # Verify byte-for-byte parity of every extracted skill file.
    expected_rel_map = {rel: (digest, data) for rel, digest, data in ref_entries}
    extracted_rels = set()
    for dirpath, dirnames, filenames in os.walk(skills_dest, followlinks=False):
        dirnames[:] = sorted(dirnames)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath == skills_dest / ".alchat-skills-manifest.json":
                continue
            rel = fpath.relative_to(skills_dest).as_posix()
            extracted_rels.add(rel)
            if rel not in expected_rel_map:
                fail(f"unexpected file extracted by offline '--skills-only': {rel}")
            _, expected_data = expected_rel_map[rel]
            actual_data = fpath.read_bytes()
            if actual_data != expected_data:
                fail(f"embedded skill mismatch in offline extracted file {rel}")

    missing_extracted = sorted(set(expected_rel_map.keys()) - extracted_rels)
    if missing_extracted:
        fail(f"offline '--skills-only' missing extracted skill files: {missing_extracted}")

    # Verify 0600 manifest matches canonical BundleVersion and per-file SHA-256 hashes.
    manifest_path = skills_dest / ".alchat-skills-manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        fail(f"missing or unsafe skills manifest: {manifest_path}")
    manifest_mode = stat.S_IMODE(os.lstat(manifest_path).st_mode)
    if manifest_mode != 0o600:
        fail(f"skills manifest mode is {oct(manifest_mode)}, expected 0o600")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        fail(f"corrupt skills manifest JSON: {exc}")
    if manifest.get("bundle_version") != expected_bundle_version:
        fail(
            f"skills manifest bundle_version mismatch: got {manifest.get('bundle_version')!r}, "
            f"expected {expected_bundle_version!r}"
        )
    expected_manifest_files = {rel: digest for rel, digest, _ in ref_entries}
    if manifest.get("files") != expected_manifest_files:
        fail("skills manifest file SHA-256 map does not match canonical reference bundle")

    # Verify --skills-only did not mutate keys or authorized_keys.json.
    if (config_dir / "authorized_keys.json").exists() or (config_dir / "keys").exists():
        fail("offline '--skills-only' unexpectedly mutated keys or authorized_keys.json")


# Step 1: Verify SHA256SUMS.txt completeness and checksums across all 5 archives.
verify_sha256sums()

# Step 2: Load canonical five-skill reference bundle and .chat-init templates.
ref_entries, expected_bundle_version, legacy_bytes = load_reference_skills(skills_ref_dir)
if not chat_init_ref_dir.is_dir() or chat_init_ref_dir.is_symlink():
    fail(f"reference .chat-init directory missing or unsafe: {chat_init_ref_dir}")
chat_init_ref = {}
for tmpl_name in ("README.md", "AGENTS.md"):
    tmpl_path = chat_init_ref_dir / tmpl_name
    if not tmpl_path.is_file() or tmpl_path.is_symlink():
        fail(f"reference .chat-init template missing or unsafe: {tmpl_path}")
    chat_init_ref[tmpl_name] = tmpl_path.read_bytes()
version_bytes = version.encode("utf-8")
ref_tag_count = sum(data.count(version_bytes) for _, _, data in ref_entries)

# Step 3: Extract all 5 archives and inspect binary format, BuildInfo, and version FIRST.
go_bin = shutil.which("go")
host_target = detect_host_target()
if host_target not in TARGETS:
    fail(f"host target {host_target[0]}/{host_target[1]} is not in supported target matrix")

extracted = {}
for target_os, target_arch in TARGETS:
    pkg_name = f"alchat_{version}_{target_os}_{target_arch}"
    archive_path = artifact_dir / f"{pkg_name}.tar.gz"
    pkg_root = safe_extract_archive(
        archive_path, pkg_name, work_dir / "extract" / f"{target_os}_{target_arch}"
    )
    bin_path = pkg_root / "alchat"
    bin_bytes = bin_path.read_bytes()
    verify_binary_format_and_buildinfo(bin_path, bin_bytes, target_os, target_arch, go_bin)
    extracted[(target_os, target_arch)] = (pkg_root, bin_path, bin_bytes)

# Step 4: Fail-closed version checks (native execution + cross-target injected tag check).
native_pkg_root, native_bin_path, _ = extracted[host_target]
offline_root = verify_native_version(native_bin_path)

for (target_os, target_arch), (_, _, bin_bytes) in extracted.items():
    tag_count = bin_bytes.count(version_bytes)
    if tag_count < ref_tag_count + 1:
        fail(
            f"{target_os}/{target_arch}: binary missing injected version tag {version!r} "
            f"(built with 'dev' or mismatched main.Version; Control 5c)"
        )

# Step 5: Fail-closed embedded five-skill bundle parity checks across ALL 5 target binaries.
skill_errors = []
for (target_os, target_arch), (pkg_root, _, bin_bytes) in extracted.items():
    for rel, _, ref_data in ref_entries:
        if rel.encode("utf-8") not in bin_bytes:
            skill_errors.append(
                f"{target_os}/{target_arch}: binary embedded skill mismatch — missing embedded path {rel}"
            )
        if ref_data not in bin_bytes:
            skill_errors.append(
                f"{target_os}/{target_arch}: binary embedded skill mismatch — content mismatch for {rel}"
            )
    if legacy_bytes is not None and legacy_bytes in bin_bytes:
        skill_errors.append(
            f"{target_os}/{target_arch}: legacy excluded alchat/SKILL.md content found embedded in binary"
        )

    # Also check archive deploy/skills/ canonical files match reference byte-for-byte.
    arch_skills = pkg_root / "deploy" / "skills"
    for rel, _, ref_data in ref_entries:
        arch_file = arch_skills / rel
        if not arch_file.is_file() or arch_file.read_bytes() != ref_data:
            skill_errors.append(
                f"{target_os}/{target_arch}: archive deploy/skills/{rel} differs from reference"
            )

    # Verify archive .chat-init/{README.md,AGENTS.md} match repo templates byte-for-byte
    # AND are NOT embedded inside the Go binary.
    arch_chat_init = pkg_root / ".chat-init"
    for tmpl_name, tmpl_bytes in chat_init_ref.items():
        arch_tmpl = arch_chat_init / tmpl_name
        if not arch_tmpl.is_file() or arch_tmpl.is_symlink() or arch_tmpl.read_bytes() != tmpl_bytes:
            skill_errors.append(
                f"{target_os}/{target_arch}: archive .chat-init/{tmpl_name} missing or differs from reference"
            )
        if tmpl_bytes in bin_bytes:
            skill_errors.append(
                f"{target_os}/{target_arch}: .chat-init/{tmpl_name} must not be embedded inside Go binary"
            )

if skill_errors:
    for err in skill_errors[:20]:
        print(f"build-release: {err}", file=sys.stderr)
    fail(
        f"embedded five-skill parity failed across packaged binaries ({len(skill_errors)} error(s); Control 5c)"
    )

# Step 6: Native offline embedded five-skill extraction outside the repository.
verify_native_offline_skills_extraction(offline_root, ref_entries, expected_bundle_version)

print(
    f"build-release: VERIFY OK — version={version}, targets={len(TARGETS)}/5, "
    f"SHA256SUMS.txt=OK, native_offline_version=OK, "
    f"embedded_skills=5/5 ({expected_bundle_version})"
)
PY
}

main() {
  parse_args "$@"
  validate_version "$VERSION"

  if [[ -z "$SKILLS_REF_DIR" ]]; then
    SKILLS_REF_DIR="${REPO_ROOT}/deploy/skills"
  fi

  if [[ -n "$VERIFY_ARTIFACTS_DIR" && -n "$OUT_DIR" ]]; then
    die_usage "--verify-artifacts and --out-dir are mutually exclusive"
  fi

  if [[ -n "$VERIFY_ARTIFACTS_DIR" ]]; then
    if [[ "$VERIFY_REPRODUCIBLE" -ne 0 ]]; then
      die_usage "--verify-reproducible cannot be combined with --verify-artifacts"
    fi
    init_work_dir
    verify_artifacts "$VERIFY_ARTIFACTS_DIR" "$VERSION" "$SKILLS_REF_DIR"
    exit 0
  fi

  if [[ -z "$OUT_DIR" ]]; then
    die_usage "either --out-dir <dir> or --verify-artifacts <dir> is required"
  fi

  init_work_dir
  mkdir -p "$OUT_DIR"
  OUT_DIR="$(cd "$OUT_DIR" && pwd)"

  local epoch="${SOURCE_DATE_EPOCH_ARG:-${SOURCE_DATE_EPOCH:-}}"
  if [[ -z "$epoch" ]]; then
    epoch="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
  fi
  validate_epoch "$epoch"

  printf 'build-release: version=%s source_date_epoch=%s out_dir=%s\n' "$VERSION" "$epoch" "$OUT_DIR"
  build_once "$VERSION" "$OUT_DIR" "$epoch" "build-1"

  if [[ "$VERIFY_REPRODUCIBLE" -ne 0 ]]; then
    local repro_out_dir
    repro_out_dir="$(make_sub_dir "alchat-repro-out")"
    build_once "$VERSION" "$repro_out_dir" "$epoch" "build-2"

    if ! cmp -s "${OUT_DIR}/SHA256SUMS.txt" "${repro_out_dir}/SHA256SUMS.txt"; then
      printf 'build-release: ERROR: non-reproducible SHA256SUMS.txt across two clean builds:\n' >&2
      diff -u "${OUT_DIR}/SHA256SUMS.txt" "${repro_out_dir}/SHA256SUMS.txt" >&2 || true
      exit 1
    fi

    local target os arch archive_name
    for target in "${TARGETS[@]}"; do
      os="${target%/*}"
      arch="${target#*/}"
      archive_name="alchat_${VERSION}_${os}_${arch}.tar.gz"
      if ! cmp -s "${OUT_DIR}/${archive_name}" "${repro_out_dir}/${archive_name}"; then
        die "non-reproducible archive bytes for ${archive_name} across two clean builds"
      fi
    done

    printf 'build-release: REPRODUCIBLE OK — two clean builds produced byte-for-byte identical archives and SHA256SUMS.txt\n'
    cat "${OUT_DIR}/SHA256SUMS.txt"
  fi

  if [[ "$VERIFY_SKILLS" -ne 0 ]]; then
    verify_artifacts "$OUT_DIR" "$VERSION" "$SKILLS_REF_DIR"
  fi
}

main "$@"
