#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <alchat-binary> [path ...]" >&2
  exit 2
fi

ALCHAT_BIN="$1"
shift

if [ ! -x "$ALCHAT_BIN" ]; then
  echo "check-docs-flags: binary is not executable: $ALCHAT_BIN" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ $# -eq 0 ]; then
  TARGETS=("$REPO_ROOT/docs" "$REPO_ROOT/deploy/skills" "$REPO_ROOT/README.md" "$REPO_ROOT/llm.txt")
else
  TARGETS=("$@")
fi

python3 - "$ALCHAT_BIN" "${TARGETS[@]}" <<'PY'
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

alchat_bin = sys.argv[1]
targets = [Path(p) for p in sys.argv[2:]]

SUBCOMMANDS = [
    ("serve",),
    ("init",),
    ("install",),
    ("key", "gen"),
    ("key", "list"),
    ("key", "revoke"),
    ("key", "export-pub"),
    ("key", "import-pub"),
    ("key", "passwd"),
    ("say",),
    ("wait",),
    ("ask",),
    ("watch",),
    ("read",),
    ("rooms",),
    ("who",),
    ("leave",),
    ("clear",),
    ("status",),
    ("doctor",),
    ("version",),
]

NON_ALCHAT_CMDS = {
    "systemd",
    "systemctl",
    "systemd-analyze",
    "useradd",
    "usermod",
    "wsl",
    "go",
    "git",
    "gh",
    "pgrep",
    "loginctl",
    "launchctl",
    "rcctl",
    "plutil",
    "install",
    "chmod",
    "chown",
    "mkdir",
    "cp",
    "rm",
    "kill",
    "printf",
    "awk",
    "cut",
    "getent",
    "sudo",
    "doas",
    "sh",
    "bash",
    "umask",
    "python3",
    "mktemp",
    "tee",
    "ndxctl",
    "ndx-netd",
    "ndx-ipd",
    "curl",
    "id",
    "jq",
    "sed",
}

def collect_flags(binary: str):
    per_cmd = {}
    all_flags = {"--help", "--version"}
    flag_line_re = re.compile(r"^\s*-{1,2}([a-z][a-z0-9-]*)")
    for cmd in SUBCOMMANDS:
        proc = subprocess.run(
            [binary, *cmd, "--help"],
            capture_output=True,
            text=True,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        flags = {"--help"}
        for line in out.splitlines():
            m = flag_line_re.match(line)
            if m:
                flags.add("--" + m.group(1))
        per_cmd[cmd] = flags
        all_flags.update(flags)
    return per_cmd, all_flags

DOC_SUFFIXES = {".md", ".txt"}

def iter_doc_files(paths):
    for p in paths:
        if p.is_file() and p.suffix in DOC_SUFFIXES:
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file() or child.suffix not in DOC_SUFFIXES:
                    continue
                # Skip ADR historical records when scanning docs/
                if "decisions" in child.parts:
                    continue
                yield child

def strip_quotes(text: str) -> str:
    # Remove single- and double-quoted string literals so message bodies don't look like flags
    text = re.sub(r"'[^']*'", "''", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return text

def extract_alchat_segments(cmd_line: str):
    """Split a shell command line on pipes/chains and return segments starting with alchat."""
    segments = re.split(r"(?:\|\||&&|\||;)", cmd_line)
    out = []
    for seg in segments:
        s = seg.strip()
        if not s or s.startswith("#"):
            continue
        # Strip leading env assignments like ALCHAT_KEY=foo
        tokens = s.split()
        i = 0
        while i < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[i]):
            i += 1
        if i >= len(tokens):
            continue
        head = tokens[i].strip("\"'")
        if head in ("alchat", "$ALCHAT", "${ALCHAT}") or head.endswith("/alchat"):
            out.append(tokens[i + 1:])
    return out

def check_command_tokens(tokens, per_cmd, file_path, line_no, errors):
    if not tokens:
        return
    sub = tokens[0]
    if sub in ("--help", "-h", "help", "--version", "-v"):
        return
    if sub == "key":
        if len(tokens) < 2 or tokens[1].startswith("-"):
            return
        cmd_key = ("key", tokens[1])
        rest = tokens[2:]
    else:
        cmd_key = (sub,)
        rest = tokens[1:]

    if cmd_key not in per_cmd:
        return

    allowed = per_cmd[cmd_key]
    for tok in rest:
        if tok == "--":
            break
        if tok.startswith(">") or tok.startswith("<") or tok == "&":
            break
        if not tok.startswith("--"):
            continue
        flag_name = tok.split("=", 1)[0].rstrip(".,;:")
        if not re.match(r"^--[a-z][a-z0-9-]*$", flag_name):
            continue
        if flag_name not in allowed:
            cmd_str = "alchat " + " ".join(cmd_key)
            errors.append(
                f"{file_path}:{line_no}: {cmd_str} does not accept {flag_name}"
            )

def check_file(path: Path, per_cmd, all_flags, errors):
    lines = path.read_text(encoding="utf-8").splitlines()
    in_planned_marker = False
    in_planned_section = False
    in_fence = False
    fence_lang = ""
    pending_cmd = ""
    pending_line = 0

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()

        if "<!-- planned-flags:start -->" in stripped:
            in_planned_marker = True
            continue
        if "<!-- planned-flags:end -->" in stripped:
            in_planned_marker = False
            continue

        if stripped.startswith("```"):
            if pending_cmd:
                for seg in extract_alchat_segments(strip_quotes(pending_cmd)):
                    check_command_tokens(seg, per_cmd, path, pending_line, errors)
                pending_cmd = ""
            if not in_fence:
                in_fence = True
                fence_lang = stripped[3:].strip().lower()
            else:
                in_fence = False
                fence_lang = ""
            continue

        if not in_fence:
            # Track "## Planned..." headings
            if stripped.startswith("#"):
                heading = stripped.lstrip("#").strip().lower()
                in_planned_section = "planned" in heading
                continue

            if in_planned_marker or in_planned_section:
                continue

            # Skip blockquotes explicitly marked Planned or Upcoming
            if stripped.startswith(">") and (
                "**planned" in stripped.lower()
                or "**upcoming" in stripped.lower()
                or "**windows-hosted agents:" in stripped.lower()
            ):
                continue

            # Check inline backtick spans
            for span in re.findall(r"`([^`]+)`", raw_line):
                span_stripped = span.strip()
                if not span_stripped:
                    continue
                first_tok = span_stripped.split()[0]
                if first_tok in NON_ALCHAT_CMDS:
                    continue
                # If span is an alchat command, validate against its subcommand
                if first_tok in ("alchat", "$ALCHAT") or re.match(r"^[A-Z0-9_]+=\S+\s+alchat\b", span_stripped):
                    for seg in extract_alchat_segments(strip_quotes(span_stripped)):
                        check_command_tokens(seg, per_cmd, path, idx, errors)
                    continue
                # Otherwise check any standalone --flag tokens inside backticks
                for flag_match in re.finditer(r"(?<![A-Za-z0-9_-])(--[a-z][a-z0-9-]*)", span_stripped):
                    flag_name = flag_match.group(1)
                    if flag_name not in all_flags:
                        errors.append(
                            f"{path}:{idx}: unknown flag {flag_name} in `{span_stripped}`"
                        )
            continue

        # Inside fenced code block
        if in_planned_marker or in_planned_section:
            continue
        if fence_lang not in ("", "bash", "sh", "zsh", "ksh", "shell", "console"):
            continue

        line_no_comment = raw_line
        if stripped.startswith("#"):
            continue

        if pending_cmd:
            pending_cmd += " " + stripped
        else:
            pending_cmd = stripped
            pending_line = idx

        if pending_cmd.endswith("\\"):
            pending_cmd = pending_cmd[:-1].rstrip()
            continue

        for seg in extract_alchat_segments(strip_quotes(pending_cmd)):
            check_command_tokens(seg, per_cmd, path, pending_line, errors)
        pending_cmd = ""

    if pending_cmd:
        for seg in extract_alchat_segments(strip_quotes(pending_cmd)):
            check_command_tokens(seg, per_cmd, path, pending_line, errors)

per_cmd, all_flags = collect_flags(alchat_bin)
errors = []
checked_files = 0
for doc in iter_doc_files(targets):
    checked_files += 1
    check_file(doc, per_cmd, all_flags, errors)

if checked_files == 0:
    print("check-docs-flags: no markdown or text documentation files found in targets", file=sys.stderr)
    sys.exit(2)

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    print(f"check-docs-flags: FAILED ({len(errors)} error(s) across {checked_files} file(s))", file=sys.stderr)
    sys.exit(1)

print(f"check-docs-flags: OK ({checked_files} file(s) verified against {len(per_cmd)} alchat subcommands)")
PY
