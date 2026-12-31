"""CI discipline and runner policy tests (P11-S01 & P13-S01: OPS-05, SEC-06, FR-52).

Verifies:
- Zero `gofmt -l .` drift across the repository and a blocking `Check gofmt`
  step in `.github/workflows/ci.yml`, plus Known-Bad Control 5a (unformatted
  `.go` fixture fails closed under the exact CI gate command).
- Every job across `.github/workflows/*.yml` assigns strictly
  `runs-on: ubuntu-latest` (zero `macos-latest`, `windows-latest`, or
  self-hosted runners) and enforces least-privilege permissions plus
  `persist-credentials: false`, permitting `id-token: write` and
  `attestations: write` strictly on the tag-gated `attest-release` job in
  `release.yml` with full 40-hex commit-SHA pinning of `actions/attest`,
  plus Known-Bad Controls `5b`, `6a`, `6b`, and `6d`.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml as _PYYAML
except ImportError:  # pragma: no cover - fallback when invoked from a venv without PyYAML
    _PYYAML = None

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"
RELEASE_WORKFLOW = WORKFLOWS_DIR / "release.yml"

ALLOWED_RUNNER = "ubuntu-latest"
ALLOWED_READ_LEVELS = frozenset({"read", "none"})
ATTEST_SHA_USES_RE = re.compile(r"^actions/attest@[0-9a-f]{40}$")
FORBIDDEN_RUNNER_TOKENS = ("macos", "windows", "self-hosted")


def _normalize_yaml_obj(obj):
    """Normalize YAML 1.1 boolean keys (e.g. `on:` -> True) for JSON bridging."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key = "on" if k is True else str(k)
            out[key] = _normalize_yaml_obj(v)
        return out
    if isinstance(obj, list):
        return [_normalize_yaml_obj(item) for item in obj]
    return obj


def _parse_yaml_with_system_python(text: str):
    """Bridge to system /usr/bin/python3 PyYAML when current venv omits PyYAML."""
    sys_py = Path("/usr/bin/python3")
    if not sys_py.exists() or Path(sys.executable) == sys_py:
        return None
    helper = (
        "import json, sys, yaml\n"
        "def norm(o):\n"
        "    if isinstance(o, dict):\n"
        "        return {('on' if k is True else str(k)): norm(v) for k, v in o.items()}\n"
        "    if isinstance(o, list):\n"
        "        return [norm(x) for x in o]\n"
        "    return o\n"
        "print(json.dumps(norm(yaml.safe_load(sys.stdin.read()))))\n"
    )
    proc = subprocess.run(
        [str(sys_py), "-c", helper],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout)


def load_yaml(text: str):
    """Parse YAML using PyYAML `yaml.safe_load` (direct or system Python bridge)."""
    if _PYYAML is not None:
        return _normalize_yaml_obj(_PYYAML.safe_load(text))
    bridged = _parse_yaml_with_system_python(text)
    if bridged is not None:
        return bridged
    raise RuntimeError(
        "PyYAML (yaml.safe_load) is required to parse GitHub Actions workflows"
    )


def _is_publish_job(workflow_name: str, job_id: str) -> bool:
    """Only dedicated publish jobs in release.yml may request `contents: write`."""
    if workflow_name != "release.yml":
        return False
    lower = job_id.lower()
    if any(tok in lower for tok in ("build", "verify", "test", "check", "attest")):
        return False
    return "publish" in lower or lower == "release"


def _is_attest_job(workflow_name: str, job_id: str) -> bool:
    """Only the dedicated `attest-release` job in release.yml may request OIDC/attestation write."""
    return workflow_name == "release.yml" and job_id == "attest-release"


def evaluate_github_if_expr(expr: str, event_name: str, ref: str) -> bool:
    """Evaluate a GitHub Actions job `if` expression against (event_name, ref).

    Supports boolean operators (`&&`, `||`, `!`), parentheses, `==`, `!=`,
    string literals `'...'`, `github.event_name`, `github.ref`,
    `startsWith(a, b)`, `always()`, `success()`, `failure()`, `cancelled()`,
    and `true`/`false`. Raises ValueError on unsupported syntax (fail closed).
    """
    src = expr.strip()
    if src.startswith("${{") and src.endswith("}}"):
        src = src[3:-2].strip()
    if not src:
        return True

    token_spec = re.compile(
        r"\s*(?:('[^']*')|(&&|\|\||==|!=|[(),!])|([A-Za-z_][A-Za-z0-9_.]*)|(\S))"
    )
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(src):
        m = token_spec.match(src, pos)
        if not m:
            raise ValueError(f"cannot tokenize if-expression near {src[pos:]!r}")
        pos = m.end()
        if m.group(1) is not None:
            tokens.append(("STR", m.group(1)[1:-1]))
        elif m.group(2) is not None:
            tokens.append(("OP", m.group(2)))
        elif m.group(3) is not None:
            tokens.append(("IDENT", m.group(3)))
        else:
            raise ValueError(f"unexpected token {m.group(4)!r} in if-expression {expr!r}")

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or():
        val = bool(parse_and())
        while peek() == ("OP", "||"):
            consume()
            rhs = bool(parse_and())
            val = val or rhs
        return val

    def parse_and():
        val = bool(parse_not())
        while peek() == ("OP", "&&"):
            consume()
            rhs = bool(parse_not())
            val = val and rhs
        return val

    def parse_not():
        if peek() == ("OP", "!"):
            consume()
            return not bool(parse_not())
        return parse_cmp()

    def parse_cmp():
        lhs = parse_atom()
        nxt = peek()
        if nxt in (("OP", "=="), ("OP", "!=")):
            op = consume()[1]
            rhs = parse_atom()
            return (lhs == rhs) if op == "==" else (lhs != rhs)
        return lhs

    def parse_atom():
        tok = peek()
        if tok is None:
            raise ValueError(f"unexpected end of if-expression {expr!r}")
        if tok == ("OP", "("):
            consume()
            val = parse_or()
            if peek() != ("OP", ")"):
                raise ValueError(f"missing closing ')' in if-expression {expr!r}")
            consume()
            return val
        if tok[0] == "STR":
            consume()
            return tok[1]
        if tok[0] == "IDENT":
            ident = consume()[1]
            if peek() == ("OP", "("):
                consume()
                args = []
                if peek() != ("OP", ")"):
                    args.append(parse_or() if peek() and peek()[1] in ("(", "!") else parse_atom())
                    while peek() == ("OP", ","):
                        consume()
                        args.append(parse_atom())
                if peek() != ("OP", ")"):
                    raise ValueError(f"missing ')' for call {ident}() in {expr!r}")
                consume()
                fn = ident.lower()
                if fn == "startswith":
                    if len(args) != 2:
                        raise ValueError(f"startsWith expects 2 args, got {len(args)}")
                    return str(args[0]).startswith(str(args[1]))
                if fn in ("always", "success"):
                    return True
                if fn in ("failure", "cancelled"):
                    return False
                raise ValueError(f"unsupported function {ident}() in if-expression {expr!r}")
            if ident == "github.event_name":
                return event_name
            if ident == "github.ref":
                return ref
            if ident == "true":
                return True
            if ident == "false":
                return False
            raise ValueError(f"unsupported identifier {ident!r} in if-expression {expr!r}")
        raise ValueError(f"unexpected token {tok!r} in if-expression {expr!r}")

    result = bool(parse_or())
    if idx != len(tokens):
        raise ValueError(f"trailing tokens in if-expression {expr!r}: {tokens[idx:]!r}")
    return result


def validate_strict_tag_gate(cond: object) -> str | None:
    """Verify a job `if` condition strictly gates on `push` to `refs/tags/v*`."""
    if not isinstance(cond, str) or not cond.strip():
        return "missing strict `if` condition gating on v* tag push"
    if "github.event_name == 'push'" not in cond or "startsWith(github.ref, 'refs/tags/v')" not in cond:
        return (
            f"job condition {cond!r} must enforce "
            "`github.event_name == 'push'` and `startsWith(github.ref, 'refs/tags/v')`"
        )
    try:
        wd_main = evaluate_github_if_expr(cond, "workflow_dispatch", "refs/heads/main")
        wd_tag = evaluate_github_if_expr(cond, "workflow_dispatch", "refs/tags/v0.1.0")
        push_main = evaluate_github_if_expr(cond, "push", "refs/heads/main")
        push_tag = evaluate_github_if_expr(cond, "push", "refs/tags/v0.1.0")
    except ValueError as exc:
        return f"invalid job condition {cond!r}: {exc}"
    if wd_main or wd_tag:
        return f"job condition {cond!r} must evaluate False under workflow_dispatch"
    if push_main:
        return f"job condition {cond!r} must evaluate False on branch push"
    if not push_tag:
        return f"job condition {cond!r} must evaluate True on v* tag push"
    return None


def validate_workflow_policy(workflow_name: str, data: object) -> list[str]:
    """Validate GitHub Actions runner and least-privilege permission policy.

    Returns an empty list when compliant, or a non-empty list of human-readable
    violation messages (fail closed).
    """
    violations: list[str] = []
    if not isinstance(data, dict):
        return [f"{workflow_name}: workflow root must be a YAML mapping"]

    if "permissions" not in data:
        violations.append(
            f"{workflow_name}: top-level `permissions` must be declared explicitly"
        )
        top_perms = None
    else:
        top_perms = data["permissions"]
        if not isinstance(top_perms, dict):
            violations.append(
                f"{workflow_name}: top-level `permissions` must be a mapping, got {top_perms!r}"
            )
        else:
            for scope, level in top_perms.items():
                if scope != "contents" or level not in ALLOWED_READ_LEVELS:
                    violations.append(
                        f"{workflow_name}: top-level permission {scope!r}: {level!r} exceeds least privilege"
                    )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        violations.append(f"{workflow_name}: workflow must define a non-empty `jobs` mapping")
        return violations

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            violations.append(f"{workflow_name}: job {job_id!r} must be a mapping")
            continue

        runs_on = job.get("runs-on")
        if runs_on != ALLOWED_RUNNER:
            violations.append(
                f"{workflow_name}: job {job_id!r} has disallowed runs-on={runs_on!r} "
                f"(must be strictly {ALLOWED_RUNNER!r})"
            )

        strategy = job.get("strategy")
        if isinstance(strategy, dict):
            strategy_str = json.dumps(strategy).lower()
            for forbidden in FORBIDDEN_RUNNER_TOKENS:
                if forbidden in strategy_str:
                    violations.append(
                        f"{workflow_name}: job {job_id!r} strategy matrix references forbidden runner {forbidden!r}"
                    )

        effective_perms = job["permissions"] if "permissions" in job else top_perms
        if not isinstance(effective_perms, dict):
            violations.append(
                f"{workflow_name}: job {job_id!r} permissions must be a mapping, got {effective_perms!r}"
            )
        else:
            allow_contents_write = _is_publish_job(workflow_name, str(job_id))
            allow_attest_scopes = _is_attest_job(workflow_name, str(job_id))
            for scope, level in effective_perms.items():
                if scope == "contents" and level == "write" and allow_contents_write:
                    continue
                if scope == "contents" and level in ALLOWED_READ_LEVELS:
                    continue
                if (
                    allow_attest_scopes
                    and scope in ("id-token", "attestations")
                    and level in ("write", "read", "none")
                ):
                    continue
                violations.append(
                    f"{workflow_name}: job {job_id!r} permission {scope!r}: {level!r} "
                    f"violates least-privilege policy"
                )
            if allow_contents_write or allow_attest_scopes:
                gate_err = validate_strict_tag_gate(job.get("if"))
                if gate_err:
                    violations.append(f"{workflow_name}: job {job_id!r} {gate_err}")

        steps = job.get("steps", [])
        if not isinstance(steps, list):
            violations.append(f"{workflow_name}: job {job_id!r} `steps` must be a list")
            continue

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            if uses.startswith("actions/checkout@"):
                step_with = step.get("with")
                if not isinstance(step_with, dict) or step_with.get("persist-credentials") is not False:
                    violations.append(
                        f"{workflow_name}: job {job_id!r} step #{idx + 1} ({uses}) "
                        f"must set `with.persist-credentials: false`"
                    )
            if uses.startswith("actions/attest"):
                if not _is_attest_job(workflow_name, str(job_id)):
                    violations.append(
                        f"{workflow_name}: job {job_id!r} step #{idx + 1} ({uses}) "
                        f"is only permitted in release.yml job 'attest-release'"
                    )
                if not ATTEST_SHA_USES_RE.match(uses):
                    violations.append(
                        f"{workflow_name}: job {job_id!r} step #{idx + 1} ({uses}) "
                        f"must pin actions/attest to a full 40-char hex commit SHA"
                    )

    return violations


def validate_workflow_file(path: Path) -> list[str]:
    """Read, parse with PyYAML, and validate a workflow YAML file."""
    data = load_yaml(path.read_text(encoding="utf-8"))
    return validate_workflow_policy(path.name, data)


def extract_gofmt_step_script(ci_workflow_path: Path) -> str:
    """Extract the blocking `gofmt` step `run` script from ci.yml."""
    data = load_yaml(ci_workflow_path.read_text(encoding="utf-8"))
    jobs = data.get("jobs", {}) if isinstance(data, dict) else {}
    test_job = jobs.get("test-and-build", {}) if isinstance(jobs, dict) else {}
    steps = test_job.get("steps", []) if isinstance(test_job, dict) else []
    for step in steps:
        if not isinstance(step, dict):
            continue
        run_cmd = step.get("run")
        if isinstance(run_cmd, str) and "gofmt -l" in run_cmd:
            return run_cmd
    raise AssertionError(
        f"{ci_workflow_path}: missing blocking gofmt check step (`gofmt -l`) in test-and-build"
    )


def run_gofmt_gate(script: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Execute the exact CI `gofmt` gate script in `cwd`."""
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


class TestCIPolicy(unittest.TestCase):
    def test_repo_has_zero_gofmt_drift(self):
        proc = subprocess.run(
            ["gofmt", "-l", "."],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        drifted = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(
            drifted,
            [],
            f"Repository has unformatted Go files (run `gofmt -w .`): {drifted}",
        )

    def test_ci_workflow_contains_blocking_gofmt_and_unittest_steps(self):
        self.assertTrue(CI_WORKFLOW.is_file(), f"Missing {CI_WORKFLOW}")
        script = extract_gofmt_step_script(CI_WORKFLOW)

        # Passing case: exact CI gofmt gate script succeeds cleanly on repository root.
        good = run_gofmt_gate(script, ROOT)
        self.assertEqual(
            good.returncode,
            0,
            f"CI gofmt gate unexpectedly failed on repository root:\nstdout={good.stdout}\nstderr={good.stderr}",
        )

        # Verify CI runs `python3 -m unittest discover -s tests` (picking up test_ci_policy.py).
        data = load_yaml(CI_WORKFLOW.read_text(encoding="utf-8"))
        steps = data["jobs"]["test-and-build"]["steps"]
        unittest_runs = [
            str(s.get("run", ""))
            for s in steps
            if isinstance(s, dict) and "unittest discover -s tests" in str(s.get("run", ""))
        ]
        self.assertTrue(
            unittest_runs,
            "ci.yml test-and-build must run `python3 -m unittest discover -s tests`",
        )

    def test_known_bad_control_5a_unformatted_go_fixture_fails_closed(self):
        """Known-Bad Control 5a: intentionally unformatted .go file fails the exact CI gofmt gate."""
        script = extract_gofmt_step_script(CI_WORKFLOW)
        with tempfile.TemporaryDirectory(prefix="alchat-ctrl5a-") as tmp:
            tmp_dir = Path(tmp)
            bad_go = tmp_dir / "bad_format.go"
            bad_go.write_text(
                "package main\nfunc main(){x:=1+2;_=x}\n",
                encoding="utf-8",
            )
            res = run_gofmt_gate(script, tmp_dir)
            self.assertNotEqual(
                res.returncode,
                0,
                "Known-Bad Control 5a: gofmt gate MUST fail closed on unformatted Go fixture",
            )
            combined = res.stdout + "\n" + res.stderr
            self.assertIn(
                "bad_format.go",
                combined,
                f"Known-Bad Control 5a: expected gate output to report bad_format.go, got: {combined!r}",
            )

    def test_all_workflows_enforce_ubuntu_latest_and_least_privilege(self):
        workflows = sorted(
            list(WORKFLOWS_DIR.glob("*.yml")) + list(WORKFLOWS_DIR.glob("*.yaml"))
        )
        self.assertTrue(
            any(w.name == "ci.yml" for w in workflows),
            f"Expected ci.yml under {WORKFLOWS_DIR}",
        )
        for wf in workflows:
            with self.subTest(workflow=wf.name):
                violations = validate_workflow_file(wf)
                self.assertEqual(
                    violations,
                    [],
                    f"Workflow policy violations in {wf.name}: {violations}",
                )

    def test_known_bad_control_5b_macos_runner_and_privilege_regressions_fail_closed(self):
        """Known-Bad Control 5b: macos-latest runner (and privilege regressions) fail closed."""
        macos_workflow = (
            "name: BadMacOS\n"
            "on:\n"
            "  push:\n"
            "permissions: {}\n"
            "jobs:\n"
            "  bad-job:\n"
            "    runs-on: macos-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          persist-credentials: false\n"
        )
        with tempfile.TemporaryDirectory(prefix="alchat-ctrl5b-") as tmp:
            wf_path = Path(tmp) / "ci.yml"
            wf_path.write_text(macos_workflow, encoding="utf-8")
            violations = validate_workflow_file(wf_path)
            self.assertTrue(
                violations,
                "Known-Bad Control 5b: macos-latest workflow MUST fail closed",
            )
            self.assertTrue(
                any("macos-latest" in v and "ubuntu-latest" in v for v in violations),
                f"Expected violation naming macos-latest and ubuntu-latest, got: {violations}",
            )

        # Additional runner/permission regressions through the exact same validator.
        regressions = [
            (
                "windows_runner",
                "ci.yml",
                macos_workflow.replace("macos-latest", "windows-latest"),
                "windows-latest",
            ),
            (
                "self_hosted_runner",
                "ci.yml",
                macos_workflow.replace("macos-latest", "[self-hosted, linux]"),
                "self-hosted",
            ),
            (
                "missing_persist_credentials_false",
                "ci.yml",
                macos_workflow.replace("macos-latest", "ubuntu-latest").replace(
                    "persist-credentials: false", "fetch-depth: 1"
                ),
                "persist-credentials: false",
            ),
            (
                "ci_contents_write",
                "ci.yml",
                macos_workflow.replace("macos-latest", "ubuntu-latest").replace(
                    "contents: read", "contents: write"
                ),
                "least-privilege",
            ),
            (
                "release_build_job_contents_write",
                "release.yml",
                macos_workflow.replace("macos-latest", "ubuntu-latest")
                .replace("bad-job:", "build:")
                .replace("contents: read", "contents: write"),
                "least-privilege",
            ),
        ]
        for label, wf_name, raw, needle in regressions:
            with self.subTest(regression=label):
                violations = validate_workflow_policy(wf_name, load_yaml(raw))
                self.assertTrue(violations, f"{label} MUST fail closed")
                self.assertTrue(
                    any(needle in v for v in violations),
                    f"{label}: expected {needle!r} in violations {violations}",
                )

        # Positive sanity check: release.yml publish job MAY declare `contents: write`
        # (with strict tag gating) and `attest-release` MAY declare OIDC/attestation
        # write (with strict tag gating) while build job stays `contents: read` on `ubuntu-latest`.
        release_ok = (
            "name: Release\n"
            "on:\n"
            "  push:\n"
            "    tags: ['v*']\n"
            "permissions: {}\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          persist-credentials: false\n"
            "  attest-release:\n"
            "    needs: build\n"
            "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "      id-token: write\n"
            "      attestations: write\n"
            "    steps:\n"
            "      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6\n"
            "        with:\n"
            "          subject-path: dist/foo.tar.gz\n"
            "  publish:\n"
            "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: write\n"
            "    steps:\n"
            "      - name: Publish\n"
            "        run: echo ok\n"
        )
        self.assertEqual(
            validate_workflow_policy("release.yml", load_yaml(release_ok)),
            [],
        )

    def test_known_bad_control_6d_oidc_and_runner_policy_isolation(self):
        """Known-Bad Control 6d: OIDC/attestation perms and non-ubuntu runners fail closed."""
        base_ci = (
            "name: BadCI\n"
            "on:\n"
            "  push:\n"
            "permissions: {}\n"
            "jobs:\n"
            "  test-and-build:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      contents: read\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          persist-credentials: false\n"
        )
        cases = [
            (
                "ci_id_token_write",
                "ci.yml",
                base_ci.replace("contents: read", "contents: read\n      id-token: write"),
                "least-privilege",
            ),
            (
                "ci_attestations_write",
                "ci.yml",
                base_ci.replace("contents: read", "contents: read\n      attestations: write"),
                "least-privilege",
            ),
            (
                "top_level_id_token_write",
                "release.yml",
                base_ci.replace("permissions: {}", "permissions:\n  id-token: write"),
                "exceeds least privilege",
            ),
            (
                "release_build_id_token_write",
                "release.yml",
                base_ci.replace("test-and-build:", "build-and-verify:").replace(
                    "contents: read", "contents: read\n      id-token: write"
                ),
                "least-privilege",
            ),
            (
                "release_publish_id_token_write",
                "release.yml",
                base_ci.replace("test-and-build:", "publish-release:")
                .replace("runs-on:", "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n    runs-on:")
                .replace("contents: read", "contents: write\n      id-token: write"),
                "least-privilege",
            ),
            (
                "release_attest_contents_write",
                "release.yml",
                base_ci.replace("test-and-build:", "attest-release:")
                .replace("runs-on:", "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n    runs-on:")
                .replace("contents: read", "contents: write\n      id-token: write\n      attestations: write"),
                "least-privilege",
            ),
            (
                "release_matrix_macos",
                "release.yml",
                base_ci.replace(
                    "runs-on: ubuntu-latest",
                    "runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-latest]",
                ),
                "macos",
            ),
        ]
        for label, wf_name, raw, needle in cases:
            with self.subTest(control_6d=label):
                violations = validate_workflow_policy(wf_name, load_yaml(raw))
                self.assertTrue(violations, f"Control 6d ({label}) MUST fail closed")
                self.assertTrue(
                    any(needle in v for v in violations),
                    f"Control 6d ({label}): expected {needle!r} in {violations}",
                )

    def test_known_bad_control_6a_and_6b_attestation_pinning_and_tag_gating(self):
        """Known-Bad Controls 6a & 6b: unpinned actions/attest and ungated attest/publish fail closed."""
        valid_release = load_yaml(RELEASE_WORKFLOW.read_text(encoding="utf-8"))
        self.assertEqual(validate_workflow_policy("release.yml", valid_release), [])

        # Control 6a(3): unpinned actions/attest@v4 or short SHA must fail closed.
        for bad_ref in ("actions/attest@v4", "actions/attest@1e69f48acb82"):
            with self.subTest(bad_ref=bad_ref):
                mutated = json.loads(json.dumps(valid_release))
                for step in mutated["jobs"]["attest-release"]["steps"]:
                    if str(step.get("uses", "")).startswith("actions/attest"):
                        step["uses"] = bad_ref
                violations = validate_workflow_policy("release.yml", mutated)
                self.assertTrue(
                    any("40-char hex commit SHA" in v for v in violations),
                    f"expected 40-char SHA violation for {bad_ref!r}, got {violations}",
                )

        # Control 6b: missing or bypassed tag gate on attest-release or publish-release fails closed.
        for job_name in ("attest-release", "publish-release"):
            for bad_if in (
                None,
                "always()",
                "github.event_name == 'push' || startsWith(github.ref, 'refs/tags/v')",
                "github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/v')",
            ):
                with self.subTest(job=job_name, bad_if=bad_if):
                    mutated = json.loads(json.dumps(valid_release))
                    if bad_if is None:
                        mutated["jobs"][job_name].pop("if", None)
                    else:
                        mutated["jobs"][job_name]["if"] = bad_if
                    violations = validate_workflow_policy("release.yml", mutated)
                    self.assertTrue(
                        violations,
                        f"Control 6b ({job_name}, if={bad_if!r}) MUST fail closed",
                    )


if __name__ == "__main__":
    unittest.main()
