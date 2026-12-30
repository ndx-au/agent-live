"""CI discipline and runner policy tests (P11-S01: OPS-05, SEC-06).

Verifies:
- Zero `gofmt -l .` drift across the repository and a blocking `Check gofmt`
  step in `.github/workflows/ci.yml`, plus Known-Bad Control 5a (unformatted
  `.go` fixture fails closed under the exact CI gate command).
- Every job across `.github/workflows/*.yml` assigns strictly
  `runs-on: ubuntu-latest` (zero `macos-latest`, `windows-latest`, or
  self-hosted runners) and enforces least-privilege permissions plus
  `persist-credentials: false`, plus Known-Bad Control 5b (synthetic
  `macos-latest` workflow fails closed under the exact policy validator).
"""

from __future__ import annotations

import json
from pathlib import Path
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

ALLOWED_RUNNER = "ubuntu-latest"
ALLOWED_READ_LEVELS = frozenset({"read", "none"})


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
    if any(tok in lower for tok in ("build", "verify", "test", "check")):
        return False
    return "publish" in lower or lower == "release"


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

        effective_perms = job["permissions"] if "permissions" in job else top_perms
        if not isinstance(effective_perms, dict):
            violations.append(
                f"{workflow_name}: job {job_id!r} permissions must be a mapping, got {effective_perms!r}"
            )
        else:
            allow_contents_write = _is_publish_job(workflow_name, str(job_id))
            for scope, level in effective_perms.items():
                if scope == "contents" and level == "write" and allow_contents_write:
                    continue
                if scope == "contents" and level in ALLOWED_READ_LEVELS:
                    continue
                violations.append(
                    f"{workflow_name}: job {job_id!r} permission {scope!r}: {level!r} "
                    f"violates least-privilege policy"
                )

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
        # while build job stays `contents: read` on `ubuntu-latest`.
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
            "  publish:\n"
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


if __name__ == "__main__":
    unittest.main()
