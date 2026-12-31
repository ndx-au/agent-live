"""Tests for P11-S02 & P13-S01 reproducible release pipeline, OIDC provenance, and Controls 5c/6a/6b/6d."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_ci_policy import evaluate_github_if_expr, validate_strict_tag_gate

BUILD_SCRIPT = ROOT / "scripts" / "build-release.sh"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SECURITY_DOC = ROOT / "docs" / "security.md"
SKILLS_REF_DIR = ROOT / "deploy" / "skills"

ATTEST_SHA_USES_RE = re.compile(r"^actions/attest@[0-9a-f]{40}$")
EXPECTED_ATTEST_PERMS = {"contents": "read", "id-token": "write", "attestations": "write"}

TEST_VERSION = "v0.1.0-beta.1-test"
TEST_EPOCH = "1735603200"

TARGETS = (
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("openbsd", "amd64"),
)

EXPECTED_ARCHIVES = [f"alchat_{TEST_VERSION}_{os_name}_{arch}.tar.gz" for os_name, arch in TARGETS]


def _yaml_safe_load(text: str):
    """Parse YAML using real PyYAML yaml.safe_load (falling back to /usr/bin/python3)."""
    try:
        import yaml  # type: ignore
    except ImportError:
        proc = subprocess.run(
            [
                "/usr/bin/python3",
                "-c",
                "import json, sys, yaml; "
                "d = yaml.safe_load(sys.stdin.read()); "
                "d = {('on' if k is True else k): v for k, v in d.items()} if isinstance(d, dict) else d; "
                "print(json.dumps(d))",
            ],
            input=text,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise ValueError(f"PyYAML yaml.safe_load failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)
    return yaml.safe_load(text)


def _normalize_needs(needs_val) -> list[str]:
    if isinstance(needs_val, str):
        return [needs_val]
    if isinstance(needs_val, list):
        return [str(x) for x in needs_val]
    return []


def _validate_release_workflow_policy(parsed: dict) -> list[str]:
    """Validate ubuntu-latest-only runner policy, least-privilege permissions, and OIDC provenance gating."""
    errors: list[str] = []
    if not isinstance(parsed, dict):
        return ["workflow YAML root is not a mapping"]

    # PyYAML 1.1 parses bare `on:` as boolean True unless quoted.
    triggers = parsed.get("on", parsed.get(True, parsed.get("true")))
    if not isinstance(triggers, dict):
        errors.append("missing workflow 'on' triggers mapping")
    else:
        push_cfg = triggers.get("push")
        if not isinstance(push_cfg, dict) or "v*" not in (push_cfg.get("tags") or []):
            errors.append("workflow must trigger on push tags ['v*']")
        wd_cfg = triggers.get("workflow_dispatch")
        if not isinstance(wd_cfg, dict):
            errors.append("workflow must support workflow_dispatch")
        else:
            inputs = wd_cfg.get("inputs") or {}
            if "version" not in inputs or "dry_run" not in inputs:
                errors.append("workflow_dispatch must define 'version' and 'dry_run' inputs")

    if parsed.get("permissions") != {}:
        errors.append(f"top-level permissions must be empty {{}}, got {parsed.get('permissions')!r}")

    serialized = json.dumps(parsed)
    if "secrets." in serialized:
        errors.append("release workflow must not reference long-lived ${{ secrets.* }} credentials")
    if ".sig" in serialized or "ssh-keygen -y" in serialized.lower():
        errors.append("release workflow must not generate detached .sig checksum signatures")

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return errors + ["workflow defines no jobs"]

    write_jobs = []
    attest_jobs = []
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            errors.append(f"job {job_name!r} is not a mapping")
            continue
        runs_on = job.get("runs-on")
        if runs_on != "ubuntu-latest":
            errors.append(f"job {job_name!r} runs-on must be strictly 'ubuntu-latest', got {runs_on!r}")

        # Reject any strategy matrix referencing non-ubuntu runners.
        strategy = job.get("strategy")
        if isinstance(strategy, dict):
            matrix_str = json.dumps(strategy).lower()
            if "macos" in matrix_str or "windows" in matrix_str or "self-hosted" in matrix_str:
                errors.append(f"job {job_name!r} matrix references forbidden runner platform")

        perms = job.get("permissions")
        if not isinstance(perms, dict):
            errors.append(f"job {job_name!r} must declare explicit least-privilege permissions")
        else:
            if job_name == "build-and-verify":
                if perms != {"contents": "read"}:
                    errors.append(
                        f"build job {job_name!r} must use permissions {{'contents': 'read'}}, got {perms!r}"
                    )
            elif job_name == "attest-release":
                attest_jobs.append(job_name)
                if perms != EXPECTED_ATTEST_PERMS:
                    errors.append(
                        f"attest job {job_name!r} must use permissions {EXPECTED_ATTEST_PERMS!r}, got {perms!r}"
                    )
                gate_err = validate_strict_tag_gate(job.get("if"))
                if gate_err:
                    errors.append(f"attest job {job_name!r} {gate_err}")
                needs_list = _normalize_needs(job.get("needs"))
                if "build-and-verify" not in needs_list:
                    errors.append(f"attest job {job_name!r} must need 'build-and-verify', got {needs_list!r}")
            elif perms.get("contents") == "write":
                write_jobs.append(job_name)
                if len(perms) != 1:
                    errors.append(f"publish job {job_name!r} must only request contents: write")
                gate_err = validate_strict_tag_gate(job.get("if"))
                if gate_err:
                    errors.append(f"publish job {job_name!r} {gate_err}")
                needs_list = _normalize_needs(job.get("needs"))
                if "build-and-verify" not in needs_list or "attest-release" not in needs_list:
                    errors.append(
                        f"publish job {job_name!r} must need both 'build-and-verify' and 'attest-release', got {needs_list!r}"
                    )
            elif perms != {"contents": "read"}:
                errors.append(
                    f"non-publish job {job_name!r} must use permissions {{contents: read}}, got {perms!r}"
                )

        attest_steps = 0
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            if uses.startswith("actions/checkout@"):
                with_cfg = step.get("with") or {}
                if with_cfg.get("persist-credentials") is not False:
                    errors.append(
                        f"job {job_name!r} checkout step must set persist-credentials: false"
                    )
            if uses.startswith("actions/attest"):
                attest_steps += 1
                if job_name != "attest-release":
                    errors.append(f"job {job_name!r} must not invoke actions/attest outside 'attest-release'")
                if not ATTEST_SHA_USES_RE.match(uses):
                    errors.append(
                        f"job {job_name!r} actions/attest reference {uses!r} must be pinned to a 40-char hex commit SHA"
                    )
                subject_path = str((step.get("with") or {}).get("subject-path") or "")
                for os_name, arch in TARGETS:
                    needle = f"_{os_name}_{arch}.tar.gz"
                    if needle not in subject_path:
                        errors.append(
                            f"attest step in {job_name!r} subject-path missing target {needle!r}"
                        )
                if "SHA256SUMS.txt" not in subject_path:
                    errors.append(
                        f"attest step in {job_name!r} subject-path missing 'SHA256SUMS.txt'"
                    )

        if job_name == "attest-release" and attest_steps == 0:
            errors.append("attest-release job must invoke SHA-pinned actions/attest")

    if len(attest_jobs) != 1:
        errors.append(f"expected exactly 1 attest-release job, found {attest_jobs}")
    if len(write_jobs) != 1:
        errors.append(f"expected exactly 1 publish job with contents: write, found {write_jobs}")

    return errors


def verify_attestation_provenance_bundle(bundle: dict, expected_policy: dict) -> list[str]:
    """Verify an in-toto SLSA provenance bundle against consumer verification policy.

    Models the exact repository, signer-workflow, source-ref, source-digest,
    hosted-runner, and subject digest checks enforced by `gh attestation verify`.
    """
    errors: list[str] = []
    if bundle.get("predicateType") != "https://slsa.dev/provenance/v1":
        errors.append(f"unexpected predicateType: {bundle.get('predicateType')!r}")

    cert = bundle.get("certificate") or {}
    if expected_policy.get("deny_self_hosted_runners", True):
        if cert.get("runnerEnvironment") != "github-hosted":
            errors.append(
                f"disallowed runnerEnvironment={cert.get('runnerEnvironment')!r} (must be 'github-hosted')"
            )

    repo = expected_policy["repo"]
    if cert.get("sourceRepository") != repo:
        errors.append(f"repository mismatch: got {cert.get('sourceRepository')!r}, want {repo!r}")

    signer_workflow = expected_policy["signer_workflow"]
    if cert.get("signerWorkflow") != signer_workflow:
        errors.append(
            f"signer-workflow mismatch: got {cert.get('signerWorkflow')!r}, want {signer_workflow!r}"
        )

    source_ref = expected_policy["source_ref"]
    if cert.get("sourceRepositoryRef") != source_ref:
        errors.append(
            f"source-ref mismatch: got {cert.get('sourceRepositoryRef')!r}, want {source_ref!r}"
        )

    source_digest = expected_policy.get("source_digest")
    if source_digest and cert.get("sourceRepositoryDigest") != source_digest:
        errors.append(
            f"source-digest mismatch: got {cert.get('sourceRepositoryDigest')!r}, want {source_digest!r}"
        )

    wf = ((bundle.get("predicate") or {}).get("buildDefinition") or {}).get("externalParameters") or {}
    wf_meta = wf.get("workflow") or {}
    if wf_meta.get("repository") != f"https://github.com/{repo}":
        errors.append(f"predicate workflow repository mismatch: {wf_meta.get('repository')!r}")
    expected_wf_path = signer_workflow.split("/", 2)[-1]
    if wf_meta.get("path") != expected_wf_path:
        errors.append(f"predicate workflow path mismatch: {wf_meta.get('path')!r} != {expected_wf_path!r}")
    if wf_meta.get("ref") != source_ref:
        errors.append(f"predicate workflow ref mismatch: {wf_meta.get('ref')!r} != {source_ref!r}")

    subjects = bundle.get("subject") or []
    expected_name = expected_policy["subject_name"]
    expected_sha256 = expected_policy["subject_sha256"]
    matched = [
        s
        for s in subjects
        if s.get("name") == expected_name
        and (s.get("digest") or {}).get("sha256") == expected_sha256
    ]
    if not matched:
        errors.append(
            f"subject digest mismatch for {expected_name!r} (want sha256:{expected_sha256})"
        )
    return errors


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_extractall(tf: tarfile.TarFile, dest: Path) -> None:
    if hasattr(tarfile, "data_filter"):
        tf.extractall(dest, filter="data")
    else:
        tf.extractall(dest)


def _repack_archive_with_binary(
    src_archive: Path, dst_archive: Path, pkg_name: str, replacement_bin: Path
) -> None:
    """Replace <pkg_name>/alchat inside a .tar.gz archive cleanly."""
    with tempfile.TemporaryDirectory() as work:
        work_path = Path(work)
        with tarfile.open(src_archive, "r:gz") as tf:
            _safe_extractall(tf, work_path)
        target_bin = work_path / pkg_name / "alchat"
        shutil.copyfile(replacement_bin, target_bin)
        os.chmod(target_bin, 0o755)
        proc = subprocess.run(
            [
                "bash",
                "-c",
                'TZ=UTC LC_ALL=C tar --format=gnu --sort=name --mtime="@$1" '
                '--owner=0 --group=0 --numeric-owner -C "$2" -cf - "$3" | gzip -9 -n > "$4"',
                "repack",
                TEST_EPOCH,
                str(work_path),
                pkg_name,
                str(dst_archive),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"failed to repack archive: {proc.stderr}")


def _write_sha256sums(dist_dir: Path) -> None:
    lines = [f"{_sha256_file(dist_dir / name)}  {name}" for name in EXPECTED_ARCHIVES]
    (dist_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestReleaseWorkflowPolicy(unittest.TestCase):
    def test_release_workflow_exists_and_enforces_ubuntu_latest_and_least_privilege(self):
        self.assertTrue(RELEASE_WORKFLOW.is_file(), f"missing {RELEASE_WORKFLOW}")
        raw = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("macos-latest", raw.lower())
        self.assertNotIn("macos-", raw.lower())
        self.assertIn("--prerelease", raw)
        self.assertIn("--verify-reproducible", raw)
        self.assertIn("--verify-skills", raw)
        self.assertIn("--verify-artifacts", raw)
        self.assertIn("sha256sum -c", raw)

        parsed = _yaml_safe_load(raw)
        errors = _validate_release_workflow_policy(parsed)
        self.assertEqual(errors, [], f"release workflow policy violations: {errors}")

    def test_known_bad_control_macos_runner_fails_policy(self):
        bad_yaml = """
name: BadRelease
on:
  push:
    tags: ['v*']
  workflow_dispatch:
    inputs:
      version:
        required: true
        type: string
      dry_run:
        default: true
        type: boolean
permissions: {}
jobs:
  build:
    runs-on: macos-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
  publish:
    runs-on: ubuntu-latest
    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
"""
        errors = _validate_release_workflow_policy(_yaml_safe_load(bad_yaml))
        self.assertTrue(
            any("ubuntu-latest" in e and "macos-latest" in e for e in errors),
            f"expected macos-latest rejection, got: {errors}",
        )


class TestAttestationAndProvenanceControls(unittest.TestCase):
    """Fast unit tests for P13-S01 keyless OIDC provenance and Known-Bad Controls 6a/6b/6d."""

    @staticmethod
    def _load_release() -> dict:
        return _yaml_safe_load(RELEASE_WORKFLOW.read_text(encoding="utf-8"))

    def test_control_6a_1_modified_archive_and_sha256sums_mismatch_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            archive = dist / f"alchat_{TEST_VERSION}_linux_amd64.tar.gz"
            archive.write_bytes(b"deterministic-release-archive-bytes")
            digest = _sha256_file(archive)
            sums = dist / "SHA256SUMS.txt"
            sums.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")

            ok = subprocess.run(
                ["sha256sum", "-c", "--strict", "SHA256SUMS.txt"],
                cwd=dist,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            # Mutate 1 byte of the archive -> sha256sum -c --strict must fail closed.
            archive.write_bytes(b"deterministic-release-archive-byteX")
            tampered_arc = subprocess.run(
                ["sha256sum", "-c", "--strict", "SHA256SUMS.txt"],
                cwd=dist,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(tampered_arc.returncode, 0)

            # Restore archive, mutate SHA256SUMS.txt -> must fail closed.
            archive.write_bytes(b"deterministic-release-archive-bytes")
            bad_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
            sums.write_text(f"{bad_digest}  {archive.name}\n", encoding="utf-8")
            tampered_sums = subprocess.run(
                ["sha256sum", "-c", "--strict", "SHA256SUMS.txt"],
                cwd=dist,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(tampered_sums.returncode, 0)

    def test_control_6a_2_provenance_policy_and_security_docs_verification(self):
        archive_name = "alchat_v0.1.0_linux_amd64.tar.gz"
        archive_digest = "a" * 64
        commit_sha = "b" * 40
        policy = {
            "repo": "ndx-au/agent-live",
            "signer_workflow": "ndx-au/agent-live/.github/workflows/release.yml",
            "source_ref": "refs/tags/v0.1.0",
            "source_digest": commit_sha,
            "deny_self_hosted_runners": True,
            "subject_name": archive_name,
            "subject_sha256": archive_digest,
        }
        valid_bundle = {
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": archive_name, "digest": {"sha256": archive_digest}}],
            "certificate": {
                "runnerEnvironment": "github-hosted",
                "sourceRepository": "ndx-au/agent-live",
                "signerWorkflow": "ndx-au/agent-live/.github/workflows/release.yml",
                "sourceRepositoryRef": "refs/tags/v0.1.0",
                "sourceRepositoryDigest": commit_sha,
            },
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "workflow": {
                            "repository": "https://github.com/ndx-au/agent-live",
                            "path": ".github/workflows/release.yml",
                            "ref": "refs/tags/v0.1.0",
                        }
                    }
                }
            },
        }
        self.assertEqual(verify_attestation_provenance_bundle(valid_bundle, policy), [])

        bad_cases = [
            ("wrong_repo", lambda b: b["certificate"].__setitem__("sourceRepository", "evil-org/agent-live"), "repository mismatch"),
            ("wrong_workflow", lambda b: b["certificate"].__setitem__("signerWorkflow", "ndx-au/agent-live/.github/workflows/ci.yml"), "signer-workflow mismatch"),
            ("wrong_source_ref", lambda b: b["certificate"].__setitem__("sourceRepositoryRef", "refs/tags/v0.0.9"), "source-ref mismatch"),
            ("wrong_revision", lambda b: b["certificate"].__setitem__("sourceRepositoryDigest", "c" * 40), "source-digest mismatch"),
            ("self_hosted_runner", lambda b: b["certificate"].__setitem__("runnerEnvironment", "self-hosted"), "runnerEnvironment"),
            ("subject_digest_mismatch", lambda b: b["subject"][0]["digest"].__setitem__("sha256", "f" * 64), "subject digest mismatch"),
        ]
        for label, mutator, needle in bad_cases:
            with self.subTest(control_6a_2=label):
                mutated = json.loads(json.dumps(valid_bundle))
                mutator(mutated)
                errs = verify_attestation_provenance_bundle(mutated, policy)
                self.assertTrue(errs, f"Control 6a(2) {label} MUST fail closed")
                self.assertTrue(any(needle in e for e in errs), f"{label}: expected {needle!r} in {errs}")

        sec_text = SECURITY_DOC.read_text(encoding="utf-8")
        for expected in (
            "git tag -v",
            "sha256sum -c --strict SHA256SUMS.txt",
            "gh attestation verify",
            "--repo ndx-au/agent-live",
            "--signer-workflow",
            "--source-ref",
            "--deny-self-hosted-runners",
        ):
            self.assertIn(expected, sec_text, f"docs/security.md missing {expected!r}")

    def test_control_6a_3_and_4_unpinned_attest_and_missing_publish_needs_fail_closed(self):
        base = self._load_release()
        self.assertEqual(_validate_release_workflow_policy(base), [])

        # Control 6a(3): unpinned actions/attest@v4 must fail closed.
        unpinned = json.loads(json.dumps(base))
        for step in unpinned["jobs"]["attest-release"]["steps"]:
            if str(step.get("uses", "")).startswith("actions/attest"):
                step["uses"] = "actions/attest@v4"
        errs_unpinned = _validate_release_workflow_policy(unpinned)
        self.assertTrue(any("40-char hex commit SHA" in e for e in errs_unpinned), errs_unpinned)

        # Control 6a(4): publish-release missing attest-release in `needs` must fail closed.
        missing_needs = json.loads(json.dumps(base))
        missing_needs["jobs"]["publish-release"]["needs"] = "build-and-verify"
        errs_needs = _validate_release_workflow_policy(missing_needs)
        self.assertTrue(any("attest-release" in e for e in errs_needs), errs_needs)

    def test_control_6b_workflow_dispatch_dry_run_isolation(self):
        parsed = self._load_release()
        jobs = parsed["jobs"]
        # Real workflow simulation: workflow_dispatch runs ONLY build-and-verify.
        for event_name, ref in (
            ("workflow_dispatch", "refs/heads/main"),
            ("workflow_dispatch", "refs/tags/v0.1.0"),
            ("push", "refs/heads/main"),
        ):
            with self.subTest(event=event_name, ref=ref):
                self.assertTrue(
                    evaluate_github_if_expr(str(jobs["build-and-verify"].get("if", "")), event_name, ref)
                )
                self.assertFalse(
                    evaluate_github_if_expr(str(jobs["attest-release"].get("if", "")), event_name, ref)
                )
                self.assertFalse(
                    evaluate_github_if_expr(str(jobs["publish-release"].get("if", "")), event_name, ref)
                )

        # Positive case: tag push executes all three jobs.
        self.assertTrue(evaluate_github_if_expr(str(jobs["attest-release"]["if"]), "push", "refs/tags/v0.1.0"))
        self.assertTrue(evaluate_github_if_expr(str(jobs["publish-release"]["if"]), "push", "refs/tags/v0.1.0"))

        # Mutated Control 6b: removing or loosening tag gate fails policy validation.
        for job_name in ("attest-release", "publish-release"):
            for bad_if in (None, "always()", "github.event_name == 'push' || startsWith(github.ref, 'refs/tags/v')"):
                with self.subTest(job=job_name, bad_if=bad_if):
                    mutated = json.loads(json.dumps(parsed))
                    if bad_if is None:
                        mutated["jobs"][job_name].pop("if", None)
                    else:
                        mutated["jobs"][job_name]["if"] = bad_if
                    errs = _validate_release_workflow_policy(mutated)
                    self.assertTrue(errs, f"Control 6b ({job_name}, if={bad_if!r}) must fail closed")

    def test_control_6d_forbidden_runners_and_permissions_fail_closed(self):
        base = self._load_release()
        mutations = [
            ("windows_runner", lambda d: d["jobs"]["attest-release"].__setitem__("runs-on", "windows-latest"), "ubuntu-latest"),
            ("self_hosted_runner", lambda d: d["jobs"]["build-and-verify"].__setitem__("runs-on", "self-hosted"), "ubuntu-latest"),
            ("build_id_token_write", lambda d: d["jobs"]["build-and-verify"]["permissions"].__setitem__("id-token", "write"), "contents': 'read'"),
            ("build_contents_write", lambda d: d["jobs"]["build-and-verify"]["permissions"].__setitem__("contents", "write"), "contents': 'read'"),
            ("attest_contents_write", lambda d: d["jobs"]["attest-release"]["permissions"].__setitem__("contents", "write"), "permissions"),
            ("long_lived_secret", lambda d: d["jobs"]["attest-release"].__setitem__("env", {"SIGN_KEY": "${{ secrets.SIGNING_KEY }}"}), "secrets"),
            ("detached_sig_file", lambda d: d["jobs"]["publish-release"]["steps"].append({"name": "Sign", "run": "echo SHA256SUMS.txt.sig"}), ".sig"),
        ]
        for label, mutator, needle in mutations:
            with self.subTest(control_6d=label):
                mutated = json.loads(json.dumps(base))
                mutator(mutated)
                errs = _validate_release_workflow_policy(mutated)
                self.assertTrue(errs, f"Control 6d ({label}) must fail closed")
                self.assertTrue(any(needle in e for e in errs), f"{label}: expected {needle!r} in {errs}")


class TestBuildReleaseInputValidation(unittest.TestCase):
    def test_build_script_is_executable(self):
        self.assertTrue(BUILD_SCRIPT.is_file(), f"missing {BUILD_SCRIPT}")
        mode = stat.S_IMODE(BUILD_SCRIPT.stat().st_mode)
        self.assertTrue(mode & stat.S_IXUSR, f"scripts/build-release.sh not executable: {oct(mode)}")

    def test_control_5c_rejects_empty_dev_and_non_semver_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            bad_versions = [
                "",
                "dev",
                "vdev",
                "0.1.0",
                "v1.0",
                "v0.1.0/escape",
                "v0.1.0..1",
                "v0.1.0 beta",
            ]
            for bad in bad_versions:
                with self.subTest(mode="build", version=bad):
                    proc = subprocess.run(
                        [str(BUILD_SCRIPT), "--version", bad, "--out-dir", str(out_dir)],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"expected rejection for version={bad!r}")

                with self.subTest(mode="verify", version=bad):
                    proc = subprocess.run(
                        [str(BUILD_SCRIPT), "--verify-artifacts", str(tmp), "--version", bad],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"expected verify rejection for version={bad!r}")

            # Missing --version entirely must also fail closed.
            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--out-dir", str(out_dir)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_rejects_invalid_epoch_and_conflicting_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_epoch = subprocess.run(
                [
                    str(BUILD_SCRIPT),
                    "--version",
                    TEST_VERSION,
                    "--out-dir",
                    tmp,
                    "--source-date-epoch",
                    "not-an-int",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc_epoch.returncode, 0)

            proc_conflict = subprocess.run(
                [
                    str(BUILD_SCRIPT),
                    "--version",
                    TEST_VERSION,
                    "--out-dir",
                    tmp,
                    "--verify-artifacts",
                    tmp,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc_conflict.returncode, 0)


class TestReproducibleReleaseBuildAndControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.work_root = Path(cls._tmpdir.name)
        cls.dist_dir = cls.work_root / "dist"
        cls.build_proc = subprocess.run(
            [
                str(BUILD_SCRIPT),
                "--version",
                TEST_VERSION,
                "--out-dir",
                str(cls.dist_dir),
                "--source-date-epoch",
                TEST_EPOCH,
                "--verify-reproducible",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if cls.build_proc.returncode != 0:
            raise AssertionError(
                "reproducible 5-target build failed:\n"
                f"stdout:\n{cls.build_proc.stdout}\n"
                f"stderr:\n{cls.build_proc.stderr}"
            )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def _copy_dist(self, scratch: Path) -> Path:
        dst = scratch / "dist"
        shutil.copytree(self.dist_dir, dst)
        return dst

    def test_01_reproducible_five_target_archives_and_native_version(self):
        self.assertIn("REPRODUCIBLE OK", self.build_proc.stdout)

        sums_path = self.dist_dir / "SHA256SUMS.txt"
        self.assertTrue(sums_path.is_file())
        lines = sums_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 5)
        listed_names = [line.split("  ", 1)[1] for line in lines]
        self.assertEqual(listed_names, EXPECTED_ARCHIVES)

        for archive_name in EXPECTED_ARCHIVES:
            archive_path = self.dist_dir / archive_name
            self.assertTrue(archive_path.is_file(), f"missing {archive_name}")
            pkg_name = archive_name[: -len(".tar.gz")]
            with tarfile.open(archive_path, "r:gz") as tf:
                members = tf.getmembers()
                names = [m.name for m in members]
                self.assertIn(f"{pkg_name}/alchat", names)
                self.assertIn(f"{pkg_name}/README.md", names)
                self.assertIn(f"{pkg_name}/.chat-init/README.md", names)
                self.assertIn(f"{pkg_name}/.chat-init/AGENTS.md", names)
                self.assertFalse(
                    any(n.endswith(".go") for n in names),
                    f"Go source file unexpectedly packaged in {archive_name}",
                )
                for m in members:
                    self.assertEqual(m.uid, 0, f"non-zero uid in {archive_name}:{m.name}")
                    self.assertEqual(m.gid, 0, f"non-zero gid in {archive_name}:{m.name}")
                    self.assertEqual(
                        m.mtime, int(TEST_EPOCH), f"non-deterministic mtime in {archive_name}:{m.name}"
                    )

        # Verify offline linux/amd64 binary version outside the repository.
        with tempfile.TemporaryDirectory() as offline_tmp:
            offline_root = Path(offline_tmp)
            linux_tar = self.dist_dir / f"alchat_{TEST_VERSION}_linux_amd64.tar.gz"
            with tarfile.open(linux_tar, "r:gz") as tf:
                _safe_extractall(tf, offline_root)
            alchat_bin = offline_root / f"alchat_{TEST_VERSION}_linux_amd64" / "alchat"
            proc = subprocess.run(
                [str(alchat_bin), "version"],
                cwd=offline_root,
                env={"HOME": str(offline_root), "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, f"alchat {TEST_VERSION}\n")

    def test_02_verify_artifacts_and_embedded_five_skills_parity(self):
        proc = subprocess.run(
            [
                str(BUILD_SCRIPT),
                "--verify-artifacts",
                str(self.dist_dir),
                "--version",
                TEST_VERSION,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            "standalone --verify-artifacts (including embedded 5-skill parity and "
            "offline 'alchat init --non-interactive --skills-only' extraction) failed:\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        self.assertIn("VERIFY OK", proc.stdout)
        self.assertIn("embedded_skills=5/5", proc.stdout)

    def test_03_control_5c_missing_target_archive_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._copy_dist(Path(tmp))
            missing_name = f"alchat_{TEST_VERSION}_openbsd_amd64.tar.gz"
            (dist / missing_name).unlink()

            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--verify-artifacts", str(dist), "--version", TEST_VERSION],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "missing target archive must fail closed")
            self.assertIn(missing_name, proc.stderr)

    def test_04_control_5c_tampered_archive_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._copy_dist(Path(tmp))
            tampered_name = f"alchat_{TEST_VERSION}_linux_amd64.tar.gz"
            tampered_path = dist / tampered_name
            data = bytearray(tampered_path.read_bytes())
            data[-1] ^= 0xFF
            tampered_path.write_bytes(bytes(data))

            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--verify-artifacts", str(dist), "--version", TEST_VERSION],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "tampered archive must fail closed")
            self.assertIn("checksum mismatch", proc.stderr)
            self.assertIn(tampered_name, proc.stderr)

    def test_05_control_5c_tampered_sha256sums_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = self._copy_dist(Path(tmp))
            sums_path = dist / "SHA256SUMS.txt"
            lines = sums_path.read_text(encoding="utf-8").splitlines()
            digest, fname = lines[0].split("  ", 1)
            bad_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
            lines[0] = f"{bad_digest}  {fname}"
            sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--verify-artifacts", str(dist), "--version", TEST_VERSION],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "tampered SHA256SUMS.txt must fail closed")
            self.assertIn("checksum mismatch", proc.stderr)

    def test_06_control_5c_dev_version_native_binary_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            dist = self._copy_dist(scratch)
            dev_bin = scratch / "alchat-dev-linux-amd64"
            env = os.environ.copy()
            env.update({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"})
            subprocess.run(
                [
                    "go",
                    "build",
                    "-trimpath",
                    "-buildvcs=false",
                    "-ldflags",
                    "-s -w",
                    "-o",
                    str(dev_bin),
                    "./cmd/alchat",
                ],
                cwd=ROOT,
                env=env,
                check=True,
            )

            pkg_name = f"alchat_{TEST_VERSION}_linux_amd64"
            archive_path = dist / f"{pkg_name}.tar.gz"
            _repack_archive_with_binary(archive_path, archive_path, pkg_name, dev_bin)
            _write_sha256sums(dist)

            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--verify-artifacts", str(dist), "--version", TEST_VERSION],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "binary built with 'dev' version must fail closed")
            self.assertIn("version mismatch", proc.stderr)
            self.assertIn("alchat dev", proc.stderr)

    def test_07_control_5c_dev_version_cross_binary_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            dist = self._copy_dist(scratch)
            dev_bin = scratch / "alchat-dev-darwin-arm64"
            env = os.environ.copy()
            env.update({"CGO_ENABLED": "0", "GOOS": "darwin", "GOARCH": "arm64"})
            subprocess.run(
                [
                    "go",
                    "build",
                    "-trimpath",
                    "-buildvcs=false",
                    "-ldflags",
                    "-s -w",
                    "-o",
                    str(dev_bin),
                    "./cmd/alchat",
                ],
                cwd=ROOT,
                env=env,
                check=True,
            )

            pkg_name = f"alchat_{TEST_VERSION}_darwin_arm64"
            archive_path = dist / f"{pkg_name}.tar.gz"
            _repack_archive_with_binary(archive_path, archive_path, pkg_name, dev_bin)
            _write_sha256sums(dist)

            proc = subprocess.run(
                [str(BUILD_SCRIPT), "--verify-artifacts", str(dist), "--version", TEST_VERSION],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(
                proc.returncode, 0, "cross-compiled binary with 'dev' version must fail closed"
            )
            self.assertIn("darwin/arm64", proc.stderr)
            self.assertIn("missing injected version tag", proc.stderr)

    def test_08_control_5c_embedded_skill_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            mutated_skills = scratch / "skills"
            shutil.copytree(SKILLS_REF_DIR, mutated_skills)
            orch_skill = mutated_skills / "al-chat-orchestrator" / "SKILL.md"
            orch_skill.write_text(
                orch_skill.read_text(encoding="utf-8") + "\n<!-- control-5c-tamper -->\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    str(BUILD_SCRIPT),
                    "--verify-artifacts",
                    str(self.dist_dir),
                    "--version",
                    TEST_VERSION,
                    "--skills-ref-dir",
                    str(mutated_skills),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(
                proc.returncode, 0, "embedded skill content mismatch must fail closed"
            )
            self.assertIn("embedded skill mismatch", proc.stderr)
            self.assertIn("al-chat-orchestrator/SKILL.md", proc.stderr)


if __name__ == "__main__":
    unittest.main()
