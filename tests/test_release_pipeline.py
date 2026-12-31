"""Tests for P11-S02 reproducible release pipeline, runner policy, and Control 5c."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "scripts" / "build-release.sh"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SKILLS_REF_DIR = ROOT / "deploy" / "skills"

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


def _validate_release_workflow_policy(parsed: dict) -> list[str]:
    """Validate ubuntu-latest-only runner policy and least-privilege permissions."""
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

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return errors + ["workflow defines no jobs"]

    write_jobs = []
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
            if perms.get("contents") == "write":
                write_jobs.append(job_name)
                if len(perms) != 1:
                    errors.append(f"publish job {job_name!r} must only request contents: write")
                cond = str(job.get("if") or "")
                if "github.event_name == 'push'" not in cond or "refs/tags/v" not in cond:
                    errors.append(f"publish job {job_name!r} must be gated strictly on v* tag push")
            elif perms != {"contents": "read"}:
                errors.append(
                    f"non-publish job {job_name!r} must use permissions {{contents: read}}, got {perms!r}"
                )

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

    if len(write_jobs) != 1:
        errors.append(f"expected exactly 1 publish job with contents: write, found {write_jobs}")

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
