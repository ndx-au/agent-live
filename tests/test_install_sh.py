from pathlib import Path
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install.sh"
TEST_VERSION = "v0.1.0-beta.1"


def _host_target() -> tuple[str, str, str]:
    sys_name = platform.system()
    if sys_name == "Linux":
        goos = "linux"
    elif sys_name == "Darwin":
        goos = "darwin"
    elif sys_name == "OpenBSD":
        goos = "openbsd"
    else:
        raise unittest.SkipTest(f"unsupported host OS for installer tests: {sys_name}")

    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        goarch = "amd64"
    elif mach in ("arm64", "aarch64"):
        goarch = "arm64"
    else:
        raise unittest.SkipTest(f"unsupported host arch for installer tests: {mach}")

    return goos, goarch, f"{goos}_{goarch}"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _make_release_bundle(
    release_dir: Path,
    binary_path: Path,
    version: str,
    target_platform: str,
) -> tuple[Path, Path, str]:
    release_dir.mkdir(parents=True, exist_ok=True)
    stem = f"alchat_{version}_{target_platform}"
    archive_name = f"{stem}.tar.gz"
    archive_path = release_dir / archive_name

    with tarfile.open(archive_path, "w:gz") as tf:
        tf.add(binary_path, arcname=f"{stem}/alchat")
        chat_init_dir = ROOT / ".chat-init"
        if chat_init_dir.is_dir():
            for tmpl in ("README.md", "AGENTS.md"):
                tmpl_path = chat_init_dir / tmpl
                if tmpl_path.is_file():
                    tf.add(tmpl_path, arcname=f"{stem}/.chat-init/{tmpl}")

    digest = _sha256_file(archive_path)
    sums_path = release_dir / "SHA256SUMS.txt"
    sums_path.write_text(f"{digest}  {archive_name}\n", encoding="utf-8")
    return archive_path, sums_path, digest


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


class TestInstallSh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.goos, cls.goarch, cls.target_platform = _host_target()
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="alchat-inst-test-")
        cls.tmp_root = Path(cls._tmpdir.name)
        cls.built_bin = cls.tmp_root / "alchat-built"

        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-ldflags",
                f"-X main.Version={TEST_VERSION}",
                "-o",
                str(cls.built_bin),
                "./cmd/alchat",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )

        cls.release_dir = cls.tmp_root / "release"
        cls.archive_path, cls.sums_path, cls.archive_sha256 = _make_release_bundle(
            cls.release_dir,
            cls.built_bin,
            TEST_VERSION,
            cls.target_platform,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def _new_case_dir(self, prefix: str) -> Path:
        d = Path(tempfile.mkdtemp(prefix=f"{prefix}-", dir=self.tmp_root))
        self.addCleanup(self._safe_rmtree, d)
        return d

    @staticmethod
    def _safe_rmtree(path: Path) -> None:
        if not path.exists():
            return
        for root, dirs, files in os.walk(path):
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
            for name in dirs:
                try:
                    os.chmod(os.path.join(root, name), 0o700)
                except OSError:
                    pass
            for name in files:
                try:
                    os.chmod(os.path.join(root, name), 0o600)
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)

    def _run_installer(
        self,
        args: list[str],
        *,
        shell: str = "sh",
        env: dict[str, str] | None = None,
        stage_tmp: Path | None = None,
    ) -> subprocess.CompletedProcess:
        run_env = os.environ.copy() if env is None else env.copy()
        if stage_tmp is not None:
            run_env["TMPDIR"] = str(stage_tmp)
        return subprocess.run(
            [shell, str(INSTALL_SH), *args],
            cwd=ROOT,
            env=run_env,
            capture_output=True,
            text=True,
        )

    def test_posix_syntax_zero_bashisms_thin_boundary_and_sec06(self):
        self.assertTrue(INSTALL_SH.is_file(), f"missing {INSTALL_SH}")
        mode = stat.S_IMODE(INSTALL_SH.stat().st_mode)
        self.assertTrue(
            (mode & 0o100) != 0 and os.access(INSTALL_SH, os.X_OK),
            f"scripts/install.sh must be owner-executable, got {oct(mode)}",
        )

        text = INSTALL_SH.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertGreater(len(lines), 0)
        self.assertEqual(lines[0], "#!/bin/sh", "shebang must be strict POSIX #!/bin/sh")

        # POSIX syntax check with /bin/sh and dash (if installed).
        for shell_name in ("sh", "dash"):
            shell_path = shutil.which(shell_name)
            if shell_name == "dash" and shell_path is None:
                continue
            self.assertIsNotNone(shell_path, f"missing required shell {shell_name}")
            proc = subprocess.run(
                [shell_path, "-n", str(INSTALL_SH)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"{shell_name} -n failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )

        # Static analysis with shellcheck -s sh when available.
        shellcheck = shutil.which("shellcheck")
        if shellcheck is not None:
            proc = subprocess.run(
                [shellcheck, "-s", "sh", str(INSTALL_SH)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"shellcheck -s sh failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )

        # Zero bashisms on executable script lines (outside heredoc usage/help prose and comments).
        code_lines = []
        in_heredoc = False
        heredoc_delim = ""
        for lineno, raw in enumerate(lines, start=1):
            if in_heredoc:
                if raw.strip() == heredoc_delim:
                    in_heredoc = False
                    heredoc_delim = ""
                continue
            m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", raw)
            if m:
                in_heredoc = True
                heredoc_delim = m.group(1)
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            code_lines.append((lineno, raw))

        bashism_patterns = [
            (r"\[\[", "[[ ... ]] bash conditional"),
            (r"set\s+-o\s+pipefail", "set -o pipefail"),
            (r"^\s*function\s+[A-Za-z_]", "function keyword"),
            (r"^\s*local\s+", "non-POSIX local keyword"),
            (r"^\s*(declare|typeset)\s+", "declare/typeset"),
            (r"<<<", "here-string <<<"),
            (r"^\s*source\s+", "bash source builtin"),
            (r"\[\s+[^]]*\s==\s", "== inside [ ... ]"),
        ]
        for lineno, raw in code_lines:
            for pattern, label in bashism_patterns:
                self.assertIsNone(
                    re.search(pattern, raw),
                    f"bashism ({label}) found at scripts/install.sh:{lineno}: {raw}",
                )

        # Thin-delivery boundary: zero duplicated wizard, keygen, passphrase, or crypto logic.
        for forbidden in (
            ".key.enc",
            "ALCHAT_PASSPHRASE",
            "argon2",
            "xchacha",
            "ed25519",
            "alchat key gen",
            "alchat key passwd",
            "alchat key revoke",
        ):
            self.assertNotIn(
                forbidden,
                text,
                f"scripts/install.sh must not duplicate installer/keystore logic ({forbidden})",
            )

        # SEC-06 public-repo hygiene check (patterns assembled dynamically to avoid self-match).
        sec06_re = re.compile(
            r"(\." + "lan" + r"\b|"
            + "ts" + r"\." + "net" + r"\b|"
            + r"100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.[0-9]+\.[0-9]+|"
            + "-----BEGIN " + r"[A-Z ]*PRIVATE " + "KEY-----)"
        )
        for path in (INSTALL_SH, Path(__file__).resolve()):
            content = path.read_text(encoding="utf-8")
            m = sec06_re.search(content)
            self.assertIsNone(m, f"SEC-06 violation in {path}: matched {m.group(0) if m else ''}")

    def test_help_and_flag_validation(self):
        proc = self._run_installer(["--help"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for token in (
            "--version",
            "--from-dir",
            "--bin-dir",
            "--repo",
            "--binary-only",
            "alchat init",
            "SHA256SUMS.txt",
        ):
            self.assertIn(token, proc.stdout)

        # Direct shebang execution check (`./scripts/install.sh --help`).
        direct_help = subprocess.run(
            [str(INSTALL_SH), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(direct_help.returncode, 0, direct_help.stderr)
        self.assertIn("--version", direct_help.stdout)

        # `-- --help` must forward `--help` to `alchat init`, NOT install.sh usage.
        case_dir = self._new_case_dir("passthrough-help")
        bin_dir = case_dir / "bin"
        stage_tmp = case_dir / "tmp"
        stage_tmp.mkdir(parents=True)
        init_help = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--",
                "--help",
            ],
            env={"PATH": "/usr/bin:/bin", "HOME": str(case_dir), "TMPDIR": str(stage_tmp)},
            stage_tmp=stage_tmp,
        )
        self.assertEqual(init_help.returncode, 0, init_help.stderr)
        combined_help = init_help.stdout + "\n" + init_help.stderr
        self.assertIn("Usage: alchat init", combined_help)
        self.assertEqual(list(stage_tmp.iterdir()), [])

        invalid_invocations = [
            [],
            ["--version", "dev", "--from-dir", str(self.release_dir)],
            ["--version", "DEV", "--from-dir", str(self.release_dir)],
            ["--version", "../escape", "--from-dir", str(self.release_dir)],
            ["--version", "v0.1.0/bad", "--from-dir", str(self.release_dir)],
            ["--version", "-bad", "--from-dir", str(self.release_dir)],
            ["--version", "v0.1.0..1", "--from-dir", str(self.release_dir)],
            ["--version", "v0.1.0;id", "--from-dir", str(self.release_dir)],
            ["--version", TEST_VERSION, "--repo", "not-a-repo"],
            ["--version", TEST_VERSION, "--repo", "a/b/c"],
            ["--version", TEST_VERSION, "--repo", "../evil"],
            ["--version", TEST_VERSION, "--from-dir", ""],
            ["--version", TEST_VERSION, "--from-dir", str(self.release_dir), "--bin-dir", ""],
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--binary-only",
                "--",
                "--non-interactive",
            ],
        ]
        for args in invalid_invocations:
            with self.subTest(args=args):
                res = self._run_installer(args)
                self.assertNotEqual(res.returncode, 0, f"expected failure for args={args}")

    def test_valid_from_dir_binary_only_install_and_version(self):
        shells = ["sh"]
        if shutil.which("dash") is not None:
            shells.append("dash")

        for shell_name in shells:
            with self.subTest(shell=shell_name):
                case_dir = self._new_case_dir(f"valid-{shell_name}")
                bin_dir = case_dir / "bin"
                stage_tmp = case_dir / "tmp"
                stage_tmp.mkdir(parents=True)

                env = os.environ.copy()
                env["PATH"] = "/usr/bin:/bin"
                env["HOME"] = str(case_dir)
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(self.release_dir),
                        "--bin-dir",
                        str(bin_dir),
                        "--binary-only",
                    ],
                    shell=shell_name,
                    env=env,
                    stage_tmp=stage_tmp,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"install failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
                )

                installed = bin_dir / "alchat"
                self.assertTrue(installed.is_file(), "installed binary missing")
                self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
                self.assertIn(self.archive_sha256, proc.stdout)
                self.assertIn(f'export PATH="{bin_dir}:$PATH"', proc.stdout)
                self.assertIn(f'"{installed}" init', proc.stdout)

                ver = subprocess.run(
                    [str(installed), "version"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(ver.stdout.strip(), f"alchat {TEST_VERSION}")

                # Zero leftover staging or atomic temp files.
                self.assertEqual(list(stage_tmp.iterdir()), [])
                self.assertEqual([p.name for p in bin_dir.iterdir()], ["alchat"])

        # Also verify clean next-step output when --bin-dir IS already in PATH
        # and SHA256SUMS.txt uses uppercase hex + binary '*' marker + CRLF.
        case_dir = self._new_case_dir("in-path-crlf")
        rel_copy = case_dir / "release"
        shutil.copytree(self.release_dir, rel_copy)
        (rel_copy / "SHA256SUMS.txt").write_bytes(
            f"{self.archive_sha256.upper()} *{self.archive_path.name}\r\n".encode("utf-8")
        )
        bin_dir = case_dir / "bin"
        bin_dir.mkdir(parents=True)
        stage_tmp = case_dir / "tmp"
        stage_tmp.mkdir(parents=True)
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(case_dir), "TMPDIR": str(stage_tmp)}
        proc = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(rel_copy),
                "--bin-dir",
                str(bin_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("is not in PATH", proc.stdout)
        self.assertIn("Next step:\n  alchat init", proc.stdout)
        self.assertEqual(list(stage_tmp.iterdir()), [])

    def test_known_bad_control_5c_checksum_failures_preserve_existing_binary(self):
        sentinel_bytes = b"#!/bin/sh\nprintf 'PREEXISTING_SENTINEL\\n'\n"

        def run_tampered_case(name: str, mutate_fn, expected_err: str):
            with self.subTest(case=name):
                case_dir = self._new_case_dir(f"kbc5c-{name}")
                rel_copy = case_dir / "release"
                shutil.copytree(self.release_dir, rel_copy)
                bin_dir = case_dir / "bin"
                bin_dir.mkdir(parents=True)
                stage_tmp = case_dir / "tmp"
                stage_tmp.mkdir(parents=True)

                existing_bin = bin_dir / "alchat"
                existing_bin.write_bytes(sentinel_bytes)
                existing_bin.chmod(0o755)

                mutate_fn(rel_copy)

                env = os.environ.copy()
                env["HOME"] = str(case_dir)
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(rel_copy),
                        "--bin-dir",
                        str(bin_dir),
                        "--binary-only",
                    ],
                    env=env,
                    stage_tmp=stage_tmp,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected Control 5c failure for {name}")
                self.assertIn(expected_err, proc.stderr.lower())
                self.assertEqual(
                    existing_bin.read_bytes(),
                    sentinel_bytes,
                    "pre-existing alchat binary was modified despite checksum failure",
                )
                self.assertEqual(list(stage_tmp.iterdir()), [])
                self.assertEqual([p.name for p in bin_dir.iterdir()], ["alchat"])

        # 1. Tampered archive byte
        def tamper_archive(rel: Path):
            arc = rel / self.archive_path.name
            raw = bytearray(arc.read_bytes())
            raw[-1] ^= 0x01
            arc.write_bytes(bytes(raw))

        run_tampered_case("tampered-archive-byte", tamper_archive, "mismatch")

        # 2. Altered SHA256SUMS.txt digest
        def alter_sums(rel: Path):
            sums = rel / "SHA256SUMS.txt"
            flipped = ("0" if self.archive_sha256[-1] != "0" else "1")
            bad_hash = self.archive_sha256[:-1] + flipped
            sums.write_text(f"{bad_hash}  {self.archive_path.name}\n", encoding="utf-8")

        run_tampered_case("altered-sha256sums", alter_sums, "mismatch")

        # 3. Missing SHA256SUMS.txt
        def remove_sums(rel: Path):
            (rel / "SHA256SUMS.txt").unlink()

        run_tampered_case("missing-sha256sums", remove_sums, "sha256sums.txt")

        # 4. Missing archive entry in SHA256SUMS.txt
        def missing_entry(rel: Path):
            (rel / "SHA256SUMS.txt").write_text(
                f"{self.archive_sha256}  alchat_{TEST_VERSION}_other_arch.tar.gz\n",
                encoding="utf-8",
            )

        run_tampered_case("missing-entry", missing_entry, "no sha256sums.txt entry")

        # 5. Duplicate entries in SHA256SUMS.txt
        def duplicate_entry(rel: Path):
            line = f"{self.archive_sha256}  {self.archive_path.name}\n"
            (rel / "SHA256SUMS.txt").write_text(line + line, encoding="utf-8")

        run_tampered_case("duplicate-entry", duplicate_entry, "duplicate")

    def test_non_login_minimal_path_handoff_to_alchat_init_dry_run(self):
        for use_separator in (True, False):
            with self.subTest(use_separator=use_separator):
                case_dir = self._new_case_dir(f"minpath-sep-{int(use_separator)}")
                bin_dir = case_dir / "custom bin"
                cfg_dir = case_dir / "alchat cfg"
                home_dir = case_dir / "home"
                stage_tmp = case_dir / "tmp"
                home_dir.mkdir(parents=True)
                stage_tmp.mkdir(parents=True)

                env = {
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(home_dir),
                    "TMPDIR": str(stage_tmp),
                }
                args = [
                    "--version",
                    TEST_VERSION,
                    "--from-dir",
                    str(self.release_dir),
                    "--bin-dir",
                    str(bin_dir),
                ]
                if use_separator:
                    args.append("--")
                args.extend(
                    [
                        "--non-interactive",
                        "--dry-run",
                        "--harnesses",
                        "codex",
                        "--config-dir",
                        str(cfg_dir),
                    ]
                )

                proc = self._run_installer(args, env=env, stage_tmp=stage_tmp)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"minimal PATH handoff failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
                )

                # stdout must remain clean machine-readable JSON from `alchat init`.
                payload = json.loads(proc.stdout)
                self.assertTrue(payload.get("dry_run"), f"expected dry_run=True in {payload}")
                self.assertEqual(payload.get("config_dir"), str(cfg_dir))
                self.assertFalse(cfg_dir.exists(), "--dry-run must not create config dir")

                # stderr must emit concise non-login PATH notice and explicit path invocation.
                self.assertIn("is not in PATH", proc.stderr)
                self.assertIn(f'export PATH="{bin_dir}:$PATH"', proc.stderr)
                self.assertIn(f"{bin_dir / 'alchat'} init", proc.stderr)

                # Staging dir must be cleaned BEFORE exec into alchat init.
                self.assertEqual(list(stage_tmp.iterdir()), [])

    def test_unwritable_bin_dir_fails_closed_without_sudo_or_doas(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses 0555 directory writability checks")

        case_dir = self._new_case_dir("unwritable")
        trap_bin = case_dir / "trap-bin"
        trap_bin.mkdir(parents=True)
        marker = case_dir / "PRIV_ESC_INVOKED"

        for tool in ("sudo", "doas"):
            _write_executable(
                trap_bin / tool,
                f"#!/bin/sh\necho {tool} >> '{marker}'\nexit 99\n",
            )

        ro_dir = case_dir / "readonly-bin"
        ro_dir.mkdir(parents=True)
        ro_dir.chmod(0o555)

        env = os.environ.copy()
        env["PATH"] = f"{trap_bin}:/usr/bin:/bin"
        env["HOME"] = str(case_dir)

        for target_dir in (ro_dir, ro_dir / "nested-child"):
            with self.subTest(target_dir=str(target_dir)):
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(self.release_dir),
                        "--bin-dir",
                        str(target_dir),
                        "--binary-only",
                    ],
                    env=env,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(
                    marker.exists(),
                    "scripts/install.sh must NEVER invoke sudo or doas",
                )
                self.assertIn("not writable", proc.stderr.lower())
                self.assertIn("sudo", proc.stderr)
                self.assertIn("doas", proc.stderr)
                self.assertIn('--bin-dir "$HOME/.local/bin"', proc.stderr)

    def test_unattended_and_alpha_upgrade_handoff_preserves_existing_keys_and_config(self):
        case_dir = self._new_case_dir("alpha-upgrade")
        home_dir = case_dir / "home"
        cfg_dir = case_dir / "alpha-config"
        bin_dir = case_dir / "bin"
        stage_tmp = case_dir / "tmp"
        home_dir.mkdir(parents=True)
        stage_tmp.mkdir(parents=True)

        passphrase = "SYNTH_INSTALL_SH_TEST_PASSPHRASE_998877"
        pass_file = case_dir / "pass.txt"
        pass_file.write_text(passphrase + "\n", encoding="utf-8")
        pass_file.chmod(0o600)

        seed_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home_dir),
            "ALCHAT_PASSPHRASE_FILE": str(pass_file),
            "TMPDIR": str(stage_tmp),
        }

        # 1. Seed an existing Alpha config dir with claude-code (custom ACL),
        #    a revoked retired-bot key, and an existing config.json.
        subprocess.run(
            [
                str(self.built_bin),
                "init",
                "--non-interactive",
                "--harnesses",
                "claude-code",
                "--rooms",
                "proj-*",
                "--config-dir",
                str(cfg_dir),
            ],
            env=seed_env,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                str(self.built_bin),
                "key",
                "gen",
                "--name",
                "retired-bot",
                "--harness",
                "custom",
                "--config-dir",
                str(cfg_dir),
            ],
            env=seed_env,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                str(self.built_bin),
                "key",
                "revoke",
                "--name",
                "retired-bot",
                "--config-dir",
                str(cfg_dir),
            ],
            env=seed_env,
            capture_output=True,
            text=True,
            check=True,
        )

        alpha_config_json = cfg_dir / "config.json"
        alpha_config_bytes = b'{"max_rooms": 64}\n'
        alpha_config_json.write_bytes(alpha_config_bytes)
        alpha_config_json.chmod(0o600)

        claude_key_path = cfg_dir / "keys" / "claude-code.key.enc"
        claude_key_before = claude_key_path.read_bytes()
        reg_before = json.loads((cfg_dir / "authorized_keys.json").read_text(encoding="utf-8"))
        claude_reg_before = next(k for k in reg_before["keys"] if k["key_id"] == "claude-code")

        # 2. Run scripts/install.sh handing off `--keep-existing` for existing claude-code + new codex.
        proc = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--",
                "--non-interactive",
                "--keep-existing",
                "--harnesses",
                "claude-code,codex",
                "--config-dir",
                str(cfg_dir),
            ],
            env=seed_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"alpha upgrade handoff failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        self.assertNotIn(passphrase, proc.stdout)
        self.assertNotIn(passphrase, proc.stderr)

        result = json.loads(proc.stdout)
        self.assertEqual(result.get("config_dir"), str(cfg_dir))

        # Existing Alpha claude-code keyfile, ACL, revoked key, and config.json MUST be preserved.
        self.assertEqual(claude_key_path.read_bytes(), claude_key_before)
        self.assertEqual(alpha_config_json.read_bytes(), alpha_config_bytes)

        reg_after = json.loads((cfg_dir / "authorized_keys.json").read_text(encoding="utf-8"))
        by_id = {k["key_id"]: k for k in reg_after["keys"]}
        self.assertIn("claude-code", by_id)
        self.assertIn("codex", by_id)
        self.assertIn("retired-bot", by_id)
        self.assertEqual(by_id["claude-code"]["public_key_b64"], claude_reg_before["public_key_b64"])
        self.assertEqual(by_id["claude-code"]["allowed_rooms"], ["proj-*"])
        self.assertTrue(by_id["retired-bot"]["revoked"])

        codex_key_path = cfg_dir / "keys" / "codex.key.enc"
        self.assertTrue(codex_key_path.is_file())
        self.assertEqual(stat.S_IMODE(codex_key_path.stat().st_mode), 0o600)
        codex_key_before_second = codex_key_path.read_bytes()

        # 3. Re-running `--keep-existing` when all requested keys already exist must succeed
        #    without passphrase env and leave every keyfile untouched.
        no_pass_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home_dir),
            "TMPDIR": str(stage_tmp),
        }
        proc2 = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--",
                "--non-interactive",
                "--keep-existing",
                "--harnesses",
                "claude-code,codex",
                "--config-dir",
                str(cfg_dir),
            ],
            env=no_pass_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(
            proc2.returncode,
            0,
            f"idempotent keep-existing rerun failed:\nstdout:\n{proc2.stdout}\nstderr:\n{proc2.stderr}",
        )
        self.assertEqual(claude_key_path.read_bytes(), claude_key_before)
        self.assertEqual(codex_key_path.read_bytes(), codex_key_before_second)

    def test_portable_sha256_fallbacks_and_os_arch_matrix(self):
        # 1. Verify shasum -a 256 and OpenBSD sha256 -q / sha256 -r fallbacks
        #    when sha256sum is absent from PATH.
        base_tools = [
            "sh",
            "uname",
            "mktemp",
            "mkdir",
            "cp",
            "mv",
            "chmod",
            "rm",
            "tr",
            "tar",
            "gzip",
        ]
        for mode in ("shasum", "openbsd-q", "openbsd-r"):
            with self.subTest(sha256_fallback=mode):
                case_dir = self._new_case_dir(f"sha-{mode}")
                min_path = case_dir / "path"
                min_path.mkdir(parents=True)
                for tool in base_tools:
                    found = shutil.which(tool, path="/usr/bin:/bin")
                    self.assertIsNotNone(found, f"missing base tool {tool}")
                    (min_path / tool).symlink_to(found)

                if mode == "shasum":
                    _write_executable(
                        min_path / "shasum",
                        f"""#!/bin/sh
if [ "$1" != "-a" ] || [ "$2" != "256" ]; then exit 2; fi
exec "{sys.executable}" -c 'import hashlib, sys; p=sys.argv[1]; print(hashlib.sha256(open(p,"rb").read()).hexdigest()+"  "+p)' "$3"
""",
                    )
                elif mode == "openbsd-q":
                    _write_executable(
                        min_path / "sha256",
                        f"""#!/bin/sh
if [ "$1" != "-q" ]; then exit 2; fi
exec "{sys.executable}" -c 'import hashlib, sys; p=sys.argv[1]; print(hashlib.sha256(open(p,"rb").read()).hexdigest())' "$2"
""",
                    )
                else:
                    _write_executable(
                        min_path / "sha256",
                        f"""#!/bin/sh
if [ "$1" != "-r" ]; then exit 2; fi
exec "{sys.executable}" -c 'import hashlib, sys; p=sys.argv[1]; print(hashlib.sha256(open(p,"rb").read()).hexdigest()+" "+p)' "$2"
""",
                    )

                bin_dir = case_dir / "bin"
                stage_tmp = case_dir / "tmp"
                stage_tmp.mkdir(parents=True)
                env = {
                    "PATH": str(min_path),
                    "HOME": str(case_dir),
                    "TMPDIR": str(stage_tmp),
                }
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(self.release_dir),
                        "--bin-dir",
                        str(bin_dir),
                        "--binary-only",
                    ],
                    env=env,
                    stage_tmp=stage_tmp,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"fallback {mode} failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
                )
                self.assertTrue((bin_dir / "alchat").is_file())

        # 2. Verify OS/arch mapping for supported targets and fail-closed on unsupported targets.
        dummy_bin = self.tmp_root / "dummy-target-bin"
        dummy_bin.write_bytes(b"#!/bin/sh\necho dummy\n")
        dummy_bin.chmod(0o755)

        supported_cases = [
            ("Linux", "aarch64", "linux_arm64"),
            ("Darwin", "arm64", "darwin_arm64"),
            ("Darwin", "x86_64", "darwin_amd64"),
            ("OpenBSD", "amd64", "openbsd_amd64"),
        ]
        for uname_s, uname_m, expected_plat in supported_cases:
            with self.subTest(target=f"{uname_s}/{uname_m}"):
                case_dir = self._new_case_dir(f"plat-{expected_plat}")
                fake_uname_dir = case_dir / "uname-bin"
                fake_uname_dir.mkdir(parents=True)
                _write_executable(
                    fake_uname_dir / "uname",
                    f"""#!/bin/sh
case "$1" in
    -s) printf '%s\\n' '{uname_s}' ;;
    -m) printf '%s\\n' '{uname_m}' ;;
    *) exit 1 ;;
esac
""",
                )
                rel_dir = case_dir / "rel"
                _make_release_bundle(rel_dir, dummy_bin, TEST_VERSION, expected_plat)
                bin_dir = case_dir / "bin"
                env = os.environ.copy()
                env["PATH"] = f"{fake_uname_dir}:/usr/bin:/bin"
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(rel_dir),
                        "--bin-dir",
                        str(bin_dir),
                        "--binary-only",
                    ],
                    env=env,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue((bin_dir / "alchat").is_file())

        for uname_s, uname_m in (("FreeBSD", "amd64"), ("Linux", "armv7l"), ("OpenBSD", "arm64")):
            with self.subTest(unsupported=f"{uname_s}/{uname_m}"):
                case_dir = self._new_case_dir(f"unsup-{uname_s}-{uname_m}")
                fake_uname_dir = case_dir / "uname-bin"
                fake_uname_dir.mkdir(parents=True)
                _write_executable(
                    fake_uname_dir / "uname",
                    f"""#!/bin/sh
case "$1" in
    -s) printf '%s\\n' '{uname_s}' ;;
    -m) printf '%s\\n' '{uname_m}' ;;
    *) exit 1 ;;
esac
""",
                )
                env = os.environ.copy()
                env["PATH"] = f"{fake_uname_dir}:/usr/bin:/bin"
                proc = self._run_installer(
                    [
                        "--version",
                        TEST_VERSION,
                        "--from-dir",
                        str(self.release_dir),
                        "--bin-dir",
                        str(case_dir / "bin"),
                        "--binary-only",
                    ],
                    env=env,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("unsupported", proc.stderr.lower())

    def test_remote_download_url_construction_and_verification_via_curl_stub(self):
        case_dir = self._new_case_dir("curl-stub")
        stub_bin = case_dir / "stub-bin"
        stub_bin.mkdir(parents=True)
        log_file = case_dir / "curl.log"
        bin_dir = case_dir / "bin"
        stage_tmp = case_dir / "tmp"
        stage_tmp.mkdir(parents=True)

        _write_executable(
            stub_bin / "curl",
            f"""#!/bin/sh
set -eu
out=""
url=""
saw_https=0
saw_tls12=0
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift 2 ;;
        --proto)
            if [ "$2" = "=https" ]; then saw_https=1; fi
            shift 2 ;;
        --tlsv1.2) saw_tls12=1; shift ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
[ "$saw_https" -eq 1 ] || exit 11
[ "$saw_tls12" -eq 1 ] || exit 12
printf '%s\\n' "$url" >> "{log_file}"
base=${{url##*/}}
cp "{self.release_dir}/$base" "$out"
""",
        )

        env = {
            "PATH": f"{stub_bin}:/usr/bin:/bin",
            "HOME": str(case_dir),
            "TMPDIR": str(stage_tmp),
        }
        proc = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--repo",
                "ndx-au/agent-live",
                "--bin-dir",
                str(bin_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"curl stub download failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        urls = log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            urls,
            [
                f"https://github.com/ndx-au/agent-live/releases/download/{TEST_VERSION}/SHA256SUMS.txt",
                f"https://github.com/ndx-au/agent-live/releases/download/{TEST_VERSION}/alchat_{TEST_VERSION}_{self.target_platform}.tar.gz",
            ],
        )
        self.assertTrue((bin_dir / "alchat").is_file())
        self.assertEqual(list(stage_tmp.iterdir()), [])

    def test_m5_chat_init_cached_and_modified_preserved_on_reinstall(self):
        case_dir = self._new_case_dir("chat-init-cache")
        home_dir = case_dir / "home"
        bin_dir = case_dir / "bin"
        cfg_dir = case_dir / "cfg"
        stage_tmp = case_dir / "tmp"
        home_dir.mkdir(parents=True)
        stage_tmp.mkdir(parents=True)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(home_dir), "TMPDIR": str(stage_tmp)}

        # --binary-only --dry-run must preview without creating binary or chat-init cache.
        dry = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
                "--dry-run",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("chat-init", dry.stdout)
        self.assertFalse((bin_dir / "alchat").exists())
        self.assertFalse((cfg_dir / "chat-init").exists())

        # Real install caches .chat-init/{README.md,AGENTS.md} matching repo templates.
        inst = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(inst.returncode, 0, inst.stderr)
        cache_dir = cfg_dir / "chat-init"
        for tmpl in ("README.md", "AGENTS.md"):
            self.assertEqual(
                (cache_dir / tmpl).read_bytes(),
                (ROOT / ".chat-init" / tmpl).read_bytes(),
                f"cached .chat-init/{tmpl} mismatch",
            )

        # Locally modified chat-init/README.md MUST be preserved on reinstall.
        custom_readme = "# Custom team .chat README\n"
        (cache_dir / "README.md").write_text(custom_readme, encoding="utf-8")
        reinst = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(reinst.returncode, 0, reinst.stderr)
        self.assertIn("preserving locally modified", reinst.stderr)
        self.assertEqual((cache_dir / "README.md").read_text(encoding="utf-8"), custom_readme)

    def test_m5_known_bad_control_6f_debian_login_shell_path_and_shadowing(self):
        case_dir = self._new_case_dir("control-6f")
        home_dir = case_dir / "home"
        user_bin = home_dir / ".local" / "bin"
        shadow_bin = case_dir / "shadow-bin"
        cfg_dir = case_dir / "cfg"
        stage_tmp = case_dir / "tmp"
        home_dir.mkdir(parents=True)
        shadow_bin.mkdir(parents=True)
        stage_tmp.mkdir(parents=True)

        # Preceding shadowed alchat earlier in PATH triggers warning.
        _write_executable(shadow_bin / "alchat", "#!/bin/sh\necho old-shadow\n")

        env = {
            "PATH": f"{shadow_bin}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(home_dir),
            "TMPDIR": str(stage_tmp),
        }
        proc = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(user_bin),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(str(user_bin / "alchat"), proc.stdout)
        self.assertIn("~/.profile", proc.stdout)
        self.assertIn("/bin/bash -lc 'command -v alchat && alchat version'", proc.stdout)
        self.assertIn("preceding alchat binary shadows", proc.stderr)
        self.assertIn(str(shadow_bin / "alchat"), proc.stderr)
        # Must never auto-edit ~/.profile.
        self.assertFalse((home_dir / ".profile").exists())

        # Control 6f: simulate Debian /etc/profile login-shell PATH wipe under /bin/bash -lc.
        login_check = (
            'PATH=/usr/local/bin:/usr/bin:/bin; '
            '[ -r "$HOME/.profile" ] && . "$HOME/.profile"; '
            'command -v alchat && alchat version'
        )
        before = subprocess.run(
            ["/bin/bash", "-lc", login_check],
            env={"HOME": str(home_dir), "PATH": f"{user_bin}:/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(before.returncode, 0, "Control 6f: clean Debian login shell must fail before ~/.profile remediation")

        # Apply documented ~/.profile remediation and confirm /bin/bash -lc succeeds.
        (home_dir / ".profile").write_text(f'export PATH="{user_bin}:$PATH"\n', encoding="utf-8")
        after = subprocess.run(
            ["/bin/bash", "-lc", login_check],
            env={"HOME": str(home_dir), "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
        )
        self.assertEqual(after.returncode, 0, f"login shell failed after remediation:\n{after.stderr}")
        self.assertIn(f"alchat {TEST_VERSION}", after.stdout)

    def test_m5_uninstall_and_remove_lifecycle_with_control_6b(self):
        import socket
        import time

        # 1. End-to-end uninstall with live daemon, Layer 2 pre-stop notice,
        #    unmodified skills + chat-init cleanup, user systemd unit removal,
        #    and config preservation by default.
        case_dir = self._new_case_dir("uninstall-live")
        home_dir = case_dir / "home"
        bin_dir = home_dir / ".local" / "bin"
        cfg_dir = home_dir / ".config" / "alchat"
        stage_tmp = case_dir / "tmp"
        stub_bin = case_dir / "stub-bin"
        home_dir.mkdir(parents=True)
        stage_tmp.mkdir(parents=True)
        stub_bin.mkdir(parents=True)

        pass_file = case_dir / "workstation.pass"
        pass_file.write_text("SYNTH_UNINSTALL_PASS_4455\n", encoding="utf-8")
        pass_file.chmod(0o600)

        # Install binary + cache .chat-init + bootstrap codex with workstation unlock + skills.
        base_env = {
            "PATH": f"{stub_bin}:/usr/bin:/bin",
            "HOME": str(home_dir),
            "TMPDIR": str(stage_tmp),
        }
        inst = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--",
                "--non-interactive",
                "--harnesses",
                "codex",
                "--workstation-unlock-file",
                str(pass_file),
            ],
            env=base_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(inst.returncode, 0, f"setup install failed:\n{inst.stderr}")

        # Seed an additional user key for peer observer + user systemd unit + legacy alchat skill.
        peer_env = {**base_env, "ALCHAT_PASSPHRASE_FILE": str(pass_file)}
        subprocess.run(
            [
                str(bin_dir / "alchat"),
                "key",
                "gen",
                "--name",
                "observer",
                "--harness",
                "custom",
                "--config-dir",
                str(cfg_dir),
            ],
            env=peer_env,
            capture_output=True,
            text=True,
            check=True,
        )
        user_svc_dir = home_dir / ".config" / "systemd" / "user"
        user_svc_dir.mkdir(parents=True)
        user_svc = user_svc_dir / "alchat.service"
        user_svc.write_text("[Unit]\nDescription=test\n", encoding="utf-8")
        systemctl_log = case_dir / "systemctl.log"
        _write_executable(
            stub_bin / "systemctl",
            f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{systemctl_log}"\nexit 0\n',
        )

        # Short socket path under case_dir (< 104 bytes) passed via ALCHAT_SOCKET.
        sock_path = Path(tempfile.mkdtemp(prefix="al-uninst-")) / "s.sock"
        self.addCleanup(lambda: shutil.rmtree(sock_path.parent, ignore_errors=True))

        serve_proc = subprocess.Popen(
            [
                str(bin_dir / "alchat"),
                "serve",
                "--config-dir",
                str(cfg_dir),
                "--socket",
                str(sock_path),
            ],
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(lambda: serve_proc.poll() is None and serve_proc.terminate())

        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            if sock_path.exists():
                probe = subprocess.run(
                    [
                        str(bin_dir / "alchat"),
                        "status",
                        "--config-dir",
                        str(cfg_dir),
                        "--socket",
                        str(sock_path),
                        "--json",
                    ],
                    env={**base_env, "ALCHAT_KEY": "codex"},
                    capture_output=True,
                    text=True,
                )
                if probe.returncode == 0:
                    ready = True
                    break
            time.sleep(0.05)
        self.assertTrue(ready, "ephemeral daemon failed to become ready")

        # Post an initial message in warroom so the room exists in Hub.ListRooms,
        # then have observer join via blocking wait.
        subprocess.run(
            [
                str(bin_dir / "alchat"),
                "say",
                "--room",
                "warroom",
                "--from",
                "codex",
                "--key",
                "codex",
                "--config-dir",
                str(cfg_dir),
                "--socket",
                str(sock_path),
                "session active",
            ],
            env=base_env,
            capture_output=True,
            text=True,
            check=True,
        )

        # Join room "warroom" as observer via blocking wait so Layer 2 notices an active room+peer.
        wait_proc = subprocess.Popen(
            [
                str(bin_dir / "alchat"),
                "wait",
                "--room",
                "warroom",
                "--from",
                "observer",
                "--key",
                "observer",
                "--since",
                "latest",
                "--config-dir",
                str(cfg_dir),
                "--socket",
                str(sock_path),
                "--timeout",
                "15s",
                "--json",
            ],
            env=peer_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(lambda: wait_proc.poll() is None and wait_proc.terminate())

        # Poll who --room warroom --json until observer's Wait registers listening presence.
        join_deadline = time.monotonic() + 5.0
        joined = False
        while time.monotonic() < join_deadline:
            self.assertIsNone(wait_proc.poll(), "observer wait exited unexpectedly early")
            who_probe = subprocess.run(
                [
                    str(bin_dir / "alchat"),
                    "who",
                    "--room",
                    "warroom",
                    "--config-dir",
                    str(cfg_dir),
                    "--socket",
                    str(sock_path),
                    "--json",
                ],
                env={**base_env, "ALCHAT_KEY": "codex"},
                capture_output=True,
                text=True,
            )
            if who_probe.returncode == 0 and '"observer"' in who_probe.stdout:
                joined = True
                break
            time.sleep(0.05)
        self.assertTrue(joined, "observer failed to join warroom before dry-run uninstall")

        uninst_env = {**base_env, "ALCHAT_SOCKET": str(sock_path), "ALCHAT_KEY": "codex"}

        # 1a. --uninstall --dry-run surfaces active room/peer without mutating or posting.
        dry_uninst = self._run_installer(
            [
                "--uninstall",
                "--dry-run",
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
            ],
            env=uninst_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(dry_uninst.returncode, 0, dry_uninst.stderr)
        self.assertIn("warroom", dry_uninst.stdout)
        self.assertIn("observer", dry_uninst.stdout)
        self.assertIn("dry-run: would remove binary", dry_uninst.stdout)
        self.assertTrue((bin_dir / "alchat").is_file())
        self.assertTrue(user_svc.is_file())
        self.assertTrue((cfg_dir / "chat-init" / "README.md").is_file())

        # 1b. Modify one skill (al-chat-ops) and preserve legacy alchat/ skill to test Control 6b.
        skills_root = home_dir / ".agents" / "skills"
        ops_skill = skills_root / "al-chat-ops" / "SKILL.md"
        ops_custom = ops_skill.read_text(encoding="utf-8") + "\n<!-- local edit -->\n"
        ops_skill.write_text(ops_custom, encoding="utf-8")
        legacy_dir = skills_root / "alchat"
        legacy_dir.mkdir()
        (legacy_dir / "SKILL.md").write_text("# legacy\n", encoding="utf-8")

        # 1c. Real --uninstall with --grace 1 sends Layer 2 --kind status notice and removes unmodified artifacts.
        real_uninst = self._run_installer(
            [
                "--uninstall",
                "--grace",
                "1",
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
            ],
            env=uninst_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(real_uninst.returncode, 0, real_uninst.stderr)
        self.assertIn("active room warroom", real_uninst.stdout)
        self.assertIn("preserved config directory", real_uninst.stdout)
        self.assertIn("preserving locally modified", real_uninst.stderr)
        self.assertIn("preserving legacy skill directory", real_uninst.stderr)

        # Verify wait_proc woke up with Layer 2 impending-shutdown status notice!
        w_out, w_err = wait_proc.communicate(timeout=5)
        self.assertEqual(wait_proc.returncode, 0, w_err)
        w_payload = json.loads(w_out)
        self.assertTrue(
            any(m.get("kind") == "status" and "shutting down for uninstall" in m.get("text", "") for m in w_payload.get("messages", [])),
            f"expected Layer 2 pre-stop notice in wait messages: {w_payload}",
        )

        # Stop daemon cleanly and confirm Layer 1 SIGTERM exit 0.
        serve_proc.terminate()
        serve_proc.wait(timeout=5)

        # Binary, unmodified chat-init/, unmodified skills, and user systemd unit removed;
        # modified al-chat-ops, legacy alchat/, and <config-dir> preserved!
        self.assertFalse((bin_dir / "alchat").exists())
        self.assertFalse((cfg_dir / "chat-init").exists())
        self.assertFalse((skills_root / "al-chat-orchestrator").exists())
        self.assertEqual(ops_skill.read_text(encoding="utf-8"), ops_custom)
        self.assertTrue((legacy_dir / "SKILL.md").is_file())
        self.assertFalse(user_svc.exists())
        self.assertTrue(systemctl_log.is_file())
        self.assertTrue((cfg_dir / "authorized_keys.json").is_file())
        self.assertTrue((cfg_dir / "keys" / "codex.key.enc").is_file())
        self.assertTrue((cfg_dir / "client.json").is_file())

        # 2. Known-Bad Control 6b:
        #    - strict mode (no client.json) never hangs/prompts on pre-stop notice
        #    - modified chat-init preserved
        #    - unwritable bin dir refuses without sudo/doas
        #    - --remove --purge-config removes config-dir explicitly
        (cfg_dir / "client.json").unlink()
        (cfg_dir / "chat-init").mkdir()
        (cfg_dir / "chat-init" / "README.md").write_text("# user edited\n", encoding="utf-8")

        # Reinstall binary into bin_dir so we test strict-mode fallback + --remove --purge-config.
        self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
            ],
            env=base_env,
            stage_tmp=stage_tmp,
        )
        # Re-edit chat-init/README.md after binary-only install.
        (cfg_dir / "chat-init" / "README.md").write_text("# user edited\n", encoding="utf-8")

        if os.geteuid() != 0:
            ro_dir = case_dir / "ro-sys-bin"
            ro_dir.mkdir()
            _write_executable(ro_dir / "alchat", "#!/bin/sh\nexit 0\n")
            ro_dir.chmod(0o555)
            self.addCleanup(lambda: ro_dir.chmod(0o755))
            ro_uninst = self._run_installer(
                [
                    "--remove",
                    "--bin-dir",
                    str(ro_dir),
                    "--config-dir",
                    str(cfg_dir),
                ],
                env=base_env,
                stage_tmp=stage_tmp,
            )
            self.assertNotEqual(ro_uninst.returncode, 0, "Control 6b: unwritable bin-dir must fail closed")
            self.assertIn("not writable", ro_uninst.stderr.lower())
            self.assertTrue((ro_dir / "alchat").exists())
            self.assertTrue((cfg_dir / "authorized_keys.json").is_file())

        # Strict-mode --remove without --purge-config: never hangs (stdin closed), warns on fallback, preserves modified chat-init and keys.
        strict_rm = subprocess.run(
            [
                "sh",
                str(INSTALL_SH),
                "--remove",
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
            ],
            cwd=ROOT,
            env=base_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(strict_rm.returncode, 0, strict_rm.stderr)
        self.assertIn("Layer 1 SIGTERM", strict_rm.stderr)
        self.assertEqual((cfg_dir / "chat-init" / "README.md").read_text(encoding="utf-8"), "# user edited\n")
        self.assertTrue((cfg_dir / "authorized_keys.json").is_file())

        # Explicit --purge-config removes cfg_dir cleanly.
        purge_rm = self._run_installer(
            [
                "--remove",
                "--purge-config",
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
            ],
            env=base_env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(purge_rm.returncode, 0, purge_rm.stderr)
        self.assertFalse(cfg_dir.exists())

    def _setup_mock_ssh(
        self,
        case_dir: Path,
        remote_home: Path,
        remote_tmp: Path,
        remote_path: str,
        remote_env_extra: dict[str, str] | None = None,
    ) -> tuple[Path, Path, Path]:
        """Create a mock `ssh` executable that logs argv + stdin payloads and
        executes the remote shell command inside an isolated remote environment."""
        stub_bin = case_dir / "ssh-stub-bin"
        stub_bin.mkdir(parents=True, exist_ok=True)
        capture_dir = case_dir / "ssh-captures"
        capture_dir.mkdir(parents=True, exist_ok=True)
        log_file = case_dir / "ssh-calls.jsonl"

        mock_ssh_py = case_dir / "mock_ssh.py"
        mock_ssh_py.write_text(
            f"""#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

capture_dir = Path({str(capture_dir)!r})
log_file = Path({str(log_file)!r})

args = sys.argv[1:]
idx = 0
while idx < len(args):
    a = args[idx]
    if a == "--":
        idx += 1
        break
    if a == "-t":
        idx += 1
        continue
    if a in ("-o", "-p", "-i", "-l", "-J"):
        idx += 2
        continue
    if a.startswith("-"):
        idx += 1
        continue
    break

target = args[idx] if idx < len(args) else ""
cmd_parts = args[idx + 1:]
remote_cmd = " ".join(cmd_parts)

call_num = len(list(capture_dir.glob("stdin-*.bin"))) + 1
stdin_bytes = sys.stdin.buffer.read()
stdin_path = capture_dir / f"stdin-{{call_num:03d}}.bin"
stdin_path.write_bytes(stdin_bytes)

with log_file.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{
        "call": call_num,
        "argv": args,
        "target": target,
        "cmd": remote_cmd,
        "stdin_file": str(stdin_path),
        "stdin_len": len(stdin_bytes),
    }}) + "\\n")

env = {{
    "PATH": {remote_path!r},
    "HOME": {str(remote_home)!r},
    "TMPDIR": {str(remote_tmp)!r},
}}
for k, v in {json.dumps(remote_env_extra or {})}.items():
    env[k] = v

proc = subprocess.run(
    ["/bin/sh", "-c", remote_cmd],
    input=stdin_bytes,
    env=env,
    stdout=sys.stdout.buffer,
    stderr=sys.stderr.buffer,
)
sys.exit(proc.returncode)
""",
            encoding="utf-8",
        )
        _write_executable(
            stub_bin / "ssh",
            f'#!/bin/sh\nexec "{sys.executable}" "{mock_ssh_py}" "$@"\n',
        )
        return stub_bin, log_file, capture_dir

    def test_m5_p13_s03_remote_and_pair_remote_with_known_bad_control_6e(self):
        # 1. Known-Bad Control 6e.3: unsafe <ssh-target> values MUST fail closed
        #    pre-dial without ever invoking `ssh`.
        kbc_case = self._new_case_dir("kbc6e-targets")
        kbc_home = kbc_case / "home"
        kbc_rhome = kbc_case / "rhome"
        kbc_rtmp = kbc_case / "rtmp"
        kbc_home.mkdir()
        kbc_rhome.mkdir()
        kbc_rtmp.mkdir()
        stub_bin, ssh_log, _ = self._setup_mock_ssh(
            kbc_case, kbc_rhome, kbc_rtmp, "/usr/bin:/bin"
        )
        kbc_env = {"PATH": f"{stub_bin}:/usr/bin:/bin", "HOME": str(kbc_home)}

        unsafe_targets = [
            "-oProxyCommand=id",
            "-Jevil",
            "user@-bad",
            "host name",
            "host\tname",
            "host\nname",
            "host;id",
            "host&&id",
            "host|cat",
            "host$(id)",
            "host`id`",
            "host>out",
            "host'q",
            'host"q',
            "host[0]",
            "@host",
            "user@",
            "a@b@c",
            "..",
            ".",
            "",
        ]
        for flag in ("--remote", "--pair-remote"):
            for bad_target in unsafe_targets:
                with self.subTest(flag=flag, bad_target=bad_target):
                    proc = self._run_installer(
                        [
                            flag,
                            bad_target,
                            "--version",
                            TEST_VERSION,
                            "--from-dir",
                            str(self.release_dir),
                            "--dry-run",
                        ],
                        env=kbc_env,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"expected pre-dial rejection for {flag} {bad_target!r}")
                    self.assertFalse(ssh_log.exists(), f"ssh MUST NOT be invoked for unsafe target {bad_target!r}")

        # 2. --remote --dry-run and --pair-remote --dry-run MUST preview without dialing ssh or mutating disk.
        dry_remote = self._run_installer(
            [
                "--remote",
                "alice@host-b.example",
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--dry-run",
            ],
            env=kbc_env,
        )
        self.assertEqual(dry_remote.returncode, 0, dry_remote.stderr)
        self.assertIn("dry-run:", dry_remote.stdout)
        self.assertIn("alice@host-b.example", dry_remote.stdout)
        self.assertIn("zero encrypted private keys", dry_remote.stdout)
        self.assertFalse(ssh_log.exists())

        dry_pair = self._run_installer(
            [
                "--pair-remote",
                "alice@host-b.example",
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--dry-run",
            ],
            env=kbc_env,
        )
        self.assertEqual(dry_pair.returncode, 0, dry_pair.stderr)
        self.assertIn("alchat key export-pub", dry_pair.stdout)
        self.assertIn("alchat key import-pub --stdin", dry_pair.stdout)
        self.assertIn("zero encrypted private keys", dry_pair.stdout)
        self.assertFalse(ssh_log.exists())

        # 3. Real mock-SSH E2E for `--remote` (binary install + remote init without copying local keys/passphrase).
        rem_case = self._new_case_dir("remote-e2e")
        local_home = rem_case / "local-home"
        remote_home = rem_case / "remote-home"
        local_tmp = rem_case / "local-tmp"
        remote_tmp = rem_case / "remote-tmp"
        local_fake_harnesses = rem_case / "local-harnesses"
        remote_fake_harnesses = rem_case / "remote-harnesses"
        for d in (local_home, remote_home, local_tmp, remote_tmp, local_fake_harnesses, remote_fake_harnesses):
            d.mkdir(parents=True)

        _write_executable(local_fake_harnesses / "claude", "#!/bin/sh\nexit 0\n")
        _write_executable(remote_fake_harnesses / "codex", "#!/bin/sh\nexit 0\n")

        local_pass = "SYNTH_LOCAL_PASS_A_1111"
        remote_pass = "SYNTH_REMOTE_PASS_B_2222"
        local_pass_file = rem_case / "local.pass"
        remote_pass_file = rem_case / "remote.pass"
        local_pass_file.write_text(local_pass + "\n", encoding="utf-8")
        remote_pass_file.write_text(remote_pass + "\n", encoding="utf-8")
        local_pass_file.chmod(0o600)
        remote_pass_file.chmod(0o600)

        # Pre-seed local Host A with `claude-code` so we can verify it NEVER crosses SSH during `--remote`.
        local_cfg = local_home / ".config" / "alchat"
        subprocess.run(
            [
                str(self.built_bin),
                "init",
                "--non-interactive",
                "--harnesses",
                "claude-code",
                "--no-skills",
                "--config-dir",
                str(local_cfg),
            ],
            env={
                "PATH": f"{local_fake_harnesses}:/usr/bin:/bin",
                "HOME": str(local_home),
                "ALCHAT_PASSPHRASE_FILE": str(local_pass_file),
            },
            capture_output=True,
            text=True,
            check=True,
        )

        stub_bin, ssh_log, capture_dir = self._setup_mock_ssh(
            rem_case,
            remote_home,
            remote_tmp,
            f"{remote_fake_harnesses}:/usr/bin:/bin",
            remote_env_extra={"ALCHAT_PASSPHRASE_FILE": str(remote_pass_file)},
        )

        rem_proc = self._run_installer(
            [
                "--remote",
                "alice@host-b.example",
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--",
                "--non-interactive",
                "--all-detected",
                "--no-skills",
                "--json",
            ],
            env={
                "PATH": f"{stub_bin}:{local_fake_harnesses}:/usr/bin:/bin",
                "HOME": str(local_home),
                "ALCHAT_PASSPHRASE_FILE": str(local_pass_file),
                "TMPDIR": str(local_tmp),
            },
            stage_tmp=local_tmp,
        )
        self.assertEqual(
            rem_proc.returncode,
            0,
            f"--remote failed:\nstdout:\n{rem_proc.stdout}\nstderr:\n{rem_proc.stderr}",
        )
        remote_bin = remote_home / ".local" / "bin" / "alchat"
        remote_cfg = remote_home / ".config" / "alchat"
        self.assertTrue(remote_bin.is_file())
        self.assertTrue((remote_cfg / "keys" / "codex.key.enc").is_file())
        self.assertFalse((remote_cfg / "keys" / "claude-code.key.enc").exists())
        self.assertEqual(list(remote_tmp.iterdir()), [], "remote staging directory was not cleaned up")
        self.assertEqual(list(local_tmp.iterdir()), [], "local staging directory was not cleaned up")

        # 4. Real mock-SSH E2E for `--pair-remote` (local init + remote init + bidirectional public-key-only exchange).
        pair_case = self._new_case_dir("pair-remote-e2e")
        p_local_home = pair_case / "local-home"
        p_remote_home = pair_case / "remote-home"
        p_local_tmp = pair_case / "local-tmp"
        p_remote_tmp = pair_case / "remote-tmp"
        p_local_harnesses = pair_case / "local-harnesses"
        p_remote_harnesses = pair_case / "remote-harnesses"
        for d in (p_local_home, p_remote_home, p_local_tmp, p_remote_tmp, p_local_harnesses, p_remote_harnesses):
            d.mkdir(parents=True)

        _write_executable(p_local_harnesses / "claude", "#!/bin/sh\nexit 0\n")
        _write_executable(p_remote_harnesses / "codex", "#!/bin/sh\nexit 0\n")

        p_local_pass = "SYNTH_PAIR_LOCAL_PASS_7788"
        p_remote_pass = "SYNTH_PAIR_REMOTE_PASS_9900"
        p_local_pass_file = pair_case / "local.pass"
        p_remote_pass_file = pair_case / "remote.pass"
        p_local_pass_file.write_text(p_local_pass + "\n", encoding="utf-8")
        p_remote_pass_file.write_text(p_remote_pass + "\n", encoding="utf-8")
        p_local_pass_file.chmod(0o600)
        p_remote_pass_file.chmod(0o600)

        p_stub_bin, p_ssh_log, p_capture_dir = self._setup_mock_ssh(
            pair_case,
            p_remote_home,
            p_remote_tmp,
            f"{p_remote_harnesses}:/usr/bin:/bin",
            remote_env_extra={"ALCHAT_PASSPHRASE_FILE": str(p_remote_pass_file)},
        )

        pair_proc = self._run_installer(
            [
                "--pair-remote",
                "alice@host-b.example",
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--",
                "--non-interactive",
                "--all-detected",
                "--keep-existing",
                "--no-skills",
            ],
            env={
                "PATH": f"{p_stub_bin}:{p_local_harnesses}:/usr/bin:/bin",
                "HOME": str(p_local_home),
                "ALCHAT_PASSPHRASE_FILE": str(p_local_pass_file),
                "TMPDIR": str(p_local_tmp),
            },
            stage_tmp=p_local_tmp,
        )
        self.assertEqual(
            pair_proc.returncode,
            0,
            f"--pair-remote failed:\nstdout:\n{pair_proc.stdout}\nstderr:\n{pair_proc.stderr}",
        )
        self.assertIn("Paired local", pair_proc.stdout)
        self.assertIn("public keys only", pair_proc.stdout)

        p_local_cfg = p_local_home / ".config" / "alchat"
        p_remote_cfg = p_remote_home / ".config" / "alchat"

        # Private keys stayed strictly on the host where they were generated!
        self.assertTrue((p_local_cfg / "keys" / "claude-code.key.enc").is_file())
        self.assertFalse((p_local_cfg / "keys" / "codex.key.enc").exists())
        self.assertTrue((p_remote_cfg / "keys" / "codex.key.enc").is_file())
        self.assertFalse((p_remote_cfg / "keys" / "claude-code.key.enc").exists())

        # Both authorized_keys.json registries have mode 0600 and contain BOTH public keys!
        for reg_path in (p_local_cfg / "authorized_keys.json", p_remote_cfg / "authorized_keys.json"):
            self.assertEqual(stat.S_IMODE(reg_path.stat().st_mode), 0o600)
            reg_data = json.loads(reg_path.read_text(encoding="utf-8"))
            key_ids = {k["key_id"] for k in reg_data["keys"]}
            self.assertEqual(key_ids, {"claude-code", "codex"}, f"missing paired keys in {reg_path}: {key_ids}")

        # Known-Bad Control 6e.1: audit EVERY SSH call's argv and stdin across both `--remote` and `--pair-remote`!
        # Zero `.key.enc`, passphrases, private seeds, ciphertext envelopes, or PEM private keys may cross SSH.
        forbidden_wire_tokens = (
            b".key.enc",
            local_pass.encode("utf-8"),
            remote_pass.encode("utf-8"),
            p_local_pass.encode("utf-8"),
            p_remote_pass.encode("utf-8"),
            b"ALCHAT_PASSPHRASE",
            b'"ciphertext"',
            b'"private_key"',
            b'"seed"',
            b'"salt"',
            b'"nonce"',
            b"argon2",
            b"xchacha",
            ("-----BEGIN " + "OPENSSH PRIVATE KEY-----").encode("utf-8"),
            ("-----BEGIN " + "PRIVATE KEY-----").encode("utf-8"),
        )
        for log_path, cap_dir in ((ssh_log, capture_dir), (p_ssh_log, p_capture_dir)):
            for line in log_path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                argv_bytes = " ".join(rec["argv"]).encode("utf-8")
                stdin_bytes = Path(rec["stdin_file"]).read_bytes()
                for tok in forbidden_wire_tokens:
                    self.assertNotIn(tok, argv_bytes, f"Control 6e.1: forbidden token {tok!r} in SSH argv: {rec['argv']}")
                if "tar -xf -" in rec["cmd"]:
                    # Release staging upload: verify exact member allowlist and byte-for-byte
                    # parity with public release artifacts (zero .key.enc or passfiles).
                    import io
                    with tarfile.open(fileobj=io.BytesIO(stdin_bytes), mode="r:*") as tf:
                        members = tf.getnames()
                        self.assertEqual(
                            set(members),
                            {"install.sh", "SHA256SUMS.txt", self.archive_path.name},
                            f"Control 6e.1: unexpected file in SSH staging tarball: {members}",
                        )
                        self.assertEqual(tf.extractfile("install.sh").read(), INSTALL_SH.read_bytes())
                        self.assertEqual(tf.extractfile("SHA256SUMS.txt").read(), self.sums_path.read_bytes())
                        self.assertEqual(tf.extractfile(self.archive_path.name).read(), self.archive_path.read_bytes())
                else:
                    for tok in forbidden_wire_tokens:
                        self.assertNotIn(tok, stdin_bytes, f"Control 6e.1: forbidden token {tok!r} in SSH stdin for cmd: {rec['cmd']}")

        self.assertEqual(list(p_remote_tmp.iterdir()), [])
        self.assertEqual(list(p_local_tmp.iterdir()), [])

        # 5. Known-Bad Control 6e.2: Passing a private-key payload across the pairing pipe fails closed in `import-pub`
        #    and leaves authorized_keys.json completely unchanged without echoing secrets.
        reg_before_bytes = (p_local_cfg / "authorized_keys.json").read_bytes()
        poisoned_payloads = [
            json.dumps({"key_id": "rogue", "public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "private_key": "SYNTH_KBC6E_SECRET"}).encode("utf-8"),
            (p_remote_cfg / "keys" / "codex.key.enc").read_bytes(),
            ("-----BEGIN " + "PRIVATE KEY-----\nSYNTH_KBC6E_SECRET\n").encode("utf-8"),
        ]
        local_alchat = p_local_home / ".local" / "bin" / "alchat"
        for payload in poisoned_payloads:
            imp = subprocess.run(
                [str(local_alchat), "key", "import-pub", "--stdin", "--config-dir", str(p_local_cfg), "--json"],
                input=payload,
                capture_output=True,
            )
            self.assertNotEqual(imp.returncode, 0, "Control 6e.2: private-key payload MUST fail closed in import-pub")
            self.assertNotIn(b"SYNTH_KBC6E_SECRET", imp.stdout + imp.stderr)
            self.assertEqual((p_local_cfg / "authorized_keys.json").read_bytes(), reg_before_bytes)

    def test_m5_p13_s04_live_upgrade_control_6c_and_rollback(self):
        import signal
        import time

        case_dir = self._new_case_dir("p13-s04-upgrade-6c")
        home_dir = case_dir / "home"
        cfg_dir = case_dir / "cfg"
        bin_dir = case_dir / "bin"
        stage_tmp = case_dir / "tmp"
        ga_release_dir = case_dir / "ga-release"
        ga_bin = case_dir / "alchat-ga-built"
        fake_harnesses = case_dir / "harnesses"
        for d in (home_dir, bin_dir, stage_tmp, ga_release_dir, fake_harnesses):
            d.mkdir(parents=True)
        cfg_dir.mkdir(mode=0o700)

        _write_executable(fake_harnesses / "claude", "#!/bin/sh\nexit 0\n")
        _write_executable(fake_harnesses / "codex", "#!/bin/sh\nexit 0\n")

        ga_version = "v0.1.0-rc.0-test"
        build_env = os.environ.copy()
        build_env["CGO_ENABLED"] = "0"
        build_env["GOMAXPROCS"] = "2"
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-ldflags",
                f"-X main.Version={ga_version}",
                "-o",
                str(ga_bin),
                "./cmd/alchat",
            ],
            cwd=ROOT,
            env=build_env,
            check=True,
        )
        _make_release_bundle(ga_release_dir, ga_bin, ga_version, self.target_platform)

        pass_file = case_dir / "pass.txt"
        pass_file.write_text("SYNTH_INSTALL_6C_PASS_8899\n", encoding="utf-8")
        pass_file.chmod(0o600)

        env = {
            "PATH": f"{bin_dir}:{fake_harnesses}:/usr/bin:/bin",
            "HOME": str(home_dir),
            "ALCHAT_PASSPHRASE_FILE": str(pass_file),
            "TMPDIR": str(stage_tmp),
        }

        # 1. Install Beta (v0.1.0-beta.1) and initialize harnesses + skills.
        inst_beta = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--",
                "--non-interactive",
                "--all-detected",
                "--config-dir",
                str(cfg_dir),
                "--json",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(inst_beta.returncode, 0, f"beta install failed:\n{inst_beta.stderr}")
        installed_bin = bin_dir / "alchat"

        # Edit one managed skill file locally (Known-Bad Control 6c manifest drift).
        edited_skill = home_dir / ".claude" / "skills" / "al-chat-ops" / "SKILL.md"
        edited_content = edited_skill.read_text(encoding="utf-8") + "\n# LOCAL_INSTALL_6C_KEEP\n"
        edited_skill.write_text(edited_content, encoding="utf-8")

        auth_before = (cfg_dir / "authorized_keys.json").read_bytes()
        key_before = (cfg_dir / "keys" / "claude-code.key.enc").read_bytes()

        # 2. Start live Beta daemon on a short <104-byte Unix socket.
        sock_dir = Path(tempfile.mkdtemp(prefix="s6c"))
        self.addCleanup(self._safe_rmtree, sock_dir)
        sock_dir.chmod(0o700)
        sock_path = sock_dir / "live.sock"

        def _start_daemon():
            proc = subprocess.Popen(
                [str(installed_bin), "serve", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--log-format", "json"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise AssertionError(f"daemon exited prematurely: {proc.stderr.read()}")
                probe = subprocess.run(
                    [str(installed_bin), "status", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if probe.returncode == 0:
                    return proc
                time.sleep(0.05)
            proc.terminate()
            raise AssertionError("timed out waiting for daemon readiness")

        def _stop_daemon(proc):
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.send_signal(signal.SIGTERM)
                        proc.wait(timeout=5)
                finally:
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except OSError:
                                pass

        beta_daemon = _start_daemon()
        self.addCleanup(_stop_daemon, beta_daemon)

        subprocess.run(
            [str(installed_bin), "say", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "claude-code", "--room", "ops", "--json", "beta-live-msg"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        cursor_file = case_dir / "obs.cursor.json"
        w1 = subprocess.run(
            [str(installed_bin), "wait", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--room", "ops", "--cursor-file", str(cursor_file), "--since", "0", "--timeout", "1s", "--json"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        epoch1 = json.loads(w1.stdout)["epoch_id"]

        # 3. Upgrade via scripts/install.sh to GA candidate (--skills-only --non-interactive) while daemon runs.
        inst_ga = self._run_installer(
            [
                "--version",
                ga_version,
                "--from-dir",
                str(ga_release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--",
                "--non-interactive",
                "--skills-only",
                "--json",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(inst_ga.returncode, 0, f"GA upgrade failed:\n{inst_ga.stderr}")
        self.assertIn("preserved_modified", inst_ga.stdout)
        self.assertEqual(edited_skill.read_text(encoding="utf-8"), edited_content)
        self.assertEqual((cfg_dir / "authorized_keys.json").read_bytes(), auth_before)
        self.assertEqual((cfg_dir / "keys" / "claude-code.key.enc").read_bytes(), key_before)

        # Live Beta daemon PID & epoch MUST be preserved (no implicit restart).
        self.assertIsNone(beta_daemon.poll(), "Beta daemon must NOT be implicitly restarted during binary upgrade")
        st_drift = subprocess.run(
            [str(installed_bin), "status", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--json"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        st_json = json.loads(st_drift.stdout)
        self.assertEqual(st_json["version"], TEST_VERSION)
        self.assertEqual(st_json["epoch_id"], epoch1)

        rd_live = subprocess.run(
            [str(installed_bin), "read", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--room", "ops", "--since", "0", "--json"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("beta-live-msg", rd_live.stdout)

        doc_drift = subprocess.run(
            [str(installed_bin), "doctor", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--json"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(doc_drift.returncode, 1, doc_drift.stdout + doc_drift.stderr)
        doc_json = json.loads(doc_drift.stdout)
        drift_chk = next(c for c in doc_json["checks"] if c["id"] == "cli_daemon_version_drift")
        self.assertEqual(drift_chk["status"], "fail")
        self.assertIn(TEST_VERSION, drift_chk["summary"] + drift_chk.get("detail", ""))
        self.assertIn(ga_version, drift_chk["summary"] + drift_chk.get("detail", ""))

        # 4. Controlled daemon restart -> clean epoch reset (exit 3 on stale cursor).
        _stop_daemon(beta_daemon)
        ga_daemon = _start_daemon()
        self.addCleanup(_stop_daemon, ga_daemon)

        stale_wait = subprocess.run(
            [str(installed_bin), "wait", "--config-dir", str(cfg_dir), "--socket", str(sock_path), "--key", "codex", "--room", "ops", "--cursor-file", str(cursor_file), "--timeout", "1s", "--json"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(stale_wait.returncode, 3, stale_wait.stdout + stale_wait.stderr)
        stale_json = json.loads(stale_wait.stdout)
        self.assertEqual(stale_json["status"], "reset")
        self.assertTrue(stale_json["cursor_reset"])
        self.assertNotEqual(stale_json["epoch_id"], epoch1)

        # 5. Rollback to Beta binary via scripts/install.sh --binary-only.
        rb_proc = self._run_installer(
            [
                "--version",
                TEST_VERSION,
                "--from-dir",
                str(self.release_dir),
                "--bin-dir",
                str(bin_dir),
                "--config-dir",
                str(cfg_dir),
                "--binary-only",
            ],
            env=env,
            stage_tmp=stage_tmp,
        )
        self.assertEqual(rb_proc.returncode, 0, rb_proc.stderr)
        ver_after = subprocess.run([str(installed_bin), "version"], capture_output=True, text=True, check=True)
        self.assertEqual(ver_after.stdout.strip(), f"alchat {TEST_VERSION}")
        self.assertEqual((cfg_dir / "authorized_keys.json").read_bytes(), auth_before)
        _stop_daemon(ga_daemon)


if __name__ == "__main__":
    unittest.main()
