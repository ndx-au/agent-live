from pathlib import Path
import json
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECK_SCRIPT = ROOT / "scripts" / "check-docs-flags.sh"


def _yaml_safe_load(text: str):
    """Parse YAML using real PyYAML yaml.safe_load.

    Uses in-process PyYAML when available, or falls back to system
    /usr/bin/python3 with PyYAML when invoked inside a virtualenv lacking
    python3-yaml. Never skips or falls back to regex parsing (F06).
    """
    try:
        import yaml  # type: ignore
    except ImportError:
        proc = subprocess.run(
            [
                "/usr/bin/python3",
                "-c",
                "import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))",
            ],
            input=text,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise ValueError(f"PyYAML yaml.safe_load failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)
    return yaml.safe_load(text)


class TestDocsFlagsAndLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.alchat_bin = Path(cls._tmpdir.name) / "alchat"
        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        subprocess.run(
            ["go", "build", "-o", str(cls.alchat_bin), "./cmd/alchat"],
            cwd=ROOT,
            env=env,
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def test_docs_and_skills_flags_match_compiled_binary(self):
        proc = subprocess.run(
            ["bash", str(CHECK_SCRIPT), str(self.alchat_bin)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"flag check failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )

    def test_known_bad_control_fake_flag_fails(self):
        with tempfile.TemporaryDirectory() as scratch:
            bad_doc = Path(scratch) / "bad.md"
            bad_doc.write_text(
                "# Scratch\n\n```bash\nalchat say --room general --from bot --definitely-not-a-flag \"hi\"\n```\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(CHECK_SCRIPT), str(self.alchat_bin), str(bad_doc)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "expected known-bad flag to fail")
            self.assertIn("--definitely-not-a-flag", proc.stderr)

    def test_known_bad_control_llm_txt_fake_flag_fails(self):
        with tempfile.TemporaryDirectory() as scratch:
            good_llm = Path(scratch) / "good-llm.txt"
            good_llm.write_text(
                "# Scratch Orientation\n\nRun `alchat status --json` or:\n\n```bash\nalchat say --room general --from bot \"hi\"\n```\n",
                encoding="utf-8",
            )
            good_proc = subprocess.run(
                ["bash", str(CHECK_SCRIPT), str(self.alchat_bin), str(good_llm)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                good_proc.returncode,
                0,
                f"expected valid scratch llm.txt to pass:\nstdout:\n{good_proc.stdout}\nstderr:\n{good_proc.stderr}",
            )

            bad_llm = Path(scratch) / "llm.txt"
            bad_llm.write_text(
                "# Scratch Orientation\n\n```bash\nalchat say --room general --from bot --definitely-not-a-flag \"hi\"\n```\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(CHECK_SCRIPT), str(self.alchat_bin), str(bad_llm)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "expected known-bad flag in llm.txt to fail")
            self.assertIn("--definitely-not-a-flag", proc.stderr)

            bad_inline_llm = Path(scratch) / "inline-llm.txt"
            bad_inline_llm.write_text(
                "# Scratch Orientation\n\nPass `--definitely-not-a-flag` to break things.\n",
                encoding="utf-8",
            )
            inline_proc = subprocess.run(
                ["bash", str(CHECK_SCRIPT), str(self.alchat_bin), str(bad_inline_llm)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(inline_proc.returncode, 0, "expected inline known-bad flag in llm.txt to fail")
            self.assertIn("--definitely-not-a-flag", inline_proc.stderr)

    def test_known_bad_control_wrong_subcommand_flag_fails(self):
        with tempfile.TemporaryDirectory() as scratch:
            bad_doc = Path(scratch) / "wrong-subcmd.md"
            bad_doc.write_text(
                "# Scratch\n\n```bash\nalchat who --room general --tail 5\n```\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["bash", str(CHECK_SCRIPT), str(self.alchat_bin), str(bad_doc)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "expected wrong-subcommand flag to fail")
            self.assertIn("--tail", proc.stderr)

    def test_skill_frontmatter_valid(self):
        expected_skills = {
            "al-chat-liaison",
            "al-chat-orchestrator",
            "al-chat-setup",
            "al-chat-ops",
            "al-chat-wargame",
            "alchat",
        }
        skills_dir = ROOT / "deploy" / "skills"
        found = set()
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            text = skill_md.read_text(encoding="utf-8")
            m = re.match(r"^---\n(.*?)\n---\n", text, flags=re.DOTALL)
            self.assertIsNotNone(m, f"missing YAML frontmatter in {skill_md}")
            fm = m.group(1)
            parsed = _yaml_safe_load(fm)
            self.assertIsInstance(parsed, dict, f"frontmatter did not parse to mapping in {skill_md}")
            name = parsed.get("name")
            desc = parsed.get("description")
            self.assertIsInstance(name, str, f"missing string name in {skill_md}")
            self.assertIsInstance(desc, str, f"missing string description in {skill_md}")
            self.assertEqual(name, skill_md.parent.name)
            self.assertGreater(len(desc.strip()), 20)
            found.add(name)
        self.assertEqual(found, expected_skills)

        # Known-bad control (F06): unquoted ': ' inside a plain YAML scalar
        # MUST fail real yaml.safe_load parsing.
        broken_unquoted_colon = (
            "name: alchat\n"
            "description: Legacy redirect; full 5-skill set: al-chat-orchestrator, al-chat-liaison.\n"
        )
        with self.assertRaises(Exception, msg="expected unquoted ': ' in YAML scalar to fail safe_load"):
            _yaml_safe_load(broken_unquoted_colon)

    def test_relative_markdown_links_resolve(self):
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        missing = []
        files_to_check = [ROOT / "README.md", ROOT / "llm.txt"]
        for base in (ROOT / "docs", ROOT / "deploy" / "skills"):
            files_to_check.extend(sorted(base.rglob("*.md")))
        for md in files_to_check:
            text = md.read_text(encoding="utf-8")
            # Strip fenced code blocks before checking links
            text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
            for target in link_re.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (md.parent / rel_path).resolve()
                if not resolved.exists():
                    missing.append(f"{md.relative_to(ROOT)} -> {target}")
        self.assertEqual(missing, [], f"broken markdown links: {missing}")

    def test_root_readme_and_llm_txt_default_scan_and_sec06_hygiene(self):
        readme = ROOT / "README.md"
        llm_txt = ROOT / "llm.txt"
        self.assertTrue(readme.is_file(), "root README.md must exist")
        self.assertTrue(llm_txt.is_file(), "root llm.txt must exist")

        readme_head = "\n".join(readme.read_text(encoding="utf-8").splitlines()[:6])
        self.assertIn("llm.txt", readme_head, "README.md must keep prominent top AI-agent banner pointing to llm.txt")

        script_text = CHECK_SCRIPT.read_text(encoding="utf-8")
        self.assertIn('"$REPO_ROOT/README.md"', script_text)
        self.assertIn('"$REPO_ROOT/llm.txt"', script_text)

        hygiene_re = re.compile(
            "|".join(
                [
                    r"\." + "l" + r"an\b",
                    "t" + r"s\.n" + r"et\b",
                    r"100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.[0-9]+\.[0-9]+",
                    "-----BEGIN " + r"[A-Z ]*" + "PRIVATE KEY-----",
                    "/" + "home/",
                    "/" + "mnt/build",
                    "agents@" + r"ndx\.video",
                ]
            )
        )
        # Sanity check that the composed SEC-06 pattern still catches private leaks.
        for sample in (
            "host." + "l" + "an",
            "node.tail.t" + "s.n" + "et",
            "100.6" + "4.0.1",
            "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----",
            "/" + "home/user",
            "/" + "mnt/build/job",
            "agents@" + "ndx.video",
        ):
            self.assertIsNotNone(hygiene_re.search(sample), f"SEC-06 regex missed sample {sample!r}")
        violations = []
        scan_files = [readme, llm_txt]
        for base in (ROOT / "docs", ROOT / "deploy" / "skills"):
            scan_files.extend(sorted(base.rglob("*.md")))
        for doc in scan_files:
            for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), start=1):
                m = hygiene_re.search(line)
                if m:
                    violations.append(f"{doc.relative_to(ROOT)}:{lineno}: matched {m.group(0)!r}")
        self.assertEqual(violations, [], f"SEC-06 public-repo hygiene violations: {violations}")

    @staticmethod
    def _check_parent_routing_legacy_redirect(text: str) -> list[str]:
        """Validate that the legacy alchat/SKILL.md routes parent agents to
        al-chat-orchestrator FIRST, marks al-chat-liaison as delegated-only,
        and lists all five canonical roles accurately (P07 Gate 5e)."""
        errs = []
        lower = text.lower()
        orch_pos = text.find("al-chat-orchestrator")
        liaison_pos = text.find("al-chat-liaison")
        if orch_pos == -1 or liaison_pos == -1:
            errs.append("missing al-chat-orchestrator or al-chat-liaison reference")
        elif orch_pos > liaison_pos:
            errs.append("al-chat-liaison appears before al-chat-orchestrator")

        # Also check body ordering after YAML frontmatter.
        body = re.sub(r"^---\n.*?\n---\n", "", text, count=1, flags=re.DOTALL)
        body_orch = body.find("al-chat-orchestrator")
        body_liaison = body.find("al-chat-liaison")
        if body_orch == -1 or body_liaison == -1 or body_orch > body_liaison:
            errs.append("body does not route to al-chat-orchestrator before al-chat-liaison")

        for role in (
            "al-chat-orchestrator",
            "al-chat-liaison",
            "al-chat-setup",
            "al-chat-ops",
            "al-chat-wargame",
        ):
            if role not in text:
                errs.append(f"missing canonical skill {role}")

        if "four focused" in lower:
            errs.append("stale 'four focused' count omits al-chat-wargame")
        if "explicit delegation" not in lower and "explicitly delegated" not in lower:
            errs.append("al-chat-liaison does not clearly require explicit delegation")
        return errs

    def test_skill_parent_routing_and_known_bad_control(self):
        legacy_md = ROOT / "deploy" / "skills" / "alchat" / "SKILL.md"
        errs = self._check_parent_routing_legacy_redirect(legacy_md.read_text(encoding="utf-8"))
        self.assertEqual(errs, [], f"legacy alchat/SKILL.md routing check failed: {errs}")

        # Known-bad control (P07 Gate 5e): previous liaison-first legacy redirect MUST fail.
        previous_liaison_first = """---
name: alchat
description: Legacy entry point redirecting to the portable al-chat-* skillset (al-chat-liaison, al-chat-orchestrator, al-chat-setup, al-chat-ops) for coordinating AI agents over alchat (agent-live).
---

# `alchat` Skillset Redirect

This legacy single-file skill has been split into four focused, portable skills under [`deploy/skills/`](../README.md):

- **[`al-chat-liaison`](../al-chat-liaison/SKILL.md)** — Delegated sub-agent hanging out in a room.
- **[`al-chat-orchestrator`](../al-chat-orchestrator/SKILL.md)** — Parent agent delegating liaisons.
- **[`al-chat-setup`](../al-chat-setup/SKILL.md)** — Installing `alchat`.
- **[`al-chat-ops`](../al-chat-ops/SKILL.md)** — Operating `alchat serve`.
"""
        kbc_errs = self._check_parent_routing_legacy_redirect(previous_liaison_first)
        self.assertNotEqual(kbc_errs, [], "known-bad liaison-first redirect must fail parent-routing check")
        joined = "\n".join(kbc_errs)
        self.assertIn("al-chat-liaison appears before al-chat-orchestrator", joined)
        self.assertIn("al-chat-wargame", joined)
        self.assertIn("four focused", joined)

        # deploy/skills/README.md lists al-chat-orchestrator first and includes all 5 roles.
        readme_text = (ROOT / "deploy" / "skills" / "README.md").read_text(encoding="utf-8")
        self.assertLess(
            readme_text.find("al-chat-orchestrator"),
            readme_text.find("al-chat-liaison"),
            "deploy/skills/README.md must list al-chat-orchestrator before al-chat-liaison",
        )
        for role in ("al-chat-orchestrator", "al-chat-liaison", "al-chat-setup", "al-chat-ops", "al-chat-wargame"):
            self.assertIn(role, readme_text)

        # Canonical orchestrator & liaison frontmatter descriptions encode parent-first routing.
        orch_text = (ROOT / "deploy" / "skills" / "al-chat-orchestrator" / "SKILL.md").read_text(encoding="utf-8")
        orch_fm = re.match(r"^---\n(.*?)\n---\n", orch_text, flags=re.DOTALL).group(1)
        self.assertIn("START HERE", orch_fm)
        self.assertIn("parent", orch_fm.lower())

        liaison_text = (ROOT / "deploy" / "skills" / "al-chat-liaison" / "SKILL.md").read_text(encoding="utf-8")
        liaison_fm = re.match(r"^---\n(.*?)\n---\n", liaison_text, flags=re.DOTALL).group(1)
        self.assertIn("al-chat-orchestrator", liaison_fm)
        self.assertIn("explicit delegation", liaison_fm.lower())

    def test_al_chat_setup_cross_host_topology_and_peer_verification(self):
        setup_text = (ROOT / "deploy" / "skills" / "al-chat-setup" / "SKILL.md").read_text(encoding="utf-8")
        fm = re.match(r"^---\n(.*?)\n---\n", setup_text, flags=re.DOTALL).group(1)
        self.assertIn("ndx-ip", fm)
        self.assertIn("ndx-netd", fm)
        self.assertIn("--peer", fm)

        # Upfront topology decision must appear BEFORE local build/install steps.
        topo_pos = setup_text.find("## 0. Choose Topology First")
        install_pos = setup_text.find("## 1. Install or Build")
        verify_pos = setup_text.find("## 5. Verify Setup")
        self.assertNotEqual(topo_pos, -1, "missing upfront topology section in al-chat-setup")
        self.assertNotEqual(install_pos, -1, "missing install section in al-chat-setup")
        self.assertNotEqual(verify_pos, -1, "missing Section 5 Verify Setup in al-chat-setup")
        self.assertLess(topo_pos, install_pos, "topology choice must precede local installation steps")

        for required in (
            "docs/install.md",
            "deploy/ndx-ip/ingress.json",
            "--ndx-broker-socket",
            "--ndx-ingress-socket",
            "--ndx-ingress-uid",
            "--allow-peer",
            "--peer-alias",
            '"peers"',
        ):
            self.assertIn(required, setup_text, f"al-chat-setup missing cross-host reference {required}")

        verify_section = setup_text[verify_pos:]
        for cmd in (
            "alchat status --human",
            "alchat rooms --peer",
            "alchat who --peer",
            "alchat read --peer",
            "alchat say --peer",
        ):
            self.assertIn(cmd, verify_section, f"Section 5 Verify Setup missing `{cmd}`")

        # P09 bootstrap coverage & offline self-containment in al-chat-setup.
        for token in (
            "--keep-existing",
            "--dry-run",
            "--skills-only",
            "--no-skills",
            "--workstation-unlock-file",
            "--disable-workstation-unlock",
            "--activate-service",
            ".alchat-skills-manifest.json",
            "client.json",
            "workstation_unlock_file",
            "unlock_source",
            "key_source",
            "from_source",
        ):
            self.assertIn(token, setup_text, f"al-chat-setup missing P09 guidance token {token}")
        self.assertNotIn("../../../docs/", setup_text)

    @staticmethod
    def _check_no_to_flag_on_wait_watch_prose(text: str) -> list[str]:
        """Detect prose that erroneously recommends `--to` on wait/watch (F08)."""
        errs = []
        # Match sentences/clauses recommending `--to` alongside wait/watch without
        # separating posting commands (`say`/`ask`) from wait/watch.
        bad_re = re.compile(
            r"`--to\b[^`]*`[^.\n]*?\bon\s+`?wait`?\s*/\s*`?watch`?",
            flags=re.IGNORECASE,
        )
        for lineno, line in enumerate(text.splitlines(), start=1):
            if bad_re.search(line):
                # Allow if the line explicitly scopes `--to` to say/ask before wait/watch
                # in a separate clause (e.g., "on posting commands (`say`/`ask`), and ... on `wait`/`watch`").
                m = bad_re.search(line)
                span = m.group(0).lower()
                if "say" in span and "ask" in span:
                    continue
                errs.append(f"line {lineno}: invalid --to guidance on wait/watch: {line.strip()}")
        return errs

    def test_liaison_to_vs_only_to_guidance_and_recovery_parity(self):
        liaison_md = ROOT / "deploy" / "skills" / "al-chat-liaison" / "SKILL.md"
        liaison_text = liaison_md.read_text(encoding="utf-8")

        # F08: liaison skill must scope --to to say/ask and --only-to to wait/watch.
        errs = self._check_no_to_flag_on_wait_watch_prose(liaison_text)
        self.assertEqual(errs, [], f"invalid --to wait/watch prose found: {errs}")
        self.assertIn("--to <peer>` on posting commands (`say`/`ask`)", liaison_text)
        self.assertIn("--only-to <my-handle>`", liaison_text)

        # Known-bad control (F08): previous broken guidance line MUST be caught.
        broken_line = (
            "Use `--exclude-self`, `--to <peer>`, and `--only-to <my-handle>` "
            "(optionally `--include-broadcast`) on `wait`/`watch` in busy rooms.\n"
        )
        kbc_errs = self._check_no_to_flag_on_wait_watch_prose(broken_line)
        self.assertNotEqual(kbc_errs, [], "known-bad --to on wait/watch prose must fail check")

        # Executable binary check (F08): compiled alchat wait/watch MUST reject --to
        # and accept --only-to in --help.
        for sub in ("wait", "watch"):
            proc = subprocess.run(
                [str(self.alchat_bin), sub, "--room", "x", "--from", "alice", "--to", "alice"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, f"expected alchat {sub} --to to fail")
            self.assertIn("flag provided but not defined: -to", proc.stderr)
            help_proc = subprocess.run(
                [str(self.alchat_bin), sub, "--help"],
                capture_output=True,
                text=True,
            )
            help_out = help_proc.stdout + "\n" + help_proc.stderr
            self.assertIn("-only-to", help_out)
            self.assertNotRegex(help_out, r"(?m)^\s*-to\b")

        # F05: liaison Section 3 ask recovery example MUST preserve --only-to and
        # --include-broadcast used by its preceding ask example.
        sec3_start = liaison_text.find("### 3. Post and Wait Sequentially")
        sec4_start = liaison_text.find("### 4. Wait Across One or Multiple Rooms")
        self.assertNotEqual(sec3_start, -1)
        self.assertNotEqual(sec4_start, -1)
        sec3 = liaison_text[sec3_start:sec4_start]
        recover_pos = sec3.find("Recovering from partial `ask` failure")
        self.assertNotEqual(recover_pos, -1)
        recover_sec = sec3[recover_pos:]
        self.assertIn("alchat wait", recover_sec)
        self.assertIn('--only-to "$HANDLE"', recover_sec)
        self.assertNotIn('--only-to "$ALCHAT_FROM"', liaison_text)
        self.assertIn("--include-broadcast", recover_sec)
        self.assertIn("resume_args", recover_sec)
        self.assertIn("post_ack_uncertain", recover_sec)

    def test_docs_and_skills_describe_non_transactional_ask_recovery(self):
        for rel in (
            "docs/cli-reference.md",
            "docs/subagent-workflow.md",
            "deploy/skills/al-chat-liaison/SKILL.md",
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"(?i)atomically\s+posts|atomic\s+question",
                f"{rel} still uses misleading atomic ask wording",
            )
            self.assertIn("posted_but_wait_failed", text, f"{rel} missing posted_but_wait_failed recovery guidance")
            self.assertIn("post_ack_uncertain", text, f"{rel} missing post_ack_uncertain recovery guidance")
            self.assertIn("resume_args", text, f"{rel} missing resume_args guidance")

    def test_orchestrator_dogfooded_preflight_anti_secret_hunting_and_handles(self):
        orch_text = (ROOT / "deploy" / "skills" / "al-chat-orchestrator" / "SKILL.md").read_text(encoding="utf-8")
        lower = orch_text.lower()

        # Pre-delegation authenticated alchat status readiness preflight.
        self.assertIn("alchat status", orch_text)
        self.assertIn("preflight", lower)
        self.assertLess(
            lower.find("pre-delegation readiness preflight"),
            lower.find("## liaison briefing template"),
            "al-chat-orchestrator must place readiness preflight before liaison delegation",
        )

        # Anti-secret-hunting rule (SEC-07).
        self.assertIn("passphrase", lower)
        self.assertIn("never search", lower)
        self.assertIn("paste passphrases", lower)

        # Persistent user-assigned --from handles & distinct concurrent handles (FR-46).
        self.assertIn("--from", orch_text)
        self.assertIn("preserve", lower)
        self.assertIn("distinct `--from`", lower)

        # Explicit --key <own-harness> fallback without probing or borrowing keys (FR-42).
        self.assertIn("--key <own-harness>", orch_text)
        self.assertIn("ambiguous", lower)
        self.assertIn("never probe", lower)

        # Offline standalone usability: no local repository ../../../docs/ checkout links.
        self.assertNotIn("../../../docs/", orch_text)

    def test_liaison_dogfooded_rename_origin_continuity_and_question_escalation(self):
        liaison_text = (ROOT / "deploy" / "skills" / "al-chat-liaison" / "SKILL.md").read_text(encoding="utf-8")
        lower = liaison_text.lower()

        # Anti-secret-hunting rule and explicit --key <own-harness> fallback.
        self.assertIn("never search", lower)
        self.assertIn("paste passphrases", lower)
        self.assertIn("--key <own-harness>", liaison_text)
        self.assertIn("ambiguous", lower)
        self.assertIn("probe alternative keys", lower)

        # Escalate peer kind: question BEFORE posting an interim ack (one-shot ask discipline).
        self.assertIn("kind: question", lower)
        self.assertIn("before", lower)
        self.assertIn("interim ack", lower)

        # origin.key_id continuity check (never trust declared from alone).
        self.assertIn("origin.key_id", liaison_text)
        self.assertIn("never trust declared `from` alone", lower)

        # Collision-checked handle rename sequence: who -> leave -> preserve cursor -> say -> wait + prior-handle echo.
        rename_pos = liaison_text.find("### 5. Clean Handle Rename")
        self.assertNotEqual(rename_pos, -1, "missing Clean Handle Rename section in al-chat-liaison")
        next_pos = liaison_text.find("### 6.", rename_pos)
        self.assertNotEqual(next_pos, -1)
        rename_sec = liaison_text[rename_pos:next_pos]

        who_idx = rename_sec.find("alchat who")
        leave_idx = rename_sec.find("alchat leave")
        say_idx = rename_sec.find("alchat say")
        wait_idx = rename_sec.find("alchat wait")
        self.assertTrue(
            0 <= who_idx < leave_idx < say_idx < wait_idx,
            f"handle rename steps out of order: who={who_idx} leave={leave_idx} say={say_idx} wait={wait_idx}",
        )
        self.assertIn("--cursor-file", rename_sec)
        self.assertIn("--kind status", rename_sec)
        self.assertIn("--exclude-self", rename_sec)
        self.assertIn("prior-handle echo", rename_sec.lower())
        self.assertIn("origin.key_id", rename_sec)

        # Offline standalone usability: no local repository ../../../docs/ checkout links.
        self.assertNotIn("../../../docs/", liaison_text)

    def test_ops_and_wargame_p08_alignment_and_offline_portability(self):
        ops_text = (ROOT / "deploy" / "skills" / "al-chat-ops" / "SKILL.md").read_text(encoding="utf-8")
        for token in (
            "registry_generation",
            "registry_hash",
            "registry_loaded_at",
            "--wait-applied",
            "disk_updated",
            "reload_signaled",
            "applied",
        ):
            self.assertIn(token, ops_text, f"al-chat-ops missing P08 metadata/flag {token}")
        self.assertNotIn("../../../docs/", ops_text)

        wg_text = (ROOT / "deploy" / "skills" / "al-chat-wargame" / "SKILL.md").read_text(encoding="utf-8")
        wg_fm = re.match(r"^---\n(.*?)\n---\n", wg_text, flags=re.DOTALL).group(1)
        wg_parsed = _yaml_safe_load(wg_fm)
        wg_desc = wg_parsed["description"].lower()
        self.assertIn("explicitly requested", wg_desc)
        self.assertIn("al-chat-orchestrator", wg_desc)
        self.assertIn("--wait-applied", wg_text)
        self.assertNotIn("../../../docs/", wg_text)

    def test_p12_s05_five_skills_hardening_and_control_6e_chat_drawer(self):
        liaison = (ROOT / "deploy" / "skills" / "al-chat-liaison" / "SKILL.md").read_text(encoding="utf-8")
        orch = (ROOT / "deploy" / "skills" / "al-chat-orchestrator" / "SKILL.md").read_text(encoding="utf-8")
        setup = (ROOT / "deploy" / "skills" / "al-chat-setup" / "SKILL.md").read_text(encoding="utf-8")
        ops = (ROOT / "deploy" / "skills" / "al-chat-ops" / "SKILL.md").read_text(encoding="utf-8")
        wargame = (ROOT / "deploy" / "skills" / "al-chat-wargame" / "SKILL.md").read_text(encoding="utf-8")

        # 1. Zero-env --only-to "$ALCHAT_FROM" bug fixed.
        self.assertNotIn('--only-to "$ALCHAT_FROM"', liaison)
        self.assertNotIn('--only-to "$ALCHAT_FROM"', orch)

        # 2. Untrusted peer data boundary across orchestrator & liaison.
        for name, txt in (("liaison", liaison), ("orchestrator", orch), ("wargame", wargame)):
            self.assertIn("untrusted data", txt.lower(), f"{name} missing untrusted peer data rule")

        # 3. shutting_down single alchat status probe + clean exit.
        self.assertIn("shutting_down", liaison)
        self.assertIn("probe `alchat status` **once**", liaison)
        self.assertIn("exit cleanly", liaison.lower())

        # 4. .chat/ gitignore gate, 3-step .chat-init seeding, 3-tier durability, busy-room,
        #    multi-batch rename echoes, shared-key sibling isolation, SSH <host>-<harness>.
        for token in (
            "git check-ignore -q .chat",
            ".chat/cursors/",
            "chat-init/",
            "raw.githubusercontent.com/ndx-au/agent-live/",
            "every** post-rename batch",
            "Concurrent shared-key sibling liaisons",
            "<host>-<harness>",
            "delivered_to == 0",
        ):
            self.assertIn(token, liaison, f"al-chat-liaison missing P12-S05 requirement {token!r}")

        self.assertIn("three-tier durability", orch.lower())
        self.assertIn("alchat doctor --json", orch)
        self.assertIn("alchat doctor --json", setup)
        self.assertIn("chat-init/", setup)
        self.assertIn("sh scripts/install.sh --uninstall", setup)
        self.assertIn("alchat doctor --json", ops)
        self.assertIn("256-entry", ops)
        self.assertIn("<host>-<harness>", wargame)

        # Control 6e (3, 4, 5): test gitignore-gated .chat/ drawer + non-overwriting 3-step seeding.
        seeder = r'''
set -eu
if git check-ignore -q .chat 2>/dev/null; then
  CURSOR=".chat/cursors/api-sync-liaison.json"
  mkdir -p .chat/cursors
  CACHE="${ALCHAT_CONFIG_DIR:-$HOME/.config/alchat}/chat-init"
  for f in README.md AGENTS.md; do
    if [ ! -e ".chat/$f" ]; then
      if [ -f "$CACHE/$f" ]; then
        cp "$CACHE/$f" ".chat/$f"
      else
        printf '# %s\n' "$f" > ".chat/$f"
      fi
    fi
  done
else
  echo "WARN: .chat/ is not gitignored; falling back to \$TMPDIR" >&2
  CURSOR="${TMPDIR:-/tmp}/alchat-cursor-api-sync-liaison.json"
fi
printf '%s\n' "$CURSOR"
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 6e.5: Unignored .chat inside a git repo emits warning, uses $TMPDIR, leaves no .chat or .gitignore edits.
            unignored_repo = root / "unignored"
            unignored_repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=unignored_repo, check=True)
            (unignored_repo / ".gitignore").write_text("*.log\n", encoding="utf-8")
            scratch_tmp = root / "tmp-unignored"
            scratch_tmp.mkdir()
            proc = subprocess.run(
                ["sh", "-c", seeder],
                cwd=unignored_repo,
                env={**os.environ, "HOME": str(root / "home-empty"), "TMPDIR": str(scratch_tmp)},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("not gitignored", proc.stderr)
            self.assertTrue(proc.stdout.strip().startswith(str(scratch_tmp)))
            self.assertFalse((unignored_repo / ".chat").exists())
            self.assertEqual((unignored_repo / ".gitignore").read_text(encoding="utf-8"), "*.log\n")

            # 6e.3 & 6e.4: Ignored .chat never overwrites existing README.md/AGENTS.md,
            # and offline/missing cache falls back cleanly without blocking.
            ignored_repo = root / "ignored"
            ignored_repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=ignored_repo, check=True)
            (ignored_repo / ".gitignore").write_text(".chat/\n", encoding="utf-8")
            (ignored_repo / ".chat").mkdir()
            (ignored_repo / ".chat" / "README.md").write_text("CUSTOM-KEEP\n", encoding="utf-8")
            proc2 = subprocess.run(
                ["sh", "-c", seeder],
                cwd=ignored_repo,
                env={**os.environ, "HOME": str(root / "home-empty"), "ALCHAT_CONFIG_DIR": str(root / "no-cache")},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc2.stdout.strip(), ".chat/cursors/api-sync-liaison.json")
            self.assertEqual((ignored_repo / ".chat" / "README.md").read_text(encoding="utf-8"), "CUSTOM-KEEP\n")
            self.assertTrue((ignored_repo / ".chat" / "AGENTS.md").is_file())

    def test_p13_s02_fr53_cli_reference_and_help_parity(self):
        cli_ref = (ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        for token in (
            "alchat key import-pub",
            "--authorize-key",
            "--peer-key",
            "alchat key export-pub --name <id> --json | ssh <ssh-target> alchat key import-pub --stdin",
        ):
            self.assertIn(token, cli_ref, f"docs/cli-reference.md missing FR-53 reference {token!r}")

        imp_help = subprocess.run(
            [str(self.alchat_bin), "key", "import-pub", "--help"],
            capture_output=True,
            text=True,
        )
        imp_out = imp_help.stdout + "\n" + imp_help.stderr
        for flag in ("-stdin", "-file", "-name", "-key-id", "-pub-key", "-harness", "-rooms", "-force", "-reload-pid", "-wait-applied", "-wait-timeout", "-key", "-socket", "-config", "-json", "-human"):
            self.assertIn(flag, imp_out, f"key import-pub --help missing {flag}")

        init_help = subprocess.run(
            [str(self.alchat_bin), "init", "--help"],
            capture_output=True,
            text=True,
        )
        init_out = init_help.stdout + "\n" + init_help.stderr
        for flag in ("--authorize-key", "--peer-key"):
            self.assertIn(flag, init_out, f"init --help missing {flag}")

    def test_p13_s04_compatibility_contract_and_cross_links(self):
        compat_path = ROOT / "docs" / "compatibility.md"
        self.assertTrue(compat_path.is_file(), "docs/compatibility.md must exist")
        compat = compat_path.read_text(encoding="utf-8")

        for token in (
            "agentlive.v1",
            "proto/agentlive/v1/chat.proto",
            "alchat doctor",
            "alchat key import-pub",
            "--authorize-key",
            "--peer-key",
            "delivered_to",
            "listening_peers",
            "posted_but_wait_failed",
            "post_ack_uncertain",
            "epoch_id",
            "cursor_reset",
            "deletedHighWater",
            "keys/<key_id>.key.enc",
            "authorized_keys.json",
            "client.json",
            ".alchat-skills-manifest.json",
            "chat-init",
            "op_id_lru_per_room",
            "origin.device_id",
            "origin.key_id",
            "actions/attest",
            "gh attestation verify",
            "git tag -v",
            "v0.1.0-beta.1",
            "cli_daemon_version_drift",
        ):
            self.assertIn(token, compat, f"docs/compatibility.md missing contract item {token!r}")

        for rel in ("docs/README.md", "README.md", "llm.txt"):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("compatibility.md", txt, f"{rel} must link to docs/compatibility.md")


if __name__ == "__main__":
    unittest.main()
