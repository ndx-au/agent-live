from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECK_SCRIPT = ROOT / "scripts" / "check-docs-flags.sh"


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
            name_m = re.search(r"^name:\s*(\S+)\s*$", fm, flags=re.MULTILINE)
            desc_m = re.search(r"^description:\s*(.+)$", fm, flags=re.MULTILINE)
            self.assertIsNotNone(name_m, f"missing name in {skill_md}")
            self.assertIsNotNone(desc_m, f"missing description in {skill_md}")
            self.assertEqual(name_m.group(1), skill_md.parent.name)
            self.assertGreater(len(desc_m.group(1).strip()), 20)
            found.add(name_m.group(1))
        self.assertEqual(found, expected_skills)

    def test_relative_markdown_links_resolve(self):
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        missing = []
        for base in (ROOT / "docs", ROOT / "deploy" / "skills"):
            for md in sorted(base.rglob("*.md")):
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


if __name__ == "__main__":
    unittest.main()
