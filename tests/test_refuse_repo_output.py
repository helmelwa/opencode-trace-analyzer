"""Result files quote private sessions, so no script may write them inside a git repository."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "agent-trace-analyzer" / "scripts"


class RefuseRepoOutput(unittest.TestCase):
    def test_out_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, clean = Path(tmp) / "repo", Path(tmp) / "clean"
            (repo / ".git").mkdir(parents=True)
            clean.mkdir()
            confirm = ["confirm.py", "--in", "missing.jsonl", "--questions", "perceived_error"]
            cases = [
                (["analyze_traces.py", "--dry-run"], "--out"),  # default output lands in the current folder
                (["analyze_traces.py", "--dry-run", "--out", str(clean / "a"), "--report", "r.md"], "--report"),
                (confirm + ["--out", "c.jsonl", "--report", str(clean / "r.md")], "--out"),
                (confirm + ["--out", str(clean / "c.jsonl"), "--report", "r.md"], "--report"),
            ]
            for args, flag in cases:
                with self.subTest(args=args[0], flag=flag):
                    p = subprocess.run([sys.executable, "-B", str(SCRIPTS / args[0])] + args[1:], cwd=str(repo),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn("refusing %s inside a git repository" % flag, p.stderr.decode("utf-8"))
                    self.assertEqual([x.name for x in repo.iterdir()], [".git"])


if __name__ == "__main__":
    unittest.main()
