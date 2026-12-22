#!/usr/bin/env python3
"""Tests for pipeline.py with stubbed sub-scripts (no real subprocess or network)."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agent-trace-analyzer" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import pipeline  # noqa: E402


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="pipeline_test_")
        cls.defaults = json.loads(pipeline.DEFAULTS_FILE.read_text(encoding="utf-8"))
        cls.core = (SCRIPTS / cls.defaults["questions_file"]).resolve()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="pipeline_case_", dir=self.tmp.name))
        self.out_dir = os.path.join(self.dir, "run")
        self._env = os.environ.get("OPENROUTER_API_KEY")
        os.environ["OPENROUTER_API_KEY"] = "dummy-key"

    def tearDown(self):
        if self._env is None:
            os.environ.pop("OPENROUTER_API_KEY", None)
        else:
            os.environ["OPENROUTER_API_KEY"] = self._env

    def path(self, name):
        return os.path.join(self.dir, name)

    def fake_run(self, calls, fail_batch=False, source="opencode"):
        def fake(cmd, **kwargs):
            calls.append(list(cmd))
            script = Path(cmd[1]).name
            if script == "opencode_stats.py":
                return subprocess.CompletedProcess(cmd, 0, "# stats\n", "")
            if script == "analyze_traces.py":
                out = cmd[cmd.index("--out") + 1]
                if "--dry-run" in cmd:
                    if source == "opencode":
                        rec = {"counts": {"sessions": 2, "bytes_to_upload": 1234,
                                          "segments_blocked": 1, "segments": 3,
                                          "segments_to_upload": 2}}
                        Path(out + ".run.json").write_text(json.dumps(rec), encoding="utf-8")
                        text = ("[opencode] 2 sessions, 2 requests, 0.1 MB to analyze\n"
                                "to upload: 2 requests, 0.1 MB (0 already answered)\n"
                                "opencode segments: 2; bytes to upload: 1234; "
                                "segments blocked by scrub verification: 1\n")
                    else:
                        text = ("[claude-code] 2 sessions, 2 requests, 0.1 MB to analyze\n"
                                "to upload: 2 requests, 0.1 MB\n")
                    return subprocess.CompletedProcess(cmd, 0, text, "")
                batch = "--limit" in cmd
                rec = {"source": source,
                       "session": "ses_secret_session_id_batch" if batch else "ses_secret_session_id_full",
                       "project": "fixture", "file": "secret-file-path", "n_messages": 4,
                       "answers": {"perceived_error": {"noul": 0.9}}}
                if fail_batch and batch:
                    rec.pop("answers")
                    rec["error"] = "HTTP 500"
                with open(out, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
                return subprocess.CompletedProcess(cmd, 0, "[1/1] fixture ok\n", "")
            if script == "confirm.py":
                out = cmd[cmd.index("--out") + 1]
                rep = cmd[cmd.index("--report") + 1]
                with open(out, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"candidate_id": "c1", "question": "perceived_error",
                                        "status": "confirmed", "quote": "secret quote content"}) + "\n")
                Path(rep).write_text("# report\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "confirmed 1\n", "")
            raise AssertionError("unexpected script %s" % script)
        return fake

    def run_pipeline(self, args, calls=None, fail_batch=False, source="opencode"):
        calls = [] if calls is None else calls
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(pipeline.opencode_cli, "repo_commit", return_value="commit-test"), \
                mock.patch.object(pipeline.opencode_cli, "opencode_version", return_value="v-test"), \
                mock.patch.object(pipeline.subprocess, "run",
                                  side_effect=self.fake_run(calls, fail_batch, source)):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    pipeline.main(args)
                except SystemExit as e:
                    code = e.code if e.code is not None else 0
        return code, out.getvalue() + err.getvalue(), calls


class PipelineTests(Base):
    def test_full_run_files_record_and_default_questions(self):
        calls = []
        code, so, calls = self.run_pipeline(
            ["--out-dir", self.out_dir, "--yes", "--db", "x.db"], calls)
        self.assertEqual(code, 0, so)
        out_dir = Path(self.out_dir)
        for name in ("stats.md", "dry-run.txt", "questions.json", "raven.jsonl",
                     "confirmed.jsonl", "report.md", "run.json"):
            self.assertTrue((out_dir / name).is_file(), name)
        questions = json.loads((out_dir / "questions.json").read_text(encoding="utf-8"))
        self.assertEqual(list(questions), self.defaults["questions"])
        for q in questions:
            self.assertIn(q, self.defaults["questions"])
        record = json.loads((out_dir / "run.json").read_text(encoding="utf-8"))
        s = record["settings"]
        self.assertEqual(s["source"], "opencode")
        self.assertEqual(s["raven_model"], "langchain/raven-1")
        self.assertEqual(s["confirm_model"], "google/gemini-decision-2")
        self.assertEqual(s["core_json_sha256"], sha256_file(self.core))
        self.assertEqual(s["seed"], 20261221)
        self.assertEqual(s["markers"], "none")
        self.assertEqual(s["threshold"], 0.8)
        self.assertEqual(s["reject_at"], 0.2)
        self.assertEqual(s["questions"], self.defaults["questions"])
        self.assertEqual(record["scrubber"]["version"], pipeline.scrub.VERSION)
        self.assertEqual(record["scrubber"]["rules_sha256"], pipeline.scrub.rules_sha256())
        self.assertEqual(record["repo_commit"], "commit-test")
        self.assertEqual(record["opencode_version"], "v-test")
        self.assertEqual(record["summary"], {"sessions": 2, "bytes": 1234, "blocked": 1})
        for key in ("stats", "dry_run", "batch", "raven", "confirm"):
            self.assertTrue(s["exact_flags"][key])
        self.assertEqual(record["steps"].get("stats"), "done")
        self.assertEqual(record["steps"].get("confirm"), "done")
        # no session ids or content in run.json
        raw = (out_dir / "run.json").read_text(encoding="utf-8")
        self.assertNotIn("ses_secret_session_id", raw)
        self.assertNotIn("secret quote content", raw)
        self.assertNotIn("secret-file-path", raw)
        # script order and flags
        scripts = [Path(c[1]).name for c in calls]
        self.assertEqual(scripts, ["opencode_stats.py", "analyze_traces.py", "analyze_traces.py",
                                   "analyze_traces.py", "confirm.py"])
        dry_cmd = calls[1]
        self.assertIn("--dry-run", dry_cmd)
        batch_cmd = calls[2]
        self.assertEqual(batch_cmd[batch_cmd.index("--limit") + 1], "3")
        full_cmd = calls[3]
        self.assertNotIn("--limit", full_cmd)
        self.assertIn("--yes", full_cmd)
        self.assertIn(str(out_dir / "questions.json"), full_cmd)
        self.assertIn("2 sessions, 1234 bytes, 1 blocked", so)
        self.assertTrue(Path(calls[4][calls[4].index("--out") + 1]).name == "confirmed.jsonl")

    def test_stop_without_yes_then_resume(self):
        calls = []
        code, so, calls = self.run_pipeline(["--out-dir", self.out_dir], calls)
        self.assertEqual(code, 0, so)
        self.assertEqual([Path(c[1]).name for c in calls], ["opencode_stats.py", "analyze_traces.py"])
        self.assertIn("--dry-run", calls[1])
        self.assertIn("To continue", so)
        self.assertIn("--yes", so)
        self.assertIn("--out-dir", so)
        self.assertFalse((Path(self.out_dir) / "raven.jsonl").exists())
        # resume with --yes: stats and dry run are not called again
        calls2 = []
        code, so, calls2 = self.run_pipeline(["--out-dir", self.out_dir, "--yes"], calls2)
        self.assertEqual(code, 0, so)
        self.assertEqual([Path(c[1]).name for c in calls2],
                         ["analyze_traces.py", "analyze_traces.py", "confirm.py"])
        self.assertNotIn("--dry-run", calls2[0])
        # third run: everything already done
        calls3 = []
        code, so, calls3 = self.run_pipeline(["--out-dir", self.out_dir, "--yes"], calls3)
        self.assertEqual(code, 0, so)
        self.assertEqual(calls3, [])
        self.assertIn("already done", so)
        record = json.loads((Path(self.out_dir) / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(record["settings"]["threshold"], 0.8)

    def test_missing_key_stops_with_powershell_and_bash(self):
        os.environ.pop("OPENROUTER_API_KEY", None)
        calls = []
        code, so, calls = self.run_pipeline(["--out-dir", self.out_dir, "--yes"], calls)
        self.assertNotEqual(code, 0)
        self.assertEqual([Path(c[1]).name for c in calls], ["opencode_stats.py", "analyze_traces.py"])
        self.assertIn("PowerShell", so)
        self.assertIn("bash", so)
        self.assertIn("$env:OPENROUTER_API_KEY", so)
        self.assertIn("export OPENROUTER_API_KEY", so)
        self.assertTrue((Path(self.out_dir) / "dry-run.txt").is_file())

    def test_batch_all_failed_stops_before_full_run(self):
        calls = []
        code, so, calls = self.run_pipeline(
            ["--out-dir", self.out_dir, "--yes"], calls, fail_batch=True)
        self.assertNotEqual(code, 0)
        self.assertEqual([Path(c[1]).name for c in calls],
                         ["opencode_stats.py", "analyze_traces.py", "analyze_traces.py"])
        self.assertIn("every request failed", str(so) + str(code))
        self.assertFalse((Path(self.out_dir) / "report.md").exists())

    def test_refuses_out_dir_inside_git_repo(self):
        repo = Path(self.dir) / "repo"
        (repo / ".git").mkdir(parents=True)
        target = repo / "nested" / "out"
        calls = []
        code, so, calls = self.run_pipeline(["--out-dir", str(target), "--yes"], calls)
        self.assertNotEqual(code, 0)
        self.assertIn("git repository", str(code))
        self.assertFalse(target.exists())
        self.assertEqual(calls, [])

    def test_other_source_skips_stats_and_question_override(self):
        calls = []
        code, so, calls = self.run_pipeline(
            ["--out-dir", self.out_dir, "--yes", "--source", "claude-code",
             "--questions", "perceived_error"], calls, source="claude-code")
        self.assertEqual(code, 0, so)
        self.assertNotIn("opencode_stats.py", [Path(c[1]).name for c in calls])
        self.assertFalse((Path(self.out_dir) / "questions.json").exists())
        record = json.loads((Path(self.out_dir) / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(record["settings"]["source"], "claude-code")
        self.assertEqual(record["settings"]["questions"], "perceived_error")
        self.assertIn("n/a blocked", so)
        confirm_cmd = calls[-1]
        self.assertNotIn("--db", confirm_cmd)
        self.assertEqual(confirm_cmd[confirm_cmd.index("--questions") + 1], "perceived_error")
        self.assertEqual(record["summary"]["sessions"], 2)


if __name__ == "__main__":
    unittest.main()
