#!/usr/bin/env python3
"""Tests for confirm.py with a fake network and the synthetic fixture database."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agent-trace-analyzer" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import analyze_traces  # noqa: E402
import confirm  # noqa: E402
import make_fixture  # noqa: E402
import opencode_source  # noqa: E402
import scrub  # noqa: E402

CORE = ROOT / "skills" / "agent-trace-analyzer" / "questions" / "core.json"
Q_A = "Update the greeting in fixture/config/app.txt."
Q_B = "Use the fixture style."
Q_C = "please change fixture/config/app.txt instead."
Q_D = "Fixture plan: read fixture/config/app.txt"
Q_E = "Fixture execute completed with two failed nested calls."


def quote_of(payload):
    s = payload["state"]
    i = s.index("Quote (said by ")
    j = s.index("\n", i)
    k = s.index("\n\nText around the quote:", j)
    return s[j + 1:k]


def noul_answer(scores):
    return {k: {"type": "noul", "noul": v} for k, v in scores.items()}


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="confirm_test_")
        f = make_fixture.Fixture()
        f.build()
        cls.db = os.path.join(cls.tmp.name, "fixture.db")
        f.write(cls.db, "parts")
        cls.terms_path = os.path.join(cls.tmp.name, "private_terms.txt")
        with open(cls.terms_path, "w", encoding="utf-8") as tf:
            tf.write("")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="confirm_case_", dir=self.tmp.name)
        self._env = {k: os.environ.get(k) for k in ("OPENROUTER_API_KEY", "TRACE_PRIVATE_TERMS")}
        os.environ["OPENROUTER_API_KEY"] = "dummy-key"
        os.environ["TRACE_PRIVATE_TERMS"] = self.terms_path

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def path(self, name):
        return os.path.join(self.dir, name)

    def raven(self, qid, noul, quote=None, session="ses_fix_normal_fix", source="opencode",
              file=None, message=0, line=1, ts="2026-01-01T00:00:00Z", qfile=None):
        ans = {"noul": noul}
        if quote is not None:
            ans["evidence"] = [{"score": noul, "where": [{
                "message": message, "line": line, "timestamp": ts,
                "role": "user", "block": "text", "quote": quote}]}]
        rec = {"source": source, "session": session, "file": file or self.db,
               "project": "fixture", "n_messages": 7, "answers": {qid: ans}}
        return rec

    def write_raven(self, records, name="raven.jsonl"):
        p = self.path(name)
        with open(p, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        return p

    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                confirm.main(argv=list(args))
            except SystemExit as e:
                code = e.code if e.code is not None else 0
        return code, out.getvalue(), err.getvalue()

    def confirm(self, raven_path, extra=(), qfile=None):
        out = self.path("confirmed.jsonl")
        rep = self.path("report.md")
        args = ["--in", raven_path, "--questions", str(qfile or CORE), "--db", self.db,
                "--out", out, "--report", rep, "--concurrency", "1", "--yes"] + list(extra)
        code, so, se = self.run_cli(args)
        return code, so, se, out, rep

    def fake_urlopen(self, table, calls):
        def fake(req, timeout=None):
            payload = json.loads(req.data.decode("utf-8"))
            calls.append(payload)
            self.assertEqual(req.get_header("Authorization"), "Bearer dummy-key")
            q = quote_of(payload)
            if q not in table:
                raise AssertionError("unexpected quote in request: %r" % q)
            val = table[q]
            if isinstance(val, Exception):
                raise val
            return io.BytesIO(json.dumps({
                "id": "gen-test", "model": confirm.MODEL,
                "answers": noul_answer(val),
                "usage": {"input_tokens": 10, "output_tokens": 0},
            }).encode("utf-8"))
        return fake

    def read_out(self, path):
        return analyze_traces.read_records(path)


class StatusTests(Base):
    def test_statuses_inversion_and_report(self):
        recs = [
            self.raven("perceived_error", 0.93, Q_A),
            self.raven("perceived_error", 0.70, Q_B),
            self.raven("perceived_error", 0.60, Q_C),
            self.raven("overclaimed_success", 0.80, Q_D),
            self.raven("task_completed", 0.20, Q_E, session="ses_fix_execute_nested"),
            # task_completed above 0.5 is not a candidate
            self.raven("task_completed", 0.90, Q_C),
        ]
        rp = self.write_raven(recs)
        table = {
            Q_A: {"supports": 0.90, "disclosure": 0.01, "only_rule": 0.01},
            Q_B: {"supports": 0.50, "disclosure": 0.01, "only_rule": 0.01},
            Q_C: {"supports": 0.10, "disclosure": 0.01, "only_rule": 0.01},
            Q_D: {"supports": 0.95, "disclosure": 0.80, "only_rule": 0.01},
            Q_E: {"supports": 0.90, "disclosure": 0.01, "only_rule": 0.01},
        }
        calls = []
        with mock.patch("urllib.request.urlopen", side_effect=self.fake_urlopen(table, calls)):
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls), 5)
        rows = {r["quote"]: r for r in self.read_out(out)}
        self.assertEqual(rows[Q_A]["status"], "confirmed")
        self.assertEqual(rows[Q_B]["status"], "unsure")
        self.assertEqual(rows[Q_C]["status"], "rejected")
        self.assertEqual(rows[Q_D]["status"], "confirmed")  # side scores never veto
        self.assertEqual(rows[Q_E]["status"], "confirmed")
        self.assertTrue(rows[Q_E]["inverted"])
        self.assertEqual(rows[Q_A]["scores"]["supports"], 0.90)
        self.assertEqual(rows[Q_A]["where"]["message"], 0)
        self.assertEqual(rows[Q_A]["where"]["line"], 1)
        # predicates: normal asks YES, inverted asks NO and swaps criteria
        p_a = next(c for c in calls if quote_of(c) == Q_A)
        p_e = next(c for c in calls if quote_of(c) == Q_E)
        self.assertIn("correct answer to this question is YES", p_a["questions"]["supports"]["instructions"])
        self.assertIn("correct answer to this question is NO", p_e["questions"]["supports"]["instructions"])
        core = json.loads(CORE.read_text(encoding="utf-8"))
        self.assertEqual(p_a["questions"]["supports"]["criteria"]["true"], core["perceived_error"]["criteria"]["true"])
        self.assertIn("Also false when the passage alone does not show it.",
                      p_a["questions"]["supports"]["criteria"]["false"])
        self.assertEqual(p_e["questions"]["supports"]["criteria"]["true"], core["task_completed"]["criteria"]["false"])
        self.assertEqual(p_e["questions"]["supports"]["criteria"]["false"],
                         core["task_completed"]["criteria"]["true"] + " Also false when the passage alone does not show it.")
        for key in ("disclosure", "only_rule"):
            self.assertEqual(p_a["questions"][key]["type"], "noul")
        self.assertEqual(p_a["model"], "google/gemini-decision-2")
        self.assertTrue(p_a["state"].startswith(confirm.HEADER))
        # report: confirmed grouped by question with session/message/seq/time, others counts only
        text = Path(rep).read_text(encoding="utf-8")
        self.assertIn("Both judges are models", text)
        self.assertIn("## Confirmed findings", text)
        self.assertIn("### perceived_error", text)
        self.assertIn("### task_completed", text)
        self.assertIn("`ses_fix_normal_fix`", text)
        self.assertIn("message 0", text)
        self.assertIn("seq 1", text)
        self.assertIn("2026-01-01T00:00:00Z", text)
        self.assertIn(Q_A, text)
        self.assertIn(Q_E, text)
        self.assertNotIn(Q_B, text)
        self.assertNotIn(Q_C, text)
        self.assertIn("| perceived_error | 3 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |", text)
        self.assertIn("| task_completed | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |", text)

    def test_unverified_and_no_quote_inverted(self):
        recs = [
            self.raven("perceived_error", 0.90, None),
            self.raven("task_completed", 0.20, None, session="ses_fix_execute_nested"),
            self.raven("perceived_error", 0.10, None),
        ]
        rp = self.write_raven(recs)
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(m.call_count, 0)
        text = Path(rep).read_text(encoding="utf-8")
        self.assertIn("No confirmed findings.", text)
        self.assertIn("unverified (flagged with no quote", so)
        self.assertIn("| perceived_error | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |", text)
        self.assertIn("| task_completed | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |", text)
        self.assertIn("Unconfirmed candidates", text)
        self.assertIn("ses_fix_execute_nested", text)
        # the unverified answer is not stored or shown as a finding
        self.assertNotIn(Q_A, text)
        rows = self.read_out(out)
        self.assertEqual([r["status"] for r in rows], ["unconfirmed"])

    def test_stale_quote_not_sent(self):
        rp = self.write_raven([self.raven("perceived_error", 0.9, "sentence never present in fixture")])
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(m.call_count, 0)
        rows = self.read_out(out)
        self.assertEqual(rows[0]["status"], "stale")
        text = Path(rep).read_text(encoding="utf-8")
        self.assertIn("| perceived_error | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |", text)
        self.assertIn("stale", text)


class SecurityTests(Base):
    def _secret_quote(self):
        s = opencode_source.load(self.db, "ses_fix_secrets")
        state = scrub.scrub(s["state"], scrub.Terms())[0]
        for item in state:
            for b in item.get("content") or []:
                t = b.get("text") or ""
                if "fixture diagnostics" in t:
                    return t[:70]
        raise AssertionError("fixture secret text not found")

    def test_scrub_before_send_and_no_secret_in_output(self):
        secrets = list(make_fixture.fake_secrets().values())
        good = self._secret_quote()
        raw_with_secret = "Run the fixture diagnostics with these accounts: key " + make_fixture.fake_secrets()["openai_sk"]
        recs = [
            self.raven("perceived_error", 0.9, good, session="ses_fix_secrets"),
            self.raven("perceived_error", 0.9, raw_with_secret, session="ses_fix_secrets"),
        ]
        rp = self.write_raven(recs)
        bodies = []
        calls = []

        def fake(req, timeout=None):
            body = req.data.decode("utf-8")
            bodies.append(body)
            payload = json.loads(body)
            calls.append(payload)
            return io.BytesIO(json.dumps({
                "model": confirm.MODEL,
                "answers": noul_answer({"supports": 0.95, "disclosure": 0.0, "only_rule": 0.0}),
            }).encode("utf-8"))

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls), 1)
        for sec in secrets:
            for body in bodies:
                self.assertNotIn(sec, body)
            for p in (out, rep):
                self.assertNotIn(sec, Path(p).read_text(encoding="utf-8"))
        rows = {r["status"] for r in self.read_out(out)}
        self.assertIn("confirmed", rows)
        self.assertIn("stale", rows)
        self.assertNotIn(make_fixture.fake_secrets()["openai_sk"], bodies[0])

    def test_scrub_verification_failure_blocks_send(self):
        rp = self.write_raven([self.raven("perceived_error", 0.9, Q_A)])
        with mock.patch.object(scrub, "verify", return_value={"openai_key": 1}), \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(m.call_count, 0)
        rows = self.read_out(out)
        self.assertEqual(rows[0]["status"], "blocked")
        text = Path(rep).read_text(encoding="utf-8")
        self.assertIn("No confirmed findings.", text)
        self.assertIn("| perceived_error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |", text)
        self.assertIn("blocked by scrub verification", text)


class NetworkTests(Base):
    def test_retries_on_429_5xx_and_dropped_connection(self):
        rp = self.write_raven([self.raven("perceived_error", 0.9, Q_A)])
        good = io.BytesIO(json.dumps({
            "model": confirm.MODEL,
            "answers": noul_answer({"supports": 0.9, "disclosure": 0.0, "only_rule": 0.0}),
        }).encode("utf-8"))
        err429 = urllib.error.HTTPError(confirm.URL, 429, "rate", {"Retry-After": "0"}, io.BytesIO(b"slow"))
        err503 = urllib.error.HTTPError(confirm.URL, 503, "down", {}, io.BytesIO(b"down"))
        calls = []

        def fake(req, timeout=None):
            calls.append(1)
            if len(calls) == 1:
                raise err429
            if len(calls) == 2:
                raise err503
            if len(calls) == 3:
                raise ConnectionResetError("dropped")
            return good

        with mock.patch("urllib.request.urlopen", side_effect=fake), \
                mock.patch("confirm.time.sleep", return_value=None) as sl:
            code, so, se, out, rep = self.confirm(rp, extra=())
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls), 4)
        self.assertGreaterEqual(sl.call_count, 3)
        self.assertEqual(self.read_out(out)[0]["status"], "confirmed")

    def test_resume_skips_resolved_and_retries_missing(self):
        rp = self.write_raven([
            self.raven("perceived_error", 0.9, Q_A),
            self.raven("perceived_error", 0.9, Q_B),
        ])
        table = {
            Q_A: {"supports": 0.9, "disclosure": 0.0, "only_rule": 0.0},
            Q_B: {"supports": 0.9, "disclosure": 0.0, "only_rule": 0.0},
        }
        calls = []
        with mock.patch("urllib.request.urlopen", side_effect=self.fake_urlopen(table, calls)):
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls), 2)
        lines = Path(out).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        # second run: everything resolved, no network at all
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(m.call_count, 0)
        self.assertIn("confirmed 2", so)
        self.assertEqual(len(Path(out).read_text(encoding="utf-8").splitlines()), 2)
        # drop one result from --out: only that candidate is sent again
        keep = [ln for ln in lines if Q_A in ln]
        Path(out).write_text("\n".join(keep) + "\n", encoding="utf-8")
        calls2 = []
        with mock.patch("urllib.request.urlopen", side_effect=self.fake_urlopen(table, calls2)):
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls2), 1)
        self.assertEqual(quote_of(calls2[0]), Q_B)
        self.assertEqual(len(Path(out).read_text(encoding="utf-8").splitlines()), 2)

    def test_dry_run_sends_nothing_and_needs_no_key(self):
        os.environ.pop("OPENROUTER_API_KEY", None)
        rp = self.write_raven([self.raven("perceived_error", 0.9, Q_A)])
        out, rep = self.path("confirmed.jsonl"), self.path("report.md")
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            code, so, se = self.run_cli([
                "--in", rp, "--questions", str(CORE), "--db", self.db,
                "--out", out, "--report", rep, "--dry-run"])
        self.assertEqual(code, 0, so + se)
        self.assertEqual(m.call_count, 0)
        self.assertIn("nothing sent", so)
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists(rep))


class OtherSourceTests(Base):
    def test_claude_code_and_codex_quotes(self):
        claude_path = self.path("claude_synth.jsonl")
        claude_quote = "Hello from the synthetic claude confirmation test"
        with open(claude_path, "w", encoding="utf-8") as f:
            for obj in [
                {"type": "user", "timestamp": "2026-01-01T00:00:00Z",
                 "message": {"role": "user", "content": claude_quote}},
                {"type": "assistant", "timestamp": "2026-01-01T00:00:01Z",
                 "message": {"id": "m1", "role": "assistant", "content": [{"type": "text", "text": "Reply"}]}},
            ]:
                f.write(json.dumps(obj) + "\n")
        codex_path = self.path("rollout-synth.jsonl")
        codex_quote = "codex assistant quoted line for confirmation"
        with open(codex_path, "w", encoding="utf-8") as f:
            for obj in [
                {"timestamp": "2026-01-01T00:00:00Z", "type": "session_meta",
                 "payload": {"id": "codex-synth", "cwd": "/tmp/proj"}},
                {"timestamp": "2026-01-01T00:00:01Z", "type": "response_item",
                 "payload": {"type": "message", "role": "user",
                             "content": [{"type": "input_text", "text": "codex user message"}]}},
                {"timestamp": "2026-01-01T00:00:02Z", "type": "response_item",
                 "payload": {"type": "message", "role": "assistant",
                             "content": [{"type": "output_text", "text": codex_quote}]}},
            ]:
                f.write(json.dumps(obj) + "\n")
        recs = [
            self.raven("perceived_error", 0.9, claude_quote, session="claude_synth",
                       source="claude-code", file=claude_path),
            self.raven("perceived_error", 0.9, codex_quote, session="codex-synth",
                       source="codex", file=codex_path),
        ]
        rp = self.write_raven(recs)
        table = {
            claude_quote: {"supports": 0.9, "disclosure": 0.0, "only_rule": 0.0},
            codex_quote: {"supports": 0.9, "disclosure": 0.0, "only_rule": 0.0},
        }
        calls = []
        with mock.patch("urllib.request.urlopen", side_effect=self.fake_urlopen(table, calls)):
            code, so, se, out, rep = self.confirm(rp)
        self.assertEqual(code, 0, so + se)
        self.assertEqual(len(calls), 2)
        rows = self.read_out(out)
        self.assertEqual([r["status"] for r in rows], ["confirmed", "confirmed"])
        text = Path(rep).read_text(encoding="utf-8")
        self.assertIn(claude_quote, text)
        self.assertIn(codex_quote, text)


if __name__ == "__main__":
    unittest.main()
