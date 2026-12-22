#!/usr/bin/env python3
"""Tests for analyze_traces.py --source opencode, end to end without a real upload."""
import contextlib
import hashlib
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agent-trace-analyzer" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import analyze_traces  # noqa: E402
import make_fixture  # noqa: E402
import opencode_cli  # noqa: E402
import opencode_source  # noqa: E402
import scrub  # noqa: E402

ALL_IDS = [s["id"] for s in json.loads((ROOT / "tests" / "expected.json").read_text(encoding="utf-8"))["sessions"]]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="analyze_opencode_test_")
        cls.dbs = {}
        for layout in ("parts", "inline"):
            f = make_fixture.Fixture()
            f.build()
            path = os.path.join(cls.tmp.name, "%s.db" % layout)
            f.write(path, layout)
            cls.dbs[layout] = path
        cls.terms_path = os.path.join(cls.tmp.name, "private_terms.txt")
        with open(cls.terms_path, "w", encoding="utf-8") as f:
            f.write("")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="analyze_opencode_case_", dir=self.tmp.name)
        self._saved_env = {}
        for k in ("OPENCODE_SESSION_ID", "TRACE_PRIVATE_TERMS"):
            self._saved_env[k] = os.environ.get(k)
        os.environ.pop("OPENCODE_SESSION_ID", None)
        os.environ["TRACE_PRIVATE_TERMS"] = self.terms_path
        self.db = self.dbs["parts"]

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def path(self, name):
        return os.path.join(self.dir, name)

    def run_cli(self, args):
        old = sys.argv
        sys.argv = ["analyze_traces.py"] + list(args)
        out, err = io.StringIO(), io.StringIO()
        code = 0
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    analyze_traces.main()
                except SystemExit as e:
                    code = e.code if e.code is not None else 0
        finally:
            sys.argv = old
        return code, out.getvalue(), err.getvalue()

    def assert_ok(self, code, out="", err=""):
        if code not in (0, None):
            self.fail("main exited %r\nstdout:\n%s\nstderr:\n%s" % (code, out, err))

    def run_record(self, out_path):
        return json.loads(Path(out_path + ".run.json").read_text(encoding="utf-8"))

    def dry_run(self, layout="parts", extra=(), out_name="out.jsonl"):
        extra = list(extra)
        if "--markers" not in extra and "--no-markers" not in extra:
            extra = ["--markers", "all"] + extra
        out = self.path(out_name)
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.dbs[layout], "--out", out,
            "--dry-run"] + extra)
        self.assert_ok(code, so, se)
        return out, so, se


class RegistrationTests(Base):
    def test_sources_registered_and_default_unchanged(self):
        self.assertIn("opencode", analyze_traces.SOURCES)
        self.assertIn("claude-code", analyze_traces.SOURCES)
        self.assertIn("codex", analyze_traces.SOURCES)
        self.assertIs(analyze_traces.SOURCES["claude-code"]["load"], analyze_traces.load_claude_code)

    def test_positional_paths_rejected_for_opencode(self):
        out = self.path("o.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run", "some/transcript.jsonl"])
        self.assertNotIn(code, (0, None))
        self.assertIn("positional", str(code).lower())
        self.assertFalse(os.path.exists(out))

    def test_db_rejected_for_other_sources(self):
        out = self.path("o.jsonl")
        code, so, se = self.run_cli([
            "--source", "claude-code", "--db", self.db, "--out", out, "--dry-run"])
        self.assertNotIn(code, (0, None))
        self.assertIn("--db", str(code))

    def test_exclude_current_requires_env(self):
        out = self.path("o.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run", "--exclude-current"])
        self.assertNotIn(code, (0, None))
        self.assertIn("OPENCODE_SESSION_ID", str(code))

    def test_utf8_reconfigure_stdout_stderr(self):
        class FakeOut(io.StringIO):
            def __init__(self):
                super().__init__()
                self.reconf = None

            def reconfigure(self, **kw):
                self.reconf = kw

        fo, fe = FakeOut(), FakeOut()
        old = sys.stdout, sys.stderr
        try:
            sys.stdout, sys.stderr = fo, fe
            analyze_traces.main.__globals__["sys"].argv = ["analyze_traces.py", "--list-examples"]
            analyze_traces.main()
        finally:
            sys.stdout, sys.stderr = old
            sys.argv = ["analyze_traces.py"]
        self.assertEqual(fo.reconf.get("encoding"), "utf-8")
        self.assertEqual(fe.reconf.get("encoding"), "utf-8")

    def test_marker_prefix_is_not_a_user_turn(self):
        marker = {"role": "user", "content": [{"type": "text", "text": opencode_source.MARKER_PREFIX + " x"}]}
        self.assertFalse(analyze_traces._is_user_turn(marker))
        skill = {"role": "user", "content": [{"type": "text", "text": analyze_traces.SKILL_LABEL + "\nbody"}]}
        self.assertFalse(analyze_traces._is_user_turn(skill))
        plain = {"role": "user", "content": [{"type": "text", "text": "hello"}]}
        self.assertTrue(analyze_traces._is_user_turn(plain))
        tool = {"role": "user", "content": [{"type": "tool_result", "content": "x"}]}
        self.assertFalse(analyze_traces._is_user_turn(tool))


class DryRunTests(Base):
    def test_dry_run_counts_both_layouts_and_no_network(self):
        for layout in ("parts", "inline"):
            out = self.path("dry_%s.jsonl" % layout)
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network in dry-run")) as m:
                code, so, se = self.run_cli([
                    "--source", "opencode", "--db", self.dbs[layout], "--out", out, "--dry-run",
                    "--markers", "all"])
            self.assert_ok(code, so, se)
            self.assertEqual(m.call_count, 0)
            self.assertIn("opencode sessions selected: 15 root, 2 child; analyzed: 12 root, 2 child", so)
            self.assertIn("opencode segments: 15; bytes to upload:", so)
            self.assertIn("segments blocked by scrub verification: 0", so)
            self.assertIn("opencode left out: none", so)
            self.assertIn("openai_key=2", so)
            self.assertIn("github_pat=1", so)
            self.assertFalse(os.path.exists(out))
            rec = self.run_record(out)
            self.assertEqual(rec["counts"]["segments"], 15)
            self.assertEqual(rec["counts"]["sessions_root"], 12)
            self.assertEqual(rec["counts"]["sessions_child"], 2)
            self.assertEqual(rec["counts"]["segments_blocked"], 0)
            self.assertGreater(rec["counts"]["bytes_to_upload"], 0)

    def test_roots_only_leaves_children_out(self):
        out, so, se = self.dry_run(extra=["--roots-only"])
        rec = self.run_record(out)
        self.assertEqual(rec["counts"]["sessions_selected"], 15)
        self.assertEqual(rec["counts"]["sessions_selected_root"], 15)
        self.assertEqual(rec["counts"]["sessions_selected_child"], 0)
        self.assertEqual(rec["counts"]["sessions_child"], 0)
        self.assertEqual(rec["exclusions"]["roots_only_children"], 2)
        self.assertIn("opencode sessions selected: 15 root, 0 child; analyzed: 12 root, 0 child", so)

    def test_running_session_family_always_excluded(self):
        out = self.path("cur.jsonl")
        os.environ["OPENCODE_SESSION_ID"] = "ses_fix_child_alpha"
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run"])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertEqual(rec["exclusions"]["running_session_family"], 3)
        self.assertEqual(rec["counts"]["sessions_selected"], 14)
        self.assertEqual(rec["counts"]["sessions_selected_child"], 0)
        self.assertEqual(rec["counts"]["sessions_selected_root"], 14)
        self.assertIn("running session family excluded", so)
        # unknown id still reports the exclusion and changes nothing else
        out2 = self.path("cur2.jsonl")
        os.environ["OPENCODE_SESSION_ID"] = "ses_not_in_db"
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out2, "--dry-run"])
        self.assert_ok(code, so, se)
        rec2 = self.run_record(out2)
        self.assertEqual(rec2["exclusions"]["running_session_family"], 0)
        self.assertEqual(rec2["counts"]["sessions_selected"], 17)
        self.assertIn("running session family excluded", so)

    def test_exclude_and_exclude_file_families(self):
        out = self.path("ex.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run",
            "--exclude", "ses_fix_parent_subagents"])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertEqual(rec["exclusions"]["exclude"], 3)
        self.assertEqual(rec["counts"]["sessions_selected"], 14)

        ex_file = self.path("devset.txt")
        with open(ex_file, "w", encoding="utf-8") as f:
            f.write("# local dev list\n\nses_fix_child_alpha\n")
        out2 = self.path("exfile.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out2, "--dry-run",
            "--exclude-file", ex_file])
        self.assert_ok(code, so, se)
        rec2 = self.run_record(out2)
        # excluding a child id excludes its whole family: parent + both children
        self.assertEqual(rec2["exclusions"]["exclude_file"], 3)
        self.assertEqual(rec2["counts"]["sessions_selected"], 14)
        self.assertNotIn("parent_subagents/ses_fix_", so)
        # raw record must not contain the ids from the exclude file
        raw = Path(out2 + ".run.json").read_text(encoding="utf-8")
        self.assertNotIn("ses_fix_", raw)

    def test_min_messages_skips_small_sessions_and_segments(self):
        out, so, se = self.dry_run(extra=["--min-messages", "5"])
        rec = self.run_record(out)
        self.assertEqual(rec["exclusions"]["shorter than 5 messages"], 10)
        self.assertEqual(rec["exclusions"]["segment shorter than 5 messages"], 2)
        self.assertEqual(rec["counts"]["sessions"], 6)
        self.assertEqual(rec["counts"]["segments"], 6)

    def test_blocked_segments_reported(self):
        out = self.path("blocked.jsonl")
        with mock.patch.object(scrub, "verify", return_value={"openai_key": 1}):
            code, so, se = self.run_cli([
                "--source", "opencode", "--db", self.db, "--out", out, "--dry-run",
                "--markers", "all"])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertEqual(rec["counts"]["segments_blocked"], 15)
        self.assertEqual(rec["exclusions"]["blocked_segment"], 15)
        self.assertIn("segments blocked by scrub verification: 15", so)


class SamplingAndSegmentationTests(Base):
    def test_sampling_stable_under_reordering_and_family_complete(self):
        parent, root_of = opencode_cli.session_families(self.db)
        ids = opencode_source.list_sessions(self.db, None, [], False, True)
        roots = sorted({root_of[s] for s in ids})
        expected_fams = set(sorted(
            roots, key=lambda r: hashlib.sha256((str(20261221) + r).encode()).hexdigest())[:3])
        expected = {s for s in ids if root_of[s] in expected_fams}
        a = opencode_cli.sample_sessions(ids, root_of, 3, 20261221)
        b = opencode_cli.sample_sessions(list(reversed(ids)), root_of, 3, 20261221)
        self.assertEqual(a, b)
        self.assertEqual(a, expected)
        for sid in ids:
            if root_of[sid] in expected_fams:
                self.assertIn(sid, a)
            else:
                self.assertNotIn(sid, a)
        # every family is taken or left whole
        for seed in range(10):
            sel = opencode_cli.sample_sessions(ids, root_of, 1, seed)
            for r in roots:
                fam = {s for s in ids if root_of[s] == r}
                self.assertIn(fam <= sel, (True, False))
            self.assertEqual(len({root_of[s] for s in sel}), 1)
            self.assertTrue(sel <= set(ids))
        # CLI sample count is in families, seed recorded
        out = self.path("sample.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run",
            "--sample", "3", "--seed", "20261221"])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertEqual(rec["seed"], 20261221)
        self.assertEqual(rec["scope"]["sample"], 3)
        self.assertEqual(rec["counts"]["families_selected"], 3)
        self.assertEqual(rec["counts"]["sessions_selected"], len(expected))

    def test_split_at_cuts_without_turns(self):
        s = opencode_source.load(self.db, "ses_fix_compaction")
        parts = opencode_cli.split_segments(s, None, s["cuts"], analyze_traces._is_user_turn)
        self.assertEqual(len(parts), 2)
        self.assertEqual([p["offset"] for p in parts], [0, 4])
        self.assertEqual([p["segment"] for p in parts], [1, 2])
        self.assertEqual([p["segments"] for p in parts], [2, 2])
        b0 = json.dumps(parts[0]["state"], ensure_ascii=False)
        b1 = json.dumps(parts[1]["state"], ensure_ascii=False)
        self.assertIn("Draft the fixture outline", b0)
        self.assertNotIn("Now extend the outline", b0)
        self.assertIn("Now extend the outline", b1)
        self.assertNotIn("Draft the fixture outline", b1)
        self.assertEqual(parts[0]["state"] + parts[1]["state"], s["state"])
        self.assertEqual(parts[0]["meta"] + parts[1]["meta"], s["meta"])

    def test_turns_split_inside_each_compaction_part(self):
        s = opencode_source.load(self.db, "ses_fix_compaction")
        parts = opencode_cli.split_segments(s, 1, s["cuts"], analyze_traces._is_user_turn)
        self.assertEqual(len(parts), 2)
        self.assertEqual([p["segment"] for p in parts], list(range(1, len(parts) + 1)))
        self.assertEqual([p["segments"] for p in parts], [len(parts)] * len(parts))
        cut = s["cuts"][0]
        for p in parts:
            end = p["offset"] + len(p["state"])
            self.assertTrue(end <= cut or p["offset"] >= cut, (p["offset"], end, cut))
        rebuilt = [it for p in parts for it in p["state"]]
        self.assertEqual(rebuilt, s["state"])
        # non-compaction session with turns=1 also splits
        s2 = opencode_source.load(self.db, "ses_fix_normal_fix")
        parts2 = opencode_cli.split_segments(s2, 1, s2["cuts"], analyze_traces._is_user_turn)
        self.assertEqual(len(parts2), 2)
        cut2 = next(i for i, it in enumerate(s2["state"]) if "no, not that file" in json.dumps(it))
        self.assertEqual([p["offset"] for p in parts2], [0, cut2])
        self.assertEqual([it for p in parts2 for it in p["state"]], s2["state"])
        self.assertIn("Update the greeting", json.dumps(parts2[0]["state"]))
        self.assertNotIn("no, not that file", json.dumps(parts2[0]["state"]))
        self.assertIn("no, not that file", json.dumps(parts2[1]["state"]))

    def test_evidence_resolves_to_right_seq_and_timestamp(self):
        s = opencode_source.load(self.db, "ses_fix_compaction")
        parts = opencode_cli.split_segments(s, None, s["cuts"], analyze_traces._is_user_turn)
        part = parts[1]
        quote = "Now extend the outline"
        i = next(i for i, it in enumerate(part["state"])
                 if it["role"] == "user" and it["content"][0]["type"] == "text"
                 and quote in it["content"][0]["text"])
        start = part["state"][i]["content"][0]["text"].index(quote)
        ans = {"q": {"evidence": [{"sources": [{
            "path": [i, "content", 0, "text"], "start": start, "end": start + len(quote)}]}]}}
        analyze_traces.resolve_evidence(ans, part["state"], part["meta"])
        w = ans["q"]["evidence"][0]["where"][0]
        full = part["offset"] + i
        self.assertEqual(w["quote"], quote)
        self.assertEqual(w["message"], i)
        self.assertEqual(w["line"], s["meta"][full]["line"])
        self.assertEqual(w["timestamp"], s["meta"][full]["timestamp"])
        con = sqlite3.connect("file:%s?mode=ro" % self.db.replace("\\", "/"), uri=True)
        try:
            row = con.execute("SELECT seq, time_created FROM session_message WHERE id = ?",
                              (s["meta"][full]["message_id"],)).fetchone()
        finally:
            con.close()
        self.assertEqual(w["line"], row[0])
        self.assertEqual(w["timestamp"], opencode_source._iso(row[1]))
        self.assertEqual(w["message"] + part["offset"], full)

    def test_no_markers_passed_and_fingerprint_differs(self):
        state = [{"role": "user", "content": [{"type": "text", "text": "hello"}]}]
        q = {"perceived_error": {"type": "noul", "instructions": "x"}}
        fp_on = analyze_traces.fingerprint(state, q, False, markers=True)
        fp_off = analyze_traces.fingerprint(state, q, False, markers=False)
        self.assertNotEqual(fp_on, fp_off)
        self.assertEqual(fp_on, analyze_traces.fingerprint(state, q, False))
        orig = opencode_source.load
        for extra, expected_markers in (
                ([], "none"), (["--no-markers"], "none"), (["--markers", "all"], "all"),
                (["--markers", "nested"], "nested"), (["--markers", "events"], "events")):
            calls = []

            def spy(db, sid, **kw):
                calls.append(kw)
                return orig(db, sid, **kw)

            out = self.path("mk_%s.jsonl" % expected_markers)
            with mock.patch.object(opencode_source, "load", side_effect=spy):
                code, so, se = self.run_cli([
                    "--source", "opencode", "--db", self.db, "--out", out, "--dry-run"] + extra)
            self.assert_ok(code, so, se)
            self.assertTrue(calls)
            self.assertTrue(all(c.get("markers") == expected_markers for c in calls))
            self.assertTrue(all(c.get("keep_thinking") is True for c in calls))


class RunRecordAndDumpTests(Base):
    def test_run_record_fields_no_ids_no_content(self):
        out, so, se = self.dry_run(extra=["--model-price", "0.5"])
        rec = self.run_record(out)
        self.assertRegex(rec["date"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(rec["model"], analyze_traces.MODEL)
        self.assertEqual(rec["model_price"], 0.5)
        self.assertEqual(rec["upstream_commit"], "0133d5a")
        self.assertTrue(rec["repo_commit"] is None or isinstance(rec["repo_commit"], str))
        self.assertTrue(rec["opencode_version"] is None or isinstance(rec["opencode_version"], str))
        self.assertEqual(rec["scrubber_version"], scrub.VERSION)
        self.assertEqual(rec["scrub_rules_sha256"], scrub.rules_sha256())
        self.assertTrue(rec["private_terms_loaded"])
        self.assertEqual(rec["private_terms_count"], 0)
        self.assertEqual(rec["seed"], 20261221)
        self.assertEqual(rec["scope"]["source"], "opencode")
        self.assertEqual(os.path.normcase(os.path.abspath(rec["scope"]["db"])),
                         os.path.normcase(os.path.abspath(self.db)))
        self.assertEqual(rec["scope"]["min_messages"], 4)
        self.assertEqual(rec["scope"]["markers"], "all")
        self.assertEqual(rec["scope"]["sample"], None)
        self.assertEqual(len(rec["question_files"]), 1)
        ex_sha = hashlib.sha256(analyze_traces.EXAMPLES.read_bytes()).hexdigest()
        self.assertEqual(rec["question_files"][0]["sha256"], ex_sha)
        self.assertIn("exclusions", rec)
        raw = Path(out + ".run.json").read_text(encoding="utf-8")
        for sid in ALL_IDS:
            self.assertNotIn(sid, raw)
        self.assertNotIn("ses_", raw)
        for sec in make_fixture.fake_secrets().values():
            self.assertNotIn(sec, raw)
        self.assertNotIn("Update the greeting", raw)
        self.assertNotIn("Draft the fixture outline", raw)

    def test_run_record_default_price_null_and_custom_questions_hash(self):
        qpath = self.path("custom_questions.json")
        qdata = {"my_q": {"type": "noul", "instructions": "Is this a test?"}}
        Path(qpath).write_text(json.dumps(qdata), encoding="utf-8")
        out = self.path("custom.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out, "--dry-run",
            "--questions", qpath])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertIsNone(rec["model_price"])
        self.assertEqual(len(rec["question_files"]), 1)
        self.assertEqual(rec["question_files"][0]["sha256"],
                         hashlib.sha256(Path(qpath).read_bytes()).hexdigest())
        self.assertEqual(rec["scope"]["questions"], ["my_q"])

        out2 = self.path("price_text.jsonl")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", out2, "--dry-run",
            "--model-price", "free"])
        self.assert_ok(code, so, se)
        self.assertEqual(self.run_record(out2)["model_price"], "free")

    def test_run_record_version_and_commit_from_helpers(self):
        out = self.path("ver.jsonl")
        with mock.patch.object(opencode_cli, "opencode_version", return_value="v-test"), \
                mock.patch.object(opencode_cli, "repo_commit", return_value="commit-test"):
            code, so, se = self.run_cli([
                "--source", "opencode", "--db", self.db, "--out", out, "--dry-run"])
        self.assert_ok(code, so, se)
        rec = self.run_record(out)
        self.assertEqual(rec["opencode_version"], "v-test")
        self.assertEqual(rec["repo_commit"], "commit-test")

    def test_dump_dir_writes_hashed_pairs_and_maps_locally(self):
        out = self.path("dumped.jsonl")
        d1 = self.path("dump1")
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network in dump")) as m:
            code, so, se = self.run_cli([
                "--source", "opencode", "--db", self.db, "--out", out,
                "--dump-dir", d1, "--markers", "all"])
        self.assert_ok(code, so, se)
        self.assertEqual(m.call_count, 0)
        self.assertFalse(os.path.exists(out))
        self.assertTrue(os.path.exists(out + ".run.json"))
        names = sorted(os.listdir(d1))
        mapping = json.loads(Path(d1, "mapping.json").read_text(encoding="utf-8"))
        jsons = [n[:-5] for n in names if n.endswith(".json") and n != "mapping.json"]
        txts = [n[:-4] for n in names if n.endswith(".txt")]
        self.assertEqual(len(jsons), 15)
        self.assertEqual(sorted(jsons), sorted(txts))
        self.assertEqual(sorted(jsons), sorted(mapping))
        for stem in jsons:
            self.assertRegex(stem, r"^[0-9a-f]{20}$")
            self.assertNotIn("ses_", stem)
            doc = json.loads(Path(d1, stem + ".json").read_text(encoding="utf-8"))
            self.assertIn("state", doc)
            self.assertIn("segment", doc)
            self.assertEqual(doc["n_messages"], len(doc["state"]))
            self.assertIn(mapping[stem]["session"], ALL_IDS)
            txt = Path(d1, stem + ".txt").read_text(encoding="utf-8")
            self.assertTrue(txt.startswith("# segment "))
        blob = "\n".join(Path(d1, n).read_text(encoding="utf-8") for n in names if n != "mapping.json")
        for sec in make_fixture.fake_secrets().values():
            self.assertNotIn(sec, blob)
        self.assertIn("Update the greeting", blob)
        # deterministic for same seed, different for another seed
        d2 = self.path("dump2")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", self.path("d2.jsonl"),
            "--dump-dir", d2, "--markers", "all"])
        self.assert_ok(code, so, se)
        self.assertEqual(jsons, sorted(n[:-5] for n in os.listdir(d2) if n.endswith(".json") and n != "mapping.json"))
        d3 = self.path("dump3")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", self.path("d3.jsonl"),
            "--dump-dir", d3, "--seed", "7", "--markers", "all"])
        self.assert_ok(code, so, se)
        js3 = sorted(n[:-5] for n in os.listdir(d3) if n.endswith(".json") and n != "mapping.json")
        self.assertEqual(len(js3), 15)
        self.assertNotEqual(jsons, js3)

    def test_dump_dir_skips_blocked_segments(self):
        d = self.path("dump_blocked")
        with mock.patch.object(scrub, "verify", return_value={"openai_key": 1}):
            code, so, se = self.run_cli([
                "--source", "opencode", "--db", self.db, "--out", self.path("b.jsonl"),
                "--dump-dir", d, "--markers", "all"])
        self.assert_ok(code, so, se)
        names = os.listdir(d)
        self.assertEqual(names, ["mapping.json"])
        self.assertEqual(json.loads(Path(d, "mapping.json").read_text(encoding="utf-8")), {})
        self.assertIn("15 blocked by scrub verification, not written", so)

    def test_dump_dir_refuses_inside_git_repo(self):
        repo = self.path("repo")
        os.makedirs(os.path.join(repo, ".git"))
        target = os.path.join(repo, "nested", "dump")
        code, so, se = self.run_cli([
            "--source", "opencode", "--db", self.db, "--out", self.path("g.jsonl"),
            "--dump-dir", target])
        self.assertNotIn(code, (0, None))
        self.assertIn("git repository", str(code))
        self.assertFalse(os.path.exists(target))


class FakeRavenTests(Base):
    def _fake_urlopen(self, requests, answers=None):
        def fake(req, timeout=None):
            body = req.data.decode("utf-8")
            payload = json.loads(body)
            requests.append((req, payload, body))
            if answers is not None:
                ans = answers(payload)
            else:
                ans = {"ok": {"noul": 0.9}}
            return io.BytesIO(json.dumps({"answers": ans}).encode("utf-8"))

        return fake

    def test_call_raven_scrubs_and_splits_at_compaction(self):
        terms = scrub.Terms()
        questions = analyze_traces.load_questions("perceived_error")
        s = opencode_source.load(self.db, "ses_fix_secrets")
        state = scrub.scrub(s["state"], terms)[0]
        requests = []
        with mock.patch("urllib.request.urlopen", side_effect=self._fake_urlopen(requests)):
            out = analyze_traces.call_raven(state, questions, "dummy-key", terms=terms)
        self.assertEqual(out, {"answers": {"ok": {"noul": 0.9}}})
        self.assertEqual(len(requests), 1)
        body = requests[0][2]
        blob = requests[0][1]["state"]
        for sec in make_fixture.fake_secrets().values():
            self.assertNotIn(sec, body)
            self.assertNotIn(sec, json.dumps(blob, ensure_ascii=False))
        self.assertEqual(requests[0][1]["model"], analyze_traces.MODEL)
        self.assertIn("perceived_error", requests[0][1]["questions"])

        s = opencode_source.load(self.db, "ses_fix_compaction")
        state = scrub.scrub(s["state"], terms)[0]
        parts = opencode_cli.split_segments(s, None, s["cuts"], analyze_traces._is_user_turn)

        def canned(payload):
            st = payload["state"]
            for i, item in enumerate(st):
                if item.get("role") == "user" and item["content"][0]["type"] == "text":
                    text = item["content"][0]["text"]
                    if "outline" in text:
                        quote = text[:12]
                        start = text.index(quote)
                        return {"perceived_error": {"noul": 0.8, "evidence": [{
                            "score": 0.8, "sources": [{
                                "path": [i, "content", 0, "text"],
                                "start": start, "end": start + len(quote)}]}]}}
            raise AssertionError("no user text")

        reqs = []
        with mock.patch("urllib.request.urlopen", side_effect=self._fake_urlopen(reqs, canned)):
            answers = []
            for part in parts:
                ans = analyze_traces.call_raven(part["state"], questions, "dummy-key", terms=terms)["answers"]
                analyze_traces.resolve_evidence(ans, part["state"], part["meta"])
                for v in ans.values():
                    for ev in v.get("evidence") or []:
                        for w in ev.get("where", []):
                            w["message"] += part["offset"]
                answers.append(ans)
        self.assertEqual(len(reqs), 2)
        self.assertIn("Draft the fixture outline", json.dumps(reqs[0][1]["state"], ensure_ascii=False))
        self.assertNotIn("Now extend the outline", json.dumps(reqs[0][1]["state"], ensure_ascii=False))
        self.assertIn("Now extend the outline", json.dumps(reqs[1][1]["state"], ensure_ascii=False))
        self.assertNotIn("Draft the fixture outline", json.dumps(reqs[1][1]["state"], ensure_ascii=False))
        con = sqlite3.connect("file:%s?mode=ro" % self.db.replace("\\", "/"), uri=True)
        try:
            seqs = dict(con.execute("SELECT id, seq FROM session_message WHERE session_id = ?",
                                    ("ses_fix_compaction",)))
        finally:
            con.close()
        w = answers[1]["perceived_error"]["evidence"][0]["where"][0]
        msg = s["meta"][w["message"]]
        self.assertEqual(w["line"], seqs[msg["message_id"]])
        self.assertEqual(w["timestamp"], msg["timestamp"])

    def test_call_raven_fails_closed_without_network(self):
        terms = scrub.Terms()
        questions = analyze_traces.load_questions("perceived_error")
        secret = make_fixture.fake_secrets()["openai_sk"]
        state = [{"role": "user", "content": [{"type": "text", "text": secret}]}]
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")) as m:
            with self.assertRaises(analyze_traces.ScrubVerificationError):
                analyze_traces.call_raven(state, questions, "dummy-key", terms=terms)
        self.assertEqual(m.call_count, 0)


class OtherSourcesTests(Base):
    def test_claude_code_synthetic_jsonl_still_loads_and_runs(self):
        path = self.path("synthetic_claude.jsonl")
        lines = [
            {"type": "user", "timestamp": "2026-01-01T00:00:00Z",
             "message": {"role": "user", "content": "Hello from the synthetic claude test"}},
            {"type": "assistant", "timestamp": "2026-01-01T00:00:01Z",
             "message": {"id": "m1", "role": "assistant", "content": [{"type": "text", "text": "Hi there"}]}},
            {"type": "user", "timestamp": "2026-01-01T00:00:02Z",
             "message": {"role": "user", "content": "Second synthetic question"}},
            {"type": "assistant", "timestamp": "2026-01-01T00:00:03Z",
             "message": {"id": "m2", "role": "assistant", "content": [{"type": "text", "text": "Second answer"}]}},
        ]
        with open(path, "w", encoding="utf-8") as f:
            for line in lines:
                f.write(json.dumps(line) + "\n")
        loaded = analyze_traces.load_claude_code(Path(path))
        self.assertEqual([m["role"] for m in loaded["state"]], ["user", "assistant", "user", "assistant"])
        out = self.path("claude_out.jsonl")
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            code, so, se = self.run_cli([
                "--out", out, "--dry-run", "--min-messages", "1", path])
        self.assert_ok(code, so, se)
        self.assertIn("[claude-code] 1 sessions", so)
        self.assertFalse(os.path.exists(out + ".run.json"))
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
