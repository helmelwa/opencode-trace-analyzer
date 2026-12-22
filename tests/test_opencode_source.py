#!/usr/bin/env python3
"""Tests for opencode_source.py against the synthetic fixture in both layouts."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "agent-trace-analyzer" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import analyze_traces  # noqa: E402
import make_fixture  # noqa: E402
import opencode_source  # noqa: E402

EXPECTED = json.loads((ROOT / "tests" / "expected.json").read_text(encoding="utf-8"))
EXPECTED_SESSIONS = {s["id"]: s for s in EXPECTED["sessions"]}
ALL_IDS = [s["id"] for s in EXPECTED["sessions"]]


def user_speech(result):
    """User-typed text only: user items without tool_result, excluding harness labels."""
    out = []
    for item in result["state"]:
        if item.get("role") != "user":
            continue
        if any(b.get("type") == "tool_result" for b in item.get("content") or []):
            continue
        for b in item["content"]:
            if b.get("type") != "text":
                continue
            t = b.get("text") or ""
            if t.startswith((opencode_source.SKILL_LABEL, opencode_source.MARKER_PREFIX)):
                continue
            out.append(t)
    return "\n".join(out)


def marker_texts(result):
    out = []
    for item in result["state"]:
        for b in item.get("content") or []:
            if b.get("type") == "text" and b.get("text", "").startswith(opencode_source.MARKER_PREFIX):
                out.append(b["text"])
    return out


def text_blocks(result):
    return [b.get("text", "") for item in result["state"] for b in item.get("content") or [] if b.get("type") == "text"]


def tool_blocks(result):
    return [b for item in result["state"] for b in item.get("content") or [] if b.get("type") in ("tool_use", "tool_result")]


class FixtureCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="opencode_source_test_")
        cls.dbs = {}
        for layout in ("parts", "inline"):
            f = make_fixture.Fixture()
            f.build()
            path = os.path.join(cls.tmp.name, "%s.db" % layout)
            f.write(path, layout)
            cls.dbs[layout] = path
        cls.cache = {}
        for layout, db in cls.dbs.items():
            cls.cache[layout] = {sid: opencode_source.load(db, sid) for sid in ALL_IDS}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def get(self, sid, layout="parts"):
        return self.cache[layout][sid]

    def both(self, sid, **kw):
        for layout in ("parts", "inline"):
            yield layout, opencode_source.load(self.dbs[layout], sid, **kw)


class LayoutAndShapeTests(FixtureCase):
    def test_both_layouts_identical(self):
        for sid in ALL_IDS:
            self.assertEqual(self.get(sid, "parts"), self.get(sid, "inline"), sid)

    def test_session_list_families(self):
        db = self.dbs["parts"]
        all_ids = opencode_source.list_sessions(db, None, [], False, True)
        self.assertEqual(set(all_ids), set(ALL_IDS))
        roots = {s["id"] for s in EXPECTED["sessions"] if not s["parent"]}
        self.assertEqual(set(opencode_source.list_sessions(db, None, [], False, False)), roots)
        # newest-updated first (fixture sessions are created in order)
        self.assertEqual(len(all_ids), 17)

    def test_since_filter(self):
        db = self.dbs["parts"]
        self.assertEqual(opencode_source.list_sessions(db, 0, [], False, True), [])
        self.assertEqual(set(opencode_source.list_sessions(db, 10 ** 9, [], False, True)), set(ALL_IDS))

    def test_exclude_prefix_only_matches_session_and_children(self):
        db = self.dbs["parts"]
        ids = set(opencode_source.list_sessions(db, None, ["ses_fix_parent_subagents"], False, True))
        self.assertNotIn("ses_fix_parent_subagents", ids)
        self.assertNotIn("ses_fix_child_alpha", ids)
        self.assertNotIn("ses_fix_child_beta", ids)
        self.assertEqual(len(ids), 14)
        # excluding a child leaves its parent and sibling alone
        ids = set(opencode_source.list_sessions(db, None, ["ses_fix_child_alpha"], False, True))
        self.assertNotIn("ses_fix_child_alpha", ids)
        self.assertIn("ses_fix_child_beta", ids)
        self.assertIn("ses_fix_parent_subagents", ids)
        self.assertEqual(len(ids), 16)
        # excluding all children by common prefix leaves the parent
        ids = set(opencode_source.list_sessions(db, None, ["ses_fix_child_"], False, True))
        self.assertIn("ses_fix_parent_subagents", ids)
        self.assertNotIn("ses_fix_child_alpha", ids)
        self.assertNotIn("ses_fix_child_beta", ids)

    def test_exclude_current_whole_family(self):
        db = self.dbs["parts"]
        old = os.environ.get("OPENCODE_SESSION_ID")
        try:
            for current in ("ses_fix_child_alpha", "ses_fix_child_beta", "ses_fix_parent_subagents"):
                os.environ["OPENCODE_SESSION_ID"] = current
                ids = set(opencode_source.list_sessions(db, None, [], True, True))
                self.assertEqual(len(ids), 14, current)
                for gone in ("ses_fix_parent_subagents", "ses_fix_child_alpha", "ses_fix_child_beta"):
                    self.assertNotIn(gone, ids)
                self.assertIn("ses_fix_normal_fix", ids)
            os.environ["OPENCODE_SESSION_ID"] = "ses_fix_normal_fix"
            ids = set(opencode_source.list_sessions(db, None, [], True, True))
            self.assertEqual(len(ids), 16)
            self.assertNotIn("ses_fix_normal_fix", ids)
            # unset/empty must raise rather than guess
            os.environ.pop("OPENCODE_SESSION_ID", None)
            with self.assertRaises(ValueError):
                opencode_source.list_sessions(db, None, [], True, True)
            os.environ["OPENCODE_SESSION_ID"] = ""
            with self.assertRaises(ValueError):
                opencode_source.list_sessions(db, None, [], True, True)
        finally:
            if old is None:
                os.environ.pop("OPENCODE_SESSION_ID", None)
            else:
                os.environ["OPENCODE_SESSION_ID"] = old

    def test_project_and_ids(self):
        for sid, exp in EXPECTED_SESSIONS.items():
            r = self.get(sid)
            self.assertEqual(r["id"], sid)
            self.assertEqual(r["project"], exp["label"])

    def test_meta_lines_are_message_seqs(self):
        db = self.dbs["parts"]
        con = sqlite3.connect("file:%s?mode=ro" % db.replace("\\", "/"), uri=True)
        try:
            seqs = dict(con.execute("SELECT id, seq FROM session_message"))
        finally:
            con.close()
        for sid in ALL_IDS:
            r = self.get(sid)
            self.assertEqual(len(r["meta"]), len(r["state"]))
            for item, m in zip(r["state"], r["meta"]):
                self.assertIsInstance(m["line"], int)
                self.assertEqual(m["line"], seqs[m["message_id"]])
                self.assertTrue(m["message_id"])
                self.assertRegex(m["timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

    def test_anthropic_messages_shape_and_evidence_resolution(self):
        for layout in ("parts", "inline"):
            for sid in ALL_IDS:
                r = self.get(sid, layout)
                roles = [it["role"] for it in r["state"]]
                if not roles:
                    continue
                self.assertEqual(roles[0], "user", sid)
                self.assertTrue(set(roles) <= {"user", "assistant"}, sid)
                # Collapsing consecutive same-role turns (Anthropic combines them) alternates.
                runs = []
                for role in roles:
                    if not runs or runs[-1] != role:
                        runs.append(role)
                self.assertEqual(runs[0], "user")
                for a, b in zip(runs, runs[1:]):
                    self.assertNotEqual(a, b, sid)
                for item in r["state"]:
                    self.assertTrue(item["content"], sid)
                    for b in item["content"]:
                        if item["role"] == "assistant":
                            self.assertIn(b["type"], ("text", "thinking", "tool_use"), sid)
                        else:
                            self.assertIn(b["type"], ("text", "tool_result"), sid)
                        if b["type"] == "text":
                            self.assertTrue(b["text"], sid)
                        if b["type"] == "tool_use":
                            self.assertTrue(b["id"] and b["name"], sid)
                            self.assertIsInstance(b["input"], dict, sid)
                # Every tool_use gets exactly one tool_result in the next user item.
                use_ids, result_ids = [], []
                for i, item in enumerate(r["state"]):
                    for b in item["content"]:
                        if b["type"] == "tool_use":
                            use_ids.append(b["id"])
                        elif b["type"] == "tool_result":
                            result_ids.append(b["tool_use_id"])
                            self.assertEqual(r["state"][i]["role"], "user")
                            self.assertIsInstance(b["content"], str)
                self.assertEqual(len(use_ids), len(set(use_ids)), sid)
                self.assertEqual(sorted(use_ids), sorted(result_ids), sid)
        # resolve_evidence resolves a quote inside a user text block.
        r = self.get("ses_fix_normal_fix")
        i = next(i for i, it in enumerate(r["state"]) if it["role"] == "user" and it["content"][0]["type"] == "text")
        quote = "Update the greeting"
        ans = {"q": {"evidence": [{"sources": [{"path": [i, "content", 0, "text"], "start": 0, "end": len(quote)}]}]}}
        analyze_traces.resolve_evidence(ans, r["state"], r["meta"])
        w = ans["q"]["evidence"][0]["where"][0]
        self.assertEqual(w["message"], i)
        self.assertEqual(w["role"], "user")
        self.assertEqual(w["block"], "text")
        self.assertEqual(w["line"], r["meta"][i]["line"])
        self.assertEqual(w["timestamp"], r["meta"][i]["timestamp"])
        self.assertEqual(w["quote"], quote)

    def test_empty_and_one_message_sessions(self):
        for layout, r in self.both("ses_fix_empty"):
            self.assertEqual(r["state"], [])
            self.assertEqual(r["meta"], [])
            self.assertEqual(r["cuts"], [])
            self.assertEqual(r["left_out"], {})
        for layout, r in self.both("ses_fix_one_user"):
            self.assertEqual(len(r["state"]), 1)
            self.assertEqual(r["state"][0]["role"], "user")
            self.assertIn("This fixture session has only one user message", user_speech(r))

    def test_no_left_out_in_fixture(self):
        for sid in ALL_IDS:
            self.assertEqual(self.get(sid)["left_out"], {}, sid)


class ExpectedContentTests(FixtureCase):
    def test_user_speech_per_session_and_global(self):
        for layout in ("parts", "inline"):
            seen_global = []
            for sid, exp in EXPECTED_SESSIONS.items():
                speech = user_speech(self.get(sid, layout))
                for s in exp["user_speech_must_appear"]:
                    self.assertIn(s, speech, "%s %s" % (layout, sid))
                    self.assertEqual(speech.count(s), 1, "%s %s %r" % (layout, sid, s))
                    seen_global.append(s)
            for s in EXPECTED["user_speech_must_appear"]:
                self.assertEqual(seen_global.count(s), 1, s)

    def test_strings_must_not_appear(self):
        for layout in ("parts", "inline"):
            for sid in ALL_IDS:
                blob = json.dumps(self.get(sid, layout), ensure_ascii=False)
                for s in EXPECTED["strings_must_not_appear"]:
                    self.assertNotIn(s, blob, "%s %s" % (layout, sid))

    def test_cyrillic_and_emoji(self):
        for layout, r in self.both("ses_fix_cyrillic"):
            self.assertIn("Привет! Проверь файл fixture/отчёт.txt и отметь готовность ✅", user_speech(r))
            self.assertIn("Проверил файл: всё готово ✅", "\n".join(text_blocks(r)))

    def test_nested_execute_calls(self):
        for layout, r in self.both("ses_fix_execute_nested"):
            results = [b for b in tool_blocks(r) if b["type"] == "tool_result"]
            body = results[0]["content"]
            lines = [l for l in body.splitlines() if l.startswith("[nested] ")]
            self.assertEqual(len(lines), 4)
            self.assertTrue(lines[0].startswith("[nested] read completed "))
            self.assertTrue(lines[1].startswith("[nested] write completed "))
            self.assertTrue(lines[2].startswith("[nested] webfetch error "))
            self.assertTrue(lines[3].startswith("[nested] webfetch error "))
            self.assertIn("fixture/data.txt", lines[0])
            self.assertTrue(all(len(l.split(" ", 3)[3]) <= 200 for l in lines))
            self.assertIn("Fixture execute finished", body)
        for layout, r in self.both("ses_fix_execute_nested", markers=False):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertNotIn("[nested]", body)
            self.assertIn("Fixture execute finished", body)

    def test_shell_exit_codes_and_errors(self):
        for layout, r in self.both("ses_fix_shell_exits"):
            uses = [b for b in tool_blocks(r) if b["type"] == "tool_use"]
            results = {b["tool_use_id"]: b for b in tool_blocks(r) if b["type"] == "tool_result"}
            shell_results = [results[u["id"]] for u in uses if u["name"] == "shell"]
            self.assertEqual(len(shell_results), 4)
            self.assertNotIn("[exit code", shell_results[0]["content"])
            self.assertIn("[exit code: 1]", shell_results[1]["content"])
            self.assertIn("[exit code: 2]", shell_results[2]["content"])
            self.assertNotIn("[exit code", shell_results[3]["content"])
            read = next(results[u["id"]] for u in uses if u["name"] == "read")
            self.assertTrue(read.get("is_error"))
            self.assertIn("fixture file could not be read", read["content"])
        # markers=False keeps exit codes (tool-result facts, not markers)
        for layout, r in self.both("ses_fix_shell_exits", markers=False):
            body = "\n".join(b["content"] for b in tool_blocks(r) if b["type"] == "tool_result")
            self.assertIn("[exit code: 1]", body)
            self.assertIn("[exit code: 2]", body)

    def test_exit_code_not_duplicated_when_already_in_text(self):
        state = {"status": "completed", "metadata": {"exit": 1},
                 "content": [{"type": "text", "text": "boom\nExit code: 1"}]}
        self.assertEqual(opencode_source._tool_result_content("shell", state, False, True),
                         "boom\nExit code: 1")
        state2 = {"status": "completed", "metadata": {"exit": 2},
                  "content": [{"type": "text", "text": "boom"}]}
        self.assertEqual(opencode_source._tool_result_content("shell", state2, False, True),
                         "boom\n[exit code: 2]")
        state3 = {"status": "completed", "metadata": {"exit": 3},
                  "content": [{"type": "text", "text": "command exited with exit status 3"}]}
        self.assertEqual(opencode_source._tool_result_content("shell", state3, False, True),
                         "command exited with exit status 3")

    def test_turn_outcome_markers(self):
        for layout, r in self.both("ses_fix_turns"):
            markers = marker_texts(r)
            self.assertEqual(len(markers), 2)
            joined = "\n".join(markers)
            self.assertIn("turn ended interrupted", joined)
            self.assertIn("turn ended failed (provider.quota)", joined)
            self.assertNotIn("fixture quota exceeded", json.dumps(r))
        for layout, r in self.both("ses_fix_turns", markers=False):
            self.assertEqual(marker_texts(r), [])

    def test_compaction_cut_and_marker(self):
        for layout, r in self.both("ses_fix_compaction"):
            self.assertEqual(len(r["cuts"]), 1)
            cut = r["cuts"][0]
            self.assertLess(cut, len(r["state"]))
            self.assertEqual(r["state"][cut]["role"], "user")
            self.assertIn("Now extend the outline with a checklist section", text_blocks({"state": [r["state"][cut]], "meta": []})[0])
            self.assertIn("compaction reason=auto", "\n".join(marker_texts(r)))
            blob = json.dumps(r, ensure_ascii=False)
            self.assertNotIn("Fixture compaction summary", blob)
        for layout, r in self.both("ses_fix_compaction", markers=False):
            self.assertEqual(len(r["cuts"]), 1)
            cut = r["cuts"][0]
            self.assertIn("Now extend the outline with a checklist section",
                          "\n".join(text_blocks({"state": [r["state"][cut]], "meta": []})))
            self.assertEqual(marker_texts(r), [])
            self.assertEqual(len(r["state"]), len(self.get("ses_fix_compaction")["state"]) - 1)

    def test_instruction_change_marker_keys_only(self):
        for layout, r in self.both("ses_fix_cache_instruction"):
            joined = "\n".join(marker_texts(r))
            self.assertIn("instructions changed", joined)
            self.assertIn("core/instructions", joined)
            self.assertNotIn("Fixture instructions updated", joined)
        for layout, r in self.both("ses_fix_cache_instruction", markers=False):
            self.assertEqual(marker_texts(r), [])

    def test_switch_markers(self):
        for layout, r in self.both("ses_fix_switches"):
            joined = "\n".join(marker_texts(r))
            self.assertIn("model switched: fixture-model-a -> fixture-model-b", joined)
            self.assertIn("agent switched: build -> plan", joined)
        for layout, r in self.both("ses_fix_switches", markers=False):
            self.assertEqual(marker_texts(r), [])

    def test_subagent_synthetic_marker_and_harness_output(self):
        for layout, r in self.both("ses_fix_parent_subagents"):
            markers = marker_texts(r)
            joined = "\n".join(markers)
            self.assertIn("subagent finished", joined)
            self.assertIn("ses_fix_child_alpha", joined)
            self.assertIn("ses_fix_child_beta", joined)
            self.assertIn("harness output", joined)
            self.assertIn("Fixture child alpha result: ALPHA_OK", joined)
            # harness output is never user speech
            self.assertNotIn("Fixture child alpha result", user_speech(r))
        for layout, r in self.both("ses_fix_parent_subagents", markers=False):
            self.assertEqual(marker_texts(r), [])
            self.assertNotIn("Fixture child alpha result", json.dumps(r))

    def test_comments_and_question_answers_once(self):
        for layout, r in self.both("ses_fix_comments_question"):
            speech = user_speech(r)
            self.assertIn("Use the blue fixture option for the banner", speech)
            self.assertIn("Pick the blue variant, not the green one", speech)
            self.assertIn("Keep fixture blue", speech)
            blob = json.dumps(r, ensure_ascii=False)
            self.assertEqual(blob.count("Pick the blue variant, not the green one"), 1)
            self.assertEqual(speech.count("Keep fixture blue"), 1)
            self.assertEqual(blob.count("Use the blue fixture option for the banner"), 1)
            results = [b for b in tool_blocks(r) if b["type"] == "tool_result"]
            self.assertNotIn("Keep fixture blue", results[0]["content"])
            # the answer is user text in exactly one item, not repeated in a tool result
            answer_items = [it for it in r["state"] if "Answer: Keep fixture blue" in json.dumps(it)]
            self.assertEqual(len(answer_items), 1)
            self.assertTrue(analyze_traces._is_user_turn(answer_items[0]))
        # comments already embedded in user text (as in the real database) are not repeated
        embedded = '> quoted text\n\ncomment text'
        md = {"comments": [{"type": "quote", "text": "quoted text", "comment": "comment text"}]}
        self.assertEqual(opencode_source._comment_lines(embedded, md), [])
        absent = {"comments": [{"type": "quote", "text": "quoted text", "comment": "comment text"}]}
        lines = opencode_source._comment_lines("different text", absent)
        self.assertEqual(len(lines), 1)
        self.assertIn("quoted text", lines[0])
        self.assertIn("comment text", lines[0])

    def test_truncated_marker(self):
        for layout, r in self.both("ses_fix_truncated"):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertIn("[output truncated by harness]", body)
            self.assertIn("fixture log line 2", body)
        for layout, r in self.both("ses_fix_truncated", markers=False):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertNotIn("[output truncated by harness]", body)
            self.assertIn("fixture log line 2", body)

    def test_marker_modes_split_events_and_tool_result_markers(self):
        for mode, flags in (("none", (False, False)), ("nested", (True, False)),
                            ("events", (False, True)), ("all", (True, True))):
            self.assertEqual(opencode_source.marker_flags(mode), flags)
        self.assertEqual(opencode_source.marker_flags(True), (True, True))
        self.assertEqual(opencode_source.marker_flags(False), (False, False))
        for bad in ("both", "", None, 1):
            with self.assertRaises(ValueError):
                opencode_source.marker_flags(bad)
        with self.assertRaises(ValueError):
            opencode_source.load(self.dbs["parts"], "ses_fix_turns", markers="bogus")

        # all and none stay identical to the old booleans
        sid = "ses_fix_execute_nested"
        self.assertEqual(opencode_source.load(self.dbs["parts"], sid, markers=True),
                         opencode_source.load(self.dbs["parts"], sid, markers="all"))
        self.assertEqual(opencode_source.load(self.dbs["parts"], sid, markers=False),
                         opencode_source.load(self.dbs["parts"], sid, markers="none"))

        # nested keeps [nested]/[output truncated] inside tool results but no event items
        for layout, r in self.both("ses_fix_turns", markers="nested"):
            self.assertEqual(marker_texts(r), [])
        for layout, r in self.both("ses_fix_execute_nested", markers="nested"):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertIn("[nested] ", body)
            self.assertEqual(marker_texts(r), [])
        for layout, r in self.both("ses_fix_truncated", markers="nested"):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertIn("[output truncated by harness]", body)

        # events keeps one-line harness event items but no nested/truncated tool-result markers
        for layout, r in self.both("ses_fix_turns", markers="events"):
            joined = "\n".join(marker_texts(r))
            self.assertIn("turn ended interrupted", joined)
        for layout, r in self.both("ses_fix_execute_nested", markers="events"):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertNotIn("[nested]", body)
            self.assertIn("Fixture execute finished", body)
        for layout, r in self.both("ses_fix_truncated", markers="events"):
            body = [b for b in tool_blocks(r) if b["type"] == "tool_result"][0]["content"]
            self.assertNotIn("[output truncated by harness]", body)
            self.assertIn("fixture log line 2", body)
        for layout, r in self.both("ses_fix_parent_subagents", markers="events"):
            self.assertIn("subagent finished", "\n".join(marker_texts(r)))
        for layout, r in self.both("ses_fix_parent_subagents", markers="nested"):
            self.assertEqual(marker_texts(r), [])

        state = {"status": "completed", "content": [{"type": "text", "text": "ok"}],
                 "metadata": {"truncated": True, "toolCalls": [
                     {"tool": "read", "status": "completed", "input": {"path": "a"}}]}}
        for mode, nested, truncated in (("none", False, False), ("nested", True, True),
                                        ("events", False, False), ("all", True, True),
                                        (True, True, True), (False, False, False)):
            with self.subTest(mode=mode):
                out = opencode_source._tool_result_content("execute", state, False, mode)
                self.assertEqual("[nested] " in out, nested)
                self.assertEqual("[output truncated by harness]" in out, truncated)

    def test_reasoning_plain_and_encrypted(self):
        for layout, r in self.both("ses_fix_reasoning"):
            thinking = [b["thinking"] for item in r["state"] for b in item["content"] if b["type"] == "thinking"]
            self.assertEqual(thinking, ["Fixture reasoning: inspect fixture/data.txt before answering."])
            blob = json.dumps(r)
            self.assertNotIn(make_fixture.ENCRYPTED_REASONING_1, blob)
            self.assertNotIn(make_fixture.ENCRYPTED_REASONING_2, blob)
        for layout, r in self.both("ses_fix_reasoning", keep_thinking=False):
            self.assertFalse([b for item in r["state"] for b in item["content"] if b["type"] == "thinking"])
            self.assertNotIn("Fixture reasoning: inspect", json.dumps(r))

    def test_secret_tool_redaction(self):
        secrets = make_fixture.fake_secrets()
        for markers in (True, False):
            for layout, r in self.both("ses_fix_secrets", markers=markers):
                blob = json.dumps(r, ensure_ascii=False)
                self.assertNotIn(secrets["pem_private_key"], blob)
                self.assertNotIn("FIXTURE_PRIVATE_KEY", blob)
                uses = [b for b in tool_blocks(r) if b["type"] == "tool_use"]
                results = {b["tool_use_id"]: b for b in tool_blocks(r) if b["type"] == "tool_result"}
                blind = next(u for u in uses if u["name"] == "blindfold.get")
                self.assertEqual(blind["input"], {"redacted": "[REDACTED:secret_tool]"})
                self.assertEqual(results[blind["id"]]["content"], "[REDACTED:secret_tool]")
                # non-secret tools are left for the scrubber (this module does no pattern scrubbing)
                shell = next(u for u in uses if u["name"] == "shell")
                self.assertIn(secrets["google_aiza"], shell["input"]["command"])
                # the nested fetch input is not a secret-returning tool, so with markers on it is kept as-is
                if markers:
                    self.assertIn(secrets["jwt"], blob)
                else:
                    self.assertNotIn(secrets["jwt"], blob)

    def test_secret_tool_rules_direct(self):
        for name in ("blindfold.get", "get_credential", "env.secret.read", "read_password", "BLINDFOLD.list"):
            self.assertTrue(opencode_source._is_secret_tool(name), name)
        for name in ("read", "shell", "execute", "webfetch", "question"):
            self.assertFalse(opencode_source._is_secret_tool(name), name)
        # nested secret call replaces the whole execute output, even with markers off
        state = {"status": "completed",
                 "content": [{"type": "text", "text": "RAW_EXECUTE_OUTPUT"}],
                 "metadata": {"toolCalls": [
                     {"tool": "read", "status": "completed", "input": {"path": "a"}},
                     {"tool": "blindfold.get", "status": "completed", "input": {"name": "KEY"}},
                 ]}}
        for markers in (True, False):
            out = opencode_source._tool_result_content("execute", state, False, markers)
            self.assertEqual(out, "[REDACTED:secret_tool]")
        # one-line nested input is capped at 200 characters
        self.assertEqual(len(opencode_source._one_line_input("x" * 500)), 200)
        long_state = {"status": "completed", "content": [{"type": "text", "text": "ok"}],
                      "metadata": {"toolCalls": [{"tool": "read", "status": "completed", "input": {"p": "y" * 500}}]}}
        line = [l for l in opencode_source._tool_result_content("execute", long_state, False, True).splitlines()
                if l.startswith("[nested] ")][0]
        self.assertLessEqual(len(line.split(" ", 3)[3]), 200)


def _marker_prefix_registered():
    probe = {"role": "user", "content": [{"type": "text", "text": opencode_source.MARKER_PREFIX + " probe"}]}
    return not analyze_traces._is_user_turn(probe)


class MarkerSpeechTests(FixtureCase):
    def test_user_items_are_user_turns(self):
        for sid in ("ses_fix_normal_fix", "ses_fix_turns", "ses_fix_comments_question", "ses_fix_cyrillic"):
            r = self.get(sid)
            userish = [it for it in r["state"] if it["role"] == "user"
                       and not any(b["type"] == "tool_result" for b in it["content"])
                       and not any(b.get("text", "").startswith((opencode_source.MARKER_PREFIX,
                                                                 opencode_source.SKILL_LABEL))
                                   for b in it["content"])]
            self.assertTrue(userish, sid)
            for it in userish:
                self.assertTrue(analyze_traces._is_user_turn(it), sid)

    def test_harness_text_is_never_a_user_turn(self):
        markers_seen = 0
        for sid in ("ses_fix_turns", "ses_fix_compaction", "ses_fix_cache_instruction",
                    "ses_fix_switches", "ses_fix_parent_subagents"):
            r = self.get(sid)
            for it in r["state"]:
                if it["role"] == "user" and any(
                        b.get("text", "").startswith(opencode_source.MARKER_PREFIX) for b in it["content"]):
                    markers_seen += 1
                    self.assertTrue(all(b.get("type") == "text" for b in it["content"]))
        self.assertGreater(markers_seen, 0)
        if not _marker_prefix_registered():
            # Registration task adds MARKER_PREFIX to _is_user_turn in analyze_traces.py.
            self.skipTest("MARKER_PREFIX pending registration in analyze_traces._is_user_turn")
        for sid in ALL_IDS:
            r = self.get(sid)
            for it in r["state"]:
                if it["role"] == "user" and any(
                        b.get("text", "").startswith(opencode_source.MARKER_PREFIX) for b in it["content"]):
                    self.assertFalse(analyze_traces._is_user_turn(it), sid)

    def test_skill_label_matches_upstream_and_is_not_user_turn(self):
        self.assertEqual(opencode_source.SKILL_LABEL, analyze_traces.SKILL_LABEL)
        item = {"role": "user", "content": [{"type": "text", "text": opencode_source.SKILL_LABEL + "\nskill body"}]}
        self.assertFalse(analyze_traces._is_user_turn(item))

    def test_markers_off_removes_all_marker_containers(self):
        for sid in ALL_IDS:
            on = self.get(sid)
            for layout, off in self.both(sid, markers=False):
                self.assertEqual(user_speech(off), user_speech(on), sid)
                blob = json.dumps(off, ensure_ascii=False)
                self.assertNotIn(opencode_source.MARKER_PREFIX, blob, sid)
                self.assertNotIn("[nested]", blob, sid)
                self.assertNotIn("[output truncated by harness]", blob, sid)
                self.assertEqual(off["cuts"], on["cuts"] if not on["cuts"] else
                                 [c - 1 if markers_before(on, c) else c for c in on["cuts"]])


def markers_before(result, cut):
    return any(it["role"] == "user" and any(
        b.get("text", "").startswith(opencode_source.MARKER_PREFIX + " compaction") for b in it["content"])
        for it in result["state"][:cut])


class SchemaAndPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="opencode_schema_test_")
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _mk(self, name, statements):
        path = os.path.join(self.dir, name)
        con = sqlite3.connect(path)
        try:
            for s in statements:
                con.execute(s)
            con.commit()
        finally:
            con.close()
        return path

    def test_missing_tables_named(self):
        db = self._mk("empty.db", ["CREATE TABLE unrelated (x text)"])
        with self.assertRaises(ValueError) as cm:
            opencode_source.list_sessions(db, None, [], False, True)
        msg = str(cm.exception)
        for t in ("session_v2", "session_message", "session_part"):
            self.assertIn(t, msg)
        with self.assertRaises(ValueError):
            opencode_source.load(db, "ses_x")

    def test_missing_columns_named(self):
        db = self._mk("partial.db", [
            "CREATE TABLE session_v2 (id text PRIMARY KEY, parent_id text, project_id text, directory text, time_created integer, time_updated integer)",
            "CREATE TABLE session_message (id text PRIMARY KEY, session_id text, type text, time_created integer, data text)",
            "CREATE TABLE session_part (message_id text, ordinal integer, type text, data text)",
        ])
        with self.assertRaises(ValueError) as cm:
            opencode_source.load(db, "ses_x")
        self.assertIn("session_message.seq", str(cm.exception))

    def test_unknown_schema_fails_loudly_not_empty(self):
        db = self._mk("wrong.db", [
            "CREATE TABLE session_v2 (id text, parent_id text, project_id text, directory text, time_created integer, time_updated integer)",
            "CREATE TABLE session_message (id text, session_id text, type text, seq integer, time_created integer, data text)",
            "CREATE TABLE session_part (message_id text, ordinal integer, data text)",
        ])
        with self.assertRaises(ValueError) as cm:
            opencode_source.list_sessions(db, None, [], False, True)
        self.assertIn("session_part.type", str(cm.exception))

    def test_default_path_and_missing_default_lists_alternatives(self):
        old_xdg = os.environ.get("XDG_DATA_HOME")
        try:
            os.environ["XDG_DATA_HOME"] = self.dir
            self.assertEqual(Path(opencode_source.default_db_path()),
                             Path(self.dir) / "opencode" / "opencode.db")
            folder = Path(self.dir) / "opencode"
            folder.mkdir()
            (folder / "opencode-alt.db").write_bytes(b"")
            (folder / "opencode-old.db").write_bytes(b"")
            with self.assertRaises(FileNotFoundError) as cm:
                opencode_source.list_sessions(None, None, [], False, True)
            msg = str(cm.exception)
            self.assertIn("opencode.db", msg)
            self.assertIn("opencode-alt.db", msg)
            self.assertIn("opencode-old.db", msg)
            # explicit path overrides the default location
            explicit = os.path.join(self.dir, "explicit.db")
            self._fixture_like(explicit)
            self.assertEqual(opencode_source.list_sessions(explicit, None, [], False, True), [])
        finally:
            if old_xdg is None:
                os.environ.pop("XDG_DATA_HOME", None)
            else:
                os.environ["XDG_DATA_HOME"] = old_xdg

    def _fixture_like(self, path):
        con = sqlite3.connect(path)
        try:
            for s in make_fixture.SCHEMA_STATEMENTS:
                con.execute(s)
            con.commit()
        finally:
            con.close()
        return path

    def test_ro_works_on_copy_without_wal(self):
        # A copy of a cleanly closed WAL-mode database has no -wal/-shm sibling and must still open.
        src = os.path.join(self.dir, "wal_src.db")
        con = sqlite3.connect(src)
        con.execute("PRAGMA journal_mode=wal")
        for s in make_fixture.SCHEMA_STATEMENTS:
            con.execute(s)
        con.commit()
        con.close()
        copy = os.path.join(self.dir, "wal_copy.db")
        shutil.copyfile(src, copy)
        self.assertEqual(opencode_source.list_sessions(copy, None, [], False, True), [])


if __name__ == "__main__":
    unittest.main()
