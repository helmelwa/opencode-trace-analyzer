#!/usr/bin/env python3
"""Tests for skills/agent-trace-analyzer/scripts/opencode_stats.py.

The synthetic fixture is generated at test time in a temporary folder for both
layouts (parts and inline); expected values come from tests/expected.json.
"""

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPT = ROOT / "skills" / "agent-trace-analyzer" / "scripts" / "opencode_stats.py"
EXPECTED = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))

sys.path.insert(0, str(HERE))
import make_fixture  # noqa: E402


def run_stats(db, *args):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--db", str(db)] + list(args),
        capture_output=True, encoding="utf-8", timeout=60,
    )
    return proc.returncode, proc.stdout, proc.stderr


SENSITIVE_KEYS = {
    "text", "comment", "command", "url", "path", "prompt", "description", "summary",
    "oldString", "newString", "code", "workdir", "sessionID", "directory", "shellID",
    "keepID", "answers", "content", "data",
}


def _collect_strings(value, out, under_sensitive=False):
    if isinstance(value, str):
        if under_sensitive:
            out.add(value)
        return
    if isinstance(value, list):
        for item in value:
            _collect_strings(item, out, under_sensitive)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            sensitive = under_sensitive or key in SENSITIVE_KEYS or key == "input"
            if key == "instructionDelta" and isinstance(item, dict):
                for delta_value in item.values():
                    _collect_strings(delta_value, out, True)
            else:
                _collect_strings(item, out, sensitive)


def sensitive_strings_from_db(db_path):
    con = sqlite3.connect("file:%s?mode=ro" % Path(db_path).resolve().as_posix(), uri=True)
    strings = set()
    try:
        for (raw,) in con.execute("SELECT data FROM session_message"):
            _collect_strings(json.loads(raw), strings)
        for (raw,) in con.execute("SELECT data FROM session_part"):
            _collect_strings(json.loads(raw), strings)
    finally:
        con.close()
    return strings


class OpenCodeStatsFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="opencode_stats_test_")
        cls.tmp = Path(cls._tmp.name)
        cls.db = {}
        cls.json_text = {}
        cls.data = {}
        cls.md = {}
        for layout in ("parts", "inline"):
            db_path = cls.tmp / ("fixture_%s.db" % layout)
            make_fixture.main([str(db_path), "--layout", layout])
            cls.db[layout] = db_path
            code, out, err = run_stats(db_path, "--json")
            assert code == 0, err
            cls.json_text[layout] = out
            cls.data[layout] = json.loads(out)
            code, out, err = run_stats(db_path)
            assert code == 0, err
            cls.md[layout] = out
        cls.expected_by_id = {s["id"]: s for s in EXPECTED["sessions"]}
        cls.totals = EXPECTED["totals"]
        cls.report = cls.data["parts"]

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    # -- layouts -------------------------------------------------------------

    def test_layouts_identical(self):
        self.assertEqual(self.json_text["parts"], self.json_text["inline"])
        self.assertEqual(self.md["parts"], self.md["inline"])
        self.assertTrue(self.json_text["parts"].strip().startswith("{"))
        self.assertIn("## 1. Scope", self.md["parts"])

    def test_deterministic_rerun(self):
        code, out, err = run_stats(self.db["parts"], "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, self.json_text["parts"])

    # -- section 1: scope, token totals --------------------------------------

    def test_scope_and_message_counts(self):
        scope = self.report["scope"]
        self.assertEqual(scope["sessions"], {
            "root": self.totals["root_session_count"],
            "child": self.totals["child_session_count"],
            "total": self.totals["session_count"],
        })
        self.assertEqual(scope["sessions"]["root"], 15)
        self.assertEqual(scope["sessions"]["child"], 2)
        self.assertEqual(scope["sessions"]["total"], 17)
        self.assertEqual(scope["sessions_with_messages"], 16)
        self.assertEqual(scope["messages"], self.totals["message_count"])
        self.assertEqual(scope["message_counts"], self.totals["message_counts_by_type"])
        self.assertEqual(scope["unknown_message_types"], {})
        self.assertIsNotNone(scope["time_range"]["from_ms"])
        self.assertLessEqual(scope["time_range"]["from_ms"], scope["time_range"]["to_ms"])
        self.assertEqual(scope["time_range"]["since_cutoff_ms"], None)

    def test_token_totals_root_and_child(self):
        scope = self.report["scope"]
        for role in ("root", "child"):
            expected = self.totals["token_totals"][role]
            got = scope["tokens"][role]
            for key in ("input", "output", "reasoning", "cache_read", "cache_write"):
                self.assertEqual(got[key], expected[key], "%s %s" % (role, key))
        # Sessions in each role add up to the role totals.
        steps = {r["steps"] for r in self.report["tokens"]["by_model"]}
        self.assertEqual(sum(r["steps"] for r in self.report["tokens"]["by_model"]), 34)
        self.assertEqual(scope["tokens"]["root"]["steps"] + scope["tokens"]["child"]["steps"], 34)
        self.assertTrue(steps)

    def test_tokens_by_agent_and_model(self):
        tokens = self.report["tokens"]
        by_agent = {r["agent"]: r for r in tokens["by_agent"]}
        self.assertEqual(set(by_agent), {"build", "plan", "\u0444\u0438\u043a\u0441-\u0430\u0433\u0435\u043d\u0442"})
        self.assertEqual(by_agent["build"]["steps"], 32)
        self.assertEqual(by_agent["plan"]["steps"], 1)
        for key in ("input", "output", "reasoning", "cache_read", "cache_write"):
            self.assertEqual(sum(r[key] for r in tokens["by_agent"]),
                             self.totals["token_totals"]["all"][key])
        by_model = {"%s/%s" % (r["provider"], r["model"]): r for r in tokens["by_model"]}
        self.assertEqual(set(by_model), {
            "fixture-provider/fixture-model-a", "fixture-provider/fixture-model-b"})
        model_a = by_model["fixture-provider/fixture-model-a"]
        self.assertEqual(model_a["steps"], 33)
        self.assertEqual(model_a["input"], 28250)
        self.assertEqual(model_a["cache_read"], 108000)
        self.assertEqual(model_a["cache_write"], 39550)
        self.assertEqual(model_a["output"], 5830)
        share = model_a["cached_share"]
        self.assertEqual((share["num"], share["den"]),
                         (108000, 28250 + 108000 + 39550))
        self.assertFalse(by_model["fixture-provider/fixture-model-b"]["steps"] != 1)

    # -- section 3: cache loss -----------------------------------------------

    def test_cache_loss_matches_expected(self):
        loss = self.report["cache_loss"]
        self.assertEqual(loss["total_losses"], self.totals["cache_loss_step_count"])
        self.assertEqual(loss["judged_steps"], 34)
        self.assertEqual(loss["skipped_zero_token_steps"], 0)
        self.assertEqual(loss["rule"], EXPECTED["cache_loss_rule"])
        expected = EXPECTED["cache_loss_steps"]
        self.assertEqual(len(loss["items"]), len(expected))
        item = loss["items"][0]
        for key in ("session", "assistant_message_id", "previous_assistant_message_id",
                    "cache_read", "previous_prompt"):
            self.assertEqual(item[key], expected[0][key], key)
        self.assertEqual(item["cause"], "instruction_change")
        self.assertEqual(item["changed_keys"], ["core/instructions"])
        causes = {c["cause"]: c for c in loss["by_cause"]}
        self.assertEqual(causes["instruction_change"]["losses"], 1)
        self.assertEqual(causes["instruction_change"]["changed_keys"], {"core/instructions": 1})
        for cause in ("model_or_agent_switch", "gap_ge_55min", "none"):
            self.assertEqual(causes[cause]["losses"], 0)
        providers = {p["provider"]: p for p in loss["by_provider"]}
        row = providers["fixture-provider"]
        self.assertEqual(row["judged_steps"], 34)
        self.assertEqual(row["skipped_zero_token_steps"], 0)
        self.assertEqual(row["losses"], 1)
        self.assertEqual(row["uncached_tokens"], 2500)
        self.assertEqual((row["rate"]["num"], row["rate"]["den"]), (1, 34))
        self.assertEqual((loss["rate"]["num"], loss["rate"]["den"]), (1, 34))

    def test_compaction_outside_cache_loss(self):
        # The compaction session resets the previous step: no loss there.
        sessions = {it["session"] for it in self.report["cache_loss"]["items"]}
        self.assertEqual(sessions, {"ses_fix_cache_instruction"})

    # -- section 4: compactions ----------------------------------------------

    def test_compactions(self):
        compactions = self.report["compactions"]
        self.assertEqual(compactions["count"], self.totals["compaction_count"])
        expected_tokens = self.totals["compaction_tokens"][0]
        for key in ("input", "output", "reasoning", "cache_read", "cache_write"):
            self.assertEqual(compactions["tokens"][key], expected_tokens[key], key)
        self.assertEqual(len(compactions["by_model_reason"]), 1)
        row = compactions["by_model_reason"][0]
        self.assertEqual((row["provider"], row["model"], row["reason"]),
                         ("fixture-provider", "fixture-model-a", "auto"))
        self.assertEqual(row["count"], 1)
        self.assertEqual(row["uncached_input"], 3000)
        self.assertEqual(row["cache_read"], 500)
        self.assertEqual(row["output"], 800)

    # -- section 5: tools ----------------------------------------------------

    def test_tools_global(self):
        tools = self.report["tools"]
        self.assertEqual(tools["calls"], self.totals["tool_call_count"])
        self.assertEqual(tools["by_name_status"], self.totals["tool_calls_by_name_status"])
        self.assertEqual(tools["exit_codes"], self.totals["exit_code_counts"])
        self.assertEqual(tools["truncated"], self.totals["truncated_tool_results_count"])
        self.assertEqual(tools["shell_with_exit"], 6)
        self.assertEqual(tools["shell_nonzero"], 3)
        self.assertEqual(tools["shell_missing_exit"], 1)
        self.assertEqual((tools["shell_nonzero_rate"]["num"],
                          tools["shell_nonzero_rate"]["den"]), (3, 6))

    def test_tools_per_agent(self):
        tools = self.report["tools"]
        by_agent = {row["agent"]: row for row in tools["by_agent"]}
        self.assertEqual(set(by_agent), {"build"})
        row = by_agent["build"]
        self.assertEqual(row["calls"], 23)
        self.assertEqual(row["errors"], 1)
        self.assertEqual((row["error_rate"]["num"], row["error_rate"]["den"]), (1, 23))
        self.assertEqual(row["shell_nonzero"], 3)
        self.assertEqual(row["shell_with_exit"], 6)
        self.assertEqual(row["shell_missing_exit"], 1)
        self.assertEqual(row["truncated"], 1)
        # All fixture tool parts run from created+100 to completed+1200 -> 1100 ms.
        self.assertEqual(row["duration_ms"]["n"], 23)
        self.assertEqual(row["duration_ms"]["missing"], 0)
        self.assertEqual(row["duration_ms"]["p50"], 1100)
        self.assertEqual(row["duration_ms"]["p95"], 1100)
        self.assertEqual(row["duration_ms"]["sum"], 23 * 1100)
        self.assertEqual(row["output_chars"]["n"], 22)  # the error part has no content
        self.assertGreater(row["output_chars"]["avg"], 0)
        self.assertGreater(row["output_chars"]["p95"], 0)

    def test_tools_match_per_session_expected(self):
        by_name_status = {}
        for session in EXPECTED["sessions"]:
            for name, statuses in session["tool_calls_by_name_status"].items():
                for status, count in statuses.items():
                    bucket = by_name_status.setdefault(name, {})
                    bucket[status] = bucket.get(status, 0) + count
        self.assertEqual(self.report["tools"]["by_name_status"], by_name_status)

    # -- section 6: nested calls ---------------------------------------------

    def test_nested_calls(self):
        nested = self.report["nested"]
        self.assertEqual(nested["calls"], self.totals["nested_call_count"])
        self.assertEqual(nested["by_tool_status"], self.totals["nested_calls_by_tool_status"])
        by_tool = {row["tool"]: row for row in nested["by_tool"]}
        self.assertEqual(set(by_tool), {"read", "write", "webfetch", "fetch"})
        self.assertEqual(by_tool["webfetch"]["calls"], 2)
        self.assertEqual(by_tool["webfetch"]["errors"], 2)
        self.assertEqual((by_tool["webfetch"]["error_rate"]["num"],
                          by_tool["webfetch"]["error_rate"]["den"]), (2, 2))
        self.assertEqual(by_tool["read"]["errors"], 0)
        repeats = nested["webfetch_repeats"]
        self.assertEqual(repeats["calls_with_url"], 2)
        self.assertEqual(repeats["repeats"], 0)
        self.assertEqual(repeats["after_error"], 0)
        self.assertEqual(repeats["after_success"], 0)
        self.assertEqual(repeats["top_level_webfetch"], 0)
        self.assertEqual(repeats["nested_webfetch"], 2)
        self.assertEqual(repeats["same_script"], 0)
        self.assertEqual(repeats["later_step"], 0)
        self.assertEqual(repeats["sessions_with_webfetch"], 1)
        self.assertEqual(repeats["sessions_with_repeats"], 0)
        self.assertEqual(repeats["same_script"] + repeats["later_step"], repeats["repeats"])

    def test_nested_matches_per_session_expected(self):
        by_tool_status = {}
        for session in EXPECTED["sessions"]:
            for tool, statuses in session["nested_calls_by_tool_status"].items():
                for status, count in statuses.items():
                    bucket = by_tool_status.setdefault(tool, {})
                    bucket[status] = bucket.get(status, 0) + count
        self.assertEqual(self.report["nested"]["by_tool_status"], by_tool_status)

    # -- section 7: outcomes and error types ---------------------------------

    def test_outcomes_and_error_types(self):
        outcomes = self.report["outcomes"]
        self.assertEqual(outcomes["turn_outcomes"], self.totals["turn_outcomes"])
        self.assertEqual(outcomes["turn_outcomes"]["succeeded"], 16)
        self.assertEqual(outcomes["turn_outcomes"]["interrupted"], 1)
        self.assertEqual(outcomes["turn_outcomes"]["failed"], 1)
        self.assertEqual(outcomes["finish"], {"error": 1, "stop": 18, "tool-calls": 15})
        self.assertEqual(outcomes["error_types"], {
            "idle": {"provider.quota": 1},
            "assistant": {"provider.quota": 1},
            "tool": {"tool.execution": 1},
        })
        self.assertEqual((outcomes["failed_turn_rate"]["num"],
                          outcomes["failed_turn_rate"]["den"]), (1, 18))

    def test_turn_outcomes_match_per_session_expected(self):
        counts = {}
        for session in EXPECTED["sessions"]:
            for outcome, count in session["turn_outcomes"].items():
                counts[outcome] = counts.get(outcome, 0) + count
        self.assertEqual(self.report["outcomes"]["turn_outcomes"], counts)

    # -- section 8: latency --------------------------------------------------

    def test_latency(self):
        latency = self.report["latency"]
        by_agent = {row["agent"]: row for row in latency["by_agent"]}
        self.assertEqual(set(by_agent), {"build", "plan", "\u0444\u0438\u043a\u0441-\u0430\u0433\u0435\u043d\u0442"})
        for row in latency["by_agent"]:
            self.assertEqual(row["ttft"], {"n": row["steps"], "missing": 0, "p50": 60, "p95": 60})
            self.assertEqual(row["duration"], {"n": row["steps"], "missing": 0,
                                               "p50": 1500, "p95": 1500})
        self.assertEqual(sum(r["steps"] for r in latency["by_agent"]), 34)
        by_model = {"%s/%s" % (r["provider"], r["model"]): r for r in latency["by_model"]}
        self.assertEqual(by_model["fixture-provider/fixture-model-a"]["steps"], 33)
        self.assertEqual(by_model["fixture-provider/fixture-model-b"]["steps"], 1)

    # -- section 9: rate limits ----------------------------------------------

    def test_rate_limits(self):
        rl = self.report["rate_limits"]
        self.assertEqual(rl["records"], self.totals["rate_limit_records"])
        self.assertEqual(len(rl["by_type"]), 1)
        row = rl["by_type"][0]
        self.assertEqual(row["type"], "five_hour")
        self.assertEqual(row["count"], 1)
        self.assertEqual(row["latest_status"], "allowed")
        self.assertEqual(row["latest_resets_at_ms"], 1760000000000 + 3600000)
        self.assertNotIn("unifiedWindows", json.dumps(rl))

    # -- privacy -------------------------------------------------------------

    def test_no_fixture_text_or_secrets_in_output(self):
        sensitive = sensitive_strings_from_db(self.db["parts"])
        for value in EXPECTED["strings_must_not_appear"]:
            sensitive.add(value)
        for value in EXPECTED["user_speech_must_appear"]:
            sensitive.add(value)
        secrets = make_fixture.fake_secrets()
        self.assertEqual(set(secrets), set(EXPECTED["secrets_to_redact"]))
        sensitive.update(secrets.values())
        # Public names that legitimately appear in statistics.
        allowed = {make_fixture.MODEL_A["id"], make_fixture.MODEL_B["id"], make_fixture.PROVIDER,
                   make_fixture.AGENT_BUILD, make_fixture.AGENT_PLAN, make_fixture.AGENT_CYRILLIC}
        allowed.update(self.totals["tool_calls_by_name_status"])
        allowed.update(self.totals["nested_calls_by_tool_status"])
        # Ignore short enum-like tokens that legitimately appear in statistics.
        sensitive = {s for s in sensitive if len(s) >= 6 and s not in allowed}
        self.assertGreater(len(sensitive), 50)
        for layout in ("parts", "inline"):
            for output in (self.md[layout], self.json_text[layout]):
                for value in sensitive:
                    self.assertNotIn(value, output,
                                     "private fixture string leaked: %r" % value[:24])
                self.assertNotIn("INSTRUCTION_BODY_MUST_NOT_APPEAR", output)
        for value in secrets.values():
            self.assertNotIn(value, self.md["parts"])
            self.assertNotIn(value, self.json_text["parts"])
        # Session ids only in the JSON cache-loss items, never in Markdown.
        self.assertNotIn("ses_fix_", self.md["parts"])
        self.assertNotIn("msg_fix_", self.md["parts"])
        self.assertIn("n too small", self.md["parts"])
        self.assertIn("judged steps", self.md["parts"])
        self.assertIn("Skipped zero-token steps", self.md["parts"])

    def test_json_contains_only_expected_id_fields(self):
        # Only cache-loss items carry session/message ids in the default JSON.
        raw = self.json_text["parts"]
        self.assertIn("msg_fix_cache_instruction_006", raw)
        self.assertEqual(raw.count("ses_fix_cache_instruction"), 1)  # the one cache-loss item
        self.assertNotIn("ses_fix_secrets", raw)

    def test_read_only_and_ignores_secret_tables(self):
        db_path = self.tmp / "trap.db"
        make_fixture.main([str(db_path), "--layout", "parts"])
        con = sqlite3.connect(str(db_path))
        try:
            con.execute("CREATE TABLE credential (id text, value text)")
            con.execute("INSERT INTO credential VALUES ('c1', 'TRAP_CREDENTIAL_VALUE')")
            con.execute("CREATE TABLE env_secret (key text, value text)")
            con.execute("INSERT INTO env_secret VALUES ('K', 'TRAP_ENV_SECRET_VALUE')")
            con.execute("CREATE TABLE account (id text, name text)")
            con.execute("INSERT INTO account VALUES ('a1', 'TRAP_ACCOUNT_VALUE')")
            con.execute("CREATE TABLE control_account (id text, name text)")
            con.execute("INSERT INTO control_account VALUES ('a2', 'TRAP_CONTROL_VALUE')")
            con.commit()
        finally:
            con.close()
        before = hashlib.sha256(db_path.read_bytes()).hexdigest()
        code, out, err = run_stats(db_path, "--json")
        self.assertEqual(code, 0, err)
        code2, md2, err2 = run_stats(db_path)
        self.assertEqual(code2, 0, err2)
        after = hashlib.sha256(db_path.read_bytes()).hexdigest()
        self.assertEqual(before, after)
        for trap in ("TRAP_CREDENTIAL_VALUE", "TRAP_ENV_SECRET_VALUE",
                     "TRAP_ACCOUNT_VALUE", "TRAP_CONTROL_VALUE"):
            self.assertNotIn(trap, out)
            self.assertNotIn(trap, md2)
        self.assertEqual(after, hashlib.sha256(db_path.read_bytes()).hexdigest())
        self.assertFalse((self.tmp / "trap.db-wal").exists())

    def test_zero_token_step_is_skipped(self):
        for layout in ("parts", "inline"):
            dst = self.tmp / ("zero_step_%s.db" % layout)
            shutil.copyfile(self.db[layout], dst)
            con = sqlite3.connect(str(dst))
            try:
                rows = con.execute(
                    "SELECT id, session_id, seq, time_created FROM session_message "
                    "WHERE session_id = 'ses_fix_normal_fix' AND type = 'assistant' "
                    "ORDER BY time_created, seq").fetchall()
                self.assertEqual(len(rows), 3)
                a1 = rows[0]
                a2 = rows[1]
                self.assertLess(a1[3] + 1, a2[3])
                t = a1[3] + 1
                data = {
                    "agent": "build", "content": [], "cost": 0, "finish": "error",
                    "model": {"id": "fixture-model-a", "providerID": "fixture-provider",
                              "variant": "standard"},
                    "time": {"created": t},
                    "tokens": {"input": 0, "output": 0, "reasoning": 0,
                               "cache": {"read": 0, "write": 0}},
                    "error": {"type": "provider.transport", "message": "fixture injected zero"},
                }
                con.execute(
                    "INSERT INTO session_message (id, session_id, type, seq, time_created, "
                    "time_updated, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("msg_fix_injected_zero", a1[1], "assistant", a1[2], t, t,
                     json.dumps(data, sort_keys=True)))
                con.commit()
            finally:
                con.close()
            code, out, err = run_stats(dst, "--json")
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            loss = report["cache_loss"]
            self.assertEqual(loss["skipped_zero_token_steps"], 1)
            self.assertEqual(loss["judged_steps"], 34)
            self.assertEqual(loss["total_losses"], 1)
            self.assertEqual([it["assistant_message_id"] for it in loss["items"]],
                             ["msg_fix_cache_instruction_006"])
            self.assertNotIn("ses_fix_normal_fix",
                             [it["session"] for it in loss["items"]])
            provider = loss["by_provider"][0]
            self.assertEqual(provider["provider"], "fixture-provider")
            self.assertEqual(provider["judged_steps"], 34)
            self.assertEqual(provider["skipped_zero_token_steps"], 1)
            self.assertEqual(provider["losses"], 1)
            self.assertEqual((provider["rate"]["num"], provider["rate"]["den"]), (1, 34))
            # Token totals and the step count of section 2 still include the step.
            self.assertEqual(report["scope"]["tokens"]["root"]["input"], 26800)
            by_agent = {r["agent"]: r for r in report["tokens"]["by_agent"]}
            self.assertEqual(by_agent["build"]["steps"], 33)
            self.assertEqual(report["scope"]["message_counts"]["assistant"], 35)
            code, md, err = run_stats(dst)
            self.assertEqual(code, 0, err)
            self.assertIn("Skipped zero-token steps", md)
            self.assertIn("1/34 judged steps", md)
            self.assertIn("Skipped zero-token steps (prompt = 0, not judged, not the previous step): 1", md)

    # -- options -------------------------------------------------------------

    def test_since_empty(self):
        code, out, err = run_stats(self.db["parts"], "--since", "1h", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["scope"]["sessions"], {"root": 0, "child": 0, "total": 0})
        self.assertEqual(report["scope"]["messages"], 0)
        self.assertEqual(report["cache_loss"]["total_losses"], 0)
        self.assertEqual(report["cache_loss"]["judged_steps"], 0)
        self.assertEqual(report["cache_loss"]["skipped_zero_token_steps"], 0)
        self.assertIsNone(report["cache_loss"]["rate"]["value"])
        self.assertTrue(report["cache_loss"]["rate"]["low_n"])
        self.assertEqual(report["tools"]["calls"], 0)
        self.assertEqual(report["latency"]["by_agent"], [])
        self.assertEqual(report["rate_limits"]["records"], 0)
        code, md, err = run_stats(self.db["parts"], "--since", "1h")
        self.assertEqual(code, 0, err)
        self.assertIn("n too small", md)

    def test_since_units_and_validation(self):
        code, _, err = run_stats(self.db["parts"], "--since", "2w", "--json")
        self.assertEqual(code, 0, err)
        code, out, err = run_stats(self.db["parts"], "--since", "2w", "--json")
        self.assertEqual(json.loads(out)["scope"]["messages"], 0)
        code, _, err = run_stats(self.db["parts"], "--since", "week")
        self.assertNotEqual(code, 0)
        self.assertIn("--since", err)

    def test_agent_filter(self):
        code, out, err = run_stats(self.db["parts"], "--agent", "plan", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["scope"]["sessions"]["total"], 1)
        self.assertEqual([r["agent"] for r in report["tokens"]["by_agent"]], ["plan"])
        self.assertEqual(report["scope"]["tokens"]["root"]["input"], 700)
        self.assertEqual(report["scope"]["tokens"]["root"]["cache_read"], 3000)
        self.assertEqual(report["scope"]["tokens"]["root"]["steps"], 1)
        self.assertEqual(report["tools"]["calls"], 0)
        self.assertEqual(report["cache_loss"]["total_losses"], 0)

    def test_model_filter(self):
        code, out, err = run_stats(self.db["parts"], "--model", "fixture-model-b", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["scope"]["sessions"]["total"], 1)
        self.assertEqual([r["model"] for r in report["tokens"]["by_model"]], ["fixture-model-b"])
        self.assertEqual(report["scope"]["tokens"]["root"]["input"], 700)
        code, out, err = run_stats(
            self.db["parts"], "--model", "FIXTURE-PROVIDER/FIXTURE-MODEL-A", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["scope"]["sessions"]["total"], 15)
        self.assertEqual(report["scope"]["tokens"]["root"]["steps"], 29)
        self.assertEqual(report["scope"]["tokens"]["child"]["steps"], 4)

    def test_by_session_short_ids(self):
        code, out, err = run_stats(self.db["parts"], "--by-session", "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        rows = report["sessions"]
        self.assertEqual(len(rows), 17)
        ids = [row["id"] for row in rows]
        self.assertEqual(len(set(ids)), 17)
        full_ids = [s["id"] for s in EXPECTED["sessions"]]
        for short in ids:
            self.assertTrue(any(full.startswith(short) for full in full_ids), short)
            self.assertLessEqual(len(short), 16)
        by_role = {}
        for row in rows:
            by_role[row["role"]] = by_role.get(row["role"], 0) + 1
        self.assertEqual(by_role, {"root": 15, "child": 2})
        child_a = next(r for r in rows if r["id"] == "ses_fix_child_a")
        self.assertEqual(child_a["role"], "child")
        self.assertEqual(child_a["outcome"], "succeeded")
        cache = next(r for r in rows if r["id"] == "ses_fix_cach")
        self.assertEqual(cache["cache_loss_steps"], 1)
        code, md, err = run_stats(self.db["parts"], "--by-session")
        self.assertEqual(code, 0, err)
        self.assertIn("ses_fix_child_a", md)
        self.assertIn("ses_fix_child_b", md)
        self.assertNotIn("ses_fix_child_alpha", md)

    # -- errors --------------------------------------------------------------

    def test_missing_database(self):
        code, out, err = run_stats(self.tmp / "does_not_exist.db")
        self.assertNotEqual(code, 0)
        self.assertIn("not found", err)

    def test_missing_table_and_column_errors(self):
        empty = self.tmp / "empty.db"
        con = sqlite3.connect(str(empty))
        con.execute("CREATE TABLE unrelated (x integer)")
        con.commit()
        con.close()
        code, out, err = run_stats(empty)
        self.assertNotEqual(code, 0)
        self.assertIn("database is missing table session_v2", err)

        broken = self.tmp / "broken.db"
        con = sqlite3.connect(str(broken))
        con.execute("CREATE TABLE session_v2 (id text PRIMARY KEY)")
        con.execute("CREATE TABLE session_message (id text PRIMARY KEY, session_id text, "
                    "type text, seq integer, time_created integer, data text)")
        con.execute("CREATE TABLE session_part (message_id text, ordinal integer, type text, "
                    "data text)")
        con.commit()
        con.close()
        code, out, err = run_stats(broken)
        self.assertNotEqual(code, 0)
        self.assertIn("missing column parent_id", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
