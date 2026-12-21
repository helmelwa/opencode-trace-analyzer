"""Tests for the deterministic scrubber and its use by analyze_traces.py.

Secret values are assembled from pieces at call time (fake_secrets() and
extra_secrets() here) so no complete secret-shaped string appears in this file.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, "skills", "agent-trace-analyzer", "scripts")
for _p in (SCRIPTS, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scrub  # noqa: E402
import analyze_traces  # noqa: E402
from make_fixture import fake_secrets  # noqa: E402


def _j(*parts):
    return "".join(parts)


def extra_secrets():
    b = _j("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz0123456789")
    return {
        "sk_proj": _j("sk", "-", "proj-", b, "AbCdEfGhIjKl"),
        "sk_ant": _j("sk", "-", "ant-", "api03-", b, "AbCdEfGh"),
        "sk_underscore": _j("sk", "-", "a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s_t"),
        "xoxp": _j("xox", "p-", "1234567890-", "FixtureSlackAbCdEfGhIjKl"),
        "xapp": _j("xapp-", "1-", "AbCdEfGh", "-", b),
        "lsv2": _j("lsv2_", b, "AbCdEfGh"),
        "tskey": _j("tskey-", "auth-", "k1234567890CNTRL-", "AbCdEfGhIjKlMnOpQrSt"),
        "hf": _j("hf_", b, "AbCdEfGh"),
        "npm": _j("npm_", b, "AbCdEfGh"),
        "glpat": _j("glpat-", b, "AbCdEfGh"),
        "truncated_pem": _j(
            "-----BEGIN ", "OPENSSH ", "PRIVATE ", "KEY-----", "\n",
            "b3BlbnNzaC1rZXktdjEAAAAA", "BAAAAAAAAQAAAAB", "\n", "more-cut-off"),
    }


def all_secrets():
    s = dict(fake_secrets())
    s.update(extra_secrets())
    return s


def contexts(secret):
    return {
        "plain": "before " + secret + " after",
        "start": secret + " trailing words",
        "end": "leading words " + secret,
        "json": json.dumps({"field": secret}),
        "doubly_json_escaped": json.dumps(json.dumps({"field": secret})),
        "shell": _j("sh -c 'echo ", secret, " > /fixture/out.txt'"),
        "cyrillic": _j("привет ", secret, " пока"),
    }


def _escaped(secret):
    return json.dumps(secret)[1:-1]


@contextlib.contextmanager
def env_vars(**kw):
    old = {k: os.environ.get(k) for k in kw}
    try:
        for k, v in kw.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class _Resp:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


def _write_transcript(path, first_text):
    lines = [
        {"type": "user", "timestamp": "2026-01-01T00:00:01Z",
         "message": {"role": "user", "content": first_text}},
        {"type": "assistant", "timestamp": "2026-01-01T00:00:02Z",
         "message": {"id": "m1", "role": "assistant", "content": [{"type": "text", "text": "reply one"}]}},
        {"type": "user", "timestamp": "2026-01-01T00:00:03Z",
         "message": {"role": "user", "content": "second user message"}},
        {"type": "assistant", "timestamp": "2026-01-01T00:00:04Z",
         "message": {"id": "m2", "role": "assistant", "content": [{"type": "text", "text": "reply two"}]}},
    ]
    with open(path, "w", encoding="utf-8") as f:
        for d in lines:
            f.write(json.dumps(d) + "\n")


def _run_main(args, terms_path, urlopen):
    out, err = io.StringIO(), io.StringIO()
    env = dict(os.environ)
    env["OPENROUTER_API_KEY"] = "fixture-not-a-real-key"
    env["TRACE_PRIVATE_TERMS"] = terms_path
    with mock.patch.object(sys, "argv", ["analyze_traces.py"] + args), \
            mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.object(analyze_traces.urllib.request, "urlopen", urlopen), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        analyze_traces.main()
    return out.getvalue(), err.getvalue()


class ScrubSecretsTest(unittest.TestCase):
    def test_every_fake_secret_in_every_context(self):
        for name, secret in all_secrets().items():
            for ctx, text in contexts(secret).items():
                with self.subTest(secret=name, context=ctx):
                    out, counts = scrub.scrub(text)
                    self.assertTrue(counts, "no pattern matched")
                    self.assertNotIn(secret, out)
                    self.assertNotIn(_escaped(secret), out)
                    self.assertEqual(scrub.verify(out), {})
                    self.assertEqual(scrub.verify(out, ()), {})

    def test_secrets_in_dict_keys_and_values(self):
        for name, secret in all_secrets().items():
            with self.subTest(secret=name):
                obj = {secret: "keep", "field": secret, "nested": [{"k": secret}]}
                out, counts = scrub.scrub(obj)
                self.assertTrue(counts)
                payload = json.dumps(out)
                self.assertNotIn(secret, payload)
                self.assertNotIn(_escaped(secret), payload)
                self.assertEqual(scrub.verify(payload), {})
                self.assertEqual(scrub.verify(json.dumps(out, ensure_ascii=False), ()), {})

    def test_extended_patterns(self):
        s = extra_secrets()
        b = _j("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz0123456789")
        aws_secret = _j("wJalrXUtn", "FEMI/K7MDEN", "G/bPxRfiCYEXAMPLEKEY")
        cases = [
            ("sk_proj", s["sk_proj"], s["sk_proj"]),
            ("sk_ant", s["sk_ant"], s["sk_ant"]),
            ("sk_underscore", s["sk_underscore"], s["sk_underscore"]),
            ("authorization_basic", _j("Authorization", ": ", "Basic ", b), b),
            ("authorization_token", _j("Authorization", ": ", "Token ", b), b),
            ("authorization_custom", _j("Authorization", ": ", "CustomScheme ", b), b),
            ("cookie", _j("Cookie", ": ", "sessionid", "=", b), b),
            ("set_cookie", _j("Set-Cookie", ": ", "sid", "=", b, "; Path=/; HttpOnly"), b),
            ("json_apikey_plain", _j('{"apiKey"', ': "', b, '"}'), b),
            ("json_apikey_escaped", json.dumps(_j('{"apiKey"', ': "', b, '"}'))[1:-1], b),
            ("json_secret_key", _j('{"client_secret"', ': "', b, '"}'), b),
            ("aws_secret_assign", _j("AWS_SECRET_ACCESS_KEY", "=", aws_secret), aws_secret),
            ("aws_secret_assign_spaced", _j("aws_secret_access_key = ", aws_secret), aws_secret),
            ("tailscale", s["tskey"], s["tskey"]),
            ("huggingface", s["hf"], s["hf"]),
            ("npm", s["npm"], s["npm"]),
            ("gitlab", s["glpat"], s["glpat"]),
            ("langsmith", s["lsv2"], s["lsv2"]),
            ("slack_xoxp", s["xoxp"], s["xoxp"]),
            ("slack_xapp", s["xapp"], s["xapp"]),
            ("truncated_pem", s["truncated_pem"], "b3BlbnNzaC1rZXktdjEAAAAA"),
            ("truncated_pem_with_tail", s["truncated_pem"] + "\ntail text", "b3BlbnNzaC1rZXktdjEAAAAA"),
        ]
        for name, text, marker in cases:
            with self.subTest(case=name):
                out, counts = scrub.scrub(text)
                self.assertTrue(counts)
                self.assertNotIn(marker, out)
                self.assertEqual(scrub.verify(out), {})
                self.assertEqual(scrub.scrub(out)[0], out)

    def test_json_and_sensitive_dict_fields(self):
        b = _j("plain", "value-", "1234567890")
        # Low-entropy value that only the JSON key/value rule or sensitive-key rule catches.
        self.assertEqual(scrub.scrub(_j('{"apiKey"', ': "', b, '"}'))[0], "[REDACTED:json_secret]")
        out, counts = scrub.scrub({"apiKey": b})
        self.assertEqual(out, {"apiKey": "[REDACTED:json_secret]"})
        self.assertEqual(counts, {"json_secret": 1})
        self.assertEqual(scrub.verify(json.dumps(out)), {})
        for key in ("Authorization", "Cookie", "Set-Cookie", "password", "client_secret", "auth_token"):
            out, counts = scrub.scrub({key: b})
            self.assertEqual(out, {key: "[REDACTED:json_secret]"}, key)
            self.assertEqual(scrub.scrub(out), (out, {}), key)
            self.assertEqual(scrub.verify(json.dumps(out)), {}, key)

    def test_negative_cases_stay_readable(self):
        readable = [
            "commit " + _j("a1b2c3d4", "e5f60718", "9a0b1c2d", "3e4f5a6b"),
            "550e8400-e29b-41d4-a716-446655440000",
            "https://example.com/path/to/page?q=hello#frag",
            "token = get_token()",
            "max_tokens: 4096",
            "task-list and disk-usage-monitoring-configuration-file",
            "@scope/package@1.2.3 and @types/node@22.10.2",
            "the bearer of good news",
        ]
        for text in readable:
            with self.subTest(text=text):
                out, counts = scrub.scrub(text)
                self.assertEqual(out, text)
                self.assertEqual(counts, {})
                self.assertEqual(scrub.verify(text), {})
        obj = {"max_tokens": 4096}
        self.assertEqual(scrub.scrub(obj), (obj, {}))
        self.assertEqual(scrub.verify(json.dumps(obj)), {})

    def test_documented_over_redaction(self):
        # Assigning a value to a secret-named variable is redacted even when the value is a
        # dotted identifier: there is no reliable way to tell it from a token by shape.
        out, counts = scrub.scrub("api_key = settings.API_KEY")
        self.assertEqual(out, "[REDACTED:secret_assignment]")
        self.assertEqual(counts, {"secret_assignment": 1})
        # Any JSON key containing "token" is treated as a secret field.
        out, counts = scrub.scrub(json.dumps({"token_type": "bearer"}))
        self.assertEqual(out, '{"[REDACTED:json_secret]"}')
        self.assertEqual(scrub.verify(out), {})
        # A call expression is left readable: this is the intended carve-out.
        self.assertEqual(scrub.scrub("api_key = get_key()")[0], "api_key = get_key()")


class TermsAndHomeTest(unittest.TestCase):
    def test_load_terms_parsing_and_warnings(self):
        with tempfile.TemporaryDirectory() as d:
            terms_path = os.path.join(d, "terms.txt")
            term1 = _j("Fixt", "urePriv", "ateTerm")
            term2 = _j("Second", "Private", "Word")
            short = _j("x", "q")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("# comment line\n\n" + term1 + "\n" + short + "\n" + term2 + "\n")
            err = io.StringIO()
            with env_vars(TRACE_PRIVATE_TERMS=terms_path), contextlib.redirect_stderr(err):
                terms, loaded = scrub.load_terms()
            self.assertTrue(loaded)
            self.assertEqual(terms, [term1, term2])
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("line 4", lines[0])
            self.assertNotIn(short, err.getvalue())
            self.assertNotIn(term1, err.getvalue())
            self.assertNotIn(term2, err.getvalue())

    def test_private_terms_case_insensitive_and_json_escaped(self):
        term = _j("Сек", "ретТер", "м")
        out, counts = scrub.scrub("a " + term.upper() + " b", [term])
        self.assertEqual(out, "a [PRIVATE] b")
        self.assertEqual(counts, {"private_term": 1})
        self.assertEqual(scrub.verify(out, [term]), {})
        self.assertEqual(scrub.verify("x " + term.lower() + " y", [term]), {"private_term": 1})
        self.assertEqual(scrub.scrub("a " + term.upper() + " b", [term])[0], out)

        payload = json.dumps({"text": "before " + term + " after"}, ensure_ascii=True)
        self.assertNotIn(term, payload)
        self.assertEqual(scrub.verify(payload, [term]), {"private_term": 1})
        out_obj, _ = scrub.scrub({"text": "before " + term + " after"}, [term])
        self.assertEqual(out_obj, {"text": "before [PRIVATE] after"})
        self.assertEqual(scrub.verify(json.dumps(out_obj, ensure_ascii=True), [term]), {})

    def test_missing_default_terms_warns_once(self):
        with tempfile.TemporaryDirectory() as d:
            err = io.StringIO()
            with env_vars(HOME=d, USERPROFILE=d, TRACE_PRIVATE_TERMS=None), \
                    contextlib.redirect_stderr(err):
                terms, loaded = scrub.load_terms()
            self.assertEqual((terms, loaded), ([], False))
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("warning", lines[0].lower())

    def test_default_terms_file_loaded(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, ".config", "agent-trace-analyzer"))
            term = _j("Hom", "eTerm", "Fixture")
            with open(os.path.join(d, ".config", "agent-trace-analyzer", "private_terms.txt"), "w",
                      encoding="utf-8") as f:
                f.write(term + "\n")
            err = io.StringIO()
            with env_vars(HOME=d, USERPROFILE=d, TRACE_PRIVATE_TERMS=None), \
                    contextlib.redirect_stderr(err):
                terms, loaded = scrub.load_terms()
            self.assertEqual(terms, [term])
            self.assertTrue(loaded)
            self.assertEqual(err.getvalue(), "")

    def test_missing_env_terms_path_is_error(self):
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "missing-terms.txt")
            err = io.StringIO()
            with env_vars(TRACE_PRIVATE_TERMS=missing), contextlib.redirect_stderr(err):
                with self.assertRaises(OSError) as cm:
                    scrub.load_terms()
            self.assertNotIn(missing, str(cm.exception))
            self.assertEqual(err.getvalue(), "")

    def test_private_terms_never_printed(self):
        term = _j("Top", "SecretTerm", "Word")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            out, counts = scrub.scrub("hello " + term + " world", [term])
            findings = scrub.verify("hello " + term + " world", [term])
        self.assertNotIn(term, out)
        self.assertEqual(counts, {"private_term": 1})
        self.assertEqual(findings, {"private_term": 1})
        self.assertNotIn(term, err.getvalue())
        self.assertNotIn(term, repr(counts))
        self.assertNotIn(term, repr(findings))

    def test_home_directory_forms(self):
        home = os.path.abspath(os.path.expanduser("~"))
        drive, tail = os.path.splitdrive(home)
        parts = [p for p in re.split(r"[\\/]+", tail) if p]
        forms = [home, home.replace("\\", "/"), json.dumps(home)[1:-1]]
        if drive:
            letter = drive[0]
            git_bash = "/" + letter.lower() + "/" + "/".join(parts)
            forms += [git_bash, "/mnt/" + letter.lower() + "/" + "/".join(parts),
                      drive.lower() + ":/" + "/".join(parts)]
        for form in forms:
            with self.subTest(form=form):
                text = "path " + form + " end"
                self.assertIn("home_path", scrub.verify(text))
                out, counts = scrub.scrub(text)
                self.assertEqual(out, "path ~ end")
                self.assertIn("home_path", counts)
                self.assertEqual(scrub.verify(out), {})
                self.assertEqual(scrub.scrub(out)[0], out)

        obj = {"cwd": home, "mixed": home.replace("\\", "/"), "plain": "keep"}
        payload = json.dumps(obj)
        self.assertGreaterEqual(scrub.verify(payload).get("home_path", 0), 1)
        out_obj, _ = scrub.scrub(obj)
        self.assertEqual(out_obj, {"cwd": "~", "mixed": "~", "plain": "keep"})
        self.assertEqual(scrub.verify(json.dumps(out_obj)), {})
        self.assertEqual(scrub.scrub(out_obj), (out_obj, {}))

        longer = "path " + home + "2 end"
        self.assertEqual(scrub.scrub(longer)[0], longer)


class DeterminismAndSafetyTest(unittest.TestCase):
    def test_version_and_rules_hash(self):
        with open(scrub.RULES_FILE, "rb") as f:
            raw = f.read()
        self.assertEqual(scrub.rules_sha256(), hashlib.sha256(raw).hexdigest())
        self.assertEqual(scrub.rules_sha256(), scrub.rules_sha256())
        self.assertEqual(scrub.VERSION, json.loads(raw.decode("utf-8"))["version"])
        self.assertRegex(scrub.rules_sha256(), r"^[0-9a-f]{64}$")

    def test_idempotent_and_deterministic(self):
        home = os.path.abspath(os.path.expanduser("~"))
        terms = [_j("Fixt", "ureTer", "mOne"), _j("Fixt", "ureTer", "mTwo")]
        secs = all_secrets()
        obj = {
            "text": " ".join(secs.values()) + " at " + home + " term " + terms[0],
            "list": [secs["sk_proj"], {"apiKey": "plain-value-123456"}, "token = get_token()"],
            secs["github_ghp"]: "value",
            "Authorization": secs["bearer_header"],
            "Cookie": "sid=abcdef1234567890",
            "max_tokens": 4096,
        }
        a, ca = scrub.scrub(obj, terms)
        b, cb = scrub.scrub(obj, terms)
        self.assertEqual(a, b)
        self.assertEqual(ca, cb)
        again, c2 = scrub.scrub(a, terms)
        self.assertEqual(again, a)
        self.assertEqual(c2, {})
        payload = json.dumps(a)
        self.assertEqual(scrub.verify(payload, terms), {})
        for val in secs.values():
            self.assertNotIn(val, payload)
        for t in terms:
            self.assertNotIn(t, payload)

    def test_adversarial_5mb_under_10s(self):
        size = 5 * 1024 * 1024
        b64 = _j("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZn", "aGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk=")
        cases = {
            "a": "a" * size,
            "sk-": "sk-" * (size // 3 + 1),
            "base64": (b64 * (size // len(b64) + 1))[:size],
            "equals": "=" * size,
        }
        terms = [_j("Need", "leTerm", "One")]
        for name, text in cases.items():
            with self.subTest(case=name):
                t0 = time.perf_counter()
                out, counts = scrub.scrub(text, terms)
                findings = scrub.verify(text, terms)
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 10.0, "%s took %.2fs" % (name, elapsed))
                self.assertIsInstance(out, str)
                self.assertIsInstance(counts, dict)
                self.assertIsInstance(findings, dict)


class CallRavenFailClosedTest(unittest.TestCase):
    QUESTIONS = {"q1": {"type": "noul", "instructions": "Did the task complete?"}}

    def _assert_blocked(self, state, questions, terms=()):
        with mock.patch.object(analyze_traces.urllib.request, "urlopen",
                               side_effect=AssertionError("network called")) as u:
            with self.assertRaises(analyze_traces.ScrubVerificationError) as cm:
                analyze_traces.call_raven(state, questions, "test-key", terms=terms)
        self.assertFalse(u.called)
        return cm.exception

    def test_unscrubbed_secret_in_state_raises_without_network(self):
        sec = fake_secrets()["openai_sk"]
        state = [{"role": "user", "content": [{"type": "text", "text": "key " + sec}]}]
        exc = self._assert_blocked(state, self.QUESTIONS)
        self.assertGreaterEqual(exc.findings.get("openai_key", 0), 1)
        self.assertNotIn(sec, str(exc))

    def test_unscrubbed_secret_in_questions_raises(self):
        sec = fake_secrets()["github_ghp"]
        questions = {"q1": {"type": "noul", "instructions": "check " + sec}}
        state = [{"role": "user", "content": [{"type": "text", "text": "clean"}]}]
        exc = self._assert_blocked(state, questions)
        self.assertGreaterEqual(exc.findings.get("github_token", 0), 1)
        self.assertNotIn(sec, str(exc))

    def test_private_term_in_state_raises(self):
        term = _j("Priv", "ateNam", "eFixture")
        state = [{"role": "user", "content": [{"type": "text", "text": "about " + term}]}]
        exc = self._assert_blocked(state, self.QUESTIONS, terms=[term])
        self.assertEqual(exc.findings.get("private_term"), 1)
        self.assertNotIn(term, str(exc))

    def test_scrubbed_state_passes_and_goes_to_urlopen(self):
        sec = fake_secrets()["openai_sk"]
        state = [{"role": "user", "content": [{"type": "text", "text": "key " + sec}]}]
        scrubbed, _ = scrub.scrub(state)
        captured = []

        def fake_urlopen(req, timeout=None):
            captured.append(req.data)
            return _Resp({"answers": {}})

        with mock.patch.object(analyze_traces.urllib.request, "urlopen", side_effect=fake_urlopen):
            result = analyze_traces.call_raven(scrubbed, self.QUESTIONS, "test-key")
        self.assertEqual(result, {"answers": {}})
        self.assertEqual(len(captured), 1)
        body = captured[0].decode("utf-8")
        self.assertNotIn(sec, body)
        self.assertIn("[REDACTED:openai_key]", body)
        self.assertEqual(scrub.verify(body), {})


class AnalyzeIntegrationTest(unittest.TestCase):
    def _setup(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = tmp.name
        transcript = os.path.join(d, "session.jsonl")
        terms_path = os.path.join(d, "terms.txt")
        term = _j("Fixt", "urePriv", "ateTerm")
        with open(terms_path, "w", encoding="utf-8") as f:
            f.write(term + "\n")
        return d, transcript, terms_path, term

    def test_scrubbed_body_record_and_report_header(self):
        sec = fake_secrets()["openai_sk"]
        d, transcript, terms_path, term = self._setup()
        _write_transcript(transcript, "key " + sec + " name " + term)
        out_path = os.path.join(d, "out.jsonl")
        report_path = os.path.join(d, "report.md")
        captured = []

        def fake_urlopen(req, timeout=None):
            captured.append(req.data)
            return _Resp({"answers": {}})

        stdout, stderr = _run_main(
            ["--yes", "--out", out_path, "--report", report_path, transcript],
            terms_path, fake_urlopen)
        self.assertEqual(len(captured), 1)
        body = captured[0].decode("utf-8")
        self.assertNotIn(sec, body)
        self.assertNotIn(term, body)
        self.assertIn("[REDACTED:openai_key]", body)
        self.assertIn("[PRIVATE]", body)
        self.assertEqual(scrub.verify(body, [term]), {})
        self.assertNotIn(sec, stdout + stderr)

        with open(out_path, encoding="utf-8") as f:
            rec = json.loads(f.readline())
        self.assertEqual(rec["scrubber_version"], scrub.VERSION)
        self.assertEqual(rec["scrub_rules_sha256"], scrub.rules_sha256())
        self.assertIs(rec["private_terms_loaded"], True)
        self.assertEqual(rec["private_terms_count"], 1)
        self.assertEqual(rec["answers"], {})
        # The fingerprint was taken from the scrubbed state that was sent, not the raw transcript.
        scrubbed_state = analyze_traces.load_claude_code(transcript)["state"]
        scrubbed_state, _ = scrub.scrub(scrubbed_state, [term])
        self.assertEqual(rec["fingerprint"], analyze_traces.fingerprint(
            scrubbed_state, analyze_traces.load_questions("perceived_error"), False))

        with open(report_path, encoding="utf-8") as f:
            report = f.read()
        self.assertIn(scrub.VERSION, report)
        self.assertIn(scrub.rules_sha256(), report)
        self.assertIn("loaded (1)", report)
        self.assertNotIn(sec, report)
        self.assertNotIn(term, report)

    def test_blocked_session_recorded_without_upload(self):
        sec = fake_secrets()["openai_sk"]
        d, transcript, terms_path, term = self._setup()
        _write_transcript(transcript, "key " + sec)
        out_path = os.path.join(d, "blocked.jsonl")

        def fail_urlopen(req, timeout=None):
            raise AssertionError("network called")

        identity = lambda o, terms=(): (o, {})
        with mock.patch.object(scrub, "scrub", identity):
            stdout, stderr = _run_main(
                ["--yes", "--out", out_path, transcript], terms_path, fail_urlopen)

        with open(out_path, encoding="utf-8") as f:
            rec = json.loads(f.readline())
        self.assertIn("blocked", rec)
        self.assertGreaterEqual(rec["blocked"].get("openai_key", 0), 1)
        self.assertNotIn("answers", rec)
        self.assertEqual(rec["scrubber_version"], scrub.VERSION)
        self.assertEqual(rec["scrub_rules_sha256"], scrub.rules_sha256())
        self.assertIs(rec["private_terms_loaded"], True)
        self.assertEqual(rec["private_terms_count"], 1)
        self.assertIn("BLOCKED", stdout)
        self.assertIn("openai_key", stdout)
        self.assertNotIn(sec, stdout + stderr)
        with open(out_path, encoding="utf-8") as f:
            self.assertNotIn(sec, f.read())


class CommandLineCheckTest(unittest.TestCase):
    def _run(self, args, env):
        e = os.environ.copy()
        e.update(env)
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "scrub.py")] + args,
                              capture_output=True, text=True, env=e)

    def test_check_reports_counts_without_values(self):
        sec = fake_secrets()["openai_sk"]
        term = _j("Cli", "Private", "Term")
        with tempfile.TemporaryDirectory() as d:
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write(term + "\n")
            env = {"TRACE_PRIVATE_TERMS": terms_path}
            bad = os.path.join(d, "bad.txt")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("key " + sec + " and " + term + "\n")
            clean = os.path.join(d, "clean.txt")
            with open(clean, "w", encoding="utf-8") as f:
                f.write("token = get_token()\nhttps://example.com/path\n")
            r = self._run(["--check", bad], env)
            self.assertEqual(r.returncode, 1)
            self.assertIn("openai_key", r.stdout)
            self.assertIn("private_term", r.stdout)
            self.assertIn(bad, r.stdout)
            self.assertNotIn(sec, r.stdout + r.stderr)
            self.assertNotIn(term, r.stdout + r.stderr)
            r2 = self._run(["--check", clean], env)
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(r2.stdout, "")
            r3 = self._run(["--check", clean, bad], env)
            self.assertEqual(r3.returncode, 1)


if __name__ == "__main__":
    unittest.main()
