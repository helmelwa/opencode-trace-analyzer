"""Tests for the deterministic scrubber and its use by analyze_traces.py.

Secret values are assembled from pieces at call time (fake_secrets() and
extra_secrets() here) so no complete secret-shaped string appears in this file.
"""
import ast
import base64
import builtins
import contextlib
import datetime
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, "skills", "agent-trace-analyzer", "scripts")
for _p in (SCRIPTS, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scrub  # noqa: E402
import analyze_traces  # noqa: E402
import opencode_source  # noqa: E402
import make_fixture  # noqa: E402
from make_fixture import fake_secrets  # noqa: E402


def _j(*parts):
    return "".join(parts)


_ORIG_RULES_SHA = scrub.rules_sha256


def _hex64():
    return _j("0123456789abcdef", "0123456789abcdef", "0123456789abcdef", "0123456789abcdef")


def _privkey_value():
    return _j("privkey:", _hex64())


def _git_sha():
    return _j("a1b2c3d4", "e5f60718", "9a0b1c2d", "3e4f5a6b", "7c8d9e0f")


def _walk_strings(o, out):
    if isinstance(o, str):
        out.append(o)
    elif isinstance(o, list):
        for x in o:
            _walk_strings(x, out)
    elif isinstance(o, dict):
        for k, v in o.items():
            _walk_strings(k, out)
            _walk_strings(v, out)
    return out


def _sample_rule_inputs():
    b = _j("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz0123456789")
    aws_secret = _j("wJalrXUtn", "FEMI/K7MDEN", "G/bPxRfiCYEXAMPLEKEY")
    hexv, priv = _hex64(), _privkey_value()
    out = []
    for name, sec in all_secrets().items():
        for ctx in contexts(sec).values():
            out.append(ctx)
    out += [
        _j("Authorization", ": ", "Basic ", b),
        _j("Authorization", ": ", "Token ", b),
        _j("Cookie", ": ", "sessionid", "=", b),
        _j("Set-Cookie", ": ", "sid", "=", b, "; Path=/; HttpOnly"),
        _j("AWS_SECRET_ACCESS_KEY", "=", aws_secret),
        _j("aws_secret_access_key = ", aws_secret),
        _j("user", "@", "example", ".", "com"),
        _j("key ", _j("sk", "-", "AbCdEfGh12345678")),
        _j("key ", _j("gh", "p_", "AbCdEfGhIjKlMnOpQrSt")),
        _j("password=", fake_secrets()["password_env"].split("=", 1)[1]),
        _j('{"apiKey"', ': "', b, '"}'),
        _j('{"apiKey": "', b, '"}'),
        _j("token = get_token() and max_tokens: 12345678"),
        priv,
        _j("PrivateNodeKey = ", priv),
        json.dumps({"PrivateNodeKey": priv}),
        _j("private-key: ", hexv),
        _j("nodeKey = ", hexv),
        _j('{"nodeKey"', ': "', hexv, '"}'),
        _j("sha256: ", hexv),
        _j("secret_hash = ", hexv),
        _j("x ", _privkey_value(), " y"),
    ]
    return out


def _mutate_strings(rng, bases, count):
    alphabet = "@:=._-/\\\"' 0123456789abcdefABCDEFghptsk\n\t"
    out = []
    bases = [s for s in bases if s]
    for _ in range(count):
        s = rng.choice(bases)[:1200]
        for _ in range(rng.randint(1, 3)):
            if not s:
                s = rng.choice(alphabet)
                continue
            op = rng.randrange(5)
            i = rng.randrange(len(s))
            if op == 0:
                s = s[:i] + s[i].swapcase() + s[i + 1:]
            elif op == 1:
                s = s[:i] + rng.choice(alphabet) + s[i:]
            elif op == 2:
                j = rng.randrange(i + 1, len(s) + 1)
                s = s[:i] + s[i:j] + s[i:j] + s[j:]
            elif op == 3 and len(s) > 1:
                j = rng.randrange(i + 1, len(s) + 1)
                s = s[:i] + s[j:]
            else:
                s = s[:i] + s[i:][:1].upper() + s[i + 1:]
        out.append(s[:2000])
    return out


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
    env["HOME"] = os.path.dirname(terms_path)
    env["USERPROFILE"] = os.path.dirname(terms_path)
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
        self.assertEqual(scrub.scrub(_j('{"apiKey"', ': "', b, '"}'))[0], "{[REDACTED:json_secret]}")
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
        # Dotted/snake/camel code identifiers and token counters are kept readable now.
        for text in ("api_key = settings.API_KEY", "token = get_token()", "token = self.token",
                     "tokens_input: 12345678", "max_tokens: 12345678", '"token": 123'):
            with self.subTest(text=text):
                self.assertEqual(scrub.scrub(text), (text, {}))
                self.assertEqual(scrub.verify(text), {})
        # The JSON-style sensitive-key rule still redacts a plain value.
        out, counts = scrub.scrub(json.dumps({_j("api", "Key"): _j("plain", "value", "123456")}))
        self.assertEqual(out, "{[REDACTED:json_secret]}")
        self.assertEqual(scrub.verify(out), {})

    def test_token_counters_and_code_expressions_stay_readable(self):
        readable = [
            "max_tokens: 12345678", "tokens_input: 12345678", "tokens: 12345678",
            "token_count = 12345678", "token_end = 12345678", "token_type: bearer",
            "est_tokens: 12345678", "total_tokens: 12345678", "maxoutputtokens: 12345678",
            '"token": 123', '"max_tokens": 12345678', '"tokens_input": 12345678',
            "token = get_token()", "token = getToken()", "token = self.token",
            "token = settings.TOKEN", "token = os.environ[\"OPENAI_API_KEY\"]",
            "token = request.headers.get(\"Authorization\")",
            "secret = fixture_secret_name", "secret = redacted",
            "api_key = settings.API_KEY", "password = os.environ[\"X\"]",
            "token: json.load(f)", "tokens_input = sum(x)",
        ]
        for text in readable:
            with self.subTest(text=text):
                out, counts = scrub.scrub(text)
                self.assertEqual(out, text)
                self.assertEqual(counts, {})
                self.assertEqual(scrub.verify(text), {})
        objects = [
            {"token": 123}, {"token": "123"}, {"max_tokens": "12345678"},
            {"tokens_input": "12345678"}, {"token_type": "bearer"},
            {"tokens": 12345678}, {"token_count": "99999999"},
        ]
        for obj in objects:
            with self.subTest(obj=obj):
                out, counts = scrub.scrub(obj)
                self.assertEqual(out, obj)
                self.assertEqual(counts, {})
                self.assertEqual(scrub.verify(json.dumps(out)), {})

    def test_real_secret_assignments_still_redacted(self):
        pw = fake_secrets()["password_env"].split("=", 1)[1]
        api_val = _j("abcdefgh", "12345678")
        other = _j("Super", "Secret", "Value", "123!")
        cases = [
            "password=" + pw,
            'password = "' + pw + '"',
            "API_KEY=" + api_val,
            "client_secret=" + other,
            json.dumps({"client_secret": other}),
        ]
        for text in cases:
            with self.subTest(text=text):
                out, counts = scrub.scrub(text)
                self.assertNotEqual(out, text)
                self.assertTrue(counts)
                self.assertEqual(scrub.verify(out), {})
                for val in (pw, api_val, other):
                    self.assertNotIn(val, out)

    def test_username_in_any_users_or_home_path(self):
        with tempfile.TemporaryDirectory() as base:
            fake_home = os.path.join(base, "profile", "fixtureuser")
            os.makedirs(fake_home)
            with env_vars(HOME=fake_home, USERPROFILE=fake_home):
                forms = [
                    r"Users\fixtureuser\project",
                    "users//fixtureuser/x",
                    "USERS\\\\FIXTUREUSER\\x",
                    r"D:\Users\fixtureuser2\file",
                    "home/fixtureuser/.config",
                    "HOME\\FixtureUser",
                    "/home/fixtureuser/notes",
                    "someusers/fixtureuser",
                ]
                for form in forms:
                    with self.subTest(form=form):
                        self.assertIn("home_path", scrub.verify(form))
                        out, counts = scrub.scrub(form)
                        self.assertNotIn("fixtureuser", out.lower())
                        self.assertGreaterEqual(counts.get("home_path", 0), 1)
                        self.assertEqual(scrub.verify(out), {})
                        self.assertEqual(scrub.scrub(out)[0], out)
                payload = json.dumps({"paths": forms})
                self.assertIn("home_path", scrub.verify(payload))
                out_obj, _ = scrub.scrub({"paths": forms})
                self.assertEqual(scrub.verify(json.dumps(out_obj)), {})

    def test_short_sk_gh_and_cyrillic_email(self):
        cases = {
            "sk_16": _j("sk", "-", "AbCdEfGh12345678"),
            "sk_18": _j("sk", "-", "proj-", "AbCdEfGh12345"),
            "gh_20": _j("gh", "p_", "AbCdEfGhIjKlMnOpQrSt"),
            "gh_26": _j("gh", "p_", "abcdefghijklmnopqrstuvwxyz"),
        }
        for name, val in cases.items():
            with self.subTest(case=name):
                out, counts = scrub.scrub(val)
                self.assertNotIn(val, out)
                self.assertEqual(scrub.verify(out), {})
                self.assertTrue(counts)
        addr = _j("trace", "@", "gmail", ".", "com")
        text = _j("почта ", addr, "пока")
        out, counts = scrub.scrub(text)
        self.assertEqual(out, "почта [REDACTED:email]пока")
        self.assertNotIn(addr, out)
        self.assertEqual(scrub.verify(text), {"email": 1})
        self.assertEqual(scrub.verify(out), {})

    def test_tailscale_private_key_fields_at_escape_depths(self):
        hexv, priv = _hex64(), _privkey_value()
        base = {"PrivateNodeKey": priv, "OldPrivateNodeKey": priv}
        for depth in range(4):
            text = json.dumps(base)
            for _ in range(depth):
                text = json.dumps(text)
            with self.subTest(depth=depth):
                self.assertTrue(scrub.verify(text))
                out, counts = scrub.scrub(text)
                self.assertGreaterEqual(counts.get("private_key_json", 0), 2)
                self.assertNotIn(hexv, out)
                self.assertNotIn("privkey:", out)
                self.assertNotIn("PrivateNodeKey", out)
                self.assertEqual(scrub.verify(out), {})
                self.assertEqual(scrub.scrub(out)[0], out)
                wrapped = json.dumps({"state": [{"text": text}]})
                self.assertEqual(scrub.verify(scrub.scrub(wrapped)[0]), {})
        for key in ("PrivateNodeKey", "OldPrivateNodeKey", "private_key", "privateKey",
                    "PRIVATE-KEY", "private-node-key", "Private.Node.Key", "private node key"):
            with self.subTest(key=key):
                raw = json.dumps({key: priv})
                out, counts = scrub.scrub(raw)
                self.assertTrue(counts)
                self.assertNotIn(hexv, out)
                self.assertNotIn("privkey:", out)
                self.assertEqual(scrub.verify(out), {})
                obj = {key: priv}
                out_o, counts_o = scrub.scrub(obj)
                self.assertEqual(counts_o, {"private_key_json": 1})
                self.assertEqual(scrub.verify(json.dumps(obj)), {"private_key_json": 1})
                self.assertEqual(scrub.verify(json.dumps(out_o)), {})
                if " " not in key:
                    for assigned in (key + " = " + priv, key + ": " + priv):
                        out_a, counts_a = scrub.scrub(assigned)
                        self.assertTrue(counts_a)
                        self.assertNotIn(hexv, out_a)
                        self.assertEqual(scrub.verify(out_a), {})
        for text in ("value " + priv + " end", "key " + priv):
            with self.subTest(text="literal"):
                out, counts = scrub.scrub(text)
                self.assertEqual(counts, {"privkey_hex": 1})
                self.assertNotIn(hexv, out)
                self.assertEqual(scrub.verify(out), {})
                self.assertEqual(scrub.verify(text), {"privkey_hex": 1})

    def test_hex_secret_rules_and_hash_shas_stay_readable(self):
        hexv, sha40 = _hex64(), _git_sha()
        for key in ("nodeKey", "api_key", "token", "secret", "password",
                    "clientKey", "session_token"):
            for depth in range(4):
                raw = json.dumps({key: hexv})
                for _ in range(depth):
                    raw = json.dumps(raw)
                with self.subTest(key=key, depth=depth):
                    self.assertTrue(scrub.verify(raw))
                    out, counts = scrub.scrub(raw)
                    self.assertTrue(counts)
                    self.assertNotIn(hexv, out)
                    self.assertEqual(scrub.verify(out), {})
            with self.subTest(key=key, kind="object"):
                obj = {key: hexv}
                self.assertTrue(scrub.verify(json.dumps(obj)))
                out_o, counts_o = scrub.scrub(obj)
                self.assertTrue(counts_o)
                self.assertEqual(scrub.verify(json.dumps(out_o)), {})
            for assigned in (key + " = " + hexv, key + ": " + hexv.upper()):
                with self.subTest(key=key, assigned=assigned[:12]):
                    self.assertTrue(scrub.verify(assigned))
                    out_a, counts_a = scrub.scrub(assigned)
                    self.assertTrue(counts_a)
                    self.assertNotIn(hexv, out_a)
                    self.assertEqual(scrub.verify(out_a), {})
        readable = [
            ("sha256", hexv), ("hash", hexv), ("commit", sha40), ("digest", hexv),
            ("secret_hash", hexv), ("password_hash", hexv), ("token_hash", hexv),
            ("commit_sha", sha40), ("max_tokens", hexv), ("tokens_input", hexv),
            ("git_sha", sha40),
        ]
        for key, val in readable:
            for text in (json.dumps({key: val}), key + " = " + val, key + ": " + val):
                with self.subTest(key=key, text=text[:18]):
                    self.assertEqual(scrub.scrub(text), (text, {}))
                    self.assertEqual(scrub.verify(text), {})
            obj = {key: val}
            self.assertEqual(scrub.scrub(obj), (obj, {}))
            self.assertEqual(scrub.verify(json.dumps(obj)), {})
        for text in ("commit " + sha40, "checksum " + sha40, "digest " + sha40,
                     "hash = " + hexv, "sha256 = " + hexv, "commit = " + sha40,
                     "secret_hash = " + hexv, '"secret_hash" = ' + hexv,
                     "max_tokens = " + "9" * 64, '"sha256" = ' + hexv):
            with self.subTest(readable=text[:16]):
                self.assertEqual(scrub.scrub(text), (text, {}))
                self.assertEqual(scrub.verify(text), {})

    def test_scrub_verify_fixpoint_on_json_escape_traps(self):
        # A newline turned into \n in raw JSON used to create fake email matches
        # ("n@domain") in the raw scan. Decoded-string verification must not see one.
        trap_obj = {"text": _j("hello\n\n", "@", "example", ".", "com"), "more": "plain"}
        trap = json.dumps(trap_obj)
        self.assertEqual(scrub.verify(trap), {})
        self.assertEqual(scrub.scrub(trap_obj), (trap_obj, {}))
        samples = [
            _j("hello\n", "@", "example", ".", "com"),
            "password = ... \\n token = get_token()",
            "{\"token_type\": \"bearer\"}",
            "line with [PRIVATE] and [REDACTED:email] and [REDACTED:unresolved]",
            json.dumps({"a": "x\ny", "email": _j("trace", "@", "example", ".", "invalid")}),
            _j("text ", fake_secrets()["url_with_password"], "\nend"),
            _j("cyrillic почта ", _j("user", "@", "gmail", ".", "com"), "пока"),
            "\u041f\u0440\u0438\u0432\u0435\u0442 \n\n@\u0442\u0435\u0441\u0442",
        ]
        terms = [_j("Priv", "ateTerm", "X")]
        for x in samples:
            with self.subTest(x=x[:20]):
                out, _ = scrub.scrub(x, terms)
                self.assertEqual(scrub.verify(json.dumps({"state": out}), terms), {})
                obj = {"text": x, "list": [x, {"k": x}], "dict": {x: x},
                       "apiKey": x, "password": x, "max_tokens": x}
                out_obj, _ = scrub.scrub(obj, terms)
                self.assertEqual(scrub.verify(json.dumps(out_obj), terms), {})
                self.assertEqual(scrub.scrub(out_obj, terms)[0], out_obj)

    def test_verify_structure_catches_unscrubbed_json_and_unresolved(self):
        payload = json.dumps({"apiKey": _j("plain", "value", "123456")})
        self.assertEqual(scrub.verify(payload), {"json_secret": 1})
        self.assertEqual(scrub.verify(json.dumps({"text": "sk-..."})), {})
        with mock.patch.object(scrub, "MAX_SCRUB_PASSES", 0):
            out, counts = scrub.scrub("password=" + fake_secrets()["password_env"].split("=", 1)[1])
        self.assertEqual(out, "[REDACTED:unresolved]")
        self.assertEqual(counts.get("unresolved"), 1)
        self.assertEqual(scrub.verify(json.dumps({"text": out})), {})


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
            with env_vars(HOME=d, USERPROFILE=d, TRACE_PRIVATE_TERMS=terms_path), \
                    contextlib.redirect_stderr(err):
                terms = scrub.load_terms()
            self.assertTrue(terms.loaded)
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
                terms = scrub.load_terms()
            self.assertEqual(terms, [])
            self.assertFalse(terms.loaded)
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
                terms = scrub.load_terms()
            self.assertEqual(terms, [term])
            self.assertTrue(terms.loaded)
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
                      drive.lower() + "/" + "/".join(parts)]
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

        # Suffixed names such as <user>2 also contain the username under Users: the
        # username inside any users/home path is replaced to close that residue class.
        suffixed = "path " + home + "2 end"
        out, counts = scrub.scrub(suffixed)
        self.assertNotIn(os.path.basename(home), out)
        self.assertIn("home_path", counts)
        self.assertEqual(scrub.verify(out), {})
        self.assertEqual(scrub.verify(suffixed).get("home_path", 0), 1)


@contextlib.contextmanager
def clean_env(home, **extra):
    env = {"HOME": home, "USERPROFILE": home}
    env.update(extra)
    with mock.patch.dict(os.environ, env, clear=True):
        yield


class KnownSecretsTest(unittest.TestCase):
    def test_collects_from_env_files_and_skips_non_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            cfg = os.path.join(home, ".config", "opencode")
            os.makedirs(cfg)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("# no private terms\n")
            service_val = _j("Fake", "Service", "Pass!", "91")
            envfile_val = _j("EnvFile", "Secret", "!42")
            quoted_val = _j("Quoted", "Token", "!43")
            exported_val = _j("Exported", "Password", "!44")
            auth_val = _j("Auth", "TokenVal", "!33")
            mcp_val = _j("Mcp", "TokenVal", "!44")
            creds_access = _j("Claude", "Access", "!55")
            creds_refresh = _j("Claude", "Refresh", "!66")
            pi_val = _j("Pi", "AgentKey", "!77")
            env_val = _j("Env", "FakeSecret", "!88")
            with open(os.path.join(cfg, "service.json"), "w", encoding="utf-8") as f:
                json.dump({"password": service_val,
                           "remote": {"route": ("fixture-route-" + "value-123")},
                           "env": {"OPENCODE_CLAUDE_PATH": "C:\\fixture\\bin\\claude.exe"}}, f)
            with open(os.path.join(cfg, "server.env"), "w", encoding="utf-8") as f:
                f.write("# comment\n\nPYTHONUTF8=1\nNONMATCHING_VALUE=" + "ignored-env-value-123" + "\n")
                f.write("OPENCODE_SERVER_PASSWORD=" + envfile_val + "\n")
                f.write("QUOTED_SECRET_TOKEN=\"" + quoted_val + "\"\n")
                f.write("export EXPORTED_PASSWORD=" + exported_val + "\n")
            share = os.path.join(home, ".local", "share", "opencode")
            os.makedirs(share)
            with open(os.path.join(share, "auth.json"), "w", encoding="utf-8") as f:
                json.dump({"provider": {"type": "oauth", "key": auth_val}}, f)
            with open(os.path.join(share, "mcp-auth.json"), "w", encoding="utf-8") as f:
                json.dump({"mcp": {"accessToken": mcp_val}}, f)
            claude_dir = os.path.join(home, ".claude")
            os.makedirs(claude_dir)
            uuid_val = "00000000-0000-4000-8000-000000000000"
            with open(os.path.join(claude_dir, ".credentials.json"), "w", encoding="utf-8") as f:
                json.dump({"claudeAiOauth": {
                    "accessToken": creds_access, "refreshToken": creds_refresh,
                    "accountUuid": uuid_val, "expiresAt": 1900000000}}, f)
            pi_dir = os.path.join(home, ".pi", "agent")
            os.makedirs(pi_dir)
            with open(os.path.join(pi_dir, "auth.json"), "w", encoding="utf-8") as f:
                json.dump({"minimax": {"type": "api", "key": pi_val}}, f)

            expected = {service_val, envfile_val, quoted_val, exported_val, auth_val, mcp_val,
                        creds_access, creds_refresh, pi_val, env_val}
            err = io.StringIO()
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path,
                           MY_TEST_API_KEY=env_val,
                           NONMATCHING_ENV_NAME="ignored-env-var-value-123"):
                with contextlib.redirect_stderr(err):
                    terms = scrub.load_terms()
            self.assertEqual(err.getvalue(), "")
            self.assertTrue(terms.loaded)
            self.assertEqual(list(terms), [])
            self.assertEqual(terms.known_secret_count, len(expected))
            self.assertEqual(set(terms._known_secrets), expected)
            self.assertNotIn("fixture-route-value-123", terms._known_secrets)
            self.assertNotIn(uuid_val, terms._known_secrets)
            self.assertNotIn("ignored-env-value-123", terms._known_secrets)
            self.assertNotIn("ignored-env-var-value-123", terms._known_secrets)
            rendered = repr(terms) + str(terms)
            for val in expected:
                self.assertNotIn(val, rendered)
                self.assertNotIn(val, list(terms))
            text = " ".join(sorted(expected))
            out, counts = scrub.scrub(text, terms)
            self.assertEqual(counts.get("known_secret"), len(expected))
            for val in expected:
                self.assertNotIn(val, out)
            self.assertEqual(scrub.verify(out, terms), {})
            self.assertGreaterEqual(scrub.verify(text, terms).get("known_secret", 0), len(expected))

    def test_missing_files_silent_and_filtered_values(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            os.makedirs(home)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("# no private terms\n")
            good1 = _j("Good", "Fake", "Secret", "!9")
            good2 = _j("Good", "Fake", "Token", "!8")
            skipped = {
                "TEST_KEY_SHORT": "abc",
                "TEST_KEY_PATH": "C:\\fixture\\dir\\file.txt",
                "TEST_KEY_PATH2": "relative/fixture/file.txt",
                "TEST_KEY_URL": "https://example.com/x",
                "TEST_KEY_BOOL": "true",
                "TEST_KEY_NUM": "1234567",
                "TEST_KEY_FLOAT": "12345.67",
                "TEST_KEY_WORD": "placeholder",
                "TEST_KEY_WORD2": "changeme",
                "TEST_KEY_WORD3": "password",
            }
            env = dict(skipped)
            env["TEST_KEY_GOOD1"] = good1
            env["TEST_TOKEN_GOOD2"] = good2
            err = io.StringIO()
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path, **env):
                with contextlib.redirect_stderr(err):
                    terms = scrub.load_terms()
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(terms.known_secret_count, 2)
            self.assertEqual(set(terms._known_secrets), {good1, good2})
            for name, val in skipped.items():
                self.assertNotIn(val, terms._known_secrets, name)
                out, counts = scrub.scrub(val, terms)
                self.assertEqual(out, val, name)
                self.assertNotIn("known_secret", counts, name)
                self.assertEqual(scrub.verify(val, terms), {}, name)

    def test_known_secret_forms_and_known_first_ordering(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            cfg = os.path.join(home, ".config", "opencode")
            os.makedirs(cfg)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            raw = _j("Fake", "Secret", "\"Q\\W9!")
            slash_secret = _j("wJalrXUtn", "FEMI/K7MDEN", "G/bPxRfiCYEXAMPLEKEY")
            sk_known = _j("sk", "-", "Known", "AbCdEfGhIjKlMnOpQrStUvWx")
            with open(os.path.join(cfg, "service.json"), "w", encoding="utf-8") as f:
                json.dump({"password": raw}, f)
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path,
                           FAKE_OPENAI_API_KEY=sk_known, FAKE_SLASH_SECRET=slash_secret):
                terms = scrub.load_terms()
            self.assertEqual(set(terms._known_secrets), {raw, slash_secret, sk_known})
            q = urllib.parse.quote(raw, safe="")
            qp = urllib.parse.quote_plus(raw)
            q_low = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), q)
            b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            b64u = base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")
            e1 = json.dumps(raw)[1:-1]
            forms = {raw, e1, json.dumps(e1)[1:-1], json.dumps(raw, ensure_ascii=False)[1:-1],
                     q, qp, q_low, b64, b64.rstrip("="), b64u, b64u.rstrip("=")}
            for form in forms:
                if not form:
                    continue
                with self.subTest(form_len=len(form)):
                    text = "pre " + form + " post"
                    out, counts = scrub.scrub(text, terms)
                    self.assertEqual(out, "pre [REDACTED:known_secret] post")
                    self.assertEqual(counts, {"known_secret": 1})
                    self.assertNotIn(form, out)
                    self.assertEqual(scrub.verify(out, terms), {})
                    self.assertIn("known_secret", scrub.verify(text, terms))
            # JSON-escaped on serialization and inside a doubly encoded JSON string.
            payload = json.dumps({"field": raw})
            out, _ = scrub.scrub(payload, terms)
            self.assertEqual(out, '{"field": "[REDACTED:known_secret]"}')
            self.assertEqual(scrub.verify(out, terms), {})
            self.assertIn("known_secret", scrub.verify(payload, terms))
            nested = json.dumps({"field": json.dumps({"inner": raw})})
            out_n, _ = scrub.scrub(nested, terms)
            self.assertEqual(scrub.verify(out_n, terms), {})
            self.assertNotIn(e1, out_n)
            # Known secrets run before a pattern can cut the value in half.
            out, counts = scrub.scrub("key " + sk_known, terms)
            self.assertEqual(out, "key [REDACTED:known_secret]")
            self.assertEqual(counts, {"known_secret": 1})
            self.assertEqual(scrub.verify(out, terms), {})
            out_slash, _ = scrub.scrub("value " + slash_secret, terms)
            self.assertEqual(out_slash, "value [REDACTED:known_secret]")
            # Dict keys and values use the same matching path.
            out_obj, _ = scrub.scrub({raw: "keep", "field": raw}, terms)
            self.assertEqual(scrub.verify(json.dumps(out_obj), terms), {})
            self.assertEqual(scrub.scrub(out_obj, terms)[0], out_obj)

    def test_unreadable_and_malformed_files_warn_with_name_only(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            cfg = os.path.join(home, ".config", "opencode")
            os.makedirs(cfg)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            service_path = os.path.join(cfg, "service.json")
            secret_val = _j("Unread", "Able", "Secret", "!5")
            with open(service_path, "w", encoding="utf-8") as f:
                json.dump({"password": secret_val}, f)
            real_open = builtins.open

            def fake_open(file, *a, **k):
                if os.path.abspath(str(file)) == os.path.abspath(service_path):
                    raise PermissionError("denied")
                return real_open(file, *a, **k)

            err = io.StringIO()
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path):
                with mock.patch("builtins.open", side_effect=fake_open), \
                        contextlib.redirect_stderr(err):
                    terms = scrub.load_terms()
            lines = err.getvalue().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("service.json", lines[0])
            self.assertNotIn(secret_val, err.getvalue())
            self.assertEqual(terms.known_secret_count, 0)

            with open(service_path, "w", encoding="utf-8") as f:
                f.write("{not valid json " + secret_val)
            err2 = io.StringIO()
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path):
                with contextlib.redirect_stderr(err2):
                    terms2 = scrub.load_terms()
            lines2 = err2.getvalue().splitlines()
            self.assertEqual(len(lines2), 1)
            self.assertIn("service.json", lines2[0])
            self.assertNotIn(secret_val, err2.getvalue())
            self.assertNotIn("not valid json", err2.getvalue())
            self.assertEqual(terms2.known_secret_count, 0)

    def test_known_secret_fails_closed_and_never_printed(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            cfg = os.path.join(home, ".config", "opencode")
            os.makedirs(cfg)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            value = _j("Fake", "Known", "Word!", "42")
            with open(os.path.join(cfg, "service.json"), "w", encoding="utf-8") as f:
                json.dump({"password": value}, f)
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path):
                terms = scrub.load_terms()
            self.assertNotIn(value, repr(terms))
            self.assertNotIn(value, str(terms))
            state = [{"role": "user", "content": [{"type": "text", "text": "value " + value}]}]
            payload = json.dumps({"model": analyze_traces.MODEL, "state": state, "questions": {}})
            self.assertEqual(scrub.verify(payload, terms).get("known_secret"), 1)
            with mock.patch.object(analyze_traces.urllib.request, "urlopen",
                                   side_effect=AssertionError("network called")) as u:
                with self.assertRaises(analyze_traces.ScrubVerificationError) as cm:
                    analyze_traces.call_raven(state, {"q": {"type": "noul", "instructions": "x"}},
                                              "test-key", terms=terms)
            self.assertFalse(u.called)
            self.assertEqual(cm.exception.findings.get("known_secret"), 1)
            self.assertNotIn(value, str(cm.exception))
            self.assertNotIn(value, repr(cm.exception.findings))


class PerformanceAndCacheTest(unittest.TestCase):
    def test_prefilter_equivalence_on_fixture_tests_and_seeded_mutations(self):
        corpus = []
        with tempfile.TemporaryDirectory() as d:
            f = make_fixture.Fixture()
            f.build()
            db = os.path.join(d, "fixture.db")
            f.write(db, "parts")
            for sid in opencode_source.list_sessions(db, None, [], False, True):
                r = opencode_source.load(db, sid, markers="all")
                _walk_strings(r["state"], corpus)
        for py in sorted(Path(HERE).glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and 0 < len(node.value) <= 4000:
                    corpus.append(node.value)
        corpus.extend(_sample_rule_inputs())
        term = _j("Fixt", "urePriv", "ateTerm")
        home = os.path.abspath(os.path.expanduser("~"))
        corpus.extend([
            _j("at ", home, "/notes.txt"),
            _j("Users/", os.path.basename(home), "/file"),
            _j("before ", term.upper(), " after"),
            _j("value ", fake_secrets()["openai_sk"], " end"),
        ])
        rng = random.Random(20261222)
        corpus.extend(_mutate_strings(rng, corpus, 500))

        terms = scrub.Terms()
        terms.append(term)
        sk = fake_secrets()["openai_sk"]
        terms._known_secrets = (sk,)
        terms._known_re = scrub._known_regex([sk])
        terms._known_literals = scrub._known_literals([sk])
        matchers = scrub._matchers(terms)
        covered = set()
        for s in corpus:
            pre = scrub._find_spans(s, matchers, use_prefilter=True)
            full = scrub._find_spans(s, matchers, use_prefilter=False)
            self.assertEqual(pre, full, "prefilter mismatch on string length %d" % len(s))
            for _a, _b, name, _r in pre:
                covered.add(name)
        expected = {name for name, _rx, lit in scrub._rules() if lit}
        self.assertTrue(expected <= covered, "untested literal rules: %s" % sorted(expected - covered))

    def test_persistent_cache_clean_only_keyed_hashes_and_corruption(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            os.makedirs(home)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            private_term = _j("Priv", "ateTerm", "Cache")
            known_value = _j("Fake", "Known", "Secret", "!91")
            clean_text = _j("ordinary clean note ", "with words")
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path, CACHE_TEST_KEY=known_value):
                terms = scrub.load_terms()
                terms.append(private_term)
                scrub.clear_memory_caches()
                with mock.patch.object(scrub.os, "chmod", wraps=os.chmod) as chmod:
                    out, counts = scrub.scrub(clean_text, terms)
                self.assertEqual((out, counts), (clean_text, {}))
                self.assertTrue(any(call.args[1] == 0o600 for call in chmod.call_args_list))
                cache_dir = scrub._cache_dir()
                salt_path = os.path.join(cache_dir, scrub.CACHE_SALT_NAME)
                cache_file = os.path.join(cache_dir, scrub.CACHE_CLEAN_NAME)
                with open(salt_path, encoding="ascii") as f:
                    salt = f.read().strip()
                self.assertRegex(salt, r"^[0-9a-f]{64}$")
                if os.name != "nt":
                    self.assertEqual(os.stat(salt_path).st_mode & 0o777, 0o600)
                with open(cache_file, "rb") as f:
                    data = f.read()
                lines = data.splitlines()
                self.assertTrue(lines)
                for line in lines:
                    self.assertRegex(line.decode("ascii"), r"^[0-9a-f]{64}$")
                for needle in (clean_text, private_term, known_value, "ordinary", "Fake"):
                    self.assertNotIn(needle.encode("utf-8"), data)

                # A clean leaf cached on disk is skipped without scanning in a fresh memo state.
                scrub._CACHE_STATE.update(dir=None, key=None, clean=set(), pending=set())
                scrub.clear_memory_caches()
                with mock.patch.object(scrub, "_find_spans",
                                       side_effect=AssertionError("clean cache miss")):
                    self.assertEqual(scrub.scrub(clean_text, terms), (clean_text, {}))

                # A leaf with any match is never cached and is processed in full again.
                sk_like = _j("sk", "-", "AbCdEfGhIjKlMnOpQrSt")
                dirty = _j("token = ", sk_like)
                scrub.clear_memory_caches()
                out_d, counts_d = scrub.scrub(dirty, terms)
                self.assertNotEqual(out_d, dirty)
                self.assertTrue(counts_d)
                with open(cache_file, "rb") as f:
                    self.assertEqual(f.read(), data)
                scrub.clear_memory_caches()
                out_d2, counts_d2 = scrub.scrub(dirty, terms)
                self.assertTrue(counts_d2)
                self.assertNotIn(sk_like, out_d2)

                # A corrupt cache is ignored: the leaf is processed again and still matches.
                scrub.clear_memory_caches()
                with mock.patch.object(scrub, "_find_spans", wraps=scrub._find_spans) as spy:
                    scrub.scrub(dirty, terms)
                self.assertGreaterEqual(spy.call_count, 1)
                with open(cache_file, "wb") as f:
                    f.write(b"garbage\x00\xff\nnot-a-digest\n")
                scrub._CACHE_STATE["dir"] = None
                scrub.clear_memory_caches()
                with mock.patch.object(scrub, "_find_spans", wraps=scrub._find_spans) as spy:
                    self.assertEqual(scrub.scrub(clean_text, terms), (clean_text, {}))
                self.assertGreaterEqual(spy.call_count, 1)
                # Corrupt salt is also tolerated: a fresh salt is created and the cache ignored.
                with open(salt_path, "wb") as f:
                    f.write(b"not-a-salt")
                scrub._CACHE_STATE["dir"] = None
                scrub.clear_memory_caches()
                with mock.patch.object(scrub, "_find_spans", wraps=scrub._find_spans) as spy:
                    out_c, counts_c = scrub.scrub(clean_text, terms)
                self.assertEqual((out_c, counts_c), (clean_text, {}))
                self.assertGreaterEqual(spy.call_count, 1)
                with open(salt_path, encoding="ascii") as f:
                    self.assertRegex(f.read().strip(), r"^[0-9a-f]{64}$")

    def test_persistent_cache_key_covers_rules_version_terms_and_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            os.makedirs(home)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            clean_text = _j("cache key probe ", "plain words")
            extra_term = _j("Extra", "Term", "Probe")
            extra_secret = _j("Known", "Secret", "Probe", "!99")
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path):
                terms = scrub.load_terms()
                scrub._CACHE_STATE.update(dir=None, key=None, clean=set(), pending=set())
                scrub.clear_memory_caches()
                self.assertEqual(scrub.scrub(clean_text, terms), (clean_text, {}))
                scratch = {"s": clean_text}
                def reset():
                    scrub._CACHE_STATE.update(dir=None, key=None, clean=set(), pending=set())
                    scrub.clear_memory_caches()
                orig_version = scrub.VERSION
                orig_known = terms._known_secrets
                # Probe that does mutate state between checks.
                for mutate, restore in (
                        (lambda: terms.append(extra_term), lambda: terms.pop()),
                        (lambda: setattr(scrub, "VERSION", "0.0.0-probe"),
                         lambda: setattr(scrub, "VERSION", orig_version)),
                        (lambda: terms.__setattr__("_known_secrets", (extra_secret,)),
                         lambda: terms.__setattr__("_known_secrets", orig_known)),
                        (lambda: setattr(scrub, "rules_sha256", lambda *a: "0" * 64),
                         lambda: setattr(scrub, "rules_sha256", _ORIG_RULES_SHA))):
                    reset()
                    mutate()
                    with mock.patch.object(scrub, "_find_spans", wraps=scrub._find_spans) as spy:
                        self.assertEqual(scrub.scrub(clean_text, terms), (clean_text, {}))
                    self.assertGreaterEqual(spy.call_count, 1)
                    restore()
                reset()
                self.assertEqual(scrub.scrub(clean_text, terms), (clean_text, {}))

    def test_verify_and_call_raven_never_use_persistent_cache(self):
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            os.makedirs(home)
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as f:
                f.write("")
            secret_text = _j("password=", fake_secrets()["password_env"].split("=", 1)[1])
            with clean_env(home, TRACE_PRIVATE_TERMS=terms_path):
                terms = scrub.Terms()
                scrub.clear_memory_caches()
                payload = json.dumps({"state": [{"text": secret_text}]})
                with mock.patch.object(scrub, "_cache_state",
                                       side_effect=AssertionError("verify used persistent cache")):
                    findings = scrub.verify(payload, terms)
                self.assertIn("secret_assignment", findings)
                other = secret_text + " "
                state = [{"role": "user", "content": [{"type": "text", "text": other}]}]
                with mock.patch.object(scrub, "_cache_state",
                                       side_effect=AssertionError("call_raven used persistent cache")), \
                        mock.patch.object(analyze_traces.urllib.request, "urlopen",
                                          side_effect=AssertionError("network called")) as u:
                    with self.assertRaises(analyze_traces.ScrubVerificationError):
                        analyze_traces.call_raven(
                            state, {"q": {"type": "noul", "instructions": "x"}}, "test-key", terms=terms)
                self.assertFalse(u.called)

    def test_fingerprint_differs_for_every_marker_variant(self):
        state = [{"role": "user", "content": [{"type": "text", "text": "hello"}]}]
        q = {"q": {"type": "noul", "instructions": "x"}}
        fps = {mode: analyze_traces.fingerprint(state, q, False, markers=mode)
               for mode in opencode_source.MARKER_MODES}
        self.assertEqual(len(set(fps.values())), len(opencode_source.MARKER_MODES))
        self.assertEqual(fps["all"], analyze_traces.fingerprint(state, q, False))
        self.assertEqual(fps["none"], analyze_traces.fingerprint(state, q, False, markers=False))
        self.assertEqual(fps["all"], analyze_traces.fingerprint(state, q, False, markers=True))


class RetryTest(unittest.TestCase):
    STATE = [{"role": "user", "content": [{"type": "text", "text": "clean"}]}]
    Q = {"q": {"type": "noul", "instructions": "x"}}

    def test_retries_connection_errors_on_open_and_read(self):
        calls = {"open": 0, "read": 0}

        class FailingRead:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                calls["read"] += 1
                if calls["read"] == 1:
                    raise ConnectionResetError("reset while reading")
                return json.dumps({"answers": {}}).encode()

        def fake_urlopen(req, timeout=None):
            calls["open"] += 1
            if calls["open"] == 1:
                raise ConnectionResetError("reset on open")
            return FailingRead()

        sleeps = []
        with mock.patch.object(analyze_traces.urllib.request, "urlopen", side_effect=fake_urlopen), \
                mock.patch.object(analyze_traces.time, "sleep", side_effect=sleeps.append), \
                mock.patch.object(analyze_traces.random, "uniform", return_value=0.25):
            res = analyze_traces.call_raven(self.STATE, self.Q, "test-key", retries=3)
        self.assertEqual(res, {"answers": {}})
        self.assertEqual(calls, {"open": 3, "read": 2})
        self.assertEqual(sleeps, [0.25, 0.25])

    def test_429_honours_retry_after_else_jittered_backoff(self):
        def first_429(headers, sentinel):
            calls = []

            def fake(req, timeout=None):
                calls.append(1)
                if len(calls) == 1:
                    raise urllib.error.HTTPError(analyze_traces.URL, 429, "rate", headers,
                                                 io.BytesIO(b"slow"))
                return _Resp({"answers": {}})
            return fake

        sleeps = []
        with mock.patch.object(analyze_traces.urllib.request, "urlopen",
                               side_effect=first_429({"Retry-After": "7"}, None)), \
                mock.patch.object(analyze_traces.time, "sleep", side_effect=sleeps.append):
            res = analyze_traces.call_raven(self.STATE, self.Q, "test-key", retries=1)
        self.assertEqual(res, {"answers": {}})
        self.assertEqual(sleeps, [7.0])

        sleeps2 = []
        with mock.patch.object(analyze_traces.urllib.request, "urlopen",
                               side_effect=first_429({}, None)), \
                mock.patch.object(analyze_traces.time, "sleep", side_effect=sleeps2.append), \
                mock.patch.object(analyze_traces.random, "uniform", return_value=0.75) as uniform:
            res2 = analyze_traces.call_raven(self.STATE, self.Q, "test-key", retries=1)
        self.assertEqual(res2, {"answers": {}})
        self.assertEqual(sleeps2, [0.75])
        uniform.assert_called()

        # Retry-After as an HTTP-date is honoured as well.
        when = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30))
        sleep3 = []
        with mock.patch.object(analyze_traces.urllib.request, "urlopen",
                               side_effect=first_429({"Retry-After": format_datetime(when)}, None)), \
                mock.patch.object(analyze_traces.time, "sleep", side_effect=sleep3.append):
            analyze_traces.call_raven(self.STATE, self.Q, "test-key", retries=1)
        self.assertEqual(len(sleep3), 1)
        self.assertGreater(sleep3[0], 20.0)
        self.assertLessEqual(sleep3[0], 30.0)


class MultiprocessingTest(unittest.TestCase):
    def test_jobs_parallel_matches_sequential_and_workers_recollect_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            f = make_fixture.Fixture()
            f.build()
            db = os.path.join(d, "fixture.db")
            f.write(db, "parts")
            terms_path = os.path.join(d, "terms.txt")
            with open(terms_path, "w", encoding="utf-8") as fh:
                fh.write("")
            home = os.path.join(d, "home")
            os.makedirs(home)
            secret = fake_secrets()["openai_sk"]
            script = os.path.join(SCRIPTS, "analyze_traces.py")
            records, stdout = {}, {}
            for jobs in (1, 2):
                out = os.path.join(d, "dry%d.jsonl" % jobs)
                env = dict(os.environ)
                env.update({"HOME": home, "USERPROFILE": home,
                            "TRACE_PRIVATE_TERMS": terms_path,
                            "OPENAI_API_KEY": secret})
                env.pop("OPENCODE_SESSION_ID", None)
                proc = subprocess.run(
                    [sys.executable, script, "--source", "opencode", "--db", db,
                     "--out", out, "--dry-run", "--markers", "all", "--jobs", str(jobs)],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, timeout=180)
                self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
                self.assertNotIn(secret, proc.stdout + proc.stderr)
                raw = Path(out + ".run.json").read_text(encoding="utf-8")
                self.assertNotIn(secret, raw)
                stdout[jobs] = proc.stdout
                records[jobs] = json.loads(raw)
            self.assertEqual(records[1]["counts"], records[2]["counts"])
            self.assertEqual(records[1]["counts"]["scrub_replacements"],
                             records[2]["counts"]["scrub_replacements"])
            self.assertGreater(records[1]["counts"]["scrub_replacements"].get("known_secret", 0), 0)
            self.assertIn("known_secret=", stdout[1])
            self.assertEqual(records[1]["counts"]["segments"], records[2]["counts"]["segments"])
            self.assertGreater(records[2]["counts"]["segments"], 0)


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
            "list": [secs["sk_proj"], {"apiKey": _j("plain", "-value-", "123456")}, "token = get_token()"],
            secs["github_ghp"]: "value",
            "Authorization": secs["bearer_header"],
            "Cookie": _j("sid", "=abcdef1234567890"),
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
        scrubbed_state = analyze_traces.load_claude_code(Path(transcript))["state"]
        scrubbed_state, _ = scrub.scrub(scrubbed_state, [term])
        self.assertEqual(rec["fingerprint"], analyze_traces.fingerprint(
            scrubbed_state, analyze_traces.load_questions("perceived_error"), False,
            markers="none"))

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
            env = {"TRACE_PRIVATE_TERMS": terms_path, "HOME": d, "USERPROFILE": d}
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
