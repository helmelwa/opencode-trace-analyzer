#!/usr/bin/env python3
"""Deterministic, fail-closed scrubber for everything uploaded to raven-1.

The named patterns live in scrub_rules.json next to this file; VERSION and
rules_sha256() identify the scrubber state recorded in run output. Nothing here
prints, returns or puts a matched value in an exception or repr: only pattern
names and counts.

    python scrub.py --check FILE...
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import re
import sys
import urllib.parse

VERSION = "1.1.0"
RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scrub_rules.json")
DEFAULT_TERMS = "~/.config/agent-trace-analyzer/private_terms.txt"
MIN_TERM_LEN = 4
MIN_KNOWN_SECRET_LEN = 8
MAX_SCRUB_PASSES = 8

PLACEHOLDER_RE = re.compile(r"(\[(?:REDACTED:[a-z0-9_]+|PRIVATE)\])")
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credential|authorization|auth[_-]?header|cookie)"
)
ENV_NAME_RE = re.compile(r"(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)")
JSON_KEY_RE = re.compile(r"(?i)(?:key|token|secret|password|passwd|access|refresh)")

_COUNTER_WORDS = frozenset((
    "max", "min", "num", "count", "counter", "total", "est", "estimate", "estimated",
    "input", "output", "prompt", "completion", "used", "remaining", "limit", "budget",
    "cache", "cached", "index", "idx", "len", "length", "size", "start", "end", "type",
    "usage", "source", "rate", "per", "avg", "average", "current", "available", "window",
    "context", "tokens", "tokenizer", "tokenization", "id",
))

_DICT_WORDS = frozenset((
    "true", "false", "null", "none", "undefined", "yes", "no", "on", "off", "enabled",
    "disabled", "empty", "unset", "unknown", "password", "passwd", "secret", "secrets",
    "token", "tokens", "key", "keys", "apikey", "api_key", "access", "refresh", "bearer",
    "basic", "required", "optional", "default", "changeme", "change_me", "example",
    "examples", "placeholder", "string", "stringvalue", "value", "values", "test",
    "testing", "demo", "sample", "dummy", "fake", "local", "localhost", "development",
    "production", "staging", "auto", "manual", "json", "text", "plain", "public",
    "private", "user", "username", "admin", "root", "openai", "anthropic", "openrouter",
    "claude", "google", "github", "gemini", "ollama", "model", "provider", "endpoint",
    "base_url", "url", "host", "port", "oauth", "session", "cookie", "authorization",
    "credential", "credentials", "client", "clientid", "client_id", "clientsecret",
    "redacted", "fixture", "fixtures", "fixtured", "scrubbed", "scrubber", "redaction",
))


def rules_sha256(path=None):
    with open(path or RULES_FILE, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


_RULES = None


def _rules():
    global _RULES
    if _RULES is None:
        with open(RULES_FILE, encoding="utf-8") as f:
            data = json.load(f)
        out = []
        for p in data["patterns"]:
            flags = 0
            for ch in p.get("flags", ""):
                flags |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}[ch]
            out.append((p["name"], re.compile(p["regex"], flags)))
        _RULES = out
    return _RULES


def _display_path(path):
    try:
        home = os.path.abspath(os.path.expanduser("~"))
        ap = os.path.abspath(path)
        if ap.lower().startswith(home.lower()):
            return "~" + ap[len(home):].replace("\\", "/")
    except Exception:
        pass
    return os.path.basename(path)


def _warn_unreadable(path, seen):
    shown = _display_path(path)
    if shown not in seen:
        seen.add(shown)
        print("warning: could not read %s" % shown, file=sys.stderr)


_HOME_RE = {}


def _home_patterns():
    """Compiled regexes for the current user's home: full path forms (native,
    slash, doubled backslashes, Git Bash, WSL) and bare users/home + username paths."""
    home = os.path.abspath(os.path.expanduser("~"))
    if home in _HOME_RE:
        return _HOME_RE[home]
    drive, tail = os.path.splitdrive(home)
    parts = [p for p in re.split(r"[\\/]+", tail) if p]
    if not parts:
        _HOME_RE[home] = ()
        return ()
    sep = r"[\\/]+"
    body = sep.join(re.escape(p) for p in parts)
    out = []
    if drive:
        letter = re.escape(drive[0])
        pre = r"(?:%s:[\\/]+|[\\/]+%s[\\/]+|[\\/]+mnt[\\/]+%s[\\/]+)" % (letter, letter, letter)
        out.append(re.compile(r"(?<![A-Za-z0-9_])" + pre + body + r"(?![A-Za-z0-9_.-])", re.I))
    else:
        out.append(re.compile(r"(?<![A-Za-z0-9_])" + sep + body + r"(?![A-Za-z0-9_.-])", re.I))
    out.append(re.compile(r"(?i)(?:users|home)" + sep + re.escape(parts[-1])))
    _HOME_RE[home] = tuple(out)
    return _HOME_RE[home]


def _term_regex(terms):
    if not terms:
        return None
    if isinstance(terms, str):
        terms = [terms]
    ordered = sorted(set(t for t in terms if t), key=lambda t: (-len(t), t))
    if not ordered:
        return None
    return re.compile("|".join(re.escape(t) for t in ordered), re.IGNORECASE)


def _safe_repr(self):
    return "Terms(terms=%d, loaded=%r, known_secret_count=%d)" % (
        len(self), bool(self.loaded), int(self.known_secret_count))


class Terms(list):
    """Private terms loaded from disk; known local secrets stay in memory only.
    Its repr/str never include a term or secret value."""
    loaded = False
    known_secret_count = 0
    _known_re = None
    _known_secrets = ()
    __repr__ = _safe_repr
    __str__ = _safe_repr


def _looks_usable_secret(v):
    if not isinstance(v, str):
        return False
    v = v.strip()
    if len(v) < MIN_KNOWN_SECRET_LEN:
        return False
    low = v.lower()
    if low in _DICT_WORDS:
        return False
    if not any(c.isalnum() for c in v):
        return False
    if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", v) or low.startswith("www."):
        return False
    if re.match(r"^(?:[A-Za-z]:[\\/]|[/\\]|~[\\/]|\.{1,2}[\\/])", v):
        return False
    if re.match(r"^[A-Za-z0-9_.~-]+(?:[\\/][A-Za-z0-9_.~-]+)+[\\/]?$", v) and (
            not any(c.isupper() for c in v)
            or v.lower().endswith((".txt", ".json", ".env", ".pem", ".key", ".log", ".py", ".js", ".md"))):
        return False
    if re.match(r"^(?:\$\{|\{\{|<%|<\w+>|\$[A-Z_][A-Z0-9_]*$)", v):
        return False
    digits = sum(c.isdigit() for c in v)
    if re.fullmatch(r"[+-]?[0-9][0-9._\-+eE]*", v) and digits < 8:
        return False
    return True


def _collect_env_file_secrets(text, out):
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[7:].lstrip()
        if "=" not in s:
            continue
        name, val = s.split("=", 1)
        if not ENV_NAME_RE.search(name.strip()):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].rstrip()
        out.append(val)


def _collect_json_secrets(obj, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and JSON_KEY_RE.search(k) and isinstance(v, str):
                out.append(v)
            if isinstance(v, (dict, list)):
                _collect_json_secrets(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_json_secrets(v, out)


def _collect_known_secrets(warned):
    found = []
    for name in sorted(os.environ):
        if ENV_NAME_RE.search(name):
            found.append(os.environ[name])
    home = os.path.expanduser("~")
    config_dir = os.path.join(home, ".config", "opencode")
    env_files = []
    try:
        env_files = sorted(glob.glob(os.path.join(config_dir, "*.env")))
    except OSError:
        pass
    for path in env_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            _warn_unreadable(path, warned)
            continue
        vals = []
        _collect_env_file_secrets(text, vals)
        found.extend(vals)
    json_files = [
        os.path.join(config_dir, "service.json"),
        os.path.join(home, ".local", "share", "opencode", "auth.json"),
        os.path.join(home, ".local", "share", "opencode", "mcp-auth.json"),
        os.path.join(home, ".claude", ".credentials.json"),
    ]
    try:
        json_files += sorted(glob.glob(os.path.join(home, ".pi", "**", "auth.json"), recursive=True))
    except OSError:
        pass
    for path in json_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                obj = json.load(f)
        except OSError:
            _warn_unreadable(path, warned)
            continue
        except Exception:
            _warn_unreadable(path, warned)
            continue
        vals = []
        _collect_json_secrets(obj, vals)
        found.extend(vals)
    out, seen = [], set()
    for v in found:
        if not _looks_usable_secret(v):
            continue
        v = v.strip()
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _secret_variants(v):
    forms = set()

    def add(x):
        if isinstance(x, str) and len(x) >= MIN_TERM_LEN:
            forms.add(x)

    add(v)
    for ensure in (True, False):
        try:
            e1 = json.dumps(v, ensure_ascii=ensure)[1:-1]
            add(e1)
            add(json.dumps(e1, ensure_ascii=ensure)[1:-1])
        except Exception:
            pass
    try:
        for q in (urllib.parse.quote(v, safe=""), urllib.parse.quote_plus(v)):
            add(q)
            add(re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), q))
    except Exception:
        pass
    try:
        raw = v.encode("utf-8")
        for enc in (base64.b64encode(raw).decode("ascii"),
                    base64.urlsafe_b64encode(raw).decode("ascii")):
            add(enc)
            add(enc.rstrip("="))
    except Exception:
        pass
    return forms


def _known_regex(secrets):
    variants = set()
    for v in secrets:
        variants |= _secret_variants(v)
    if not variants:
        return None
    ordered = sorted(variants, key=lambda x: (-len(x), x))
    return re.compile("|".join(re.escape(x) for x in ordered))


def load_terms(path=None):
    """Return Terms (a list of private terms). A missing default/explicit terms file
    warns once and leaves loaded=False; a missing TRACE_PRIVATE_TERMS path raises.
    Known local secrets from env vars and local config/auth files are collected in
    memory on the Terms object, counted by known_secret_count, never listed or printed."""
    env_path = os.environ.get("TRACE_PRIVATE_TERMS") if path is None else None
    from_env = bool(env_path)
    if path is None:
        path = env_path or os.path.expanduser(DEFAULT_TERMS)
    if from_env and not os.path.isfile(path):
        raise FileNotFoundError("TRACE_PRIVATE_TERMS points to a file that does not exist")
    terms = Terms()
    warned = set()
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            _warn_unreadable(path, warned)
            lines = None
        if lines is not None:
            seen = set()
            for lineno, raw in enumerate(lines, 1):
                t = raw.strip()
                if not t or t.startswith("#"):
                    continue
                if len(t) < MIN_TERM_LEN:
                    print("warning: private terms line %d is shorter than %d characters; ignored"
                          % (lineno, MIN_TERM_LEN), file=sys.stderr)
                    continue
                if t not in seen:
                    seen.add(t)
                    terms.append(t)
            terms.loaded = True
    elif not from_env:
        print("warning: private terms file not found; continuing without private terms", file=sys.stderr)
    secrets = _collect_known_secrets(warned)
    terms._known_secrets = tuple(secrets)
    terms.known_secret_count = len(secrets)
    terms._known_re = _known_regex(secrets)
    return terms


def _key_words(k):
    # split camelCase, snake_case and kebab-case into lowercase words
    parts = re.split(r"[^A-Za-z0-9]+", k)
    words = []
    for p in parts:
        words.extend(re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", p) or [p.lower()])
    return [w.lower() for w in words if w]


def _key_is_counter(k):
    if not isinstance(k, str):
        return False
    low = k.lower()
    if "tokens" in low:
        return True
    if "token" in low:
        words = _key_words(k)
        if any(w in _COUNTER_WORDS and w != "token" for w in words):
            return True
        if re.search(r"token(?:izer|ization|ize)", low):
            return True
    return False


def _code_like_value(v):
    if any(ch in v for ch in "()[]{}"):
        return True
    if v.startswith(("$", "%", "{{", "${", "<")):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", v):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v):
        if "_" in v and v == v.lower():
            return True
        if re.match(r"^[a-z]+(?:[A-Z][A-Za-z0-9]*)+$", v):
            return True
        if v.isupper() and "_" in v:
            return True
    if re.match(r"^(?:self|this|os|sys|env|process|window|document|config|settings|"
                r"request|ctx|context|args|options|params|kwargs|data|result|response|"
                r"req|res|app|client|server)\.", v):
        return True
    return False


def _value_looks_secret(v, min_len=8):
    if not isinstance(v, str) or len(v) < min_len:
        return False
    if v.lower() in _DICT_WORDS:
        return False
    if re.fullmatch(r"[+-]?[0-9][0-9._\-+eE]*", v):
        return False
    if _code_like_value(v):
        return False
    return True


def _match_valid(name, m):
    if name == "secret_assignment":
        key, value = m.group(1), m.group(4)
        if _key_is_counter(key):
            return False
        return _value_looks_secret(value, 8)
    if name == "json_secret":
        key, value = m.group(2), m.group(3)
        if _key_is_counter(key):
            return False
        return _value_looks_secret(value, 1)
    return True


def _matchers(terms):
    out = []
    known_re = None
    if terms is not None and not isinstance(terms, str):
        known_re = getattr(terms, "_known_re", None)
    if known_re is not None:
        out.append(("known_secret", known_re, "[REDACTED:known_secret]"))
    for name, rx in _rules():
        out.append((name, rx, "[REDACTED:%s]" % name))
    for hrx in _home_patterns():
        out.append(("home_path", hrx, "~"))
    term_re = _term_regex(terms)
    if term_re is not None:
        out.append(("private_term", term_re, "[PRIVATE]"))
    return out


def _find_spans(s, matchers):
    """Single matching path shared by scrub() and verify(). Returns non-overlapping
    (start, end, name, replacement) spans in priority order."""
    if not s:
        return []
    spans = []
    ph = []
    if "[" in s:
        ph = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(s)]
    for name, rx, repl in matchers:
        for m in rx.finditer(s):
            a, b = m.start(), m.end()
            if a == b:
                continue
            if rx is None:
                continue
            if name in ("secret_assignment", "json_secret") and not _match_valid(name, m):
                continue
            if ph:
                if any(a < pe and b > ps for ps, pe in ph):
                    if any(ps <= a and b <= pe for ps, pe in ph):
                        continue
                    residue = PLACEHOLDER_RE.sub("", s[a:b])
                    if not rx.search(residue):
                        continue
            if any(a < eb and b > ea for ea, eb, _n, _r in spans):
                continue
            spans.append((a, b, name, repl))
    spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    return spans


def _placeholder_only(s):
    return PLACEHOLDER_RE.sub("", s).strip() == ""


def _sensitive_value(k, v):
    return (isinstance(k, str) and isinstance(v, str) and bool(SENSITIVE_KEY_RE.search(k))
            and not _key_is_counter(k) and bool(v.strip()) and not _placeholder_only(v)
            and _value_looks_secret(v, 1))


def _scrub_str(s, matchers, counts):
    for _ in range(MAX_SCRUB_PASSES):
        spans = _find_spans(s, matchers)
        if not spans:
            return s
        out, pos = [], 0
        for a, b, name, repl in spans:
            out.append(s[pos:a])
            out.append(repl)
            pos = b
            counts[name] = counts.get(name, 0) + 1
        out.append(s[pos:])
        s = "".join(out)
    if _find_spans(s, matchers):
        counts["unresolved"] = counts.get("unresolved", 0) + 1
        return "[REDACTED:unresolved]"
    return s


def scrub(obj, terms=()):
    """Return (scrubbed copy of obj, {pattern name: replacement count}).
    Recurses into strings, lists, tuples and dict keys and values."""
    matchers = _matchers(terms)
    counts = {}

    def walk(o):
        if isinstance(o, str):
            return _scrub_str(o, matchers, counts)
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, tuple):
            return tuple(walk(x) for x in o)
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                nk = walk(k) if isinstance(k, str) else k
                if isinstance(v, str) and _sensitive_value(nk, v):
                    v = "[REDACTED:json_secret]"
                    counts["json_secret"] = counts.get("json_secret", 0) + 1
                else:
                    v = walk(v)
                out[nk] = v
            return out
        return o

    return walk(obj), counts


def _verify_str(s, matchers, counts):
    for _a, _b, name, _r in _find_spans(s, matchers):
        counts[name] = counts.get(name, 0) + 1


def _verify_obj(o, matchers, counts):
    if isinstance(o, str):
        _verify_str(o, matchers, counts)
    elif isinstance(o, list):
        for x in o:
            _verify_obj(x, matchers, counts)
    elif isinstance(o, dict):
        for k, v in o.items():
            _verify_obj(k, matchers, counts)
            if isinstance(v, str) and _sensitive_value(k, v):
                counts["json_secret"] = counts.get("json_secret", 0) + 1
            else:
                _verify_obj(v, matchers, counts)


def _decoded_strings(payload_text):
    out = []

    def walk(o):
        if isinstance(o, str):
            out.append(o)
        elif isinstance(o, list):
            for x in o:
                walk(x)
        elif isinstance(o, dict):
            for k, v in o.items():
                walk(k)
                walk(v)

    try:
        walk(json.loads(payload_text))
        return out
    except Exception:
        pass
    for line in payload_text.splitlines():
        try:
            walk(json.loads(line))
        except Exception:
            continue
    return out


def _parse_structured(text):
    """Return (objects, True) for one JSON value or a JSONL of objects, else ([], False)."""
    try:
        return [json.loads(text)], True
    except Exception:
        pass
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], False
    objs = []
    try:
        for ln in lines:
            objs.append(json.loads(ln))
        return objs, True
    except Exception:
        return [], False


def verify(payload_text, terms=()):
    """Scan the final serialized payload: decoded JSON strings/keys and sensitive-key
    dict fields, sharing scrub()'s matching path. Returns {name: count}; {} when clean."""
    if isinstance(payload_text, (bytes, bytearray)):
        payload_text = payload_text.decode("utf-8", "replace")
    if not isinstance(payload_text, str):
        payload_text = json.dumps(payload_text)
    matchers = _matchers(terms)
    counts = {}
    objs, structured = _parse_structured(payload_text)
    if structured:
        for o in objs:
            _verify_obj(o, matchers, counts)
    else:
        _verify_str(payload_text, matchers, counts)
    names = []
    for name, _rx, _repl in matchers:
        if name not in names:
            names.append(name)
    return {name: counts[name] for name in names if counts.get(name)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="scan files; exit 1 if anything matches")
    ap.add_argument("files", nargs="+", help="files to scan")
    a = ap.parse_args(argv)
    if not a.check:
        ap.error("--check is required")
    try:
        terms = load_terms()
    except OSError as e:
        sys.exit(str(e))
    bad = False
    for path in a.files:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print("error: %s: %s" % (path, e.strerror or e), file=sys.stderr)
            return 2
        findings = verify(text, terms)
        for name, count in findings.items():
            print("%s: %s x%d" % (path, name, count))
        if findings:
            bad = True
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
