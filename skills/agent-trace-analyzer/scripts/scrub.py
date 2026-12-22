#!/usr/bin/env python3
"""Deterministic, fail-closed scrubber for everything uploaded to raven-1.

The named patterns live in scrub_rules.json next to this file; VERSION and
rules_sha256() identify the scrubber state recorded in run output. Nothing here
prints, returns or puts a matched value in an exception or repr: only pattern
names and counts.

    python scrub.py --check FILE...
"""
import argparse
import atexit
import base64
import glob
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.parse

VERSION = "1.2.0"
RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scrub_rules.json")
DEFAULT_TERMS = "~/.config/agent-trace-analyzer/private_terms.txt"
CACHE_DIR = "~/.cache/agent-trace-analyzer"
CACHE_SALT_NAME = "salt"
CACHE_CLEAN_NAME = "clean_leaves.cache"
CACHE_LOCK_NAME = "clean_leaves.lock"
MIN_TERM_LEN = 4
MIN_KNOWN_SECRET_LEN = 8
MAX_SCRUB_PASSES = 8
PREFILTER_ENABLED = True

PLACEHOLDER_RE = re.compile(r"(\[(?:REDACTED:[a-z0-9_]+|PRIVATE)\])")
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credential|authorization|auth[_-]?header|cookie)"
)
ENV_NAME_RE = re.compile(r"(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)")
JSON_KEY_RE = re.compile(r"(?i)(?:key|token|secret|password|passwd|access|refresh)")
_HEX_SECRET_RE = re.compile(r"[0-9a-fA-F]{32,}\Z")
_SALT_RE = re.compile(r"[0-9a-f]{64}\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")

_COUNTER_WORDS = frozenset((
    "max", "min", "num", "count", "counter", "total", "est", "estimate", "estimated",
    "input", "output", "prompt", "completion", "used", "remaining", "limit", "budget",
    "cache", "cached", "index", "idx", "len", "length", "size", "start", "end", "type",
    "usage", "source", "rate", "per", "avg", "average", "current", "available", "window",
    "context", "tokens", "tokenizer", "tokenization", "id",
))

_HASH_WORDS = frozenset((
    "hash", "hashes", "hashed", "hashing", "sha", "sha1", "sha256", "sha512",
    "checksum", "checksums", "digest", "digests", "commit", "commits",
    "md5", "crc", "hmac",
))
_HASH_TAIL_RE = re.compile(r"(?:^|[^a-z])(?:md5|crc(?:32)?|sha\d+|hmac)(?:[^a-z]|$)")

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
            lit = p.get("literal")
            lit = lit.lower() if isinstance(lit, str) else None
            out.append((p["name"], re.compile(p["regex"], flags), lit))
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
        out.append(re.compile(r"(?<![A-Za-z0-9_])(?:" + sep + body + r")(?![A-Za-z0-9_.-])", re.I))
    out.append(re.compile(r"(?i)(?:users|home)" + sep + re.escape(parts[-1])))
    _HOME_RE[home] = tuple(out)
    return _HOME_RE[home]


def _home_literal():
    try:
        name = os.path.basename(os.path.abspath(os.path.expanduser("~"))).lower()
        return name or None
    except Exception:
        return None


def _term_items(terms):
    if not terms:
        return []
    if isinstance(terms, str):
        return [terms]
    return [t for t in terms if t]


def _term_regex(terms):
    ordered = sorted(set(_term_items(terms)), key=lambda t: (-len(t), t))
    if not ordered:
        return None
    return re.compile("|".join(re.escape(t) for t in ordered), re.IGNORECASE)


def _term_literals(terms):
    lits = {t.lower() for t in _term_items(terms) if isinstance(t, str)}
    return tuple(sorted(lits)) or None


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
    _known_literals = ()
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


def _known_regex(values):
    variants = set()
    for v in values:
        variants |= _secret_variants(v)
    if not variants:
        return None
    ordered = sorted(variants, key=lambda x: (-len(x), x))
    return re.compile("|".join(re.escape(x) for x in ordered))


def _known_literals(values):
    variants = set()
    for v in values:
        variants |= _secret_variants(v)
    return tuple(sorted({x.lower() for x in variants})) or ()


def _load_terms(path=None, warn_missing=True):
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
    elif not from_env and warn_missing:
        print("warning: private terms file not found; continuing without private terms", file=sys.stderr)
    known = _collect_known_secrets(warned)
    terms._known_secrets = tuple(known)
    terms.known_secret_count = len(known)
    terms._known_re = _known_regex(known)
    terms._known_literals = _known_literals(known)
    return terms


def load_terms(path=None):
    return _load_terms(path)


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------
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


def _key_is_hashish(k):
    if not isinstance(k, str):
        return False
    if any(w in _HASH_WORDS for w in _key_words(k)):
        return True
    return bool(_HASH_TAIL_RE.search(k.lower()))


def _key_is_private_key(k):
    if not isinstance(k, str):
        return False
    low = k.lower()
    return "private" in low and "key" in low


def _key_has_secret_word(k):
    if not isinstance(k, str):
        return False
    low = k.lower()
    return any(w in low for w in ("key", "token", "secret", "password", "passwd"))


def _is_hex_secret_text(v):
    return isinstance(v, str) and bool(_HEX_SECRET_RE.fullmatch(v))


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
        if _key_is_counter(key) or _key_is_hashish(key):
            return False
        return _value_looks_secret(value, 8)
    if name == "json_secret":
        key, value = m.group(2), m.group(3)
        if _key_is_counter(key) or _key_is_hashish(key):
            return False
        return _value_looks_secret(value, 1)
    if name == "private_key_json":
        key = m.group(2)
        return _key_is_private_key(key) and not _key_is_hashish(key)
    if name == "private_key_assignment":
        key, value = m.group(1), m.group(4)
        if not _key_is_private_key(key) or _key_is_hashish(key):
            return False
        return _value_looks_secret(value, 8)
    if name == "hex_secret_json":
        key, value = m.group(2), m.group(3)
        if _key_is_counter(key) or _key_is_hashish(key):
            return False
        return _key_has_secret_word(key) and bool(_HEX_SECRET_RE.fullmatch(value))
    if name == "hex_secret_assignment":
        key, value = m.group(1), m.group(4)
        if _key_is_counter(key) or _key_is_hashish(key):
            return False
        return _key_has_secret_word(key) and bool(_HEX_SECRET_RE.fullmatch(value))
    return True


def _matchers(terms):
    out = []
    known_re = None
    if terms is not None and not isinstance(terms, str):
        known_re = getattr(terms, "_known_re", None)
    if known_re is not None:
        lits = getattr(terms, "_known_literals", None)
        if not lits:
            known = getattr(terms, "_known_secrets", ()) or ()
            lits = _known_literals(known) or None
        else:
            lits = tuple(lits)
        out.append(("known_secret", known_re, "[REDACTED:known_secret]", lits))
    for name, rx, literal in _rules():
        out.append((name, rx, "[REDACTED:%s]" % name, literal))
    home_lit = _home_literal()
    for hrx in _home_patterns():
        out.append(("home_path", hrx, "~", home_lit))
    term_re = _term_regex(terms)
    if term_re is not None:
        out.append(("private_term", term_re, "[PRIVATE]", _term_literals(terms)))
    return out


def _find_spans(s, matchers, use_prefilter=None):
    """Single matching path shared by scrub() and verify(). Returns non-overlapping
    (start, end, name, replacement) spans in priority order. Each matcher's cheap
    necessary literal is checked against one lowercase copy of s first."""
    if not s:
        return []
    if use_prefilter is None:
        use_prefilter = PREFILTER_ENABLED
    low = s.lower() if use_prefilter else None
    spans = []
    ph = []
    if "[" in s:
        ph = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(s)]
    for name, rx, repl, lit in matchers:
        if rx is None:
            continue
        if low is not None and lit:
            if isinstance(lit, str):
                if lit not in low:
                    continue
            elif not any(x in low for x in lit):
                continue
        for m in rx.finditer(s):
            a, b = m.start(), m.end()
            if a == b:
                continue
            if name in ("secret_assignment", "json_secret", "private_key_json",
                        "private_key_assignment", "hex_secret_json", "hex_secret_assignment"):
                if not _match_valid(name, m):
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


def _sensitive_category(k, v):
    if not (isinstance(k, str) and isinstance(v, str)):
        return None
    if not v.strip() or _placeholder_only(v):
        return None
    if _key_is_counter(k) or _key_is_hashish(k):
        return None
    if _key_is_private_key(k):
        return "private_key_json"
    if SENSITIVE_KEY_RE.search(k):
        if _value_looks_secret(v, 1):
            return "json_secret"
        if _is_hex_secret_text(v):
            return "hex_secret_json"
        return None
    if _key_has_secret_word(k) and _is_hex_secret_text(v):
        return "hex_secret_json"
    return None


def _sensitive_value(k, v):
    return _sensitive_category(k, v) is not None


# --------------------------------------------------------------------------
# Persistent clean-leaf cache (keyed hashes only; never text or terms)
# --------------------------------------------------------------------------
_CACHE_STATE = {"dir": None, "key": None, "clean": set(), "pending": set()}


def _cache_dir():
    return os.path.abspath(os.path.expanduser(CACHE_DIR))


def _chmod_600(path):
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_salt(salt_path):
    try:
        with open(salt_path, encoding="ascii", errors="ignore") as f:
            text = f.read().strip()
        if _SALT_RE.fullmatch(text):
            _chmod_600(salt_path)
            return bytes.fromhex(text)
    except OSError:
        pass
    return None


def _load_or_create_salt(dirpath):
    salt_path = os.path.join(dirpath, CACHE_SALT_NAME)
    key = _read_salt(salt_path)
    if key is not None:
        return key
    try:
        os.makedirs(dirpath, exist_ok=True)
    except OSError:
        return None
    salt = os.urandom(32).hex()
    try:
        fd = os.open(salt_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        for _ in range(20):
            key = _read_salt(salt_path)
            if key is not None:
                return key
            time.sleep(0.01)
        # Existing salt is corrupt: replace it atomically.
        tmp = "%s.%d.tmp" % (salt_path, os.getpid())
        try:
            with open(tmp, "w", encoding="ascii") as f:
                f.write(salt)
            _chmod_600(tmp)
            os.replace(tmp, salt_path)
            _chmod_600(salt_path)
            return bytes.fromhex(salt)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            return _read_salt(salt_path)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(salt)
        _chmod_600(salt_path)
        return bytes.fromhex(salt)
    except OSError:
        try:
            os.remove(salt_path)
        except OSError:
            pass
        return None


def _read_clean_file(path):
    clean = set()
    try:
        with open(path, encoding="ascii", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if _DIGEST_RE.fullmatch(s):
                    clean.add(s)
    except OSError:
        pass
    return clean


def _cache_state():
    d = _cache_dir()
    if _CACHE_STATE["dir"] != d:
        _CACHE_STATE["dir"] = d
        _CACHE_STATE["pending"] = set()
        key = _load_or_create_salt(d)
        _CACHE_STATE["key"] = key
        if key is None:
            _CACHE_STATE["clean"] = set()
        else:
            _CACHE_STATE["clean"] = _read_clean_file(os.path.join(d, CACHE_CLEAN_NAME))
    return _CACHE_STATE


def _leaf_digest(state, ctx, s):
    key = state.get("key")
    if not key:
        return None
    try:
        leaf = s.encode("utf-8", "surrogatepass")
    except Exception:
        return None
    try:
        h = hmac.new(key, ctx.material, hashlib.sha256)
        h.update(len(leaf).to_bytes(8, "big"))
        h.update(leaf)
        return h.hexdigest()
    except Exception:
        return None


def _flush_clean_cache():
    state = _CACHE_STATE
    pending = state.get("pending")
    dirpath = state.get("dir")
    if not pending or not dirpath or not state.get("key"):
        return
    data = ("".join(h + "\n" for h in sorted(pending))).encode("ascii")
    lock_path = os.path.join(dirpath, CACHE_LOCK_NAME)
    locked = False
    try:
        os.makedirs(dirpath, exist_ok=True)
        deadline = time.time() + 1.0
        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                locked = True
                break
            except FileExistsError:
                if time.time() >= deadline:
                    try:
                        os.remove(lock_path)
                    except OSError:
                        pass
                    deadline = time.time() + 0.2
                    try:
                        fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                        os.close(fd)
                        locked = True
                    except OSError:
                        pass
                    break
                time.sleep(0.002)
            except OSError:
                break
        if not locked:
            return
        cache_path = os.path.join(dirpath, CACHE_CLEAN_NAME)
        with open(cache_path, "ab") as f:
            f.write(data)
            f.flush()
        _chmod_600(cache_path)
        pending.clear()
    except OSError:
        pass
    finally:
        if locked:
            try:
                os.remove(lock_path)
            except OSError:
                pass


atexit.register(_flush_clean_cache)


# --------------------------------------------------------------------------
# Per-process leaf memoization and scrubbing
# --------------------------------------------------------------------------
_SCRUB_LEAF_CACHE = {}
_VERIFY_LEAF_CACHE = {}
_CACHE_MISS = object()


def clear_memory_caches():
    _SCRUB_LEAF_CACHE.clear()
    _VERIFY_LEAF_CACHE.clear()


def _terms_parts(terms):
    if terms is None:
        return (), ()
    if isinstance(terms, str):
        priv = (terms,) if terms else ()
    else:
        try:
            priv = tuple(sorted({t for t in terms if isinstance(t, str) and t}))
        except TypeError:
            priv = ()
    known_raw = getattr(terms, "_known_secrets", ()) if not isinstance(terms, str) else ()
    known = tuple(sorted({v for v in (known_raw or ()) if isinstance(v, str) and v}))
    return priv, known


def _config_material(terms):
    priv, known = _terms_parts(terms)
    chunks = [b"config-v2", VERSION.encode("utf-8"), rules_sha256().encode("ascii")]
    try:
        home = os.path.abspath(os.path.expanduser("~")).encode("utf-8", "surrogatepass")
    except Exception:
        home = b""
    chunks.append(home)
    for group in (priv, known):
        chunks.append(str(len(group)).encode("ascii"))
        for item in group:
            chunks.append(item.encode("utf-8", "surrogatepass"))
    out = bytearray()
    for chunk in chunks:
        out += len(chunk).to_bytes(8, "big")
        out += chunk
    return bytes(out)


class _Ctx:
    __slots__ = ("matchers", "material", "cid", "persistent", "pstate")

    def __init__(self, terms, persistent):
        self.matchers = _matchers(terms)
        self.material = _config_material(terms)
        self.cid = hashlib.sha256(self.material).digest()
        self.persistent = persistent
        self.pstate = None


def _add_items(counts, items):
    for name, n in items:
        counts[name] = counts.get(name, 0) + n


def _remember_clean(state, ctx, leaf, digest=None):
    if state is None or not state.get("key"):
        return
    if digest is None:
        digest = _leaf_digest(state, ctx, leaf)
    if digest:
        state["clean"].add(digest)
        state["pending"].add(digest)


def _scrub_str(s, ctx, counts):
    if not s:
        return s
    lcache = _SCRUB_LEAF_CACHE.setdefault((ctx.cid, MAX_SCRUB_PASSES), {})
    hit = lcache.get(s, _CACHE_MISS)
    if hit is not _CACHE_MISS:
        out, items = hit
        _add_items(counts, items)
        return out
    digest = None
    state = None
    if ctx.persistent:
        state = ctx.pstate
        if state is None:
            state = _cache_state()
            ctx.pstate = state
        if state.get("key"):
            digest = _leaf_digest(state, ctx, s)
            if digest is not None and digest in state["clean"]:
                lcache[s] = (s, ())
                return s
    current = s
    local = {}
    matched = False
    for _pass in range(MAX_SCRUB_PASSES):
        spans = _find_spans(current, ctx.matchers)
        if not spans:
            items = tuple(sorted(local.items()))
            if not matched:
                _remember_clean(state, ctx, s, digest)
                lcache[s] = (current, ())
            else:
                lcache[s] = (current, items)
                _add_items(counts, items)
            return current
        matched = True
        pieces, pos = [], 0
        for a, b, name, repl in spans:
            pieces.append(current[pos:a])
            pieces.append(repl)
            pos = b
            local[name] = local.get(name, 0) + 1
        pieces.append(current[pos:])
        current = "".join(pieces)
    if _find_spans(current, ctx.matchers):
        local["unresolved"] = local.get("unresolved", 0) + 1
        current = "[REDACTED:unresolved]"
    items = tuple(sorted(local.items()))
    lcache[s] = (current, items)
    _add_items(counts, items)
    return current


def scrub(obj, terms=()):
    """Return (scrubbed copy of obj, {pattern name: replacement count}).
    Recurses into strings, lists, tuples and dict keys and values."""
    ctx = _Ctx(terms, True)
    counts = {}

    def walk(o):
        if isinstance(o, str):
            return _scrub_str(o, ctx, counts)
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, tuple):
            return tuple(walk(x) for x in o)
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                nk = walk(k) if isinstance(k, str) else k
                if isinstance(v, str):
                    cat = _sensitive_category(nk, v)
                    if cat:
                        out[nk] = "[REDACTED:%s]" % cat
                        counts[cat] = counts.get(cat, 0) + 1
                        continue
                out[nk] = walk(v)
            return out
        return o

    try:
        out = walk(obj)
    finally:
        _flush_clean_cache()
    return out, counts


def _verify_str(s, ctx, counts):
    if not s:
        return
    lcache = _VERIFY_LEAF_CACHE.setdefault(ctx.cid, {})
    hit = lcache.get(s, _CACHE_MISS)
    if hit is not _CACHE_MISS:
        _add_items(counts, hit)
        return
    local = {}
    for _a, _b, name, _r in _find_spans(s, ctx.matchers):
        local[name] = local.get(name, 0) + 1
    items = tuple(sorted(local.items()))
    lcache[s] = items
    _add_items(counts, items)


def _verify_obj(o, ctx, counts):
    if isinstance(o, str):
        _verify_str(o, ctx, counts)
    elif isinstance(o, (list, tuple)):
        for x in o:
            _verify_obj(x, ctx, counts)
    elif isinstance(o, dict):
        for k, v in o.items():
            _verify_obj(k, ctx, counts)
            if isinstance(v, str):
                cat = _sensitive_category(k, v)
                if cat:
                    counts[cat] = counts.get(cat, 0) + 1
                    continue
            _verify_obj(v, ctx, counts)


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
    dict fields, sharing scrub()'s matching path. Returns {name: count}; {} when clean.
    Never uses the persistent clean-leaf cache."""
    if isinstance(payload_text, (bytes, bytearray)):
        payload_text = payload_text.decode("utf-8", "replace")
    if not isinstance(payload_text, str):
        payload_text = json.dumps(payload_text)
    ctx = _Ctx(terms, False)
    counts = {}
    objs, structured = _parse_structured(payload_text)
    if structured:
        for o in objs:
            _verify_obj(o, ctx, counts)
    else:
        _verify_str(payload_text, ctx, counts)
    names = []
    for name, _rx, _repl, _lit in ctx.matchers:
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
