#!/usr/bin/env python3
"""Analyze local coding-agent session transcripts with langchain/raven-1 (OpenRouter).

Sources (--source):
  claude-code  ~/.claude/projects/**/*.jsonl      converted to Anthropic Messages
  codex        ~/.codex/sessions/**/rollout-*.jsonl   passed through as OpenAI Responses items
               (current Codex format only: message, custom_tool_call(_output), reasoning)
  opencode     opencode.db (read-only SQLite, --db PATH) via opencode_source.py

Each adapter produces `state` in a format raven-1 reads natively, plus a locator per
item (transcript line, timestamp). State is scrubbed deterministically by scrub.py before
fingerprinting and upload, and every request body is re-checked before it is sent; raven-1
is asked typed questions via OpenRouter's Decisions API, and every piece of evidence is
resolved back to a transcript line + timestamp.

Python 3.8+ standard library only.

    export OPENROUTER_API_KEY=...        # in YOUR shell, never pasted into chat
    analyze_traces.py --list-examples
    analyze_traces.py --source codex --dry-run --exclude-current
    analyze_traces.py --questions perceived_error --since 7d --limit 5 --exclude-current

Answers already in --out are reused, so a rerun only uploads what is new or changed.

WARNING: this uploads transcripts (prompts, file contents, tool output) to
OpenRouter and LangChain's raven-1 service after scrubbing. Confirmation is
required unless --yes.
"""
import argparse
import collections
import concurrent.futures as cf
import contextlib
import datetime
import hashlib
import http.client
import io
import json
import multiprocessing as mp
import os
import random
import re
import socket
import statistics
import sys
import time
import urllib.error
import urllib.request
from email.utils import parsedate_to_datetime
from pathlib import Path

import opencode_cli
import opencode_source
import scrub

if sys.version_info < (3, 8):
    sys.exit("Python 3.8+ required")

URL = "https://openrouter.ai/api/v1/decisions"
MODEL = "langchain/raven-1"
MAX_BYTES = 38 * 1024 * 1024  # API request limit is 40 MB
EXAMPLES = Path(__file__).resolve().parent.parent / "questions" / "core.json"

# ==========================================================================
# Source adapters. load() returns None to skip, else
#   {"state": [...native raven items...], "meta": [{line, timestamp, ...} per item],
#    "project": str, "id": str}
# `state` must be a LIST so evidence paths start with an item index.
# ==========================================================================

# ---- Claude Code -> Anthropic Messages ------------------------------------
def _cc_block(b, keep_thinking):
    if isinstance(b, str):
        return {"type": "text", "text": b}
    t = b.get("type")
    if t == "text":
        return {"type": "text", "text": b["text"]} if b.get("text") else None
    if t == "thinking":
        if not keep_thinking or not b.get("thinking"):
            return None
        return {"type": "thinking", "thinking": b["thinking"]}
    if t == "tool_use":
        return {"type": "tool_use", "id": b.get("id"), "name": b.get("name"), "input": b.get("input", {})}
    if t == "tool_result":
        c = b.get("content")
        if isinstance(c, list):  # flatten nested blocks to text, drop media
            c = "\n".join(x.get("text", "[%s]" % x.get("type")) if isinstance(x, dict) else str(x) for x in c)
        out = {"type": "tool_result", "tool_use_id": b.get("tool_use_id"), "content": c if c is not None else ""}
        if b.get("is_error"):
            out["is_error"] = True
        return out
    if t == "image":
        return {"type": "text", "text": "[image]"}
    return None  # redacted_thinking, documents, etc.


# Claude Code records harness messages with role "user". They must not be read as the user speaking.
SKILL_BODY_PREFIX = "Base directory for this skill"
SKILL_LABEL = "[skill instructions injected by the harness, not typed by the user]"
INJECTED_TAGS = ("<task-notification>", "<system-reminder>", "<local-command-stdout>", "<local-command-caveat>")


def _cc_injected_kind(d, text):
    """Why a "user" text block is not the user speaking, or None if it is."""
    if d.get("isCompactSummary"):
        return "compaction summary"
    origin = d.get("origin")
    kind = origin.get("kind") if isinstance(origin, dict) else None
    if kind and kind != "human":
        return kind
    if d.get("isMeta"):
        return "harness message"
    if text.lstrip().startswith(INJECTED_TAGS):  # older transcripts carry no flags
        return "harness message"
    return None


def _cc_user_blocks(d, blocks, injected):
    out = []
    for b in blocks:
        if b["type"] != "text":
            out.append(b)
        elif d.get("isMeta") and b["text"].startswith(SKILL_BODY_PREFIX):
            out.append({"type": "text", "text": SKILL_LABEL + "\n" + b["text"]})  # skill_correction needs it
        else:
            kind = _cc_injected_kind(d, b["text"])
            if kind:
                injected[kind] += 1
            else:
                out.append(b)
    return out


def _cc_blocks(content, keep_thinking):
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    return [x for x in (_cc_block(b, keep_thinking) for b in content or []) if x]


def _text_of(blocks):
    return "\n".join(b["text"] for b in blocks if b["type"] == "text").strip()


def _queued_prompt(d):
    """A message the user typed while the agent was busy; it may exist only as an attachment."""
    a = d.get("attachment")
    if d.get("type") != "attachment" or d.get("isSidechain") or not isinstance(a, dict):
        return None
    if a.get("type") != "queued_command" or a.get("commandMode") != "prompt" or a.get("isMeta"):
        return None
    origin = a.get("origin")
    if isinstance(origin, dict) and origin.get("kind") not in (None, "human"):
        return None
    return a.get("prompt")


def load_claude_code(path, keep_thinking=True):
    entries = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if d.get("type") in ("user", "assistant", "attachment"):
                entries.append((lineno, d))
    typed = {
        _text_of(_cc_blocks((d.get("message") or {}).get("content"), False))
        for _, d in entries if d.get("type") == "user" and not d.get("isSidechain")
    }

    msgs, meta, last_asst_id, pending = [], [], None, []
    injected, queued = collections.Counter(), 0

    def add(role, blocks, lineno, timestamp):
        msgs.append({"role": role, "content": blocks})
        meta.append({"line": lineno, "timestamp": timestamp})

    def flush():  # queued messages wait here so they never split a tool call from its result
        for item in pending:
            add("user", *item)
        del pending[:]

    for lineno, d in entries:
        if d.get("type") == "attachment":
            blocks = _cc_blocks(_queued_prompt(d), keep_thinking)
            if blocks and _text_of(blocks) not in typed:
                pending.append((blocks, lineno, d.get("timestamp")))
                queued += 1
            continue
        if d.get("isSidechain"):
            continue
        m = d.get("message") or {}
        role = m.get("role", d["type"])
        blocks = _cc_blocks(m.get("content"), keep_thinking)
        if role == "user":
            blocks = _cc_user_blocks(d, blocks, injected)
        if not blocks:
            continue
        # Claude Code writes one entry per content block; merge by message id.
        if role == "assistant" and msgs and msgs[-1]["role"] == "assistant" and m.get("id") == last_asst_id:
            msgs[-1]["content"].extend(blocks)
        else:
            if role == "assistant" or not any(b["type"] == "tool_result" for b in blocks):
                flush()
            add(role, blocks, lineno, d.get("timestamp"))
        last_asst_id = m.get("id") if role == "assistant" else None
    flush()
    return {"state": msgs, "meta": meta, "project": path.parent.name, "id": path.stem,
            "injected": injected, "queued": queued}


# ---- Codex (current format) -> OpenAI Responses items ----------------------
# Codex rollout lines are {timestamp, type, ordinal, payload}. `response_item` payloads are
# Responses items. We keep only the item types raven-1 reads, and only their documented
# fields, so scaffolding and unknown/future item types can never cause a 422.
# Scaffolding injected as *user* messages that is not the user typing:
CODEX_INJECTED_USER_PREFIXES = ("<environment_context>",)


def load_codex(path, keep_thinking=True):
    state, meta, info, legacy = [], [], {}, False
    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            p = d.get("payload")
            if not isinstance(p, dict):
                continue
            if d.get("type") == "session_meta":
                info = p
                continue
            if d.get("type") != "response_item":
                continue
            t, item = p.get("type"), None
            if t in ("function_call", "function_call_output"):
                legacy = True  # pre-2026 Codex format; deliberately unsupported
            if t == "message":
                parts = p.get("content")
                if p.get("role") not in ("user", "assistant") or not isinstance(parts, list):
                    continue  # drops developer/system scaffolding (incl. the Codex base prompt)
                kept = [{"type": x.get("type"), "text": x["text"]} for x in parts if isinstance(x, dict) and x.get("text")]
                text = "".join(x["text"] for x in kept).strip()
                if not text or (p["role"] == "user" and text.startswith(CODEX_INJECTED_USER_PREFIXES)):
                    continue
                item = {"type": "message", "role": p["role"], "content": kept}
            elif t == "reasoning":
                if not keep_thinking:
                    continue
                texts = [x for x in (p.get("summary") or []) + (p.get("content") or []) if isinstance(x, dict) and x.get("text")]
                if texts:  # encrypted_content is unreadable to raven-1, so skip empty ones
                    item = {"type": "reasoning", "summary": [{"type": "summary_text", "text": x["text"]} for x in texts]}
            elif t == "custom_tool_call":
                item = {"type": t, "call_id": p.get("call_id"), "name": p.get("name"), "input": p.get("input", "")}
            elif t == "custom_tool_call_output":
                item = {"type": t, "call_id": p.get("call_id"), "output": p.get("output", "")}
            if item:  # anything else (additional_tools, ghost_snapshot, ...) is dropped
                state.append(item)
                meta.append({"line": lineno, "timestamp": d.get("timestamp"), "ordinal": d.get("ordinal")})
    if legacy:
        return {"skip": "legacy Codex format (function_call)"}
    if info.get("thread_source") not in (None, "user"):
        return {"skip": "thread_source=%s" % info.get("thread_source")}  # e.g. spawned sub-agent threads
    project = os.path.basename((info.get("cwd") or "").rstrip("/")) or "codex"
    return {"state": state, "meta": meta, "project": project, "id": info.get("id") or path.stem}


SOURCES = {
    "claude-code": {"root": Path("~/.claude/projects").expanduser(), "glob": "*.jsonl", "load": load_claude_code},
    "codex": {"root": Path("~/.codex/sessions").expanduser(), "glob": "rollout-*.jsonl", "load": load_codex},
    "opencode": {"root": Path(opencode_source.default_db_path()), "glob": None, "load": None},
}


def find_sessions(src, paths, since, exclude, exclude_current):
    files = []
    for p in paths:
        p = Path(p).expanduser()
        files += [p] if p.is_file() else sorted(p.rglob(src["glob"]))
    files = [f for f in files if "subagents" not in f.parts]
    if since:
        cutoff = time.time() - since
        files = [f for f in files if f.stat().st_mtime >= cutoff]
    skip = set(exclude or [])
    if exclude_current:  # the newest transcript for this source is almost certainly the running session
        allf = [f for f in src["root"].rglob(src["glob"]) if "subagents" not in f.parts]
        if allf:
            skip.add(max(allf, key=lambda f: f.stat().st_mtime).stem)
    return [f for f in files if not any(s in f.stem for s in skip)]


# --------------------------------------------------------------------------
# Segments (--turns)
# --------------------------------------------------------------------------
def _is_user_turn(item):
    """True for a message the user wrote, which is a safe place to cut a session."""
    if item.get("role") != "user":
        return False
    content = item.get("content") or []
    if any(b.get("type") == "tool_result" for b in content):
        return False
    text = "".join(b.get("text", "") for b in content).lstrip()
    return bool(text) and not text.startswith(
        ("[Request interrupted", SKILL_LABEL, "<bash-stdout>", opencode_source.MARKER_PREFIX))


def split_turns(s, turns):
    """Cut a session every `turns` user messages. Segments do not overlap, so a correction is
    counted once, in the segment it opens."""
    marks = [i for i, item in enumerate(s["state"]) if _is_user_turn(item)]
    starts = [0] + [i for i in marks[turns::turns] if i > 0]
    out = []
    for k, a in enumerate(starts):
        b = starts[k + 1] if k + 1 < len(starts) else len(s["state"])
        out.append(dict(s, state=s["state"][a:b], meta=s["meta"][a:b], offset=a, segment=k + 1, segments=len(starts)))
    return out


def label(r):
    seg = " #%d/%d" % (r["segment"], r["segments"]) if r.get("segments", 1) > 1 else ""
    return r.get("session", r.get("id"))[:8] + seg


# --------------------------------------------------------------------------
# Resume: answers already in --out are reused, so nothing is uploaded twice
# --------------------------------------------------------------------------
def _marker_mode(markers):
    if markers is True:
        return "all"
    if markers is False:
        return "none"
    if isinstance(markers, str):
        mode = markers.lower()
        if mode in opencode_source.MARKER_MODES:
            return mode
    raise ValueError("markers must be True, False, or one of: none, nested, events, all")


def fingerprint(state, questions, no_evidence, markers=True):
    blob = [MODEL, questions, state, no_evidence]
    mode = _marker_mode(markers)
    if mode != "all":
        blob.append("markers=" + mode)
    blob = json.dumps(blob, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def record_key(r):
    return (r.get("source"), r.get("session"), r.get("segment"))


def read_records(path):
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue  # a run that was interrupted mid-write
            if isinstance(r, dict):
                out.append(r)
    return out


def write_records(path, old, new):
    """Rewrite --out with one record per session, keeping sessions this run did not cover."""
    merged = collections.OrderedDict()
    for r in old + new:
        k = record_key(r)
        if "answers" in r or "answers" not in merged.get(k, {}):
            merged[k] = r
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        for r in merged.values():
            f.write(json.dumps(r) + "\n")
    os.replace(path + ".tmp", path)


# --------------------------------------------------------------------------
# Questions
# --------------------------------------------------------------------------
def load_examples():
    return json.load(open(EXAMPLES, encoding="utf-8"))


def load_questions(arg):
    """arg is a comma-separated list of example question ids, 'all-examples', and/or paths to
    JSON files of your own questions ({id: {type, instructions, criteria}}). Merged in order."""
    examples, merged = load_examples(), {}

    def add(k, v):
        if k in merged:
            sys.exit("Duplicate question id %r in --questions %s" % (k, arg))
        merged[k] = v

    for part in (x.strip() for x in arg.split(",") if x.strip()):
        if part == "all-examples":
            for k, v in examples.items():
                add(k, v)
        elif part in examples:
            add(part, examples[part])
        elif Path(part).expanduser().is_file():
            for k, v in json.load(open(Path(part).expanduser())).items():
                add(k, v)
        else:
            sys.exit("'%s' is neither an example id nor a file. Example ids: %s" % (part, ", ".join(examples)))
    validate_questions(merged)
    return merged


def validate_questions(q):
    if not 1 <= len(q) <= 10:
        sys.exit("Need 1-10 questions, got %d" % len(q))
    for k, v in q.items():
        t = v.get("type")
        if t not in ("noul", "choice", "score") or not v.get("instructions"):
            sys.exit("Question %r needs type noul|choice|score and instructions" % k)
        if t == "choice" and not (isinstance(v.get("criteria"), dict) and 2 <= len(v["criteria"]) <= 16):
            sys.exit("Question %r: choice needs criteria as {option: description} with 2-16 options" % k)
        if t == "score" and not (isinstance(v.get("criteria"), list) and 2 <= len(v["criteria"]) <= 16):
            sys.exit("Question %r: score needs criteria as a list of 2-16 level descriptions" % k)


# --------------------------------------------------------------------------
# OpenRouter call
# --------------------------------------------------------------------------
class ScrubVerificationError(Exception):
    """The final request body still matched the scrubber after scrubbing; nothing was sent."""

    def __init__(self, findings):
        self.findings = dict(findings)
        super().__init__("scrub verification failed: " + ", ".join(
            "%s=%d" % (name, count) for name, count in self.findings.items()))


def _retry_after_seconds(err):
    headers = getattr(err, "headers", None)
    value = None
    if headers is not None:
        try:
            value = headers.get("Retry-After")
            if value is None:
                value = headers.get("retry-after")
        except Exception:
            value = None
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        secs = float(text)
        if secs != secs:
            return None
        return max(0.0, secs)
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
        if when.tzinfo is None:
            when = when.replace(tzinfo=datetime.timezone.utc)
        return max(0.0, (when - datetime.datetime.now(datetime.timezone.utc)).total_seconds())
    except Exception:
        return None


def _backoff_delay(attempt):
    # exponential backoff with full jitter
    return random.uniform(0.0, float(2 ** attempt))


_RETRYABLE_READ_ERRORS = (ConnectionError, http.client.HTTPException, socket.timeout, TimeoutError)


def call_raven(state, questions, key, retries=4, terms=()):
    payload = json.dumps({"model": MODEL, "state": state, "questions": questions})
    body = payload.encode()
    findings = scrub.verify(payload, terms)
    if findings:
        raise ScrubVerificationError(findings)
    if len(body) > MAX_BYTES:
        raise ValueError("request too large (%.1f MB)" % (len(body) / 1e6))
    auth = "Bearer " + key
    req = urllib.request.Request(
        URL, data=body, headers={"Authorization": auth, "Content-Type": "application/json"}
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            try:
                text = e.read().decode(errors="replace")[:1500]
            except Exception:
                text = ""
            if attempt < retries:
                if e.code == 429:
                    wait = _retry_after_seconds(e)
                    if wait is None:
                        wait = _backoff_delay(attempt)
                    time.sleep(wait)
                    continue
                if e.code in (500, 502, 503, 504):
                    time.sleep(_backoff_delay(attempt))
                    continue
            raise RuntimeError("HTTP %d: %s" % (e.code, text))
        except urllib.error.URLError as e:
            if attempt < retries:
                time.sleep(_backoff_delay(attempt))
                continue
            raise RuntimeError(str(e))
        except _RETRYABLE_READ_ERRORS as e:
            if attempt < retries:
                time.sleep(_backoff_delay(attempt))
                continue
            raise RuntimeError(str(e))


# --------------------------------------------------------------------------
# Evidence resolution: raven-1 source path -> item, transcript line, quote
# --------------------------------------------------------------------------
def _walk(obj, path):
    for p in path:
        try:
            obj = obj[p]
        except (KeyError, IndexError, TypeError):
            return None
    return obj


def resolve_evidence(answers, state, meta):
    """Attach ev['where'] = [{message, role, block, line, timestamp, quote}] to each passage.

    `state` was sent as a list, so each source path starts with an item index and offsets
    index into the (scrubbed) string we sent, which we still hold in `state`.
    """
    for ans in answers.values():
        for ev in ans.get("evidence") or []:
            where = []
            for s in ev.get("sources") or []:
                path = s.get("path")
                if not path or not isinstance(path[0], int) or path[0] >= len(state):
                    continue
                i, item = path[0], state[path[0]]
                val = _walk(item, path[1:])
                quote = val[s["start"]:s["end"]] if isinstance(val, str) and "start" in s and "end" in s else None
                blk = _walk(item, path[1:3])
                if isinstance(blk, dict) and blk.get("type") == "tool_use" and path[-1] == "name":
                    # a bare tool name is not informative; show what it was called with
                    quote = "%s %s" % (quote or blk.get("name"), json.dumps(blk.get("input", {}))[:240])
                where.append({
                    "message": i,
                    "role": item.get("role") or item.get("type"),
                    "block": blk.get("type") if isinstance(blk, dict) else item.get("type"),
                    "line": meta[i]["line"],
                    "timestamp": meta[i]["timestamp"],
                    "quote": quote,
                })
            ev["where"] = where
    return answers


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def answer_value(v):
    return v.get("noul", v.get("score", v.get("choice")))


def _loc(w):
    return "msg %d · %s · line %d%s" % (
        w["message"], w["block"] or w["role"], w["line"], " · " + w["timestamp"][:19].replace("T", " ") if w.get("timestamp") else "")


def top_evidence(v, n):
    return sorted(v.get("evidence") or [], key=lambda e: -e.get("score", 0))[:n]


def quoted(v):
    return bool(v.get("evidence"))


def flagged(v):
    return v.get("noul", 0) > 0.5


def show_answers(r, n, evidence=True):
    for qid, v in r["answers"].items():
        extra = " (conf %.2f)" % v["confidence"] if "confidence" in v else ""
        if evidence and flagged(v) and not quoted(v):
            extra += "  UNVERIFIED: no quote"
        print("   %-20s %s%s" % (qid, answer_value(v), extra))
        for e in top_evidence(v, n):
            w = (e.get("where") or [None])[0]
            quote = (w or {}).get("quote") or e.get("text", "")
            quote = re.sub(r"\s+", " ", quote).strip()
            print("       > %s%s" % (quote[:200], "…" if len(quote) > 200 else ""))
            if w:
                print("         [%s]" % _loc(w))


def rank(results, questions, rank_by=None):
    """Highest first on `rank_by`, defaulting to the first yes/no or score question."""
    qid = rank_by or next((k for k, q in questions.items() if q["type"] != "choice"), None)
    if not qid:
        return results, None
    def key(r):
        v = r["answers"].get(qid, {})
        return (-float(answer_value(v) or 0), not quoted(v), -r["n_messages"])
    return sorted(results, key=key), qid


def write_markdown(path, results, questions, n, rank_by=None, evidence=True, scrub_info=None):
    results, qid_ranked = rank(results, questions, rank_by)
    L = ["# Agent trace analysis", "", "Model: `%s` · %d sessions%s" %(
        MODEL, len({r["session"] for r in results}),
        " · %d segments" % len(results) if any("segment" in r for r in results) else "")]
    if scrub_info:
        L.append("Scrubber: `%s` · rules sha256 `%s` · private terms: %s (%d)" % (
            scrub_info["scrubber_version"], scrub_info["scrub_rules_sha256"],
            "loaded" if scrub_info["private_terms_loaded"] else "not loaded",
            scrub_info["private_terms_count"]))
    L.append("")
    nouls = [k for k, q in questions.items() if q["type"] == "noul"]
    if nouls:
        L += ["## Summary", "", "| question | above 0.5 | with a quote |", "|---|---|---|"]
        for k in nouls:
            hit = [r["answers"][k] for r in results if k in r["answers"] and flagged(r["answers"][k])]
            L.append("| %s | %d of %d | %s |" % (k, len(hit), len(results), sum(map(quoted, hit)) if evidence else "-"))
        L.append("")
    L += ["## Ranked" + (" by %s" % qid_ranked if qid_ranked else ""), ""]
    if evidence and nouls:
        L += ["`*` marks a score above 0.5 with no quote to check it against.", ""]
    L += ["| session | project | messages | %s |" % " | ".join(questions), "|---" * (len(questions) + 3) + "|"]
    for r in results:
        cells = []
        for k in questions:
            v = r["answers"].get(k, {})
            cells.append("%s%s" % (answer_value(v), "*" if evidence and flagged(v) and not quoted(v) else ""))
        L.append("| %s | %s | %d | %s |" % (label(r), r["project"], r["n_messages"], " | ".join(cells)))
    L += ["", "## Sessions", ""]
    for r in results:
        L += ["### %s · `%s`" % (r["project"], label(r)), "", "%s · %d items · transcript: `%s`" % (r.get("source", ""), r["n_messages"], r["file"]), ""]
        for qid, v in r["answers"].items():
            for e in top_evidence(v, n):
                w = (e.get("where") or [None])[0]
                quote = re.sub(r"\s+", " ", (w or {}).get("quote") or e.get("text", "")).strip()
                L.append("- **%s** → “%s”%s" % (qid, quote[:300], "  \n  `%s`" % _loc(w) if w else ""))
        L.append("")
    Path(path).write_text("\n".join(L), encoding="utf-8")


def summarize(results, questions, evidence=True):
    segmented = any("segment" in r for r in results)
    unit = "segments" if segmented else "sessions"
    print("\n=== Aggregate over %d %s ===" % (len(results), unit))
    for qid, q in questions.items():
        have = [r for r in results if qid in r.get("answers", {})]
        vals = [r["answers"][qid] for r in have]
        if not vals:
            continue
        if q["type"] == "noul":
            xs = [v["noul"] for v in vals]
            hit = [v for v in vals if flagged(v)]
            extra = ", %d with a quote" % sum(map(quoted, hit)) if evidence else ""
            if segmented:
                extra += "; in %d/%d sessions" % (
                    len({r["session"] for r in have if flagged(r["answers"][qid])}), len({r["session"] for r in have}))
            print("%-20s mean P(yes)=%.2f  (>0.5 in %d/%d%s)" % (qid, statistics.mean(xs), len(hit), len(xs), extra))
        elif q["type"] == "score":
            xs = [v["score"] for v in vals]
            print("%-20s mean score=%.2f  max=%.2f  (levels 0-%d)" % (qid, statistics.mean(xs), max(xs), len(q["criteria"]) - 1))
        else:
            c = collections.Counter(v["choice"] for v in vals)
            print("%-20s %s" % (qid, ", ".join("%s=%d" % kv for kv in c.most_common())))


def parse_since(s):
    m = re.fullmatch(r"(\d+)([hdw])", s or "")
    return int(m.group(1)) * {"h": 3600, "d": 86400, "w": 604800}[m.group(2)] if m else None


# --------------------------------------------------------------------------
def payload_findings(state, questions, terms):
    payload = json.dumps({"model": MODEL, "state": state, "questions": questions})
    return scrub.verify(payload, terms)


_WORKER_TERMS = None


def _set_worker_terms(terms):
    global _WORKER_TERMS
    _WORKER_TERMS = terms


def _worker_terms():
    global _WORKER_TERMS
    if _WORKER_TERMS is None:
        # Re-collect secrets locally in each worker process; never pass them in task args.
        with contextlib.redirect_stderr(io.StringIO()):
            _WORKER_TERMS = scrub.load_terms()
    return _WORKER_TERMS


def _is_mocked(fn):
    return hasattr(fn, "mock_calls") or getattr(type(fn), "__module__", "").startswith("unittest.mock")


def _can_parallelize(source):
    if _is_mocked(scrub.scrub):
        return False
    if source == "opencode":
        return not _is_mocked(opencode_source.load)
    return not _is_mocked(SOURCES[source]["load"])


def _prepare_session_task(task):
    source = task["source"]
    min_messages = task["min_messages"]
    keep_thinking = task["keep_thinking"]
    turns = task["turns"]
    markers_mode = task["markers"]
    res = {"session": None, "parts": [], "scrub_counts": {},
           "left_out": {}, "skipped": {}, "big": []}

    def bump(why):
        res["skipped"][why] = res["skipped"].get(why, 0) + 1

    if source == "opencode":
        db = task["db"]
        try:
            s = opencode_source.load(db, task["sid"], keep_thinking=keep_thinking, markers=markers_mode)
        except (OSError, ValueError):
            bump("session failed to load")
            return res
        f = db
    else:
        f = task["path"]
        s = SOURCES[source]["load"](f, keep_thinking=keep_thinking)
    if s.get("skip"):
        bump(s["skip"])
        return res
    if s.get("left_out"):
        res["left_out"] = dict(s["left_out"])
    if len(s["state"]) < min_messages:
        bump("shorter than %d messages" % min_messages)
        return res
    terms = _worker_terms()
    s["state"], res["scrub_counts"] = scrub.scrub(s["state"], terms)  # evidence offsets refer to this scrubbed text
    s["file"] = f
    if source == "opencode":
        parts = opencode_cli.split_segments(s, turns, s.get("cuts", ()), _is_user_turn)
        kept = []
        for part in parts:
            if len(part["state"]) < min_messages:
                bump("segment shorter than %d messages" % min_messages)
            else:
                kept.append(part)
        parts = kept
    else:
        parts = split_turns(s, turns) if turns else [s]
    for part in parts:
        part["size"] = len(json.dumps(part["state"]))
    big = [p for p in parts if p["size"] > MAX_BYTES]
    res["big"] = [(label(p), p["size"]) for p in big]
    if big:
        res["skipped"]["over the request limit"] = len(big)
    parts = [p for p in parts if p["size"] <= MAX_BYTES]
    if parts:
        res["session"] = s
        res["parts"] = parts
    return res


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError):
                pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="transcript files or directories (default: the source's own directory)")
    ap.add_argument("--source", choices=sorted(SOURCES), default="claude-code", help="which agent's transcripts (default claude-code)")
    ap.add_argument("--questions", default="perceived_error",
                    help="comma-separated example ids (see --list-examples) and/or paths to your own question JSON files "
                         "(default: perceived_error)")
    ap.add_argument("--list-examples", action="store_true", help="print the bundled example questions and exit")
    ap.add_argument("--since", help="only sessions modified within e.g. 12h, 7d, 2w")
    ap.add_argument("--limit", type=int, help="analyze at most N most recent sessions")
    ap.add_argument("--min-messages", type=int, default=4, help="skip very short sessions (default 4)")
    ap.add_argument("--exclude", action="append", default=[], help="skip sessions whose id/filename contains this (repeatable)")
    ap.add_argument("--exclude-current", action="store_true", help="skip the newest transcript (the running session)")
    ap.add_argument("--no-thinking", action="store_true", help="do not send reasoning/thinking")
    ap.add_argument("--no-evidence", action="store_true", help="drop evidence passages from the output")
    ap.add_argument("--show", type=int, default=2, help="evidence passages to print per answer (default 2)")
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--jobs", type=int, default=None,
                    help="worker processes for session loading/scrubbing (default: all CPU cores)")
    ap.add_argument("--turns", type=int, help="judge each run of N user messages separately (more requests)")
    ap.add_argument("--rank-by", help="question id that orders the report (default: first yes/no or score question)")
    ap.add_argument("--fresh", action="store_true", help="ignore answers already in --out and upload again")
    ap.add_argument("--out", default="raven_results.jsonl", help="per-session JSONL results")
    ap.add_argument("--report", help="also write a Markdown report to this path")
    ap.add_argument("--dry-run", action="store_true", help="convert and report sizes; send nothing")
    ap.add_argument("--yes", action="store_true", help="skip the upload confirmation")
    ap.add_argument("--db", help="OpenCode database path (only for --source opencode)")
    ap.add_argument("--roots-only", action="store_true", help="opencode: leave out child sessions")
    ap.add_argument("--markers", choices=opencode_source.MARKER_MODES, default=None,
                    help="opencode: harness markers to include (default: none)")
    ap.add_argument("--no-markers", action="store_true",
                    help="opencode: both marker kinds off (same as --markers none)")
    ap.add_argument("--sample", type=int, help="opencode: take N randomly chosen session families (seed: --seed)")
    ap.add_argument("--seed", type=int, default=opencode_cli.DEFAULT_SEED, help="sampling/dump seed (default 20261221)")
    ap.add_argument("--exclude-file", help="opencode: file of session ids or prefixes to exclude, one per line")
    ap.add_argument("--model-price", help="model price at run time, recorded in the run record")
    ap.add_argument("--dump-dir", help="write scrubbed segments as JSON + txt there; uploads nothing")
    a = ap.parse_args()

    if a.list_examples:
        for k, v in load_examples().items():
            print("%-20s %-7s %s" % (k, v["type"], re.split(r"(?<=[.?]) ", v["instructions"])[0]))
        return
    if a.source != "opencode":
        if a.db:
            sys.exit("--db only applies to --source opencode")
        if a.roots_only or a.no_markers or a.markers is not None or a.sample is not None or a.exclude_file:
            sys.exit("--roots-only, --markers, --no-markers, --sample and --exclude-file only apply to --source opencode")
    elif a.paths:
        sys.exit("--source opencode reads its database with --db PATH; positional paths are not accepted")
    if a.sample is not None and a.sample < 1:
        sys.exit("--sample must be at least 1")
    if a.jobs is not None and a.jobs < 1:
        sys.exit("--jobs must be at least 1")
    jobs = a.jobs if a.jobs is not None else (os.cpu_count() or 1)
    marker_mode = "none" if a.no_markers or a.markers is None else a.markers
    if a.dump_dir and opencode_cli.is_inside_git(a.dump_dir):
        sys.exit("refusing --dump-dir inside a git repository: %s" % a.dump_dir)
    for flag, path in (("--out", a.out), ("--report", a.report)):
        if path and not a.dump_dir and opencode_cli.is_inside_git(path):
            sys.exit("refusing %s inside a git repository (results quote private sessions): %s" % (flag, path))
    src = SOURCES[a.source]
    questions = load_questions(a.questions)
    if a.turns is not None and a.turns < 1:
        sys.exit("--turns must be at least 1")
    if a.rank_by and questions.get(a.rank_by, {}).get("type") not in ("noul", "score"):
        sys.exit("--rank-by must name a yes/no or score question in --questions")
    opencode_info = None
    if a.source == "opencode":
        current_id = os.environ.get("OPENCODE_SESSION_ID")
        if a.exclude_current and not current_id:
            sys.exit("--exclude-current needs OPENCODE_SESSION_ID for --source opencode")
        try:
            opencode_info = opencode_cli.discover(
                a.db, parse_since(a.since), a.exclude, a.exclude_file,
                bool(current_id) or a.exclude_current, a.roots_only, a.sample, a.seed)
        except (OSError, ValueError) as e:
            sys.exit(str(e))
        files = []
    else:
        files = find_sessions(src, a.paths or [str(src["root"])], parse_since(a.since), a.exclude, a.exclude_current)
        files.sort(key=lambda f: f.stat().st_mtime, reverse=True)

    try:
        terms = scrub.load_terms()
    except OSError as e:
        sys.exit(str(e))
    scrub_info = {
        "scrubber_version": scrub.VERSION,
        "scrub_rules_sha256": scrub.rules_sha256(),
        "private_terms_loaded": bool(terms.loaded),
        "private_terms_count": len(terms),
    }

    sessions, units, skipped = [], [], collections.Counter()
    scrub_counts, left_out = collections.Counter(), collections.Counter()
    tasks = []
    if a.source == "opencode":
        for sid in opencode_info["ids"]:
            tasks.append({"source": "opencode", "sid": sid, "db": opencode_info["db"],
                          "min_messages": a.min_messages, "turns": a.turns,
                          "keep_thinking": not a.no_thinking, "markers": marker_mode})
    else:
        for f in files:
            tasks.append({"source": a.source, "path": f, "min_messages": a.min_messages,
                          "turns": a.turns, "keep_thinking": not a.no_thinking,
                          "markers": marker_mode})

    def consume(res):
        skipped.update(res["skipped"])
        left_out.update(res["left_out"])
        scrub_counts.update(res["scrub_counts"])
        for lab, size in res["big"]:
            print("skip %s: %.1f MB exceeds request limit" % (lab, size / 1e6), file=sys.stderr)
        if res["session"] is not None:
            sessions.append(res["session"])
            units.extend(res["parts"])

    if jobs > 1 and len(tasks) > 1 and _can_parallelize(a.source):
        mp_ctx = mp.get_context("spawn")
        with cf.ProcessPoolExecutor(max_workers=jobs, mp_context=mp_ctx) as ex:
            for res in ex.map(_prepare_session_task, tasks):
                consume(res)
                if a.limit and len(sessions) >= a.limit:
                    break
    else:
        _set_worker_terms(terms)
        for task in tasks:
            consume(_prepare_session_task(task))
            if a.limit and len(sessions) >= a.limit:
                break

    old = read_records(a.out)
    cache = {} if a.fresh else {r["fingerprint"]: r for r in old if "answers" in r and r.get("fingerprint")}
    for u in units:
        u["fingerprint"] = fingerprint(u["state"], questions, a.no_evidence, markers=marker_mode)
    upload = [u for u in units if u["fingerprint"] not in cache]

    def unit_findings(u):
        if "findings" not in u:
            u["findings"] = payload_findings(u["state"], questions, terms)
        return u["findings"]

    oc_roots = oc_children = 0
    blocked_units = []

    print("[%s] %d sessions, %d requests, %.1f MB to analyze · questions: %s" % (
        a.source, len(sessions), len(units), sum(u["size"] for u in units) / 1e6, ", ".join(questions)))
    print("to upload: %d requests, %.1f MB (%d already answered in %s)" % (
        len(upload), sum(u["size"] for u in upload) / 1e6, len(units) - len(upload), a.out))
    if skipped:
        print("skipped: %s" % ", ".join("%d %s" % (n, why) for why, n in skipped.most_common()))
    injected = sum((s.get("injected", collections.Counter()) for s in sessions), collections.Counter())
    if injected:
        print("left out as not typed by the user: %s" % ", ".join("%d %s" % (n, k) for k, n in injected.most_common()))
    queued = sum(s.get("queued", 0) for s in sessions)
    if queued:
        print("recovered %d messages the user sent while the agent was busy" % queued)
    if a.source == "opencode":
        oc_roots = sum(1 for s in sessions if not opencode_info["parent"].get(s["id"]))
        oc_children = len(sessions) - oc_roots
        blocked_units = [u for u in units if unit_findings(u)]
        print("opencode sessions selected: %d root, %d child; analyzed: %d root, %d child" % (
            opencode_info["selected_root"], opencode_info["selected_child"], oc_roots, oc_children))
        print("opencode segments: %d; bytes to upload: %d; segments blocked by scrub verification: %d" % (
            len(units), sum(u["size"] for u in upload), len(blocked_units)))
        print("opencode left out: %s" % (
            ", ".join("%d %s" % (n, k) for k, n in left_out.most_common()) or "none"))
        print("scrubber replacements: %s" % (
            ", ".join("%s=%d" % kv for kv in sorted(scrub_counts.items())) or "none"))
        if opencode_info.get("current_excluded"):
            print("opencode: running session family excluded (OPENCODE_SESSION_ID is set)")

    def write_run_record(blocked, bytes_upload, results=None):
        exclusions = dict(opencode_info["exclusions"])
        for why, n in skipped.items():
            if n:
                exclusions[why] = exclusions.get(why, 0) + n
        if blocked:
            exclusions["blocked_segment"] = blocked
        failed = sum(1 for r in results or [] if "error" in r)
        if failed:
            exclusions["failed_segment"] = failed
        price = a.model_price
        if price is not None:
            try:
                price = float(price)
            except ValueError:
                pass
        record = {
            "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "opencode",
            "model": MODEL,
            "model_price": price,
            "upstream_commit": opencode_cli.UPSTREAM_COMMIT,
            "repo_commit": opencode_cli.repo_commit(Path(__file__).resolve().parents[3]),
            "opencode_version": opencode_cli.opencode_version(),
            "question_files": opencode_cli.question_file_hashes(
                a.questions, EXAMPLES, set(load_examples())),
            "seed": a.seed,
            "scope": {
                "source": "opencode",
                "db": opencode_info["db"],
                "since": a.since,
                "since_seconds": parse_since(a.since),
                "limit": a.limit,
                "min_messages": a.min_messages,
                "turns": a.turns,
                "roots_only": a.roots_only,
                "markers": marker_mode,
                "no_thinking": a.no_thinking,
                "exclude_count": len(a.exclude),
                "exclude_file": a.exclude_file,
                "exclude_file_entries": opencode_info["exclude_file_entries"],
                "exclude_current": bool(os.environ.get("OPENCODE_SESSION_ID")) or a.exclude_current,
                "sample": a.sample,
                "seed": a.seed,
                "questions": sorted(questions),
            },
            "scrubber": {k: scrub_info[k] for k in scrub_info},
            "counts": {
                "sessions_selected": opencode_info["selected_sessions"],
                "sessions_selected_root": opencode_info["selected_root"],
                "sessions_selected_child": opencode_info["selected_child"],
                "sessions": len(sessions),
                "sessions_root": oc_roots,
                "sessions_child": oc_children,
                "families_total": opencode_info["families_total"],
                "families_selected": opencode_info["families_selected"],
                "segments": len(units),
                "segments_to_upload": len(upload),
                "segments_blocked": blocked,
                "bytes_to_upload": bytes_upload,
                "scrub_replacements": dict(sorted(scrub_counts.items())),
                "left_out": dict(sorted(left_out.items())),
            },
            "exclusions": exclusions,
        }
        record.update(scrub_info)
        path = a.out + ".run.json"
        with open(path, "w", encoding="utf-8") as rf:
            json.dump(record, rf, indent=2, sort_keys=True)
        print("run record: %s" % path)

    projects = collections.defaultdict(list)
    for u in units:
        projects[u["project"]].append(u)
    print("\nby project:")
    for name, us in sorted(projects.items(), key=lambda kv: -sum(u["size"] for u in kv[1])):
        print("  %4d sessions %8.1f MB  %s" % (len({u["id"] for u in us}), sum(u["size"] for u in us) / 1e6, name))
    print("\nevery session:")
    for s in sessions:
        us = [u for u in units if u["id"] == s["id"]]
        print("  %-48s %5d items %8.1f KB%s" % (
            s["project"][-34:] + "/" + s["id"][:8], len(s["state"]), sum(u["size"] for u in us) / 1e3,
            "  %d segments" % len(us) if len(us) > 1 else ""))
    if a.dump_dir:
        written, dumped_blocked = opencode_cli.dump_segments(a.dump_dir, units, a.seed, unit_findings)
        print("dump: %d segments written to %s (%d blocked by scrub verification, not written)" % (
            written, a.dump_dir, dumped_blocked))
        if a.source == "opencode":
            write_run_record(dumped_blocked, sum(u["size"] for u in upload))
        return
    if a.dry_run or not units:
        if a.source == "opencode":
            write_run_record(len(blocked_units), sum(u["size"] for u in upload))
        return

    key = os.environ.get("OPENROUTER_API_KEY")
    if upload and not key:
        sys.exit("Set OPENROUTER_API_KEY in your shell (do not paste it into chat).")
    if upload and not a.yes:
        print("\nThis uploads %d requests from the sessions above to OpenRouter and LangChain's raven-1 service (US)." % len(upload))
        if input("Continue? [y/N] ").strip().lower() != "y":
            return

    def work(u):
        base = {"source": a.source, "session": u["id"], "project": u["project"], "file": str(u["file"]),
                "fingerprint": u["fingerprint"], "n_messages": len(u["state"])}
        base.update(scrub_info)
        if "segment" in u:
            base.update(segment=u["segment"], segments=u["segments"])
        if u["fingerprint"] in cache:
            return dict(base, answers=cache[u["fingerprint"]]["answers"], cached=True)
        try:
            ans = call_raven(u["state"], questions, key, terms=terms)["answers"]
            ans = resolve_evidence(ans, u["state"], u["meta"])
            for v in ans.values():
                for ev in v.get("evidence") or []:
                    for w in ev.get("where", []):
                        w["message"] += u.get("offset", 0)  # number within the whole session
            if a.no_evidence:
                ans = {k: {kk: vv for kk, vv in v.items() if kk != "evidence"} for k, v in ans.items()}
            return dict(base, answers=ans)
        except ScrubVerificationError as e:
            return dict(base, blocked=e.findings)
        except Exception as e:  # keep going on per-session failures
            return dict(base, error=str(e))

    results = []
    with cf.ThreadPoolExecutor(a.concurrency) as ex, open(a.out, "a", encoding="utf-8") as out:
        if out.tell():
            out.write("\n")  # an interrupted run may have left a partial line
        for i, r in enumerate(ex.map(work, units), 1):
            results.append(r)
            if not r.get("cached"):
                out.write(json.dumps(r) + "\n")
                out.flush()
            if "blocked" in r:
                status = "BLOCKED (" + ", ".join("%s=%d" % kv for kv in r["blocked"].items()) + ")"
            elif "error" in r:
                status = "ERROR " + r["error"][:150]
            else:
                status = "cached" if r.get("cached") else "ok"
            print("[%d/%d] %s/%s %s" % (i, len(units), r["project"][-24:], label(r), status))
            if "answers" in r:
                show_answers(r, a.show, not a.no_evidence)
    write_records(a.out, old, results)
    if a.source == "opencode":
        write_run_record(sum(1 for r in results if "blocked" in r),
                         sum(u["size"] for u in upload), results)
    ok = [r for r in results if "answers" in r]
    if ok:
        summarize(ok, questions, not a.no_evidence)
        if a.report:
            write_markdown(a.report, ok, questions, a.show, a.rank_by, not a.no_evidence, scrub_info)
            print("Markdown report: %s" % a.report)
    if len(ok) < len(results):
        print("%d requests failed; run the same command again to retry only those" % (len(results) - len(ok)))
    print("Per-session results: %s" % a.out)


if __name__ == "__main__":
    main()
