#!/usr/bin/env python3
"""Read OpenCode sessions from opencode.db as Anthropic Messages items for raven-1.

Read-only: opens with sqlite3 URI mode=ro and a busy timeout, never immutable=1, and
never touches the credential / env_secret / account* / control_account tables.
The module does no scrubbing of its own (except replacing secret-returning tool
inputs/results with [REDACTED:secret_tool]) and never prints session content.

    list_sessions(db, since, exclude, exclude_current, include_children) -> [session_id]
    load(db, session_id, keep_thinking=True, markers=True) -> load_claude_code() shape
        {"state", "meta", "project", "id", "cuts", "left_out"}
"""
import collections
import datetime
import fnmatch
import json
import os
import re
import sqlite3
import time
from pathlib import Path

# Same label upstream (analyze_traces.py SKILL_LABEL) already puts on skill bodies
# injected by the harness and rejects in _is_user_turn(). Skill bodies are labelled
# with it so raven-1 sees them but _is_user_turn never treats them as typed speech.
SKILL_LABEL = "[skill instructions injected by the harness, not typed by the user]"

# Harness markers and synthetic subagent output are sent as user-role text blocks so
# raven-1 reads them, but they must not count as user speech. _is_user_turn() rejects
# text starting with SKILL_LABEL or this prefix; registration must add MARKER_PREFIX
# to the startswith() tuple in analyze_traces.py:_is_user_turn.
MARKER_PREFIX = "[harness event, not user speech]"

SECRET_TOOL_PATTERNS = ("blindfold.*", "*credential*", "*secret*", "*password*")
REDACTED_TOOL = "[REDACTED:secret_tool]"
TRUNCATED_MARKER = "[output truncated by harness]"
MARKER_MODES = ("none", "nested", "events", "all")


def marker_flags(markers):
    """Return (nested_in_tool_results, harness_event_items) for the marker switch.
    True means all, False means none, strings are none|nested|events|all."""
    if markers is True:
        return True, True
    if markers is False:
        return False, False
    if isinstance(markers, str):
        mode = markers.lower()
        if mode in MARKER_MODES:
            return mode in ("nested", "all"), mode in ("events", "all")
    raise ValueError("markers must be True, False, or one of: none, nested, events, all")

REQUIRED_COLUMNS = {
    "session_v2": ("id", "parent_id", "project_id", "directory", "time_created", "time_updated"),
    "session_message": ("id", "session_id", "type", "seq", "time_created", "data"),
    "session_part": ("message_id", "session_id", "ordinal", "type", "data"),
}


def default_db_path(env=None):
    env = os.environ if env is None else env
    xdg = env.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return str((base / "opencode" / "opencode.db"))


def _resolve_db(db):
    if db is None:
        path = default_db_path()
        if not os.path.isfile(path):
            folder = os.path.dirname(path)
            others = []
            if os.path.isdir(folder):
                others = sorted(n for n in os.listdir(folder)
                                if n.startswith("opencode") and n.endswith(".db")
                                and n != "opencode.db" and os.path.isfile(os.path.join(folder, n)))
            msg = "OpenCode database not found at %s" % path
            if others:
                msg += "; other databases in that folder: " + ", ".join(others)
            raise FileNotFoundError(msg)
        return path
    path = os.path.abspath(os.path.expanduser(str(db)))
    if not os.path.isfile(path):
        raise FileNotFoundError("OpenCode database not found at %s" % path)
    return path


def _uri(path):
    # Percent-encode URI metacharacters; keep the drive colon and slashes readable.
    p = path.replace("\\", "/")
    p = p.replace("%", "%25").replace("?", "%3F").replace("#", "%23")
    return "file:%s?mode=ro" % p


def _connect(db):
    path = _resolve_db(db)
    con = sqlite3.connect(_uri(path), uri=True, timeout=5.0)
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def _check_schema(con):
    names = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (%s)" %
        ",".join("?" * len(REQUIRED_COLUMNS)), tuple(REQUIRED_COLUMNS))}
    missing_tables = [t for t in REQUIRED_COLUMNS if t not in names]
    missing_cols = []
    for table, cols in REQUIRED_COLUMNS.items():
        if table not in names:
            continue
        have = {r[1] for r in con.execute("PRAGMA table_info(%s)" % table)}
        for c in cols:
            if c not in have:
                missing_cols.append("%s.%s" % (table, c))
    if missing_tables or missing_cols:
        parts = []
        if missing_tables:
            parts.append("missing tables: " + ", ".join(missing_tables))
        if missing_cols:
            parts.append("missing columns: " + ", ".join(missing_cols))
        raise ValueError("Unsupported OpenCode database schema (" + "; ".join(parts) + ")")


def _load_json(raw, what):
    if raw is None or raw == "":
        return {}
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    try:
        return json.loads(raw)
    except (TypeError, ValueError) as e:
        raise ValueError("Invalid JSON in %s: %s" % (what, e))


def _iso(ms):
    if ms is None:
        return None
    try:
        dt = datetime.datetime.fromtimestamp(float(ms) / 1000.0, datetime.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def _project(directory, project_id):
    if directory:
        base = os.path.basename(str(directory).rstrip("/\\").replace("\\", "/"))
        if base:
            return base
    return project_id or "opencode"


def _sessions_rows(con):
    return con.execute(
        "SELECT id, parent_id, project_id, directory, time_created, time_updated FROM session_v2"
    ).fetchall()


def _descendants(children, roots):
    seen = set()
    stack = list(roots)
    while stack:
        sid = stack.pop()
        if sid in seen:
            continue
        seen.add(sid)
        stack.extend(children.get(sid, ()))
    return seen


def list_sessions(db, since=None, exclude=(), exclude_current=False, include_children=False):
    """Session ids newest-updated first. since is an age in seconds (like find_sessions).

    exclude is an id prefix or iterable of prefixes: matching sessions and their children
    are skipped. exclude_current requires OPENCODE_SESSION_ID and skips that session's
    whole family (root, parents, children, siblings) by cutting its root's subtree.
    """
    exclude_current_id = None
    if exclude_current:
        exclude_current_id = os.environ.get("OPENCODE_SESSION_ID")
        if not exclude_current_id:
            raise ValueError("exclude_current requested but OPENCODE_SESSION_ID is not set")

    con = _connect(db)
    try:
        _check_schema(con)
        con.execute("BEGIN")
        rows = _sessions_rows(con)
    finally:
        con.close()

    ids = {r[0] for r in rows}
    parent = {r[0]: r[1] for r in rows}
    children = collections.defaultdict(list)
    for r in rows:
        if r[1]:
            children[r[1]].append(r[0])

    if since is not None:
        cutoff = time.time() * 1000.0 - float(since) * 1000.0
        allowed = {r[0] for r in rows if (r[5] or 0) >= cutoff}
    else:
        allowed = set(ids)

    drop = set()
    if exclude_current_id:
        # Whole family = the subtree rooted at the current session's topmost ancestor.
        root = exclude_current_id if exclude_current_id in parent else None
        guard = set()
        while root and parent.get(root) and root not in guard:
            guard.add(root)
            root = parent.get(root)
        if root:
            drop |= _descendants(children, [root])
        drop.add(exclude_current_id)

    prefixes = [exclude] if isinstance(exclude, str) else list(exclude or ())
    prefixes = [p for p in prefixes if p]
    if prefixes:
        matched = [sid for sid in ids if any(sid.startswith(p) for p in prefixes)]
        drop |= _descendants(children, matched)

    out = []
    for r in rows:
        sid, pid, _project_id, _directory, _created, updated = r
        if sid not in allowed or sid in drop:
            continue
        if not include_children and pid:
            continue
        out.append(r)
    out.sort(key=lambda r: (-(r[5] or 0), -(r[4] or 0), r[0]))
    return [r[0] for r in out]


def _is_secret_tool(name):
    n = (name or "").lower()
    return any(fnmatch.fnmatchcase(n, pat) for pat in SECRET_TOOL_PATTERNS)


def _one_line_input(value):
    if value is None:
        return "{}"
    if isinstance(value, (dict, list)):
        s = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    else:
        s = str(value)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:200]


def _content_text(state):
    cont = state.get("content")
    pieces = []
    if isinstance(cont, list):
        for x in cont:
            if isinstance(x, dict):
                t = x.get("text")
                pieces.append(t if isinstance(t, str) else "[%s]" % x.get("type", "?"))
            elif isinstance(x, str):
                pieces.append(x)
    elif isinstance(cont, str):
        pieces.append(cont)
    text = "\n".join(pieces)
    if state.get("status") == "error" and not text.strip():
        err = state.get("error")
        if isinstance(err, dict):
            text = err.get("message") or err.get("type") or ""
        elif isinstance(err, str):
            text = err
    return text


def _extract_answers(name, state):
    if name != "question":
        return []
    md = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    out = []

    def walk(v):
        if isinstance(v, str):
            if v.strip():
                out.append(v)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)

    walk(md.get("answers"))
    return out


def _exit_in_text(text, code):
    return bool(re.search(
        r"(?i)\bexit(?:[ _-]?(?:code|status))?\s*[:=]?\s*%s\b" % re.escape(str(code)), text))


def _nested_calls(state):
    md = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    calls = md.get("toolCalls")
    return calls if isinstance(calls, list) else []


def _tool_result_content(name, state, secret, markers):
    nested_markers, _event_markers = marker_flags(markers)
    if secret:
        return REDACTED_TOOL
    md = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    nested = _nested_calls(state) if name == "execute" else []
    if name == "execute" and any(isinstance(tc, dict) and _is_secret_tool(str(tc.get("tool") or ""))
                                 for tc in nested):
        return REDACTED_TOOL
    answers = _extract_answers(name, state)
    if answers:
        text = "[question answers follow as the user's reply]"
    else:
        text = _content_text(state)
    if name == "shell":
        ex = md.get("exit")
        if ex not in (None, "", 0, "0", False) and not _exit_in_text(text, ex):
            text = (text + "\n" if text else "") + "[exit code: %s]" % ex
    if nested_markers:
        if name == "execute" and nested:
            lines = []
            for tc in nested:
                if not isinstance(tc, dict):
                    continue
                tool = str(tc.get("tool") or "?")
                status = str(tc.get("status") or "?")
                inp = REDACTED_TOOL if _is_secret_tool(tool) else _one_line_input(tc.get("input"))
                lines.append("[nested] %s %s %s" % (tool, status, inp))
            if lines:
                text = "\n".join(lines + ([text] if text else []))
        if md.get("truncated") is True:
            text = (text + "\n" if text else "") + TRUNCATED_MARKER
    return text


def _model_label(v):
    if isinstance(v, dict):
        return str(v.get("id") or v.get("modelID") or v.get("providerID") or "?")
    return str(v) if v not in (None, "") else "?"


def _comment_lines(text, md):
    lines = []
    seen = text
    comments = md.get("comments") if isinstance(md, dict) else None
    if not isinstance(comments, list):
        return lines
    for c in comments:
        if not isinstance(c, dict):
            continue
        com = c.get("comment")
        quote = c.get("text")
        if not isinstance(com, str) or not com.strip():
            continue
        if com in seen:
            continue  # real OpenCode already embeds the comment in the message text
        if isinstance(quote, str) and quote.strip() and quote not in seen:
            line = '[comment on "%s"] %s' % (quote, com)
        else:
            line = "[comment] %s" % com
        lines.append(line)
        seen = seen + "\n" + line
    return lines


def load(db, session_id, keep_thinking=True, markers=True):
    """Load one OpenCode session into Anthropic Messages items (see module docstring)."""
    nested_markers, event_markers = marker_flags(markers)
    con = _connect(db)
    try:
        _check_schema(con)
        con.execute("BEGIN")
        row = con.execute(
            "SELECT id, parent_id, project_id, directory, time_created, time_updated "
            "FROM session_v2 WHERE id = ?", (session_id,)).fetchone()
        if row is None:
            raise ValueError("OpenCode session not found: %s" % session_id)
        messages = con.execute(
            "SELECT id, type, seq, time_created, data FROM session_message "
            "WHERE session_id = ? ORDER BY seq", (session_id,)).fetchall()
        parts_by_message = collections.defaultdict(list)
        for mid, raw in con.execute(
                "SELECT message_id, data FROM session_part WHERE session_id = ? "
                "ORDER BY message_id, ordinal", (session_id,)):
            parts_by_message[mid].append(_load_json(raw, "session_part"))
    finally:
        con.close()

    project = _project(row[3], row[2])
    state, meta, cuts = [], [], []
    left_out = collections.Counter()

    def add(role, blocks, seq, ts, mid):
        state.append({"role": role, "content": blocks})
        meta.append({"line": seq, "timestamp": ts, "message_id": mid})

    for mid, mtype, seq, created, raw in messages:
        d = _load_json(raw, "session_message %s" % mid)
        if not isinstance(d, dict):
            d = {}
        ts = _iso(created)

        if mtype == "user":
            text = d.get("text") if isinstance(d.get("text"), str) else ""
            md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
            lines = _comment_lines(text, md)
            if lines:
                text = (text + "\n" if text.strip() else "") + "\n".join(lines)
            blocks = []
            if text.strip():
                blocks.append({"type": "text", "text": text})
            for sk in d.get("skills") or []:
                if isinstance(sk, dict) and isinstance(sk.get("text"), str) and sk["text"]:
                    blocks.append({"type": "text", "text": SKILL_LABEL + "\n" + sk["text"]})
            if blocks:
                add("user", blocks, seq, ts, mid)
            else:
                left_out["empty_user"] += 1

        elif mtype == "assistant":
            parts = parts_by_message.get(mid)
            if parts is None:
                inline = d.get("content")
                parts = inline if isinstance(inline, list) else []
            blocks, results, answers = [], [], []
            for part in parts:
                if not isinstance(part, dict):
                    continue
                ptype = part.get("type")
                if ptype == "text":
                    txt = part.get("text")
                    if isinstance(txt, str) and txt:
                        blocks.append({"type": "text", "text": txt})
                elif ptype == "reasoning":
                    txt = part.get("text")
                    if keep_thinking and isinstance(txt, str) and txt:
                        blocks.append({"type": "thinking", "thinking": txt})
                elif ptype == "tool":
                    name = part.get("name") if isinstance(part.get("name"), str) else ""
                    state_obj = part.get("state") if isinstance(part.get("state"), dict) else {}
                    call_id = part.get("id") or ("call_%s_%d" % (mid, len(blocks)))
                    secret = _is_secret_tool(name)
                    tool_input = state_obj.get("input")
                    if not isinstance(tool_input, dict):
                        tool_input = {} if tool_input is None else {"value": tool_input}
                    if secret:
                        tool_input = {"redacted": REDACTED_TOOL}
                    blocks.append({"type": "tool_use", "id": call_id, "name": name, "input": tool_input})
                    content = _tool_result_content(name, state_obj, secret, markers)
                    rb = {"type": "tool_result", "tool_use_id": call_id, "content": content}
                    if state_obj.get("status") == "error":
                        rb["is_error"] = True
                    results.append(rb)
                    answers.extend(_extract_answers(name, state_obj))
            if not blocks:
                continue
            add("assistant", blocks, seq, ts, mid)
            if results:
                add("user", results, seq, ts, mid)
            if answers:
                add("user", [{"type": "text", "text": "\n".join("Answer: %s" % a for a in answers)}],
                    seq, ts, mid)

        elif mtype == "synthetic":
            md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
            child = md.get("childID")
            if child:
                if event_markers:
                    marker = "subagent finished (childID=%s%s)" % (
                        child, ", state=" + str(md.get("state")) if md.get("state") else "")
                    blocks = [{"type": "text", "text": MARKER_PREFIX + " " + marker}]
                    text = d.get("text") if isinstance(d.get("text"), str) else ""
                    if text:
                        blocks.append({"type": "text", "text": MARKER_PREFIX + " harness output for subagent %s:\n%s" % (child, text)})
                    add("user", blocks, seq, ts, mid)
            else:
                left_out["synthetic"] += 1

        elif mtype == "system":
            md = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
            delta = md.get("instructionDelta")
            keys = sorted(delta.keys()) if isinstance(delta, dict) and delta else []
            if keys:
                if event_markers:
                    add("user", [{"type": "text", "text": MARKER_PREFIX + " instructions changed: " + ", ".join(keys)}],
                        seq, ts, mid)
            else:
                left_out["system"] += 1

        elif mtype == "compaction":
            reason = d.get("reason") or "unknown"
            if event_markers:
                add("user", [{"type": "text", "text": MARKER_PREFIX + " compaction reason=%s" % reason}],
                    seq, ts, mid)
            cuts.append(len(state))

        elif mtype == "model-switched":
            if event_markers:
                add("user", [{"type": "text", "text": MARKER_PREFIX + " model switched: %s -> %s" % (
                    _model_label(d.get("previous")), _model_label(d.get("model")))}], seq, ts, mid)

        elif mtype == "agent-switched":
            if event_markers:
                add("user", [{"type": "text", "text": MARKER_PREFIX + " agent switched: %s -> %s" % (
                    d.get("previous", "?"), d.get("agent", "?"))}], seq, ts, mid)

        elif mtype == "idle":
            outcome = d.get("outcome")
            if outcome == "interrupted":
                if event_markers:
                    add("user", [{"type": "text", "text": MARKER_PREFIX + " turn ended interrupted"}], seq, ts, mid)
            elif outcome == "failed":
                if event_markers:
                    err = d.get("error")
                    if isinstance(err, dict):
                        etype = err.get("type") or "unknown"
                    elif isinstance(err, str) and err:
                        etype = err
                    else:
                        etype = "unknown"
                    add("user", [{"type": "text", "text": MARKER_PREFIX + " turn ended failed (%s)" % etype}],
                        seq, ts, mid)

        else:
            left_out["unknown_message_type"] += 1

    cuts = sorted({c for c in cuts if 0 < c < len(state)})
    return {
        "state": state,
        "meta": meta,
        "project": project,
        "id": session_id,
        "cuts": cuts,
        "left_out": dict(left_out),
    }
