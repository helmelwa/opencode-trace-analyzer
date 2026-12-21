#!/usr/bin/env python3
"""Deterministic local statistics over an OpenCode SQLite database (opencode.db).

Read-only, local, no network, no model call, no upload. The database is opened
with SQLite URI ``mode=ro`` and a busy timeout (never ``immutable=1``). Only the
tables ``session_v2``, ``session_message`` and ``session_part`` are read; the
credential, env_secret, account* and control_account tables are never queried.

Output carries counts, tool names, model names, agent names, changed
instruction keys and error types only. Message text, commands, URLs, paths,
session titles and secrets never reach the output. Session ids are shortened
and shown only with ``--by-session``; full session ids and message ids appear
only in the JSON cache-loss items so the numbers can be checked against tests.

Definitions used here:
- Parts: for an assistant message, rows from ``session_part`` (by ordinal) if
  any exist, else the inline ``data.content`` list from ``session_message``.
- Cache loss: ``cache.read < 0.5 * (prev.input + prev.cache.read + prev.cache.write)``
  for consecutive judged assistant steps in the same session; the previous step
  resets to none after a ``compaction`` message. A step whose prompt
  (input + cache.read + cache.write) is 0 made no model request that can be
  judged: it is not a loss step, not in the judged-step denominator, and does
  not become the previous step (the earlier non-zero step is kept).
- Cache-loss cause priority: model/agent switch (a model-switched or
  agent-switched message between the steps, or different model/agent on the
  two steps), then gap >= 55 minutes between the messages' ``time_created``,
  then an instruction change (a ``system`` message with non-empty
  ``metadata.instructionDelta`` between the steps, with its changed keys), then
  none.
- Uncached tokens: ``input + cache_write`` (prompt minus cache reads).
- Percentiles: nearest-rank over the collected values (p50 = ceil(0.5 n),
  p95 = ceil(0.95 n)). Rates print numerator and denominator; a denominator
  below 20 is marked ``n too small``.
- Tools: top-level ``tool`` parts of matched assistant steps, attributed to the
  owning assistant message's agent. Duration = ``time.completed - time.created``;
  parts without a completed time (running) are counted as missing.
- Nested calls: entries of an ``execute`` part's ``state.metadata.toolCalls``.
- Webfetch repeats: any webfetch call (top-level or nested in execute) whose
  URL was already fetched earlier in the same session; classified by the
  immediately previous fetch of that URL (``error`` -> after an error, anything
  else -> after a success). Split into same script (both fetches are nested in
  the same execute call) and later step (anything else).
- ``--agent`` / ``--model`` select assistant steps (agent exact; model is a
  case-insensitive substring of the provider/model name); sessions remain only
  if they contain a matching step.
- Rate-limit records: assistant messages with ``native.rateLimit`` present.
  Only type, count, latest status and latest reset time are reported. A reset
  time in seconds (below 10**11) is stored in milliseconds.
"""

import argparse
import datetime
import json
import os
import re
import sqlite3
import sys
from math import ceil
from pathlib import Path

MIN_N = 20
GAP_MS = 55 * 60 * 1000
KNOWN_MESSAGE_TYPES = (
    "agent-switched", "assistant", "compaction", "idle", "model-switched",
    "synthetic", "system", "user",
)
CAUSES = ("model_or_agent_switch", "gap_ge_55min", "instruction_change", "none")
LOSS_RULE = (
    "cache.read < 0.5 * (prev.input + prev.cache.read + prev.cache.write) for "
    "consecutive judged assistant steps in the same session; a step with prompt "
    "(input + cache.read + cache.write) = 0 is skipped (not a loss step, not in "
    "the judged denominator, and not the previous step); the previous step "
    "resets to none after a compaction message."
)
TOKEN_KEYS = ("input", "cache_read", "cache_write", "output", "reasoning")


class StatsError(Exception):
    """A user-facing error: bad database, schema or arguments."""


def _rate(num, den, n=None):
    sample = den if n is None else n
    value = round(num / den, 6) if den else None
    return {"num": num, "den": den, "value": value, "low_n": sample < MIN_N}


def _num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _num_or_none(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return _num(value)


def _tokens(raw):
    t = raw if isinstance(raw, dict) else {}
    cache = t.get("cache") if isinstance(t.get("cache"), dict) else {}
    return {
        "input": _num(t.get("input")),
        "cache_read": _num(cache.get("read")),
        "cache_write": _num(cache.get("write")),
        "output": _num(t.get("output")),
        "reasoning": _num(t.get("reasoning")),
    }


def _zero_tokens():
    return {k: 0 for k in TOKEN_KEYS}


def _add_tokens(acc, tok):
    for k in TOKEN_KEYS:
        acc[k] += tok[k]


def _model_id(model):
    if isinstance(model, dict):
        provider = model.get("providerID")
        mid = model.get("id")
        return (str(provider) if provider else "unknown",
                str(mid) if mid else "unknown")
    return "unknown", "unknown"


def _percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(max(int(ceil(p * len(ordered))) - 1, 0), len(ordered) - 1)
    value = ordered[idx]
    return int(value) if isinstance(value, int) else round(value, 1)


def _iso(ms):
    if ms is None:
        return None
    dt = datetime.datetime.fromtimestamp(ms / 1000.0, datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def default_db_path():
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "opencode" / "opencode.db"


def parse_since(text, now_ms):
    match = re.match(r"^(\d+)([smhdw])$", text or "")
    if not match:
        raise StatsError(
            "invalid --since value %r; expected a number and unit, e.g. 7d, 12h, 2w" % text
        )
    count = int(match.group(1))
    if count <= 0:
        raise StatsError("invalid --since value %r; count must be positive" % text)
    unit = {"s": 1000, "m": 60000, "h": 3600000, "d": 86400000, "w": 604800000}[match.group(2)]
    return now_ms - count * unit


def open_db(path):
    path = Path(path)
    if not path.is_file():
        raise StatsError("database not found: %s" % path)
    uri = path.resolve().as_uri() + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=10.0)
        con.execute("PRAGMA busy_timeout = 10000")
    except sqlite3.Error as exc:
        raise StatsError("cannot open database read-only: %s" % exc)
    return con


def check_schema(con):
    required = {
        "session_v2": ("id", "parent_id"),
        "session_message": ("id", "session_id", "type", "seq", "time_created", "data"),
        "session_part": ("message_id", "ordinal", "type", "data"),
    }
    try:
        tables = {row[0] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        for table, columns in required.items():
            if table not in tables:
                raise StatsError("database is missing table %s" % table)
            have = {row[1] for row in con.execute("PRAGMA table_info(%s)" % table)}
            for column in columns:
                if column not in have:
                    raise StatsError("table %s is missing column %s" % (table, column))
    except sqlite3.Error as exc:
        raise StatsError("cannot read database schema: %s" % exc)


def _load_json(text, where):
    try:
        value = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        raise StatsError("invalid JSON in %s" % where)
    return value if isinstance(value, dict) else {}


def _load(con, cutoff):
    sessions = {}
    for sid, parent in con.execute("SELECT id, parent_id FROM session_v2"):
        sessions[sid] = parent if isinstance(parent, str) and parent else None

    messages = []
    if cutoff is None:
        rows = con.execute(
            "SELECT id, session_id, type, seq, time_created, data FROM session_message "
            "ORDER BY session_id, time_created, seq, id")
    else:
        rows = con.execute(
            "SELECT id, session_id, type, seq, time_created, data FROM session_message "
            "WHERE time_created >= ? ORDER BY session_id, time_created, seq, id", (cutoff,))
    for mid, sid, mtype, seq, created, raw in rows:
        messages.append({
            "id": mid, "session_id": sid, "type": mtype if isinstance(mtype, str) else "",
            "seq": _num(seq), "time_created": _num(created),
            "data": _load_json(raw, "session_message %s" % mid),
        })

    parts_by_msg = {}
    for mid, _ordinal, _ptype, raw in con.execute(
            "SELECT message_id, ordinal, type, data FROM session_part "
            "ORDER BY message_id, ordinal"):
        parts_by_msg.setdefault(mid, []).append(_load_json(raw, "session_part %s" % mid))

    for msg in messages:
        parts = parts_by_msg.get(msg["id"])
        if parts is None:
            inline = msg["data"].get("content")
            parts = inline if isinstance(inline, list) else []
        msg["parts"] = [p for p in parts if isinstance(p, dict)]
    return sessions, messages


def _step(msg):
    data = msg["data"]
    provider, model = _model_id(data.get("model"))
    agent = data.get("agent")
    if not isinstance(agent, str) or not agent:
        agent = "unknown"
    finish = data.get("finish")
    if not isinstance(finish, str) or not finish:
        finish = "unknown"
    err = data.get("error")
    error_type = None
    if err is not None:
        error_type = str(err.get("type") or "unknown") if isinstance(err, dict) else "unknown"
    return {
        "id": msg["id"], "time_created": msg["time_created"], "agent": agent,
        "provider": provider, "model": model, "tok": _tokens(data.get("tokens")),
        "finish": finish, "error_type": error_type, "data": data, "parts": msg["parts"],
    }


def _short_ids(ids):
    """Deterministic short ids: 12-char prefix, lengthened where two sessions collide."""
    ids = sorted(ids)
    lengths = {sid: (len(sid) if len(sid) <= 14 else 12) for sid in ids}
    changed = True
    while changed:
        changed = False
        seen = {}
        for sid in ids:
            seen.setdefault(sid[:lengths[sid]], []).append(sid)
        for group in seen.values():
            if len(group) > 1:
                for sid in group:
                    if lengths[sid] < len(sid):
                        lengths[sid] += 1
                        changed = True
    return {sid: sid[:lengths[sid]] for sid in ids}


def _count(counter, key):
    counter[key] = counter.get(key, 0) + 1


def build_report(con, opts, now_ms):
    check_schema(con)
    cutoff = parse_since(opts.since, now_ms) if opts.since else None
    sessions, messages = _load(con, cutoff)
    agent_filter = opts.agent or None
    model_filter = opts.model.lower() if opts.model else None

    def matches(step):
        if agent_filter is not None and step["agent"] != agent_filter:
            return False
        if model_filter is not None:
            full = "%s/%s" % (step["provider"], step["model"])
            if model_filter not in step["model"].lower() and model_filter not in full.lower():
                return False
        return True

    def model_ok(provider, model):
        if model_filter is None:
            return True
        full = "%s/%s" % (provider, model)
        return model_filter in model.lower() or model_filter in full.lower()

    groups = {}
    for msg in messages:
        groups.setdefault(msg["session_id"], []).append(msg)

    msg_counts = {}
    unknown_types = {}
    from_ms = None
    to_ms = None
    scope_tokens = {"root": dict(_zero_tokens(), steps=0),
                    "child": dict(_zero_tokens(), steps=0)}
    scope = {
        "sessions": {"root": 0, "child": 0, "total": 0},
        "sessions_with_messages": 0,
        "messages": 0,
        "message_counts": {},
        "unknown_message_types": {},
        "time_range": {"from_ms": None, "to_ms": None, "from": None, "to": None,
                       "since_cutoff_ms": cutoff},
        "tokens": scope_tokens,
        "compaction_tokens": _zero_tokens(),
    }

    by_agent_tok = {}
    by_model_tok = {}
    latency_agent = {}
    latency_model = {}
    comp_by = {}
    tools_agent = {}
    tool_by_name_status = {}
    exit_codes = {}
    tools_global = {"calls": 0, "truncated": 0, "shell_with_exit": 0, "shell_nonzero": 0,
                    "shell_missing_exit": 0}
    nested_by_tool_status = {}
    nested_by_tool = {}
    nested_global = {"calls": 0, "top_level_webfetch": 0, "nested_webfetch": 0,
                     "calls_with_url": 0, "repeats": 0, "after_error": 0, "after_success": 0,
                     "same_script": 0, "later_step": 0,
                     "sessions_with_webfetch": 0, "sessions_with_repeats": 0}
    outcomes = {}
    finishes = {}
    err_idle = {}
    err_assistant = {}
    err_tool = {}
    rl_global = {"records": 0}
    rl_by_type = {}
    loss_items = []
    loss_causes = {c: 0 for c in CAUSES}
    loss_cause_keys = {}
    loss_by_provider = {}
    provider_steps = {}
    provider_skipped = {}
    skipped_zero = 0
    loss_uncached = 0
    session_rows = []

    def tool_bucket(agent):
        return tools_agent.setdefault(agent, {
            "calls": 0, "errors": 0, "shell_calls": 0, "shell_with_exit": 0,
            "shell_nonzero": 0, "shell_missing_exit": 0, "truncated": 0,
            "durations": [], "duration_missing": 0, "outputs": []})

    def lat_bucket(bucket, step):
        bucket["steps"] += 1
        timing = step["data"].get("time") if isinstance(step["data"].get("time"), dict) else {}
        created = _num_or_none(timing.get("created"))
        first = _num_or_none(timing.get("firstToken"))
        completed = _num_or_none(timing.get("completed"))
        if created is not None and first is not None:
            bucket["ttft"].append(first - created)
        else:
            bucket["ttft_missing"] += 1
        if created is not None and completed is not None:
            bucket["duration"].append(completed - created)
        else:
            bucket["duration_missing"] += 1

    def lat_for(table, key):
        return table.setdefault(key, {"steps": 0, "ttft": [], "ttft_missing": 0,
                                      "duration": [], "duration_missing": 0})

    session_ids = sorted(set(sessions) | set(groups)) if cutoff is None else sorted(groups)
    for sid in session_ids:
        msgs = groups.get(sid, [])
        step_by_msg = {}
        all_steps = []
        for msg in msgs:
            if msg["type"] == "assistant":
                step = _step(msg)
                step_by_msg[msg["id"]] = step
                all_steps.append(step)
        matched_ids = {st["id"] for st in all_steps if matches(st)}
        if (agent_filter is not None or model_filter is not None) and not matched_ids:
            continue
        is_root = sessions.get(sid) is None
        role = "root" if is_root else "child"
        scope["sessions"][role] += 1
        scope["sessions"]["total"] += 1
        if msgs:
            scope["sessions_with_messages"] += 1

        for msg in msgs:
            mtype = msg["type"]
            created = msg["time_created"]
            from_ms = created if from_ms is None else min(from_ms, created)
            to_ms = created if to_ms is None else max(to_ms, created)
            if mtype in KNOWN_MESSAGE_TYPES:
                _count(msg_counts, mtype)
            else:
                _count(unknown_types, mtype or "empty")
            if mtype == "idle":
                data = msg["data"]
                outcome = data.get("outcome")
                _count(outcomes, outcome if isinstance(outcome, str) and outcome else "unknown")
                err = data.get("error")
                if isinstance(err, dict):
                    _count(err_idle, str(err.get("type") or "unknown"))
            elif mtype == "compaction":
                data = msg["data"]
                provider, model = _model_id(data.get("model"))
                if not model_ok(provider, model):
                    continue
                tok = _tokens(data.get("tokens"))
                _add_tokens(scope["compaction_tokens"], tok)
                reason = data.get("reason")
                reason = reason if isinstance(reason, str) and reason else "unknown"
                entry = comp_by.setdefault((provider, model, reason), dict(
                    {"provider": provider, "model": model, "reason": reason, "count": 0},
                    **_zero_tokens()))
                entry["count"] += 1
                _add_tokens(entry, tok)

        # Cache-loss chain over every assistant step of the session.
        sess_losses = 0
        prev = None
        pending_switch = False
        pending_instr = False
        pending_keys = []
        for msg in msgs:
            mtype = msg["type"]
            if mtype == "compaction":
                prev = None
                pending_switch = False
                pending_instr = False
                pending_keys = []
                continue
            if mtype in ("model-switched", "agent-switched"):
                pending_switch = True
                continue
            if mtype == "system":
                md = msg["data"].get("metadata")
                delta = md.get("instructionDelta") if isinstance(md, dict) else None
                if delta:
                    pending_instr = True
                    if isinstance(delta, dict):
                        keys = list(delta.keys())
                    elif isinstance(delta, list):
                        keys = delta
                    else:
                        keys = []
                    for key in keys:
                        key = str(key)
                        if key not in pending_keys:
                            pending_keys.append(key)
                continue
            if mtype != "assistant":
                continue
            step = step_by_msg[msg["id"]]
            prompt_now = step["tok"]["input"] + step["tok"]["cache_read"] + step["tok"]["cache_write"]
            if prompt_now == 0:
                # No model request was made: not judged, not a loss, not the previous step.
                if step["id"] in matched_ids:
                    skipped_zero += 1
                    _count(provider_skipped, step["provider"])
                continue
            if prev is not None:
                prompt = prev["tok"]["input"] + prev["tok"]["cache_read"] + prev["tok"]["cache_write"]
                if step["tok"]["cache_read"] < 0.5 * prompt:
                    model_sw = (prev["provider"], prev["model"]) != (step["provider"], step["model"])
                    agent_sw = prev["agent"] != step["agent"]
                    if pending_switch or model_sw or agent_sw:
                        cause = "model_or_agent_switch"
                    elif step["time_created"] - prev["time_created"] >= GAP_MS:
                        cause = "gap_ge_55min"
                    elif pending_instr:
                        cause = "instruction_change"
                    else:
                        cause = "none"
                    keys = list(pending_keys) if cause == "instruction_change" else []
                    if step["id"] in matched_ids:
                        loss_items.append({
                            "session": sid, "assistant_message_id": step["id"],
                            "previous_assistant_message_id": prev["id"],
                            "cache_read": step["tok"]["cache_read"],
                            "previous_prompt": prompt,
                            "provider": step["provider"], "model": step["model"],
                            "agent": step["agent"], "cause": cause, "changed_keys": keys,
                        })
                        sess_losses += 1
                        loss_causes[cause] += 1
                        if cause == "instruction_change":
                            for key in keys:
                                _count(loss_cause_keys, key)
                        row = loss_by_provider.setdefault(step["provider"], {
                            "provider": step["provider"], "judged_steps": 0,
                            "skipped_zero_token_steps": 0, "losses": 0,
                            "uncached_tokens": 0})
                        row["losses"] += 1
                        uncached = step["tok"]["input"] + step["tok"]["cache_write"]
                        row["uncached_tokens"] += uncached
                        loss_uncached += uncached
            prev = step
            pending_switch = False
            pending_instr = False
            pending_keys = []

        wf_calls = []
        sess_tools = 0
        sess_tool_errors = 0
        sess_steps = 0
        sess_tok = _zero_tokens()
        for step in all_steps:
            if step["id"] not in matched_ids:
                continue
            sess_steps += 1
            agent = step["agent"]
            provider, model = step["provider"], step["model"]
            tok = step["tok"]
            _add_tokens(sess_tok, tok)
            for bucket in (by_agent_tok.setdefault(agent, dict(_zero_tokens(), steps=0)),
                           by_model_tok.setdefault((provider, model), dict(_zero_tokens(), steps=0)),
                           scope_tokens[role]):
                bucket["steps"] += 1
                _add_tokens(bucket, tok)
            if tok["input"] + tok["cache_read"] + tok["cache_write"] > 0:
                _count(provider_steps, provider)
            _count(finishes, step["finish"])
            if step["error_type"] is not None:
                _count(err_assistant, step["error_type"])
            lat_bucket(lat_for(latency_agent, agent), step)
            lat_bucket(lat_for(latency_model, (provider, model)), step)

            data = step["data"]
            native = data.get("native")
            rl = native.get("rateLimit") if isinstance(native, dict) else None
            if rl is not None:
                rl_global["records"] += 1
                rld = rl if isinstance(rl, dict) else {}
                rtype = rld.get("rateLimitType")
                rtype = str(rtype) if rtype else "unknown"
                entry = rl_by_type.setdefault(rtype, {
                    "type": rtype, "count": 0, "latest_status": None,
                    "latest_resets_at_ms": None, "latest_at_ms": None, "_key": None})
                entry["count"] += 1
                key = (step["time_created"], step["id"])
                if entry["_key"] is None or key >= entry["_key"]:
                    entry["_key"] = key
                    status = rld.get("status")
                    entry["latest_status"] = str(status) if status else "unknown"
                    resets = _num_or_none(rld.get("resetsAt"))
                    if resets is not None and resets < 100000000000:
                        resets = resets * 1000
                    entry["latest_resets_at_ms"] = resets
                    entry["latest_at_ms"] = step["time_created"]

            for part_index, part in enumerate(step["parts"]):
                if part.get("type") != "tool":
                    continue
                name = part.get("name")
                name = str(name) if isinstance(name, str) and name else "unknown"
                state = part.get("state") if isinstance(part.get("state"), dict) else {}
                status = state.get("status")
                status = str(status) if isinstance(status, str) and status else "unknown"
                metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
                tool_input = state.get("input") if isinstance(state.get("input"), dict) else {}
                part_time = part.get("time") if isinstance(part.get("time"), dict) else {}
                err = state.get("error")
                if isinstance(err, dict):
                    _count(err_tool, str(err.get("type") or "unknown"))

                a_tools = tool_bucket(agent)
                tools_global["calls"] += 1
                sess_tools += 1
                a_tools["calls"] += 1
                ns = tool_by_name_status.setdefault(name, {})
                ns[status] = ns.get(status, 0) + 1
                if status == "error":
                    a_tools["errors"] += 1
                    sess_tool_errors += 1
                if metadata.get("truncated") is True:
                    tools_global["truncated"] += 1
                    a_tools["truncated"] += 1
                if name == "shell":
                    a_tools["shell_calls"] += 1
                    code = _num_or_none(metadata.get("exit")) if "exit" in metadata else None
                    if code is not None:
                        _count(exit_codes, str(int(code)))
                        a_tools["shell_with_exit"] += 1
                        tools_global["shell_with_exit"] += 1
                        if int(code) != 0:
                            a_tools["shell_nonzero"] += 1
                            tools_global["shell_nonzero"] += 1
                    else:
                        _count(exit_codes, "none")
                        a_tools["shell_missing_exit"] += 1
                        tools_global["shell_missing_exit"] += 1
                p_created = _num_or_none(part_time.get("created"))
                p_completed = _num_or_none(part_time.get("completed"))
                if p_created is not None and p_completed is not None:
                    a_tools["durations"].append(p_completed - p_created)
                else:
                    a_tools["duration_missing"] += 1
                content = state.get("content")
                if isinstance(content, list):
                    chars = 0
                    for item in content:
                        if isinstance(item, dict) and isinstance(item.get("text"), str):
                            chars += len(item["text"])
                    a_tools["outputs"].append(chars)
                if name == "webfetch":
                    url = tool_input.get("url")
                    wf_calls.append((url if isinstance(url, str) else None, status, None))
                    nested_global["top_level_webfetch"] += 1
                elif name == "execute":
                    calls = metadata.get("toolCalls")
                    if isinstance(calls, list):
                        for tc in calls:
                            if not isinstance(tc, dict):
                                continue
                            tool = tc.get("tool")
                            tool = str(tool) if isinstance(tool, str) and tool else "unknown"
                            tstatus = tc.get("status")
                            tstatus = str(tstatus) if isinstance(tstatus, str) and tstatus else "unknown"
                            nested_global["calls"] += 1
                            nt = nested_by_tool_status.setdefault(tool, {})
                            nt[tstatus] = nt.get(tstatus, 0) + 1
                            entry = nested_by_tool.setdefault(tool, {"tool": tool, "calls": 0, "errors": 0})
                            entry["calls"] += 1
                            if tstatus == "error":
                                entry["errors"] += 1
                            if tool == "webfetch":
                                nested_global["nested_webfetch"] += 1
                                t_in = tc.get("input") if isinstance(tc.get("input"), dict) else {}
                                url = t_in.get("url")
                                wf_calls.append((url if isinstance(url, str) else None, tstatus,
                                                 (step["id"], part_index)))

        seen_urls = {}
        sess_wf_calls = 0
        sess_repeats = 0
        for url, status, script in wf_calls:
            if not url:
                continue
            nested_global["calls_with_url"] += 1
            sess_wf_calls += 1
            if url in seen_urls:
                prev_status, prev_script = seen_urls[url]
                nested_global["repeats"] += 1
                sess_repeats += 1
                if prev_status == "error":
                    nested_global["after_error"] += 1
                else:
                    nested_global["after_success"] += 1
                if script is not None and script == prev_script:
                    nested_global["same_script"] += 1
                else:
                    nested_global["later_step"] += 1
            seen_urls[url] = (status, script)
        if sess_wf_calls:
            nested_global["sessions_with_webfetch"] += 1
        if sess_repeats:
            nested_global["sessions_with_repeats"] += 1

        if opts.by_session:
            idle_outcomes = [m["data"].get("outcome") for m in msgs if m["type"] == "idle"]
            outcome_last = idle_outcomes[-1] if idle_outcomes and isinstance(idle_outcomes[-1], str) else None
            session_rows.append({
                "id": sid, "role": role, "messages": len(msgs), "steps": sess_steps,
                "tool_calls": sess_tools, "tool_errors": sess_tool_errors,
                "cache_loss_steps": sess_losses, "outcome": outcome_last, **sess_tok,
            })

    # Per-provider judged steps (denominator of the cache-loss rate).
    for provider in set(provider_steps) | set(provider_skipped) | set(loss_by_provider):
        row = loss_by_provider.setdefault(provider, {
            "provider": provider, "judged_steps": 0, "skipped_zero_token_steps": 0,
            "losses": 0, "uncached_tokens": 0})
        row["judged_steps"] = provider_steps.get(provider, 0)
        row["skipped_zero_token_steps"] = provider_skipped.get(provider, 0)

    # ---- assemble the report ------------------------------------------------
    counts = dict(sorted(msg_counts.items()))
    if unknown_types:
        counts["unknown"] = sum(unknown_types.values())
    scope["message_counts"] = counts
    scope["unknown_message_types"] = dict(sorted(unknown_types.items()))
    scope["messages"] = sum(msg_counts.values()) + sum(unknown_types.values())
    scope["time_range"]["from_ms"] = from_ms
    scope["time_range"]["to_ms"] = to_ms
    scope["time_range"]["from"] = _iso(from_ms)
    scope["time_range"]["to"] = _iso(to_ms)

    def tok_row(key_name, key, bucket):
        prompt = bucket["input"] + bucket["cache_read"] + bucket["cache_write"]
        row = {key_name: key, "steps": bucket["steps"]}
        for k in TOKEN_KEYS:
            row[k] = bucket[k]
        row["prompt_tokens"] = prompt
        row["cached_share"] = _rate(bucket["cache_read"], prompt, n=bucket["steps"])
        return row

    tokens_by_agent = [tok_row("agent", a, by_agent_tok[a]) for a in sorted(by_agent_tok)]
    tokens_by_model = []
    for provider, model in sorted(by_model_tok):
        row = tok_row("provider", provider, by_model_tok[(provider, model)])
        row["model"] = model
        tokens_by_model.append(row)

    judged_steps = sum(provider_steps.values())
    total_losses = len(loss_items)
    by_cause = []
    for cause in CAUSES:
        entry = {"cause": cause, "losses": loss_causes[cause],
                 "share": _rate(loss_causes[cause], total_losses)}
        if cause == "instruction_change":
            entry["changed_keys"] = dict(sorted(loss_cause_keys.items()))
        by_cause.append(entry)
    loss_providers = []
    for provider in sorted(loss_by_provider):
        row = loss_by_provider[provider]
        row["rate"] = _rate(row["losses"], row["judged_steps"])
        loss_providers.append(row)
    cache_loss = {
        "rule": LOSS_RULE,
        "priority": list(CAUSES),
        "gap_ms": GAP_MS,
        "uncached_tokens_definition": "input + cache_write",
        "judged_steps": judged_steps,
        "skipped_zero_token_steps": skipped_zero,
        "total_losses": total_losses,
        "rate": _rate(total_losses, judged_steps),
        "uncached_tokens": loss_uncached,
        "by_cause": by_cause,
        "by_provider": loss_providers,
        "items": loss_items,
    }

    comp_rows = []
    for key in sorted(comp_by):
        row = comp_by[key]
        comp_rows.append({
            "provider": row["provider"], "model": row["model"], "reason": row["reason"],
            "count": row["count"], "uncached_input": row["input"] + row["cache_write"],
            "cache_read": row["cache_read"], "cache_write": row["cache_write"],
            "output": row["output"], "input": row["input"], "reasoning": row["reasoning"],
        })
    compactions = {
        "count": sum(r["count"] for r in comp_rows),
        "tokens": scope["compaction_tokens"],
        "by_model_reason": comp_rows,
    }

    tool_agents = []
    for agent in sorted(tools_agent):
        row = tools_agent[agent]
        durations = row["durations"]
        outputs = row["outputs"]
        tool_agents.append({
            "agent": agent, "calls": row["calls"], "errors": row["errors"],
            "error_rate": _rate(row["errors"], row["calls"]),
            "shell_calls": row["shell_calls"], "shell_with_exit": row["shell_with_exit"],
            "shell_nonzero": row["shell_nonzero"],
            "shell_nonzero_rate": _rate(row["shell_nonzero"], row["shell_with_exit"]),
            "shell_missing_exit": row["shell_missing_exit"], "truncated": row["truncated"],
            "duration_ms": {
                "n": len(durations), "missing": row["duration_missing"],
                "p50": _percentile(durations, 0.50), "p95": _percentile(durations, 0.95),
                "sum": sum(durations),
            },
            "output_chars": {
                "n": len(outputs),
                "avg": round(sum(outputs) / len(outputs), 1) if outputs else None,
                "p95": _percentile(outputs, 0.95),
            },
        })
    tools = {
        "calls": tools_global["calls"],
        "by_name_status": {n: dict(sorted(s.items()))
                           for n, s in sorted(tool_by_name_status.items())},
        "exit_codes": dict(sorted(exit_codes.items())),
        "truncated": tools_global["truncated"],
        "shell_with_exit": tools_global["shell_with_exit"],
        "shell_nonzero": tools_global["shell_nonzero"],
        "shell_missing_exit": tools_global["shell_missing_exit"],
        "shell_nonzero_rate": _rate(tools_global["shell_nonzero"], tools_global["shell_with_exit"]),
        "by_agent": tool_agents,
    }

    nested_tools = []
    for tool in sorted(nested_by_tool):
        row = nested_by_tool[tool]
        nested_tools.append({
            "tool": tool, "calls": row["calls"], "errors": row["errors"],
            "error_rate": _rate(row["errors"], row["calls"]),
        })
    nested = {
        "calls": nested_global["calls"],
        "by_tool_status": {n: dict(sorted(s.items()))
                           for n, s in sorted(nested_by_tool_status.items())},
        "by_tool": nested_tools,
        "webfetch_repeats": {
            "calls_with_url": nested_global["calls_with_url"],
            "top_level_webfetch": nested_global["top_level_webfetch"],
            "nested_webfetch": nested_global["nested_webfetch"],
            "repeats": nested_global["repeats"],
            "after_error": nested_global["after_error"],
            "after_success": nested_global["after_success"],
            "same_script": nested_global["same_script"],
            "later_step": nested_global["later_step"],
            "sessions_with_webfetch": nested_global["sessions_with_webfetch"],
            "sessions_with_repeats": nested_global["sessions_with_repeats"],
            "rate": _rate(nested_global["repeats"], nested_global["calls_with_url"]),
            "after_error_rate": _rate(nested_global["after_error"], nested_global["calls_with_url"]),
            "after_success_rate": _rate(nested_global["after_success"], nested_global["calls_with_url"]),
            "same_script_rate": _rate(nested_global["same_script"], nested_global["calls_with_url"]),
            "later_step_rate": _rate(nested_global["later_step"], nested_global["calls_with_url"]),
            "session_repeat_rate": _rate(nested_global["sessions_with_repeats"],
                                         nested_global["sessions_with_webfetch"]),
        },
    }

    outcome_counts = dict(sorted(outcomes.items()))
    idle_total = sum(outcome_counts.values())
    outcomes_doc = {
        "turn_outcomes": outcome_counts,
        "failed_turn_rate": _rate(outcome_counts.get("failed", 0), idle_total),
        "finish": dict(sorted(finishes.items())),
        "error_types": {
            "idle": dict(sorted(err_idle.items())),
            "assistant": dict(sorted(err_assistant.items())),
            "tool": dict(sorted(err_tool.items())),
        },
    }

    def latency_rows(kind, buckets):
        rows = []
        for key in sorted(buckets):
            bucket = buckets[key]
            if kind == "agent":
                row = {"agent": key}
            else:
                row = {"provider": key[0], "model": key[1]}
            row.update({
                "steps": bucket["steps"],
                "ttft": {"n": len(bucket["ttft"]), "missing": bucket["ttft_missing"],
                         "p50": _percentile(bucket["ttft"], 0.50),
                         "p95": _percentile(bucket["ttft"], 0.95)},
                "duration": {"n": len(bucket["duration"]), "missing": bucket["duration_missing"],
                             "p50": _percentile(bucket["duration"], 0.50),
                             "p95": _percentile(bucket["duration"], 0.95)},
            })
            rows.append(row)
        return rows

    latency = {"by_agent": latency_rows("agent", latency_agent),
               "by_model": latency_rows("model", latency_model)}

    rl_rows = []
    for rtype in sorted(rl_by_type):
        entry = rl_by_type[rtype]
        rl_rows.append({
            "type": entry["type"], "count": entry["count"],
            "latest_status": entry["latest_status"],
            "latest_resets_at_ms": entry["latest_resets_at_ms"],
            "latest_at_ms": entry["latest_at_ms"],
        })
    rate_limits = {"records": rl_global["records"], "by_type": rl_rows}

    report = {
        "tool": "opencode_stats",
        "schema": 1,
        "filters": {"since": opts.since or None, "agent": opts.agent or None,
                    "model": opts.model or None, "by_session": bool(opts.by_session)},
        "scope": scope,
        "tokens": {"by_agent": tokens_by_agent, "by_model": tokens_by_model},
        "cache_loss": cache_loss,
        "compactions": compactions,
        "tools": tools,
        "nested": nested,
        "outcomes": outcomes_doc,
        "latency": latency,
        "rate_limits": rate_limits,
    }
    if opts.by_session:
        shorts = _short_ids([row["id"] for row in session_rows])
        rows = []
        for row in sorted(session_rows, key=lambda r: shorts[r["id"]]):
            item = dict(row)
            item["id"] = shorts[row["id"]]
            rows.append(item)
        report["sessions"] = rows
    return report


# ---- Markdown rendering ------------------------------------------------------

def _fmt(n):
    if n is None:
        return "n/a"
    if isinstance(n, float):
        return ("%.1f" % n).rstrip("0").rstrip(".")
    return "{:,}".format(n)


def _rate_text(rate, den_label=None):
    value = rate["value"]
    pct = "n/a" if value is None else "%.2f%%" % (value * 100)
    text = "%s/%s (%s)" % (_fmt(rate["num"]), _fmt(rate["den"]), pct)
    if den_label:
        text = text.replace("/%s " % _fmt(rate["den"]), "/%s %s " % (_fmt(rate["den"]), den_label), 1)
    if rate["low_n"]:
        text += " n too small"
    return text


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return lines


def _mapping_line(mapping):
    if not mapping:
        return "none"
    return ", ".join("%s x%s" % (k, _fmt(v)) for k, v in sorted(mapping.items()))


def render_markdown(report):
    out = []
    add = out.append
    filters = report["filters"]
    scope = report["scope"]
    add("# OpenCode trace statistics")
    add("")
    add("Local, read-only report. No message text, commands, URLs, paths or secrets are printed.")
    add("")
    add("Filters: since=%s, agent=%s, model=%s" % (
        filters["since"] or "none", filters["agent"] or "none", filters["model"] or "none"))
    add("")

    add("## 1. Scope")
    s = scope["sessions"]
    add("- Sessions: %s root, %s child, %s total (%s with messages)" % (
        _fmt(s["root"]), _fmt(s["child"]), _fmt(s["total"]), _fmt(scope["sessions_with_messages"])))
    add("- Messages: %s" % _fmt(scope["messages"]))
    tr = scope["time_range"]
    add("- Time range: %s to %s (UTC)" % (tr["from"] or "n/a", tr["to"] or "n/a"))
    if tr["since_cutoff_ms"] is not None:
        add("- Since cutoff: %s" % _iso(tr["since_cutoff_ms"]))
    add("")
    rows = [(k, _fmt(v)) for k, v in scope["message_counts"].items()]
    rows.append(("unknown", _fmt(scope["unknown_message_types"] and
                                 sum(scope["unknown_message_types"].values()) or 0)))
    out.extend(_table(["Message type", "Count"], rows))
    if scope["unknown_message_types"]:
        add("")
        add("- Unknown message types: %s" % _mapping_line(scope["unknown_message_types"]))
    add("")
    add("Token totals (assistant steps only; root and child sessions kept separate):")
    add("")
    tok_rows = []
    for role in ("root", "child"):
        t = scope["tokens"][role]
        tok_rows.append((role, _fmt(t["steps"]), _fmt(t["input"]), _fmt(t["cache_read"]),
                         _fmt(t["cache_write"]), _fmt(t["output"]), _fmt(t["reasoning"])))
    out.extend(_table(["Scope", "Steps", "Input", "Cache read", "Cache write", "Output", "Reasoning"],
                      tok_rows))
    ct = scope["compaction_tokens"]
    add("")
    add("Compaction tokens (kept separate from assistant totals): input %s, cache read %s, "
        "cache write %s, output %s, reasoning %s" % (
            _fmt(ct["input"]), _fmt(ct["cache_read"]), _fmt(ct["cache_write"]),
            _fmt(ct["output"]), _fmt(ct["reasoning"])))
    add("")

    add("## 2. Tokens and cache per agent and model")
    add("")
    add("Cached share = cache read / (input + cache read + cache write).")
    add("")
    add("By agent:")
    add("")
    rows = []
    for r in report["tokens"]["by_agent"]:
        rows.append((r["agent"], _fmt(r["steps"]), _fmt(r["input"]), _fmt(r["cache_read"]),
                     _fmt(r["cache_write"]), _fmt(r["output"]), _fmt(r["reasoning"]),
                     _rate_text(r["cached_share"])))
    out.extend(_table(["Agent", "Steps", "Input", "Cache read", "Cache write", "Output",
                       "Reasoning", "Cached share"], rows))
    add("")
    add("By model:")
    add("")
    rows = []
    for r in report["tokens"]["by_model"]:
        rows.append(("%s / %s" % (r["provider"], r["model"]), _fmt(r["steps"]), _fmt(r["input"]),
                     _fmt(r["cache_read"]), _fmt(r["cache_write"]), _fmt(r["output"]),
                     _fmt(r["reasoning"]), _rate_text(r["cached_share"])))
    out.extend(_table(["Provider / model", "Steps", "Input", "Cache read", "Cache write",
                       "Output", "Reasoning", "Cached share"], rows))
    add("")

    add("## 3. Cache loss")
    cl = report["cache_loss"]
    add("Rule: %s" % cl["rule"])
    add("")
    add("Cause priority: model/agent switch, then gap >= 55 min, then instruction change, then none. "
        "Uncached tokens = input + cache write.")
    add("")
    add("- Cache-loss steps: %s" % _rate_text(cl["rate"], "judged steps"))
    add("- Skipped zero-token steps (prompt = 0, not judged, not the previous step): %s"
        % _fmt(cl["skipped_zero_token_steps"]))
    add("- Uncached tokens on lost steps: %s" % _fmt(cl["uncached_tokens"]))
    add("")
    rows = []
    for c in cl["by_cause"]:
        keys = ""
        if c["cause"] == "instruction_change":
            keys = _mapping_line(c.get("changed_keys") or {})
        rows.append((c["cause"], _fmt(c["losses"]), _rate_text(c["share"]), keys or "-"))
    out.extend(_table(["Cause", "Loss steps", "Share of losses", "Changed keys"], rows))
    add("")
    add("By provider:")
    add("")
    rows = []
    for p in cl["by_provider"]:
        rows.append((p["provider"], _fmt(p["judged_steps"]),
                     _fmt(p["skipped_zero_token_steps"]), _fmt(p["losses"]),
                     _rate_text(p["rate"]), _fmt(p["uncached_tokens"])))
    out.extend(_table(["Provider", "Judged steps", "Skipped zero-token", "Losses", "Rate",
                       "Uncached tokens on lost steps"], rows))
    add("")

    add("## 4. Compactions per model and reason")
    cp = report["compactions"]
    add("- Compactions: %s" % _fmt(cp["count"]))
    add("")
    rows = []
    for r in cp["by_model_reason"]:
        rows.append(("%s / %s" % (r["provider"], r["model"]), r["reason"], _fmt(r["count"]),
                     _fmt(r["uncached_input"]), _fmt(r["cache_read"]), _fmt(r["output"])))
    if not rows:
        rows = [("none", "-", "0", "0", "0", "0")]
    out.extend(_table(["Provider / model", "Reason", "Count", "Uncached input", "Cache read",
                       "Output"], rows))
    add("")

    add("## 5. Tools per agent")
    tl = report["tools"]
    add("- Top-level tool calls: %s" % _fmt(tl["calls"]))
    add("")
    rows = [(name, _mapping_line(statuses)) for name, statuses in tl["by_name_status"].items()]
    if not rows:
        rows = [("none", "-")]
    out.extend(_table(["Tool", "Calls by status"], rows))
    add("")
    add("- Shell exit codes: %s" % _mapping_line(tl["exit_codes"]))
    add("- Shell non-zero exit rate: %s (missing exit codes: %s)" % (
        _rate_text(tl["shell_nonzero_rate"]), _fmt(tl["shell_missing_exit"])))
    add("- Truncated tool results: %s" % _fmt(tl["truncated"]))
    add("")
    add("Per agent (time = part created to completed; output chars from text content):")
    add("")
    rows = []
    for a in tl["by_agent"]:
        d = a["duration_ms"]
        o = a["output_chars"]
        rows.append((a["agent"], _fmt(a["calls"]), _fmt(a["errors"]), _rate_text(a["error_rate"]),
                     _rate_text(a["shell_nonzero_rate"]), _fmt(a["truncated"]),
                     _fmt(d["p50"]), _fmt(d["p95"]), _fmt(d["sum"]),
                     _fmt(o["avg"]), _fmt(o["p95"])))
    if not rows:
        rows = [("none", "0", "0", "0/0 (n/a) n too small", "0/0 (n/a) n too small",
                 "0", "n/a", "n/a", "0", "n/a", "n/a")]
    out.extend(_table(["Agent", "Calls", "Errors", "Error rate", "Shell non-zero", "Truncated",
                       "Time p50 ms", "Time p95 ms", "Time sum ms", "Out chars avg",
                       "Out chars p95"], rows))
    add("")

    add("## 6. Nested calls in execute")
    ne = report["nested"]
    add("- Nested calls: %s" % _fmt(ne["calls"]))
    add("")
    rows = [(t["tool"], _fmt(t["calls"]), _fmt(t["errors"]), _rate_text(t["error_rate"]))
            for t in ne["by_tool"]]
    if not rows:
        rows = [("none", "0", "0", "0/0 (n/a) n too small")]
    out.extend(_table(["Tool", "Calls", "Errors", "Error rate"], rows))
    add("")
    wf = ne["webfetch_repeats"]
    add("Webfetch repeated fetches of the same URL within one session (top-level %s, nested %s):" % (
        _fmt(wf["top_level_webfetch"]), _fmt(wf["nested_webfetch"])))
    add("")
    add("- Webfetch calls with a URL: %s" % _fmt(wf["calls_with_url"]))
    add("- Repeated fetches: %s" % _rate_text(wf["rate"]))
    add("- After an error: %s (%s)" % (_fmt(wf["after_error"]), _rate_text(wf["after_error_rate"])))
    add("- After a success: %s (%s)" % (_fmt(wf["after_success"]), _rate_text(wf["after_success_rate"])))
    add("- Same script: %s (%s)" % (_fmt(wf["same_script"]), _rate_text(wf["same_script_rate"])))
    add("- Later step: %s (%s)" % (_fmt(wf["later_step"]), _rate_text(wf["later_step_rate"])))
    add("- Sessions with webfetch calls: %s; sessions with repeated fetches: %s (%s)" % (
        _fmt(wf["sessions_with_webfetch"]), _fmt(wf["sessions_with_repeats"]),
        _rate_text(wf["session_repeat_rate"])))
    add("")

    add("## 7. Turn outcomes and error types")
    oc = report["outcomes"]
    rows = [(k, _fmt(v)) for k, v in oc["turn_outcomes"].items()]
    out.extend(_table(["Turn outcome", "Count"], rows))
    add("")
    add("- Failed turn rate: %s" % _rate_text(oc["failed_turn_rate"]))
    add("")
    rows = [(k, _fmt(v)) for k, v in oc["finish"].items()] or [("none", "0")]
    out.extend(_table(["Finish reason", "Count"], rows))
    add("")
    rows = []
    for source in ("idle", "assistant", "tool"):
        for etype, count in oc["error_types"][source].items():
            rows.append((source, etype, _fmt(count)))
    if not rows:
        rows = [("none", "none", "0")]
    out.extend(_table(["Error source", "Error type", "Count"], rows))
    add("")

    add("## 8. Latency per agent and model")
    lt = report["latency"]
    add("Time to first token and step duration in milliseconds.")
    add("")
    add("By agent:")
    add("")
    rows = []
    for r in lt["by_agent"]:
        rows.append((r["agent"], _fmt(r["steps"]), _fmt(r["ttft"]["p50"]), _fmt(r["ttft"]["p95"]),
                     _fmt(r["ttft"]["missing"]), _fmt(r["duration"]["p50"]),
                     _fmt(r["duration"]["p95"]), _fmt(r["duration"]["missing"])))
    out.extend(_table(["Agent", "Steps", "TTFT p50", "TTFT p95", "TTFT missing", "Duration p50",
                       "Duration p95", "Duration missing"], rows))
    add("")
    add("By model:")
    add("")
    rows = []
    for r in lt["by_model"]:
        rows.append(("%s / %s" % (r["provider"], r["model"]), _fmt(r["steps"]),
                     _fmt(r["ttft"]["p50"]), _fmt(r["ttft"]["p95"]), _fmt(r["ttft"]["missing"]),
                     _fmt(r["duration"]["p50"]), _fmt(r["duration"]["p95"]),
                     _fmt(r["duration"]["missing"])))
    out.extend(_table(["Provider / model", "Steps", "TTFT p50", "TTFT p95", "TTFT missing",
                       "Duration p50", "Duration p95", "Duration missing"], rows))
    add("")

    add("## 9. Rate-limit records")
    rl = report["rate_limits"]
    add("- Rate-limit records: %s" % _fmt(rl["records"]))
    add("")
    rows = [(r["type"], _fmt(r["count"]), r["latest_status"] or "n/a",
             _iso(r["latest_resets_at_ms"]) or "n/a") for r in rl["by_type"]]
    if not rows:
        rows = [("none", "0", "n/a", "n/a")]
    out.extend(_table(["Type", "Count", "Latest status", "Latest resets at"], rows))

    if report["filters"]["by_session"] and "sessions" in report:
        add("")
        add("## Sessions (--by-session, short ids)")
        add("")
        rows = []
        for r in report["sessions"]:
            rows.append((r["id"], r["role"], _fmt(r["messages"]), _fmt(r["steps"]),
                         _fmt(r["tool_calls"]), _fmt(r["tool_errors"]),
                         _fmt(r["cache_loss_steps"]), r["outcome"] or "n/a",
                         _fmt(r["input"]), _fmt(r["cache_read"]), _fmt(r["cache_write"]),
                         _fmt(r["output"])))
        if not rows:
            rows = [("none", "-", "0", "0", "0", "0", "0", "n/a", "0", "0", "0", "0")]
        out.extend(_table(["Session", "Role", "Messages", "Steps", "Tool calls", "Tool errors",
                           "Cache losses", "Outcome", "Input", "Cache read", "Cache write",
                           "Output"], rows))
    out.append("")
    return "\n".join(out)


# ---- CLI ---------------------------------------------------------------------

def _parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Deterministic local statistics over opencode.db (read-only, no network).")
    parser.add_argument("--db", default=None,
                        help="path to opencode.db (default: $XDG_DATA_HOME/opencode/opencode.db "
                             "or ~/.local/share/opencode/opencode.db)")
    parser.add_argument("--since", default=None, help="only messages newer than N{s,m,h,d,w}, e.g. 7d, 12h, 2w")
    parser.add_argument("--agent", default=None, help="only assistant steps of this agent")
    parser.add_argument("--model", default=None, help="only assistant steps whose provider/model contains this text")
    parser.add_argument("--json", action="store_true", dest="json_out", help="machine-readable JSON output")
    parser.add_argument("--by-session", action="store_true", help="add a per-session table with short ids")
    return parser.parse_args(argv)


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    opts = _parse_args(argv)
    db_path = Path(opts.db) if opts.db else default_db_path()
    now_ms = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)
    con = None
    try:
        con = open_db(db_path)
        report = build_report(con, opts, now_ms)
    except StatsError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    except sqlite3.Error as exc:
        sys.stderr.write("error: database error: %s\n" % exc)
        return 2
    finally:
        if con is not None:
            con.close()
    if opts.json_out:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
