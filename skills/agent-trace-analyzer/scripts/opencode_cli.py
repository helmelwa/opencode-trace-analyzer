#!/usr/bin/env python3
"""Helpers for --source opencode in analyze_traces.py.

Kept separate from analyze_traces.py so the upstream file stays close to its
original shape. Nothing here prints session content or session ids.
"""
import collections
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import opencode_source

DEFAULT_SEED = 20261221
UPSTREAM_COMMIT = "0133d5a"


def read_exclude_file(path):
    """Session ids or prefixes, one per line; blank lines and # comments are ignored."""
    out = []
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#"):
                out.append(s)
    return out


def session_families(db):
    """Return (parent map, root_of map) read from session_v2, read-only."""
    con = opencode_source._connect(db)
    try:
        opencode_source._check_schema(con)
        con.execute("BEGIN")
        rows = con.execute("SELECT id, parent_id FROM session_v2").fetchall()
    finally:
        con.close()
    parent = {r[0]: r[1] for r in rows}
    root_of = {}
    for sid in parent:
        cur, seen = sid, set()
        while parent.get(cur) and cur not in seen:
            seen.add(cur)
            cur = parent[cur]
        root_of[sid] = cur
    return parent, root_of


def family_groups(ids, root_of):
    groups = collections.defaultdict(list)
    for sid in ids:
        groups[root_of.get(sid, sid)].append(sid)
    return groups


def sample_sessions(ids, root_of, n, seed):
    """Pick n families by sha256(seed + family root id); order-independent."""
    groups = family_groups(ids, root_of)
    if n is None or n >= len(groups):
        return set(ids)

    def key(fid):
        return (hashlib.sha256((str(seed) + fid).encode("utf-8")).hexdigest(), fid)

    keep = set(sorted(groups, key=key)[:max(0, n)])
    return {sid for fid in keep for sid in groups[fid]}


def discover(db_path, since, exclude, exclude_file, exclude_current, roots_only, sample, seed):
    """Resolve scope, families, sampling and exclusion counts for opencode."""
    db = opencode_source._resolve_db(db_path)
    parent, root_of = session_families(db)
    file_entries = read_exclude_file(exclude_file) if exclude_file else []
    cmd_entries = [p for p in (exclude or []) if p]

    all_ids = set(opencode_source.list_sessions(db, None, [], False, True))
    since_ids = set(opencode_source.list_sessions(db, since, [], False, True))

    curr_id = os.environ.get("OPENCODE_SESSION_ID") if exclude_current else None
    curr_fam = set()
    if curr_id:
        root = root_of.get(curr_id, curr_id)
        curr_fam = {sid for sid in all_ids if root_of.get(sid, sid) == root}

    within = since_ids - curr_fam
    after_cmd = set(opencode_source.list_sessions(db, since, cmd_entries, False, True)) - curr_fam
    # --exclude-file names a dev-set session (or prefix); its whole family goes with it.
    file_drop = set()
    if file_entries:
        roots = {root_of.get(sid, sid) for sid in all_ids
                 if any(sid.startswith(p) for p in file_entries)}
        file_drop = {sid for sid in all_ids if root_of.get(sid, sid) in roots}
    after_all = after_cmd - file_drop
    if roots_only:
        pool = {sid for sid in opencode_source.list_sessions(db, since, cmd_entries, False, False)
                if sid not in curr_fam and sid not in file_drop}
    else:
        pool = after_all

    ordered_pool = opencode_source.list_sessions(db, since, cmd_entries, False, not roots_only)
    ordered_pool = [sid for sid in ordered_pool if sid not in curr_fam and sid not in file_drop]

    groups = family_groups(pool, root_of)
    selected = sample_sessions(pool, root_of, sample, seed) if sample is not None else set(pool)
    ids = [sid for sid in ordered_pool if sid in selected]
    sel_groups = family_groups(selected, root_of)
    selected_root = sum(1 for sid in ids if not parent.get(sid))

    exclusions = {
        "running_session_family": len(curr_fam & all_ids),
        "outside_time_window": len((all_ids - curr_fam) - within),
        "exclude": len(within - after_cmd),
        "exclude_file": len((within & after_cmd) - after_all),
        "roots_only_children": len(after_all - pool),
        "not_sampled": len(pool - selected) if sample is not None else 0,
    }
    return {
        "db": db,
        "ids": ids,
        "parent": parent,
        "root_of": root_of,
        "families_total": len(groups),
        "families_selected": len(sel_groups),
        "selected_sessions": len(ids),
        "selected_root": selected_root,
        "selected_child": len(ids) - selected_root,
        "exclude_file_entries": len(file_entries),
        "exclusions": exclusions,
        "current_excluded": bool(curr_id),
    }


def split_segments(s, turns=None, cuts=(), is_user_turn=None):
    """Split at compaction cuts first, then inside each part every `turns` user turns.
    Every part carries state/meta slices, offset into the session, segment/segments."""
    state, meta = s["state"], s["meta"]
    n = len(state)
    if not n:
        return []
    bounds = sorted({0, n} | {c for c in (cuts or ()) if 0 < c < n})
    spans = []
    for a, b in zip(bounds, bounds[1:]):
        if turns:
            marks = [i for i in range(a, b) if is_user_turn(state[i])]
            starts = [a] + [i for i in marks[turns::turns] if i > a]
            for k, st in enumerate(starts):
                end = starts[k + 1] if k + 1 < len(starts) else b
                spans.append((st, end))
        else:
            spans.append((a, b))
    total = len(spans)
    out = []
    for k, (a, b) in enumerate(spans):
        part = {kk: vv for kk, vv in s.items() if kk != "cuts"}
        part.update(state=state[a:b], meta=meta[a:b], offset=a, segment=k + 1, segments=total)
        out.append(part)
    return out


def is_inside_git(path):
    cur = Path(os.path.abspath(os.path.expanduser(str(path))))
    if cur.exists() and cur.is_file():
        cur = cur.parent
    while True:
        if (cur / ".git").exists():
            return True
        if cur.parent == cur:
            return False
        cur = cur.parent


def _segment_name(seed, sid, segment):
    raw = "%s:%s:%s" % (seed, sid, segment)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def render_segment_txt(u):
    lines = ["# segment %s/%s (%d messages)" % (
        u.get("segment", 1), u.get("segments", 1), len(u["state"]))]
    for i, item in enumerate(u["state"]):
        lines += ["", "## [%d] %s" % (i, item.get("role") or item.get("type"))]
        for b in item.get("content") or []:
            t = b.get("type") if isinstance(b, dict) else None
            if t == "text":
                lines.append(b.get("text", ""))
            elif t == "thinking":
                lines.append("[thinking]\n" + b.get("thinking", ""))
            elif t == "tool_use":
                lines.append("[tool_use %s] %s" % (
                    b.get("name"), json.dumps(b.get("input", {}), ensure_ascii=False, sort_keys=True)))
            elif t == "tool_result":
                lines.append("[tool_result%s]\n%s" % (
                    " error" if b.get("is_error") else "", b.get("content", "")))
            else:
                lines.append(json.dumps(b, ensure_ascii=False, sort_keys=True))
    return "\n".join(lines) + "\n"


def dump_segments(dump_dir, units, seed, findings_fn):
    """Write each segment that passes verification as JSON + txt; hashed file names.
    Returns (written, blocked)."""
    folder = Path(os.path.abspath(os.path.expanduser(str(dump_dir))))
    folder.mkdir(parents=True, exist_ok=True)
    mapping = {}
    written = blocked = 0
    for u in units:
        if findings_fn(u):
            blocked += 1
            continue
        sid = u.get("id") or ""
        seg = u.get("segment", 1)
        name = _segment_name(seed, sid, seg)
        doc = {
            "segment": seg,
            "segments": u.get("segments", 1),
            "n_messages": len(u["state"]),
            "state": u["state"],
        }
        (folder / (name + ".json")).write_text(
            json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        (folder / (name + ".txt")).write_text(render_segment_txt(u), encoding="utf-8")
        mapping[name] = {"session": sid, "segment": seg, "segments": u.get("segments", 1)}
        written += 1
    (folder / "mapping.json").write_text(
        json.dumps(mapping, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return written, blocked


def opencode_version():
    exe = shutil.which("opencode")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    out = (p.stdout or "").strip().splitlines()
    return out[0].strip() if out and out[0].strip() else None


def repo_commit(start_dir):
    exe = shutil.which("git")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "-C", str(start_dir), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return (p.stdout or "").strip() or None


def question_file_hashes(arg, examples_path, example_ids):
    """SHA-256 of each question file referenced by --questions."""
    out, seen = [], set()
    for part in (x.strip() for x in arg.split(",") if x.strip()):
        if part == "all-examples" or part in example_ids:
            p = Path(examples_path)
        else:
            p = Path(part).expanduser()
        try:
            rp = str(p.resolve())
        except OSError:
            continue
        if rp in seen or not p.is_file():
            continue
        seen.add(rp)
        with open(p, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        out.append({"file": rp, "sha256": digest})
    return out
