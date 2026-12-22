#!/usr/bin/env python3
"""One-command repeatable run: stats, dry run, small batch, raven, confirm, run record.

    python pipeline.py --out-dir DIR [--source opencode] [--db PATH] [--since ..] \
        [--limit N] [--sample N] [--questions ..] [--yes]

Steps:
  1. opencode_stats.py -> DIR/stats.md (opencode only)
  2. analyze_traces.py --dry-run -> DIR/dry-run.txt; stops here unless --yes
  3. analyze_traces.py small batch (--limit 3); stops if every request failed
  4. analyze_traces.py full run -> DIR/raven.jsonl
  5. confirm.py -> DIR/confirmed.jsonl and DIR/report.md
  6. DIR/run.json with the pinned settings and exact flags (no session ids, no content)

Rerun with the same DIR to resume. The directory is refused inside a git repository.
Python 3.8+ standard library only.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import analyze_traces
import opencode_cli
import scrub

if sys.version_info < (3, 8):
    sys.exit("Python 3.8+ required")

SCRIPTS = Path(__file__).resolve().parent
DEFAULTS_FILE = SCRIPTS / "pipeline_defaults.json"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_defaults():
    with open(DEFAULTS_FILE, encoding="utf-8") as f:
        return json.load(f)


def _write_json(path, obj):
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _quote_cmd(cmd):
    if os.name == "nt":
        return subprocess.list2cmdline(cmd)
    return shlex.join(cmd)


def _qfile(args, defaults, out_dir):
    """Return (questions_arg, question_ids_or_arg, questions_sha256)."""
    core = (SCRIPTS / defaults["questions_file"]).resolve()
    if not core.is_file():
        sys.exit("missing question file: %s" % core)
    core_sha = sha256_file(core)
    if args.questions:
        qarg = args.questions
        qsha = None
        if Path(qarg).expanduser().is_file():
            qsha = sha256_file(Path(qarg).expanduser())
        return qarg, args.questions, qsha, core_sha
    with open(core, encoding="utf-8") as f:
        all_q = json.load(f)
    ids = defaults["questions"]
    missing = [i for i in ids if i not in all_q]
    if missing:
        sys.exit("questions missing from %s: %s" % (core, ", ".join(missing)))
    filtered = {i: all_q[i] for i in ids}
    path = out_dir / "questions.json"
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(filtered, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return str(path), list(ids), sha256_file(path), core_sha


def _parse_dry(stdout):
    sessions = bytes_ = blocked = None
    m = re.search(r"\]\s+(\d+)\s+sessions", stdout)
    if m:
        sessions = int(m.group(1))
    m = re.search(r"bytes to upload:\s*(\d+)", stdout)
    if m:
        bytes_ = int(m.group(1))
    if bytes_ is None:
        m = re.search(r"to upload:\s*\d+\s+requests,\s*([0-9.]+)\s*MB", stdout)
        if m:
            bytes_ = int(float(m.group(1)) * 1e6)
    m = re.search(r"segments blocked by scrub verification:\s*(\d+)", stdout)
    if m:
        blocked = int(m.group(1))
    return {"sessions": sessions, "bytes": bytes_, "blocked": blocked}


def _dry_summary(analyze_out, stdout):
    rec = _read_json(str(analyze_out) + ".run.json")
    counts = rec.get("counts") if isinstance(rec.get("counts"), dict) else {}
    parsed = _parse_dry(stdout)
    return {
        "sessions": counts.get("sessions", parsed["sessions"]),
        "bytes": counts.get("bytes_to_upload", parsed["bytes"]),
        "blocked": counts.get("segments_blocked", parsed["blocked"]),
    }


def _run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           encoding="utf-8", errors="replace")
        return p.returncode, p.stdout or ""
    except OSError as e:
        return 1, str(e)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError):
                pass
    defaults = load_defaults()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", required=True, help="directory for all results; reused to resume")
    ap.add_argument("--source", choices=sorted(analyze_traces.SOURCES), default=defaults.get("source", "opencode"))
    ap.add_argument("--db", help="OpenCode database path (opencode only)")
    ap.add_argument("--since", help="only sessions modified within e.g. 12h, 7d, 2w")
    ap.add_argument("--limit", type=int, help="analyze at most N most recent sessions")
    ap.add_argument("--sample", type=int, help="opencode: take N randomly chosen session families")
    ap.add_argument("--questions", help="override default questions (example ids and/or JSON paths)")
    ap.add_argument("--yes", action="store_true", help="run the upload steps without stopping after the dry run")
    orig = list(sys.argv[1:] if argv is None else argv)
    a = ap.parse_args(orig)
    if a.source != "opencode" and (a.db or a.sample is not None):
        sys.exit("--db and --sample only apply to --source opencode")
    if a.limit is not None and a.limit < 1:
        sys.exit("--limit must be at least 1")
    if a.sample is not None and a.sample < 1:
        sys.exit("--sample must be at least 1")

    out_dir = Path(a.out_dir).expanduser().resolve()
    if opencode_cli.is_inside_git(out_dir):
        sys.exit("refusing --out-dir inside a git repository: %s" % out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    qarg, qids, qsha, core_sha = _qfile(a, defaults, out_dir)
    stats_out = out_dir / "stats.md"
    dry_out = out_dir / "dry-run.txt"
    raven_out = out_dir / "raven.jsonl"
    confirmed_out = out_dir / "confirmed.jsonl"
    report_out = out_dir / "report.md"
    run_path = out_dir / "run.json"
    prev = _read_json(run_path)
    steps = dict(prev.get("steps") or {})
    summary = dict(prev.get("summary") or {})

    plan = {k: None for k in ("stats", "dry_run", "batch", "raven", "confirm")}
    if a.source == "opencode":
        cmd = [sys.executable, str(SCRIPTS / "opencode_stats.py")]
        if a.db:
            cmd += ["--db", a.db]
        if a.since:
            cmd += ["--since", a.since]
        plan["stats"] = cmd

    def analyze_cmd(dry=False, batch=False):
        cmd = [sys.executable, str(SCRIPTS / "analyze_traces.py"),
               "--source", a.source, "--questions", qarg, "--out", str(raven_out)]
        if a.source == "opencode":
            cmd += ["--markers", defaults["markers"], "--seed", str(defaults["seed"]),
                    "--min-messages", str(defaults["min_messages"])]
            if a.db:
                cmd += ["--db", a.db]
        if a.since:
            cmd += ["--since", a.since]
        if a.sample is not None:
            cmd += ["--sample", str(a.sample)]
        if batch:
            lim = defaults["batch_limit"]
            if a.limit is not None:
                lim = min(lim, a.limit)
            cmd += ["--limit", str(lim)]
        elif a.limit is not None:
            cmd += ["--limit", str(a.limit)]
        if dry:
            cmd += ["--dry-run"]
        else:
            cmd += ["--yes"]
        return cmd

    plan["dry_run"] = analyze_cmd(dry=True)
    plan["batch"] = analyze_cmd(batch=True)
    plan["raven"] = analyze_cmd()
    cmd = [sys.executable, str(SCRIPTS / "confirm.py"), "--in", str(raven_out),
           "--questions", qarg, "--out", str(confirmed_out), "--report", str(report_out),
           "--threshold", str(defaults["threshold"]), "--concurrency", str(defaults["concurrency"]),
           "--yes"]
    if a.source == "opencode" and a.db:
        cmd += ["--db", a.db]
    plan["confirm"] = cmd

    continue_cmd = [sys.executable, str(Path(__file__).resolve())] + orig
    if "--yes" not in continue_cmd:
        continue_cmd.append("--yes")
    continue_line = _quote_cmd(continue_cmd)

    record = {
        "date": prev.get("date") or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "settings": {
            "source": a.source,
            "raven_model": defaults["raven_model"],
            "confirm_model": defaults["confirm_model"],
            "questions": qids,
            "core_json_sha256": core_sha,
            "questions_sha256": qsha,
            "seed": defaults["seed"],
            "markers": defaults["markers"],
            "threshold": defaults["threshold"],
            "reject_at": defaults.get("reject_at"),
            "concurrency": defaults["concurrency"],
            "batch_limit": defaults["batch_limit"],
            "min_messages": defaults["min_messages"],
            "pipeline_defaults_sha256": sha256_file(DEFAULTS_FILE),
            "flags": {"since": a.since, "limit": a.limit, "sample": a.sample,
                      "questions": a.questions, "yes": bool(a.yes)},
            "exact_flags": {
                "stats": plan["stats"], "dry_run": plan["dry_run"], "batch": plan["batch"],
                "raven": plan["raven"], "confirm": plan["confirm"],
                "pipeline": continue_cmd,
            },
        },
        "scrubber": {
            "version": scrub.VERSION,
            "rules_sha256": scrub.rules_sha256(),
        },
        "upstream_commit": opencode_cli.UPSTREAM_COMMIT,
        "repo_commit": opencode_cli.repo_commit(Path(__file__).resolve().parents[3]),
        "opencode_version": opencode_cli.opencode_version(),
        "summary": summary,
        "steps": steps,
    }

    def save():
        record["summary"] = summary
        record["steps"] = steps
        _write_json(run_path, record)

    # Step 1: local stats (opencode only)
    if a.source == "opencode":
        if steps.get("stats") == "done" and stats_out.is_file():
            print("step 1/6 stats: already done (%s)" % stats_out)
        else:
            code, out = _run(plan["stats"])
            stats_out.write_text(out, encoding="utf-8", newline="\n")
            print("step 1/6 stats -> %s" % stats_out)
            if code != 0:
                sys.exit("opencode_stats.py failed (exit %d); output in %s" % (code, stats_out))
            steps["stats"] = "done"
            save()

    # Step 2: dry run
    if steps.get("dry_run") == "done" and dry_out.is_file() and summary:
        print("step 2/6 dry run: already done (%s)" % dry_out)
    else:
        code, out = _run(plan["dry_run"])
        dry_out.write_text(out, encoding="utf-8", newline="\n")
        if code != 0:
            print(out)
            sys.exit("analyze_traces.py --dry-run failed (exit %d); output in %s" % (code, dry_out))
        summary = _dry_summary(raven_out, out)
        steps["dry_run"] = "done"
        save()
        print("step 2/6 dry run -> %s" % dry_out)
    print("dry run: %s sessions, %s bytes, %s blocked by scrub verification" % (
        summary.get("sessions"), summary.get("bytes"),
        "n/a" if summary.get("blocked") is None else summary.get("blocked")))

    if not a.yes:
        print("\nStopped after the dry run (no upload). To continue:")
        print("  " + continue_line)
        return
    if summary.get("sessions") == 0:
        sys.exit("no sessions in scope; nothing to analyze")

    if not os.environ.get("OPENROUTER_API_KEY"):
        sh = "$env:OPENROUTER_API_KEY = \"...\"; " + _quote_cmd([sys.executable, str(Path(__file__).resolve())] + orig + ([] if "--yes" in orig else ["--yes"]))
        print("OPENROUTER_API_KEY is not set. Steps 1-2 are done; nothing was uploaded.")
        print("Set it in your own terminal (do not paste it into chat), then rerun:")
        print("  PowerShell: " + sh)
        print("  bash:       export OPENROUTER_API_KEY=...; " + continue_line)
        sys.exit(1)

    # Step 3: small batch
    if steps.get("batch") == "done":
        print("step 3/6 batch: already done")
    else:
        before_recs = analyze_traces.read_records(str(raven_out))
        before_keys = {analyze_traces.record_key(r) for r in before_recs}
        code, out = _run(plan["batch"])
        print(out, end="" if out.endswith("\n") else "\n")
        if code != 0:
            sys.exit("analyze_traces.py batch failed (exit %d)" % code)
        after_recs = analyze_traces.read_records(str(raven_out))
        new = [r for r in after_recs if analyze_traces.record_key(r) not in before_keys]
        if new and not any("answers" in r for r in new):
            sys.exit("batch failed: every request failed; stopping before the full run")
        steps["batch"] = "done"
        save()
        print("step 3/6 batch: done")

    # Step 4: full raven run
    if steps.get("raven") == "done" and raven_out.is_file():
        print("step 4/6 raven: already done")
    else:
        code, out = _run(plan["raven"])
        print(out, end="" if out.endswith("\n") else "\n")
        if code != 0:
            sys.exit("analyze_traces.py failed (exit %d)" % code)
        steps["raven"] = "done"
        save()
        print("step 4/6 raven -> %s" % raven_out)

    # Step 5: confirmation
    if steps.get("confirm") == "done" and report_out.is_file() and confirmed_out.is_file():
        print("step 5/6 confirm: already done")
    else:
        code, out = _run(plan["confirm"])
        print(out, end="" if out.endswith("\n") else "\n")
        if code != 0:
            sys.exit("confirm.py failed (exit %d)" % code)
        steps["confirm"] = "done"
        save()
        print("step 5/6 confirm -> %s, %s" % (confirmed_out, report_out))

    # Step 6: run record
    steps["run_json"] = "done"
    save()
    print("step 6/6 run record -> %s" % run_path)
    print("Done. Report: %s" % report_out)


if __name__ == "__main__":
    main()
