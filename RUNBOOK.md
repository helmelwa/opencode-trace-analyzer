# Runbook

How to repeat the same run on another computer. Commands for bash (Linux, macOS, Git Bash) and
PowerShell (Windows) are side by side. What the tool is: [README.md](README.md); method and
validation: [METHOD.md](METHOD.md).

## 1. Prerequisites

- Python 3.8+ (standard library only), `git`, an OpenRouter API key (raven-1 and the Gemini
  decision model use the same key). On Windows use `python`, not `python3`.
- OpenCode database: `$XDG_DATA_HOME/opencode/opencode.db` or
  `~/.local/share/opencode/opencode.db`; another path: pass `--db PATH`. Claude Code
  (`~/.claude/projects`) and Codex (`~/.codex/sessions`): pass `--source claude-code|codex`.

## 2. Clone the repository

| bash | PowerShell |
|---|---|
| `git clone https://github.com/helmelwa/opencode-trace-analyzer opencode-trace-analyzer && cd opencode-trace-analyzer` | `git clone https://github.com/helmelwa/opencode-trace-analyzer opencode-trace-analyzer; cd opencode-trace-analyzer` |

## 3. Install the skill

OpenCode reads global skills from `~/.config/opencode/skills/<id>/SKILL.md` (also `~/.claude/skills`
and `~/.agents/skills`); Claude Code reads `~/.claude/skills/<id>/SKILL.md`. Start a new session
afterwards; in OpenCode invoke it as `@agent-trace-analyzer` or ask it to analyze your sessions.

| skill | bash | PowerShell |
|---|---|---|
| OpenCode | `mkdir -p ~/.config/opencode/skills && cp -r skills/agent-trace-analyzer ~/.config/opencode/skills/` | `New-Item -ItemType Directory -Force "$HOME\.config\opencode\skills" > $null; Copy-Item -Recurse skills\agent-trace-analyzer "$HOME\.config\opencode\skills\"` |
| Claude Code | `mkdir -p ~/.claude/skills && cp -r skills/agent-trace-analyzer ~/.claude/skills/` | `New-Item -ItemType Directory -Force "$HOME\.claude\skills" > $null; Copy-Item -Recurse skills\agent-trace-analyzer "$HOME\.claude\skills\"` |

## 4. Set the key outside the agent chat

| bash | PowerShell |
|---|---|
| `export OPENROUTER_API_KEY=...` | `$env:OPENROUTER_API_KEY = "..."` |

Set it in your own terminal, never in the agent chat: the chat is recorded in the transcripts this
tool uploads. It lasts for that terminal; to keep it, add the line to `~/.bashrc`/`~/.zshrc` or
`$PROFILE`.

## 5. Optional: private terms

One term per line, `#` starts a comment, at least 4 characters, case-insensitive. Default path:
`~/.config/agent-trace-analyzer/private_terms.txt`; set `TRACE_PRIVATE_TERMS` for another path (it
must exist). The file stays outside the repository.

| bash | PowerShell |
|---|---|
| `mkdir -p ~/.config/agent-trace-analyzer; printf '%s\n' 'term one' 'term two' >> ~/.config/agent-trace-analyzer/private_terms.txt` | `New-Item -ItemType Directory -Force "$HOME\.config\agent-trace-analyzer" > $null; [IO.File]::WriteAllLines("$HOME\.config\agent-trace-analyzer\private_terms.txt", @("term one","term two"))` |

## 6. Run the tests

From the repository root, in either shell: `python -m unittest discover -s tests`. No network or
API key is needed; the tests use a synthetic fixture with planted fake secrets.

## 7. Run the pipeline (one command)

| bash | PowerShell |
|---|---|
| `python skills/agent-trace-analyzer/scripts/pipeline.py --out-dir "${TMPDIR:-/tmp}/trace-run"` | `python skills\agent-trace-analyzer\scripts\pipeline.py --out-dir "$env:TEMP\trace-run"` |

- Without `--yes` it runs local stats and a raven dry run, writes `stats.md` and `dry-run.txt`, and
  stops. Check sessions, projects, upload size, skipped items, and that the running session is excluded.
- Add `--yes` to the same command: raven batch of 3, full raven run, Gemini confirmation. Writes
  `stats.md`, `dry-run.txt`, `raven.jsonl`, `confirmed.jsonl`, `report.md`, `run.json` there, using
  the default question set.
- Same command again resumes; answered sessions are not uploaded again. It refuses an output
  directory inside a git repository, so keep it under a temp directory. Optional flags: `--source`, `--db PATH`, `--since 7d`, `--limit N`, `--sample N`, `--questions FILE|ID,...`.
- `--sample N` takes N session families (a root session with its child sessions), so more than N
  sessions are uploaded. The dry run shows the exact number. `--limit N` counts sessions.
- It also writes `questions.json` (the questions used) and `raven.jsonl.run.json` (raven run record).

## 8. Same steps by hand

In either shell, write the default five questions from `core.json` to `~/trace-questions.json`:

```
python -c "import json, os; d = json.load(open('skills/agent-trace-analyzer/questions/core.json')); ids = 'perceived_error unverified_deliverable setup_friction overclaimed_success durable_preference'.split(); json.dump({k: d[k] for k in ids}, open(os.path.expanduser('~/trace-questions.json'), 'w'))"
```

| step | bash | PowerShell |
|---|---|---|
| variables | `Q=~/trace-questions.json; T="${TMPDIR:-/tmp}/trace-run"; mkdir -p "$T"` | `$Q = "$HOME\trace-questions.json"; $T = "$env:TEMP\trace-run"; New-Item -ItemType Directory -Force $T > $null` |
| local stats | `python skills/agent-trace-analyzer/scripts/opencode_stats.py` | `python skills\agent-trace-analyzer\scripts\opencode_stats.py` |
| dry run | `python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions "$Q" --dry-run --out "$T/raven.jsonl"` | `python skills\agent-trace-analyzer\scripts\analyze_traces.py --source opencode --questions "$Q" --dry-run --out "$Taven.jsonl"` |
| small batch | `python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions "$Q" --yes --limit 3 --out "$T/raven.jsonl" --report "$T/raven.md"` | `python skills\agent-trace-analyzer\scripts\analyze_traces.py --source opencode --questions "$Q" --yes --limit 3 --out "$T\raven.jsonl" --report "$T\raven.md"` |
| full run | `python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions "$Q" --yes --out "$T/raven.jsonl" --report "$T/raven.md"` | `python skills\agent-trace-analyzer\scripts\analyze_traces.py --source opencode --questions "$Q" --yes --out "$T\raven.jsonl" --report "$T\raven.md"` |
| confirm | `python skills/agent-trace-analyzer/scripts/confirm.py --in "$T/raven.jsonl" --questions "$Q" --out "$T/confirmed.jsonl" --report "$T/report.md" --threshold 0.8 --yes` | `python skills\agent-trace-analyzer\scripts\confirm.py --in "$T\raven.jsonl" --questions "$Q" --out "$T\confirmed.jsonl" --report "$T\report.md" --threshold 0.8 --yes` |

Read `raven.md` after the small batch; if answers look like misfires, fix the question wording and
rerun before the full run. `--markers` is `none` by default; `--concurrency` defaults to 16.

## 9. Read the report

- `report.md`: counts per question (candidates, confirmed, unsure, rejected, stale, unconfirmed, unverified, failed), then only confirmed findings: session, message, line, timestamp, raven score, Gemini support score and the quote. Unsure, rejected, stale and unconfirmed quotes are not shown. Both judges are models: a confirmed finding means the two models agree, not proven truth.
- `confirmed.jsonl` holds each checked finding with status and scores; `raven.jsonl` the raven answers; `run.json` the run record; `stats.md` and `dry-run.txt` the local counts and upload summary.

## 10. Compare two machines

- Same settings means the same `core_json_sha256`, scrubber version and `rules_sha256`, and `raven_model`/`confirm_model`; all are in `run.json`. Check those first.
- Sessions differ, so findings differ. Compare counts and rates in `run.json` and the reports: per-question candidates, confirmed, unsure and rejected in `report.md`; local numbers in `stats.md`.

## 11. Verify secret scrubbing locally

- `tests/test_scrub.py` plants fake secrets and fails if any survives the scrubber's second scan.
- Dump scrubbed segments locally (no upload; `$Q` and `$T` are set in step 8): `python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions "$Q" --dump-dir "$T/dump"` (PowerShell: `\` paths; it refuses a directory inside a git repo). Then scan the dump: bash `python skills/agent-trace-analyzer/scripts/scrub.py --check "$T"/dump/*.txt`; PowerShell `python skills\agent-trace-analyzer\scripts\scrub.py --check (Get-ChildItem "$T\dump" -Filter *.txt).FullName`. Exit code 0 means nothing matched.

## 12. Troubleshooting

- `OpenCode database not found`: pass `--db PATH`. `--exclude-current needs OPENCODE_SESSION_ID`: run inside OpenCode (it sets the variable) or pass `--exclude <prefix>` or `--exclude-file FILE`; from OpenCode, when analyzing Claude Code or Codex, leave `--exclude-current` off.
- `Set OPENROUTER_API_KEY...`: set the key in this terminal, outside the chat.
- `refusing ... inside a git repository`: choose an output directory outside any repository.
- Garbled non-ASCII text: in PowerShell run `chcp 65001` in that window first.
- `private terms file not found`: expected when the optional file is absent; a path set in `TRACE_PRIVATE_TERMS` must exist.
- Request failed or blocked: run the same command again; only missing or failed work is retried.
