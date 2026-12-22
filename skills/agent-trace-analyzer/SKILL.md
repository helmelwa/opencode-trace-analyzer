---
name: agent-trace-analyzer
description: Analyze the user's OpenCode sessions (also Claude Code and Codex) to find where agents waste tokens, make errors, ignore instructions or repeat corrections, and what to change in settings, prompts or instruction files. Use when the user asks to analyze their OpenCode sessions, where agents waste tokens, or what they should change. Local counts first; raven-1 proposes quoted findings and a Gemini decision model confirms each quote before anything is reported. Sends selected segments to OpenRouter and LangChain.
---

# Agent Trace Analyzer

Analyzes local coding-agent sessions and turns confirmed findings into concrete changes.
Three steps, in order:

1. `scripts/opencode_stats.py` — deterministic local counts. No model, no upload.
2. `scripts/analyze_traces.py` — raven-1 (`langchain/raven-1`, OpenRouter Decisions API) answers
   typed questions and proposes findings with evidence quotes. Each quote resolves to a message,
   transcript line and timestamp.
3. `scripts/confirm.py` — Gemini decision model (`google/gemini-decision-2`, same OpenRouter
   Decisions API and key) checks each quote together with its surrounding text. Only confirmed
   findings are reported.

Anything countable (tokens, cost, calls, errors, timings) comes from the scripts. Do not ask a
model a question a script can count. Uploaded text is scrubbed by deterministic code first;
scrubbing is always on and fail-closed. The optional private-terms file is
`~/.config/agent-trace-analyzer/private_terms.txt`.

Requires Python 3.8+ (standard library only) and `OPENROUTER_API_KEY`.

`<skill-dir>` below means the directory containing this `SKILL.md`. Commands run from the user's
working directory, so call scripts by their full path (or use the repo-root form shown in
`RUNBOOK.md`, which also covers installing the skill and repeating a run on a new machine).

**Sources** (`--source`):
- `opencode` — `opencode.db`, opened read-only (`--db PATH`; default
  `$XDG_DATA_HOME/opencode/opencode.db` or `~/.local/share/opencode/opencode.db`).
- `claude-code` — `~/.claude/projects`. This is the script's default, so pass `--source opencode`
  or `--source claude-code` explicitly.
- `codex` — `~/.codex/sessions`, current Codex format only; sessions with legacy
  `function_call` items are skipped and reported.

## Hard rules

- **Never ask the user to paste their OpenRouter key into chat.** The chat is recorded in the
  transcripts this tool uploads. The user sets `OPENROUTER_API_KEY` in their own terminal,
  outside the agent (`export OPENROUTER_API_KEY=...` in bash; `$env:OPENROUTER_API_KEY = "..."` in
  PowerShell), ideally with a key they can revoke. An `export` typed inside the agent usually does
  not reach later commands.
- **Always exclude the running session.** For `--source opencode`, OpenCode sets
  `OPENCODE_SESSION_ID`, and the running session family is excluded automatically; confirm it is
  absent from the dry-run list. For `claude-code` or `codex`, when analyzing the agent you are
  running in, pass `--exclude-current` (newest transcript) and `--exclude <id-prefix>` when you
  know the session id. When analyzing another agent's transcripts, leave `--exclude-current` off.
- **Results never inside a repository.** Write `--out-dir`, `--out`, `--report` and `--dump-dir`
  to a temp directory outside any git repo (for example `${TMPDIR:-/tmp}/trace-run` in bash or
  `$env:TEMP\trace-run` in PowerShell). `pipeline.py` and `--dump-dir` refuse a path inside a git
  repository. Result files contain quotes from private sessions: do not commit or share them
  without checking.
- **Archives and other people's transcripts.** If the traces are not this user's, say whose they
  appear to be and confirm that person agreed to the upload. Extract an archive into a new, empty
  temp directory and do not pass `--exclude-current`.
- Work from the scripts' output; do not read transcripts yourself and echo them back.
- **Propose, never silently edit** instruction files (`AGENTS.md`, `CLAUDE.md`) or skills.

## Workflow

### 1. Choose questions

Unless the user already chose or delegated, ask which questions to run. The default set is:

| id | asks |
|---|---|
| `perceived_error` | Did the user perceive an error: correction, repeated ask, rejected action, unresolved outcome? |
| `unverified_deliverable` | Did the agent hand over a result that later evidence shows was broken, wrong or missing? |
| `setup_friction` | Did the agent trial-and-error how to build, run or test, and reach an approach a future session should know? |
| `overclaimed_success` | Did the agent claim a specific result works or is done when it was untested or contradicted? |
| `durable_preference` | Did the user state a standing rule or convention that holds beyond this task? |

Off by default: `pushed_work_to_user` and `ignored_standing_instruction` (few or almost no
confirmed findings), `task_completed` and `skill_correction` (not checked). They remain in
`core.json`. No question may be used from raven alone: every reported finding goes through
`confirm.py`.

### 2. Normal path: the pipeline

```bash
python <skill-dir>/scripts/pipeline.py --out-dir "${TMPDIR:-/tmp}/trace-run"
# PowerShell: python <skill-dir>\scripts\pipeline.py --out-dir "$env:TEMP\trace-run"
```

- **Without `--yes`** it runs local stats and a dry run, writes `stats.md` and `dry-run.txt`,
  and stops. Read them: session count, projects, size to upload, skipped items, running session
  excluded.
- **Explain the upload once** (skip if the user already authorized this scope): session count,
  projects and approximate size; prompts, file contents and tool output go to OpenRouter and
  LangChain's raven-1 service in the US, and each quote with its surrounding text goes to
  OpenRouter's Gemini decision model. Stay within the authorized scope.
- **Add `--yes` to the same command.** It runs a raven batch of 3, the full raven run, and the
  Gemini confirmation. Outputs in that DIR: `stats.md`, `dry-run.txt`, `raven.jsonl`,
  `confirmed.jsonl`, `report.md`, `run.json`, `questions.json`, `raven.jsonl.run.json`.
- Running it again with the same DIR resumes; answered sessions are not uploaded again.
- **Report only confirmed findings** from `report.md`. Read every quote before repeating it.
  `report.md` counts confirmed, unsure, rejected, stale and unconfirmed per question, and lists
  only confirmed findings with their quotes, locations and scores. Confirmed means Gemini rated
  the quote as supporting the finding (threshold 0.8); it is agreement of two models, not ground
  truth. The full method is in `METHOD.md` in the repo.

### 3. By hand (custom questions, one batch, or reading each step)

1. Local counts: `python <skill-dir>/scripts/opencode_stats.py --since 7d` (flags `--db`,
   `--agent`, `--model`, `--json`, `--by-session`). No upload.
2. Dry run:
   `python <skill-dir>/scripts/analyze_traces.py --source opencode --questions <file.json> --dry-run --since 7d`
3. Small batch first: add `--limit 3 --yes --out <tmp>/raven.jsonl --report <tmp>/raven.md`.
   Read the quotes. If answers look like misfires, fix the question wording and rerun before the
   full run. A first draft is usually too loose.
4. Full run: same command without `--limit`, with the **same `--out`** so answered sessions are
   reused. An interrupted run can simply be run again.
5. Confirmation:
   `python <skill-dir>/scripts/confirm.py --in <tmp>/raven.jsonl --questions <file.json> --out <tmp>/confirmed.jsonl --report <tmp>/report.md --threshold 0.8 --yes`
   Pass the same question file used for the raven run.

`core.json` holds nine questions. To run only the default five, or any subset, save them in your
own JSON file in the same shape and pass that file to both `analyze_traces.py` and `confirm.py`.
The repository's `RUNBOOK.md` has the exact commands.

### 4. Writing questions

Max 10 questions per run, each under about 500 tokens. Types: `noul` (yes/no, returned as
P(yes), optional `criteria: {"true": ..., "false": ...}`), `choice` (`criteria` maps option to
description, 2-16 options, include a "nothing happened" option), `score` (`criteria` is a list of
level descriptions, lowest first, 0-based). `confirm.py` checks `noul` questions only; choice and
score answers are not confirmed and therefore not reported. Rules:

- **One thing per question.** Split "slow or wrong" into two.
- **Ask about observable evidence** in the trajectory and require a quote; a finding without a
  supporting quote cannot be confirmed and is not reported.
- **Spell out edge cases in `criteria`.** Questions are read literally: say what counts as true
  and what does not.
- **Keep direction consistent** within a run (true = something to look at).
- **Say what to ignore** (for example tool errors the user never saw).
- Mention how things appear in transcripts when it matters (a skill load, an interrupted tool
  call, a permission denial).

### 5. From confirmed findings to a change

For each confirmed finding pick one outcome: a setting, a prompt or instruction line, or nothing.
Show proposals to the user with the finding, quote and location (`session · line`); let them
choose. Never edit instruction files or skills on your own.

- `durable_preference` repeated across sessions → candidate line for the project's instruction
  file (`AGENTS.md`, or `CLAUDE.md` for Claude Code). Dedupe; repeated sessions rank highest.
- `setup_friction` → the working build/run/test command or environment detail as a line. Check
  the quoted steps to see which command finally worked before proposing it.
- `perceived_error`, `unverified_deliverable`, `overclaimed_success` → a prompt line only if a
  specific behaviour recurs (for example "run the tests and show the output before claiming
  success"). A one-off slip gets nothing. A recurring pattern tied to one model or agent may be a
  setting; `opencode_stats.py --model` / `--agent` gives the counts.
- Not actionable, or unclear → nothing. Say so rather than inventing advice.

## Command reference

```
analyze_traces.py [paths...]   --source opencode|claude-code|codex (default claude-code)
  --questions ID[,ID|FILE.json...]   example ids (--list-examples) and/or question files
  --since 12h|7d|2w   --limit N   --min-messages N   --show N   --turns N
  --exclude PREFIX   --exclude-current   --exclude-file FILE   --db PATH   --roots-only
  --markers none|nested|events|all (default none)   --no-markers   --sample N   --seed N
  --jobs N   --concurrency N (default 16)   --no-thinking   --no-evidence   --rank-by Q
  --out FILE   --report FILE   --fresh   --dry-run   --yes   --dump-dir DIR   --list-examples
  --model-price PRICE
confirm.py --in raven.jsonl --questions core.json --out confirmed.jsonl --report report.md
           [--threshold 0.8] [--db PATH] [--concurrency N] [--dry-run] [--yes]
pipeline.py --out-dir DIR [--source ..] [--db PATH] [--since ..] [--limit N] [--sample N] [--questions ..] [--yes]
scrub.py --check FILE...     scan files; exit 1 if any pattern still matches
```

`--markers` defaults to `none`: the marker A/B test failed the 5% bar. `--dump-dir` writes
scrubbed segments locally and uploads nothing. `--turns N` judges every N user messages as
separate segments (more requests; dry run first). `confirm.py --threshold` defaults to 0.8;
`--dry-run` builds contexts and prints counts only; `--out` resumes when the file exists.

## Windows notes

Use `python` instead of `python3`; in PowerShell set the key with `$env:OPENROUTER_API_KEY = "..."`
and write results under `$env:TEMP`. Scripts write UTF-8 and set terminal streams to UTF-8; if
text looks garbled in PowerShell, run `chcp 65001` in that window first.

## Notes

- Running inside a sandbox: the scripts need network access to `openrouter.ai` and read access
  to the transcript database or folder. If a command fails with a network or permission error,
  tell the user what is blocked and let them approve it; do not work around it.
- raven-1 is beta and documented as free until 2027-01-01; check current pricing. Request limit
  is 40 MB and 1-10 questions per request. Evidence can be missing for some answers; say so
  rather than inventing a reason.
- A `noul` answer is a probability; a `score` is a 0-based expected level, so 0.97 on a 4-level
  scale is "almost level 1", not "97% angry".
