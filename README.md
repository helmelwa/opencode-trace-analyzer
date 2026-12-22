# OpenCode Trace Analyzer

Analyze your local coding-agent sessions (OpenCode first, also Claude Code and Codex) to find
where agents waste tokens, make mistakes, ignore instructions or repeat corrections, and what to
change in settings, prompts or instruction files.

Three steps, in order:

1. **Local counts** (`opencode_stats.py`): tokens, cost, cache loss, tools, errors, timings.
   Deterministic, no model, no upload.
2. **raven-1** (`analyze_traces.py`): LangChain's trajectory model answers typed questions and
   proposes findings with evidence quotes, each resolved to a message, transcript line and
   timestamp.
3. **Gemini confirmation** (`confirm.py`): `google/gemini-decision-2` checks each quote together
   with its surrounding text. Only confirmed findings are reported.

The default question set is `perceived_error`, `unverified_deliverable`, `setup_friction`,
`overclaimed_success` and `durable_preference`. See [DECISIONS.md](DECISIONS.md) for the
choices behind this pipeline and [METHOD.md](METHOD.md) for the validation method and results.

## How it differs from upstream

This is an independent adaptation of
[hwchase17/agent-trace-analyzer](https://github.com/hwchase17/agent-trace-analyzer) (MIT,
upstream commit `0133d5a`). It is not affiliated with LangChain or OpenCode.

- **OpenCode source**: reads `opencode.db` read-only; child sessions and compaction boundaries are
  handled, the running session family is excluded via `OPENCODE_SESSION_ID`.
- **Local stats first**: `opencode_stats.py` answers countable questions without a model call.
- **Two-model check**: raven-1 proposes quoted findings; a Gemini decision model confirms each
  quote before it is reported. Human and chat-model labelling were dropped; see
  [METHOD.md](METHOD.md).
- **Scrubbing in code**: deterministic, always on, fail-closed, with exact matching of local
  secret values. Upstream's `--no-redact` is removed.
- **One-command pipeline**: `pipeline.py` runs stats, dry run, raven and confirmation, and
  resumes from the same output directory.

## Install

You need Python 3.8+ (standard library only), `git`, and an
[OpenRouter](https://openrouter.ai/settings/keys) API key. Full steps for a new machine, side by
side in bash and PowerShell, are in [RUNBOOK.md](RUNBOOK.md).

Clone the repository, then install the skill folder:

```bash
git clone https://github.com/helmelwa/opencode-trace-analyzer opencode-trace-analyzer
cd opencode-trace-analyzer
```

**OpenCode** (personal skills folder; OpenCode also reads `~/.agents/skills/`):

```bash
# Linux, macOS
mkdir -p ~/.config/opencode/skills
cp -r skills/agent-trace-analyzer ~/.config/opencode/skills/
```
```powershell
# Windows PowerShell
New-Item -ItemType Directory -Force "$HOME\.config\opencode\skills" | Out-Null
Copy-Item -Recurse skills\agent-trace-analyzer "$HOME\.config\opencode\skills\"
```

**Claude Code**:

```bash
mkdir -p ~/.claude/skills && cp -r skills/agent-trace-analyzer ~/.claude/skills/
```
```powershell
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Copy-Item -Recurse skills\agent-trace-analyzer "$HOME\.claude\skills\"
```

The repo also carries plugin manifests. With the repository added as a marketplace
(`/plugin marketplace add helmelwa/opencode-trace-analyzer` in Claude Code, or `codex plugin marketplace add
helmelwa/opencode-trace-analyzer` in a terminal for Codex), install `agent-trace-analyzer@agent-trace-analyzer`.
For Codex by hand, create `~/.codex/skills/` and copy the skill folder into it (not tested here). Start a new session after
installing so the skill is discovered.

## Set the key

Set the key **in your own terminal, outside the agent chat**. The chat is recorded in the
transcripts this tool uploads.

```bash
export OPENROUTER_API_KEY=...
```
```powershell
$env:OPENROUTER_API_KEY = "..."
```

Optionally list private terms (one per line, `#` starts a comment) in
`~/.config/agent-trace-analyzer/private_terms.txt`.

## Quick start

The normal path is the pipeline. Write results to a temp directory outside any repository:

```bash
python skills/agent-trace-analyzer/scripts/pipeline.py --out-dir "${TMPDIR:-/tmp}/trace-run"
# PowerShell: python skills\agent-trace-analyzer\scripts\pipeline.py --out-dir "$env:TEMP\trace-run"
```

Without `--yes` it runs local stats and a dry run, writes `stats.md` and `dry-run.txt`, and
stops so you can check what would be uploaded. Add `--yes` to the same command to run a raven
batch of 3, the full raven run and the Gemini confirmation. It writes `stats.md`, `dry-run.txt`,
`raven.jsonl`, `confirmed.jsonl`, `report.md` and `run.json`, resumes from the same directory,
and refuses a directory inside a git repository. On Windows use `python`, not `python3`.

Ask your agent to "use agent-trace-analyzer to analyze my OpenCode sessions", or run the scripts
by hand (steps in [RUNBOOK.md](RUNBOOK.md)):

```bash
T="${TMPDIR:-/tmp}/trace-run"; mkdir -p "$T"
# Q.json is your question file; RUNBOOK.md shows how to write the default five
python skills/agent-trace-analyzer/scripts/opencode_stats.py --since 7d
python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions Q.json --dry-run --since 7d --out "$T/raven.jsonl"
python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions Q.json --yes --limit 3 --out "$T/raven.jsonl" --report "$T/raven.md"
python skills/agent-trace-analyzer/scripts/analyze_traces.py --source opencode --questions Q.json --yes --out "$T/raven.jsonl" --report "$T/raven.md"
python skills/agent-trace-analyzer/scripts/confirm.py --in "$T/raven.jsonl" --questions Q.json --out "$T/confirmed.jsonl" --report "$T/report.md" --threshold 0.8 --yes
```

`report.md` counts confirmed, unsure, rejected, stale and unconfirmed findings per question and
lists only confirmed findings with their quotes and locations. It states plainly that both judges
are models: a confirmed finding means the two models agree, not proven truth.

`--markers` defaults to `none`; `--concurrency` defaults to 16 and `--jobs` sets loader/scrubber
worker processes.

## What leaves the machine

- **Local stats** never leave the machine.
- **raven-1** receives the selected session segments (prompts, file contents, tool output) after
  scrubbing, to OpenRouter and LangChain's raven-1 service in the US.
- **Gemini confirmation** receives each quoted passage with its surrounding text, after the same
  scrubbing, through OpenRouter.
- **Scrubbing** is deterministic code applied immediately before upload, always on and
  fail-closed: a segment that still matches after scrubbing is not sent and is reported by
  pattern name and count. Pattern rules catch common secrets; values of known local secrets
  (environment variables, OpenCode and Claude credential files) and terms from the optional
  private-terms file are matched exactly. Patterns alone missed a real password in testing, so
  exact matching is part of the scrubber. This is a safety net, not a guarantee: unknown secrets
  and personal names can remain.
- **Result files** (`raven.jsonl`, `confirmed.jsonl`, `report.md`) stay local and contain quotes from
  your sessions; `stats.md`, `dry-run.txt` and `run.json` describe your setup. Keep them out of git and do not share them
  unchecked.

## Limits

- **Agreement of two models is not ground truth.** A confirmed finding means Gemini rated the
  quote as supporting the finding (threshold 0.8); it does not prove the finding is true or
  important. Read the quote.
- No question reached the 80% confirmation bar on the held-out set with raven alone, so no
  question is used from raven alone: the confirmation step is required. `task_completed` and
  `skill_correction` were not checked; `pushed_work_to_user` and `ignored_standing_instruction`
  are off by default. 2 of 266 quoted findings could not be located and are left out.
- Validation numbers come from a held-out set of 717 segments from a second machine running
  OpenCode.
- raven-1 is in beta (documented as free until 2027-01-01 at time of writing; check current
  pricing). Request limit is 40 MB and 1-10 questions per request. Long sessions may return
  answers without quotes; a finding without a quote cannot be confirmed.
- Codex: current transcript format only; sessions with legacy `function_call` items are skipped
  and reported. Skill loads may not be visible in Codex transcripts.
- Results depend on the sessions analyzed: two machines give different findings even with the
  same settings.

## Tests

From the repository root, with no network and no API key:

```bash
python -m unittest discover -s tests
```

The tests use a synthetic OpenCode fixture (`tests/make_fixture.py`) with invented data and
planted fake secrets.

## License

MIT. See [LICENSE](LICENSE). Upstream: hwchase17/agent-trace-analyzer, MIT, commit `0133d5a`.
