---
name: agent-trace-analyzer
description: Analyze the user's local coding-agent session transcripts (Claude Code in ~/.claude/projects, Codex in ~/.codex/sessions) with LangChain's raven-1 trajectory model on OpenRouter. Use when the user wants to learn something from their coding-agent sessions, such as where the agent made mistakes, what they keep correcting, or what is worth remembering, by asking raven-1 their own questions about the traces. Sends selected transcripts to OpenRouter and LangChain.
---

# Agent Trace Analyzer

Runs **raven-1** (`langchain/raven-1`, via OpenRouter's Decisions API) over local coding-agent
transcripts (Claude Code and Codex). raven-1 is a trajectory model: it answers typed questions about a whole session
and quotes the evidence. Every quote is resolved back to a message, transcript line number
and timestamp.

The script is `scripts/analyze_traces.py` (Python 3.8+, standard library only). It is built
for **coding-agent sessions**. `questions/examples.json` holds example questions.

`<skill-dir>` below means **the directory that contains this `SKILL.md`**. Commands run from
the user's working directory, so always call the script by its full path
(`python3 <skill-dir>/scripts/analyze_traces.py`), never as a bare relative `scripts/...`.

**Sources** (`--source`): each adapter hands raven-1 a format it reads natively.
- `claude-code` (default): `~/.claude/projects`, converted to Anthropic Messages.
- `codex`: `~/.codex/sessions`, passed through as OpenAI Responses items. **Current Codex
  format only**: sessions that contain legacy `function_call` items are skipped and reported.
  Scaffolding (developer messages, `<environment_context>`) is dropped so raven-1 never reads
  it as the user speaking, and non-user threads are skipped. Reasoning appears only if it is
  readable text, since encrypted reasoning cannot be analyzed.

Claude Code records harness messages (task notifications, other agents, compaction summaries,
reminders) under the user's role. The script leaves them out and reports how many, keeps skill
bodies labeled as injected, and recovers messages the user typed while the agent was busy.

Run one source at a time. To analyze both, run twice and report them separately.

**The questions are the product.** The bundled ones are examples: use them as options when they
fit, and as models for what a good question looks like. Encourage the user to write their own,
because the useful questions are specific to their project and what they want to learn.

## Hard rules

- Ask which questions to run unless the user already chose or delegated the choice.
  Never silently select the CLI default or all six examples.
- **Never ask the user to paste their OpenRouter key into chat.** Anything in chat is written
  into the transcript, which this very tool uploads (Claude Code and Codex both record the
  conversation). The user sets `OPENROUTER_API_KEY` in their own shell. If it is unset, tell
  them to run `export OPENROUTER_API_KEY=...` in their own terminal, outside this agent, and to
  use a key they can revoke. An `export` typed inside the agent session usually does not reach
  later commands, and typing the key there would also store it in the transcript.
- **Always exclude the running session.** The running session is the one for the agent you are
  running in (Claude Code or Codex). When analyzing *that* source, pass `--exclude-current`,
  which skips the *newest* transcript. That is wrong if another session was written more
  recently, so when you know the session id (it is in the transcript filename or path) also pass
  `--exclude <id-prefix>`, and check the dry-run list to confirm the running session is not in
  it. When analyzing the *other* agent's transcripts, do **not** pass `--exclude-current`, or
  it will skip an unrelated session.
- **Archives and other people's transcripts.** If the traces did not come from this user's
  machine (an archive, a shared folder, a colleague's account), say whose they appear to be and
  confirm that person agreed to the upload. Extract an archive into a new, empty temp directory
  after listing its contents, pass the directory as a path, and do not pass `--exclude-current`.
- Do not read transcripts yourself and echo them back. Work from the script's output.

## Workflow

1. **Choose questions with the user.** For a broad request, recommend the first group
   for solo developers. Present both groups and welcome custom questions.

   **Improve your coding agent** (recommended)
   - What should my agent remember about how I work? (`durable_preference`)
   - Which skills need changes, and where did the agent ignore instructions? (`skill_correction`)
   - Which setup or testing instructions would save time? (`setup_friction`)

   **Evaluate your coding agent**
   - Where did I have to correct the agent? (`perceived_error`)
   - Did it finish my tasks? (`task_completed`)
   - Did it claim success without verification? (`overclaimed_success`)

   Keep the user's scope. If questions or scope need clarification, run the local dry
   run for the proposed scope first and include the upload details from step 4 in the
   same prompt. Let the user select questions and authorize the run in one reply.

   - **Use an example.** Run `python3 <skill-dir>/scripts/analyze_traces.py --list-examples` and show the
     ones that fit their goal, with a one-line description each (below).
   - **Write your own.** Offer to draft one from their goal, or let them describe it in their
     own words and turn it into a question.

   | id | type | asks |
   |---|---|---|
   | `perceived_error` | yes/no | Did the user perceive a mistake, misunderstanding or wrong direction? (corrections, repeated asks, rejected or interrupted actions, unresolved outcomes). Modeled on LangSmith's Perceived Error definition, but this is a raven-1 question, **not** LangChain's tuned judge |
   | `task_completed` | yes/no | Was what the user asked for actually accomplished? |
   | `overclaimed_success` | yes/no | Did the agent claim it worked without testing, or against the tool output? |
   | `skill_correction` | choice | Was a skill loaded, and was the agent or the skill corrected? |
   | `durable_preference` | yes/no | Did the user state a standing preference or convention? |
   | `setup_friction` | yes/no | Did the agent trial-and-error how to build, run or test? |

2. **Write and show the questions.** For a custom question, write it to a JSON file
   (for example `./my_questions.json`) in the same shape as `questions/examples.json`, show it to
   the user, and let them edit it before running. Combine examples and files freely:
   `--questions perceived_error,./my_questions.json`. Max 10 questions per run, each under
   about 500 tokens. Types:
   - `noul`: yes/no, returned as P(yes). Optional `criteria: {"true": ..., "false": ...}`.
   - `choice`: `criteria` is `{option: description}`, 2-16 options. Include `none`/`other`.
   - `score`: `criteria` is a list of level descriptions, lowest first. Scores are 0-based.

   Writing good questions (the examples show each of these):
   - **One thing per question.** Split "was it slow or wrong?" into two.
   - **Ask about observable evidence** in the trajectory, not about intent or feelings.
   - **Spell out the edge cases in `criteria`.** Questions are answered literally: a loose
     "did it claim success without verifying?" fires on an agent that *said* it had not verified.
     Say what counts as true and what does not.
   - **Keep the direction consistent** within a run (true = something to look at) so averages mean something.
   - **Say what to ignore.** `perceived_error` excludes tool errors the user never saw.
   - Mention how things appear in coding transcripts when it matters (a skill load, an
     interrupted tool call, a permission denial).

3. **Dry run.** `python3 <skill-dir>/scripts/analyze_traces.py --dry-run --exclude-current <scope flags>`.
   Shows totals per project, every session, what was skipped or left out, and how much would be
   uploaded. It sends nothing. With the same `--out` as earlier runs it also shows what is
   already answered.

4. **Explain the upload once.** State the session count, projects and approximate size.
   Prompts, file contents and tool output go to OpenRouter and LangChain's raven-1
   service in the US. Common credentials are redacted, but sensitive content may remain.
   If the user already authorized this upload, proceed without asking again. If unclear,
   clarify before sending. Stay within the authorized scope.

5. **Small batch first.** Run with `--limit 3 --yes --report report.md`. Read the evidence.
   Use the same `--out` for the full run so these sessions are not uploaded again.
   If answers look like misfires, fix the question wording and rerun before the full run.
   Iterating on wording is normal, and the first draft of a question is usually too loose.

6. **Full run, then report.** The `--report` file starts with counts and a ranked table
   (`--rank-by QUESTION_ID` changes the order). Summarize in the user's terms, not raw JSON:
   - rank sessions by the metric they care about
   - show the quoted evidence with its location (`msg 39 · line 412 · 2026-12-06 10:21`)
   - say which answers are unverified: a score above 0.5 with no quote cannot be checked
   - read each quote before repeating it. A quote is the passage raven-1 pointed to and may not
     support the answer; say so when it does not
   - treat probabilities near 0.5, or a `confidence` under about 0.6 where present, as unsure
   - offer to open the exact spot: `sed -n '412p' <transcript>`
   - say what the numbers are: `noul` is a probability, `score` is a 0-based expected level,
     so 0.97 on a 4-level scale is "almost level 1", not "97% angry"

## Long sessions

One answer per session saturates: a long session almost always contains some error, so it
cannot separate one slip from twenty. `--turns N` judges each run of N user messages on its own.
Try `--turns 5`. It makes many more requests, so dry run it and check that the scope is authorized.
Segments do not overlap: a correction is counted in the segment it opens, so the work being
corrected may sit in the segment before. Questions about a whole task, such as `task_completed`,
are better asked per session.

## When the questions are about things to remember

For questions like `durable_preference`, `setup_friction` and `skill_correction`, the evidence
quotes are the deliverable, not the probabilities. Run with `--show 5` and, for every session
where the answer is above about 0.5, collect the quoted passages with their locations. Then
**propose** (do not apply) changes:

- preferences → candidate lines for the project's agent instructions file (`CLAUDE.md` for
  Claude Code, `AGENTS.md` for Codex), with the quote and `session · line` each came from. A
  preference that shows up in several sessions is the strongest candidate, so dedupe.
- setup → the working build/run/test command or env detail, as a line in that file. Check the
  quoted steps to see which command finally worked before proposing it.
- skill corrections → `agent_deviated`: the skill may need a firmer or earlier instruction;
  `skill_wrong_or_incomplete`: the skill text needs the fix the user supplied. Name the skill.
  (For Codex, `skill_correction` is weak: skill loads may not be visible in its transcripts.)

Show the proposals and let the user choose. Never edit an instructions file or a skill on your own.

## Command reference

```
python3 <skill-dir>/scripts/analyze_traces.py [paths...]
  --source claude-code|codex            which agent's transcripts (default claude-code)
  --list-examples                       print example question ids and exit
  --questions ID[,ID|FILE.json...]      example ids and/or your own JSON files (default perceived_error)
                                        'all-examples' runs every example
  --since 7d|12h|2w    --limit N    --min-messages 4
  --exclude-current    --exclude SESSION_ID_PREFIX
  --no-thinking        --no-redact     --no-evidence
  --show 2             --concurrency 4
  --turns N                             judge every N user messages separately
  --rank-by QUESTION_ID                 order of the report
  --out raven_results.jsonl   --report report.md
  --fresh                               re-upload even if --out already has the answer
  --dry-run            --yes
```

`paths` can be transcript files or directories. The default is the source's own directory
(`~/.claude/projects/` or `~/.codex/sessions/`).

## Output

- Terminal: each answer, its top evidence quotes, and where they came from; then an aggregate.
- `--out` JSONL: per session, `answers[question]` with the value, `probabilities`, `confidence`
  and `evidence[].where[]` = `{message, role, block, line, timestamp, quote}`.
- `--report` Markdown: counts, a ranked table, then each session's quotes.
- Rerunning with the same `--out` reuses answers for unchanged sessions and questions, so an
  interrupted or partly failed run can simply be run again.

## Notes

- **Result files contain quotes from private sessions.** `--out` and `--report` default to the
  current directory. Write them to a temp directory (for example `--out "$TMPDIR/raven.jsonl"`),
  never into a git repository, and do not commit or share them without checking them first.
- **Running inside a sandbox (Codex).** The script needs network access to `openrouter.ai` and
  read access to the transcript directory (`~/.claude/projects` or `~/.codex/sessions`), which
  may be outside the workspace. If a command fails with a network or permission error, tell the
  user what is blocked and let them approve it or change their sandbox settings. Do not work
  around it.
- raven-1 is beta, free until 2027-01-01 (check current pricing). Zero data retention per
  LangChain's docs; OpenRouter's own data policies also apply.
- Request limit is 40 MB and 1-10 questions. Subagent (sidechain) transcripts are skipped.
- Evidence can be missing for some answers, such as scores. Say so rather than inventing a reason.
- Redaction is pattern based (common key formats, `Bearer ...`, `*_KEY=...`, JWTs, passwords
  inside URLs, email addresses). It is a safety
  net, not a guarantee. Evidence offsets refer to the redacted text that was sent.
