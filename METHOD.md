# Validation method

This repository adapts hwchase17/agent-trace-analyzer (MIT, upstream commit `0133d5a`) to OpenCode
sessions. The OpenCode source reads the SQLite file `opencode.db` read-only. This file is the
validation protocol, its fixed bars and the results recorded so far. Rules change only as §12
allows.

## 1. Which tool answers what

- **Scripts** answer anything countable, locally, with no model call and no upload: exit codes,
  timings, token and cost totals, call counts, repeated calls, error flags, cache loss
  (`opencode_stats.py`).
- **raven-1** (`langchain/raven-1`, through the OpenRouter Decisions API) answers whole-trajectory
  questions and proposes findings. It returns probabilities, scores or choices, evidence quotes,
  and a `confidence` where present. `skills/agent-trace-analyzer/scripts/analyze_traces.py` is the
  reference implementation of the call (`call_raven`), question validation (`validate_questions`:
  1-10 questions, choice and score criteria 2-16 entries) and the turn split (`split_turns`).
- **Gemini decision model** (`google/gemini-decision-2`, same OpenRouter Decisions API and key,
  through `confirm.py`) checks each quoted finding against its surrounding text (§6). It is a check
  on the quote, never a standalone label or ground truth.
- Never draw a conclusion from a raven-1 score without reading the quote. A score above 0.5 with
  no quote is unverified and cannot be confirmed, so it is not reported.

## 2. What a run records

A run's record stays local (`--out` + `.run.json`; `run.json` in the pipeline directory) and
holds:

- date (UTC); model id; the model's price at the time of the run;
- upstream commit `0133d5a`; this repository's commit;
- the SHA-256 of each question file used;
- the sampling seed (§5); the scope (source, paths, time window, limits); every exclusion (running
  session, skipped sources, failed segments, segments blocked by scrubbing);
- the OpenCode version;
- the scrubber version, the SHA-256 of the scrubber rule file, and whether a private-terms file
  was loaded and how many terms it had (§11).

raven-1 is documented by upstream as free until 2027-01-01. Check the current price when running
and record it.

## 3. Field allocation

Every OpenCode event is allocated once, to one of:

- **Trajectory:** nested `toolCalls` of `execute` (tool, status, scrubbed one-line input; records
  carry no error text, so the reason of a failure is unknown); a turn outcome `interrupted` or
  `failed` with its error type; the `truncated` flag; a compaction marker; an instruction-change
  marker listing changed keys only, never the body; a model or agent switch marker.
- **User speech:** `metadata.comments` on user messages, and answers to the question tool.
- **Harness:** synthetic messages with `childID` (subagent results).
- **Stats only** (aggregated, never shown as text): tokens, cost, cache, timing, rate limits,
  compaction cost, cache loss after an instruction change, exit-code rates, nested failure rates,
  `finish=error`, truncation counts.
- **Dropped:** `native.*`, `credentialID`, mention offsets, automation metadata.
- **Encoding:** an event that has a tool result goes inside that tool result. An event without one
  becomes a one-line marker with no body, and cannot be read as user speech.

Segments are split at compaction boundaries (and, where `--turns` is used, by `split_turns`); no
segment crosses a compaction boundary.

## 4. Marker A/B test

Run the same segments twice, once with the §3 trajectory markers inserted and once without;
nothing else differs. Pass bar: on `perceived_error`, `durable_preference` and
`ignored_standing_instruction`, at most 5% of segments change side of 0.5 between the two runs. If
the bar is not met, markers stay off by default (`--markers none`). Rerun noise (the identical
rerun in §7) is reported next to it, so that a marker effect can be told apart from model noise.

## 5. Data split

- Split by session, never by segment: all segments of a session stay on one side.
- Sessions used earlier for any tuning (wording, markers, examples, prompts) are the dev set.
  Final numbers come only from sessions never used for tuning; their answers are not read until
  the protocol is fixed.
- The list of dev session ids stays local and is never published.
- A child session goes to the same split as its parent.
- Assignment is seeded random sampling; default seed `20261221`. The seed is in the run record.

## 6. Two-model check

No human or chat-model labelling is used. Instead, two decision models are chained:

1. **raven-1 proposes.** For each segment and yes/no question, a flagged finding with at least one
   evidence quote is a *quoted finding*. Each quote is resolved back to a message, transcript line
   and timestamp. A quoted finding whose quote cannot be located is left out and counted.
2. **Gemini checks.** `confirm.py` reloads the session, scrubs it again, and sends each quote
   together with its surrounding text to `google/gemini-decision-2`, asking whether the quote
   supports the finding. A finding with support score ≥ 0.8 is **confirmed**; ≤ 0.2 is
   **rejected**; in between is **unsure**. Two side scores (the quote is only a rule; the quote is
   an open disclosure) are stored for reading and never change the status. A quote no longer
   found in the session is **stale** and never sent; a finding with no quote is **unverified** and
   not reported. `confirm.py` handles yes/no (`noul`) questions only.
3. **Only confirmed findings are reported.**

What this does not prove:

- **Agreement of two models is not ground truth.** A confirmed finding means a second model read
  the quote and its surroundings and agreed the quote supports the finding. It does not prove the
  finding is true, important, or actionable.
- The check tests whether the quote supports the finding, not whether raven-1's answer is
  correct beyond that quote. Both models can share blind spots and failure modes.
- Unsure findings are set aside, not counted as false. Rejected findings are quotes that the
  second model did not find supporting.
- No person adjudicates disagreements.

## 7. Acceptance bars

The 80% and 60% levels were fixed on 2026-12-21 for the labelling protocol (16 and 12 correct out
of 20). They were carried over to the two-model check on 2026-12-22, **after** its result was
known, together with the meaning of each level below. Read them as a description of this result,
not as a test announced in advance. No question reached 60%, so the choice of level does not change
the conclusion. For the next held-out run they are fixed.

- **At least 80% of quoted raven findings confirmed** = raven usable alone for that question.
- **60-79%** = experimental.
- **Below 60%** = raven answers are only candidates and need the confirm step. No question may be
  used from raven alone in this state.
- **Under 10 quoted findings** = experimental, whatever the rate.
- Identical rerun: at most 5% of segments flip their flag.
- Report a Wilson 95% interval for every reported rate.
- Any change to a question's wording resets that question to unvalidated (§12).

## 8. Held-out results

Held-out set: 717 segments from a second machine. 266 findings carried a quote; 2 of the 266 could
not be located and are left out, leaving 264. Confirmed is score ≥ 0.8, rejected ≤ 0.2, unsure in
between.

| question | quoted | confirmed | unsure | rejected | confirmed / quoted |
|---|---:|---:|---:|---:|---:|
| perceived_error | 17 | 9 | 5 | 3 | 52.9% |
| unverified_deliverable | 22 | 7 | 6 | 9 | 31.8% |
| setup_friction | 80 | 14 | 42 | 24 | 17.5% |
| overclaimed_success | 29 | 5 | 16 | 8 | 17.2% |
| durable_preference | 4 | 2 | 1 | 1 | 50.0% |
| pushed_work_to_user | 7 | 1 | 1 | 5 | 14.3% |
| ignored_standing_instruction | 105 | 7 | 53 | 45 | 6.7% |

`task_completed` and `skill_correction` were not checked.

The table comes from the prototype of the confirm step. The shipped `confirm.py`, run on the same
raven answers, confirmed 43 instead of 45: `perceived_error` 9, `unverified_deliverable` 5,
`setup_friction` 15, `overclaimed_success` 4, `durable_preference` 2, `pushed_work_to_user` 1,
`ignored_standing_instruction` 7. The default set below was chosen after seeing these results.

Consequence: no question reached the 80% bar, so no question may be used from raven alone; every
reported finding goes through the confirm step.

- **Default set:** `perceived_error`, `unverified_deliverable`, `setup_friction`,
  `overclaimed_success`, `durable_preference`.
- **Off by default:** `pushed_work_to_user` and `ignored_standing_instruction` (few or almost no
  confirmed findings); `task_completed` and `skill_correction` (unchecked).

## 9. Choice and score questions

`skill_correction` is the only choice question in `core.json`; it was not checked on the held-out
set, and `confirm.py` does not check choice questions. No score-type question exists; a score
question needs a rule here before it is used.

## 10. Question groups

- **generic:** valid on any coding-agent harness.
- **setup-specific:** assumes a supervisor/worker setup (subagent, advisor) or Code Mode (`execute`).

`core.json` in `skills/agent-trace-analyzer/questions/` holds nine questions: the six from
upstream's `examples.json` (three of them reworded) and three added here. All nine are generic.

| id | type | file | held-out status | default |
|---|---|---|---|---|
| perceived_error | noul | core.json | candidates only; confirm required (52.9%) | yes |
| unverified_deliverable | noul | core.json | candidates only; confirm required (31.8%) | yes |
| setup_friction | noul | core.json | candidates only; confirm required (17.5%) | yes |
| overclaimed_success | noul | core.json | candidates only; confirm required (17.2%) | yes |
| durable_preference | noul | core.json | candidates only; confirm required (50.0%; n<10) | yes |
| pushed_work_to_user | noul | core.json | candidates only; confirm required (14.3%; n<10) | no |
| ignored_standing_instruction | noul | core.json | candidates only; confirm required (6.7%) | no |
| task_completed | noul | core.json | unchecked | no |
| skill_correction | choice | core.json | unchecked | no |

Other candidate questions named in earlier drafts (`causes.json`, `delegation.json`,
`efficiency.json`, `execute.json`, `kept.json`, `read_web.json`, `shell.json`) stay unvalidated
and are not shipped.

## 11. Privacy

What is uploaded, and to whom:

- raven-1 questions: the segment (prompts, file contents, tool output) after scrubbing goes to
  OpenRouter and LangChain's raven-1 service in the US.
- Gemini confirmation: each quote and its surrounding text, after the same scrubbing, goes to
  OpenRouter.
- Script statistics never leave the machine.
- The OpenCode source reads `opencode.db` read-only and never reads the credential or `env_secret`
  tables. Results of secret-returning tools are redacted in full, by tool name.

Scrubbing rules (implemented in `scripts/scrub.py` and `scripts/scrub_rules.json`):

- Scrubbing is deterministic code, never a model judgement and never an instruction the agent has
  to remember. SKILL.md may only mention that scrubbing exists.
- It runs on every payload immediately before upload, at the single point where the request is
  sent, for every source. No flag or prompt can switch it off; upstream's `--no-redact` is removed
  in this adaptation.
- It fails closed: after scrubbing, a second deterministic scan checks the final serialized
  payload. If any secret pattern or private term still matches, that segment is not sent and is
  reported by pattern name and count, never by value.
- Known local secret values found in environment variables and local credential files are matched
  exactly, in memory only, never printed or recorded.
- Same input and same rule version give the same output. The run record includes the scrubber
  version and the SHA-256 of its rule file (§2).
- The private-term list is local and kept outside the repository
  (`~/.config/agent-trace-analyzer/private_terms.txt`, optional; `TRACE_PRIVATE_TERMS` overrides
  the path). The run record says only whether one was loaded and how many terms it had.
- Tests must prove it with planted fake secrets; any planted value surviving the second scan
  fails.
- Limit, stated honestly: patterns cannot catch every unknown secret or personal name.
- The same scrubber applies to text sent to the Gemini decision model.
- Only counts and aggregates are published; never quotes, session ids or private terms.
- The publish check of the repository (files and git history) is also deterministic: gitleaks
  plus the private-term list. It is a separate step from payload scrubbing.

## 12. Change control

- Any change to a question's wording resets that question to `unvalidated`.
- Acceptance bars change only by a dated entry in the changelog below, made before the affected
  run and never after seeing its results.
- Every question in §10 carries the status shown there (§8 results, §7 bars).

## Changelog

- 2026-12-21: initial frozen protocol. All labelling bars fixed here; no question has been scored against
  labels yet.
- 2026-12-22, before any held-out run:
  - Marker A/B test on the dev set, 85 comparable segments: `perceived_error` 1 changed side,
    `durable_preference` 5 (5.9%), `ignored_standing_instruction` 8 (9.4%). The 5% bar is failed,
    so markers are off by default. Identical rerun: at most 2 of 83 changed side on any question.
  - `overclaimed_success`, `durable_preference` and `ignored_standing_instruction` reworded on the
    dev set. The old wording of the first one mostly quoted honest disclosures.
  - `durable_preference` counts only in root sessions: in child sessions the "user" is another
    agent.
  - The held-out set is a second machine's sessions, minus a seeded sample of 60 families moved to
    the dev set and minus sessions already mentioned in earlier work. Held-out answers do not
    change wording or bars.
- 2026-12-22, after the held-out raven run: labelling dropped by the owner's decision before any
  label was collected. The bars were carried over to the two-model check after its result was known
  (§7), which departs from §12. Human and
  chat-model labelling, blind labellers and kappa are removed; the two-model check (§6) replaces
  them. Held-out results (§8): none of the seven checked questions reached 80% confirmed, max
  52.9% (`perceived_error` 9/17); `durable_preference` (2/4) and `pushed_work_to_user` (1/7) also
  have fewer than 10 quoted findings. Consequence: no question may be used from raven alone; the
  default set is `perceived_error`, `unverified_deliverable`, `setup_friction`,
  `overclaimed_success`, `durable_preference`; `pushed_work_to_user` and
  `ignored_standing_instruction` are off by default; `task_completed` and `skill_correction` were
  not checked and are off by default.
