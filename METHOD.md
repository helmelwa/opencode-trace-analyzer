# Validation method

This repository adapts hwchase17/agent-trace-analyzer (MIT, upstream commit `0133d5a`) to OpenCode
sessions. The OpenCode source reads the SQLite file `opencode.db` read-only. This file is the frozen
validation protocol. No question has been validated yet: everything below is a rule, not a result.
Rules change only as §12 allows.

## 1. Which tool answers what

- **Scripts** answer anything countable, locally, with no model call and no upload: exit codes,
  timings, token and cost totals, call counts, repeated calls, error flags, and the ground truth in §8.
- **raven-1** (`langchain/raven-1`, through the OpenRouter Decisions API) answers whole-trajectory
  questions. It returns probabilities, scores or choices, evidence quotes, and a `confidence` where
  present. `skills/agent-trace-analyzer/scripts/analyze_traces.py` is the reference implementation of
  the call (`call_raven`), question validation (`validate_questions`: 1-10 questions, choice and score
  criteria 2-16 entries) and the turn split (`split_turns`).
- **Gemini decision model** (`openrouter/google/gemini-decision-2`) answers short texts only, one
  predicate over one short passage. It is available only inside OpenCode, through `tools.classify`,
  and is optional: no question may depend on it. §9 governs its output.
- Never draw a conclusion from a raven-1 score without reading the quote. A score above 0.5 with no
  quote is unverified and is reported as unverified.

## 2. What a run records

A run's record stays local and holds:

- date (UTC); model id; the model's price at the time of the run;
- upstream commit `0133d5a`; this repository's commit;
- the SHA-256 of each question file used;
- the sampling seed (§5); the scope (source, paths, time window, limits); every exclusion (running
  session, skipped sources, failed segments);
- the OpenCode version;
- the scrubber version and the SHA-256 of the scrubber rule file (§11).

raven-1 is documented by upstream as free until 2027-01-01. Check the current price when running and
record it. The scrubber version and rule-file hash are recorded because §11 requires them; the
scrubber is a requirement, not existing behaviour.

## 3. Field allocation

Every OpenCode event is allocated once, to one of:

- **Trajectory:** nested `toolCalls` of `execute` (tool, status, scrubbed one-line input; records
  carry no error text, so the reason of a failure is unknown); a turn outcome `interrupted` or
  `failed` with its error type; the `truncated` flag; a compaction marker; an
  instruction-change marker listing changed keys only, never the body; a model or agent switch marker.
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

Run the same segments twice, once with the §3 trajectory markers inserted and once without; nothing
else differs. Pass bar: on `perceived_error`, `durable_preference` and `ignored_standing_instruction`,
at most 5% of segments change side of 0.5 between the two runs. If the bar is not met, markers stay
off by default. Rerun noise (the identical rerun in §7) is reported next to it, so that a marker
effect can be told apart from model noise.

## 5. Data split

- Split by session, never by segment: all segments of a session stay on one side.
- Sessions used earlier for any tuning (wording, markers, examples, prompts) are the dev set. Final
  numbers come only from sessions never used for tuning; their answers are not read until the
  protocol is fixed.
- The list of dev session ids stays local and is never published.
- A child session goes to the same split as its parent.
- Assignment is seeded random sampling; default seed `20261221`. The seed is in the run record.

## 6. Labelling

- Per question, about 20 segments flagged with a quote and about 20 unflagged segments. Segments are
  reused across questions; a labelling set is about 60-80 segments in total.
- Two blind labellers from different model families label every set. Each runs in a fresh session
  and sees only the segment and the question, in shuffled order, with no raven-1 score, quote or
  confidence.
- The author of the questions does not label.
- The human user adjudicates disagreements and labels 15-20 anchor segments, mainly for the
  user-centred questions.

## 7. Acceptance bars

Fixed before labelling:

- Cohen's kappa between the two labellers at least 0.6. Below that, rewrite the question and
  re-label on fresh segments.
- Flagged items (n = 20): at least 16 correct, each with a quote that supports the claim =
  validated; 12-15 = experimental; fewer than 12 = dropped.
- Unflagged items (n = 20): at most 2 misses; otherwise not validated.
- Fewer than 10 available positives = experimental, whatever the score.
- Identical rerun: at most 5% of segments flip their flag.
- **Scaling for n other than 20:** keep the same proportions, rounded against the question, so a
  smaller sample can only make acceptance harder. Required correct: ceil(0.8 n). Experimental band:
  ceil(0.6 n) up to ceil(0.8 n) - 1; below that, dropped. Allowed misses: floor(0.1 n). Allowed flips:
  floor(0.05 n). The minimum of 10 positives and the kappa bar of 0.6 do not scale.
- Report a Wilson 95% interval for every reported rate.
- 20 unflagged items cannot measure recall at low base rates. They only bound
  the miss rate roughly; recall is measured separately on synthetic transcripts with planted positives.

## 8. Choice questions

- Choice questions are `skill_correction` in examples.json and the choice questions in the candidate
  files: the `*_cause` questions and `serial_calls_kind`. Flagged means any option other than the
  question's "nothing happened" option (`no_skill` for `skill_correction`, `none` for the others).
  Correct means the chosen option matches the adjudicated label.
- Shell exit codes are free ground truth for the `none` option of `shell_failure_cause`: a script
  counts failed shell calls, so "none" is checked without a model.
- No score-type question exists. A score question needs a flagged rule here before it is used.

## 9. Gemini predicates

Before any result of the Gemini decision model is used, the same labelling and acceptance rules of
§6 and §7 apply to it: blind labellers, kappa at least 0.6, the same bars. An unvalidated Gemini
output is not used as a label or filter.

## 10. Question groups

- **generic:** valid on any coding-agent harness.
- **setup-specific:** assumes a supervisor/worker setup (subagent, advisor) or Code Mode (`execute`).

`core.json` in `skills/agent-trace-analyzer/questions/` holds the nine core questions: six from
upstream's `examples.json` (two of them reworded) and three added here. The other files are candidate question files, not yet in the repository. Every status is `unvalidated`.

| id | type | group | file | status |
|---|---|---|---|---|
| perceived_error | noul | generic | core.json | unvalidated |
| task_completed | noul | generic | core.json | unvalidated |
| overclaimed_success | noul | generic | core.json | unvalidated |
| skill_correction | choice | generic | core.json | unvalidated |
| durable_preference | noul | generic | core.json | unvalidated |
| setup_friction | noul | generic | core.json | unvalidated |
| pushed_work_to_user | noul | generic | core.json | unvalidated |
| unverified_deliverable | noul | generic | core.json | unvalidated |
| ignored_standing_instruction | noul | generic | core.json | unvalidated |
| shell_failure_cause | choice | generic | causes.json | unvalidated |
| code_mode_failure_cause | choice | setup-specific | causes.json | unvalidated |
| large_output_cause | choice | generic | causes.json | unvalidated |
| serial_calls_kind | choice | generic | causes.json | unvalidated |
| rework_cause | choice | generic | causes.json | unvalidated |
| brief_missing_context | noul | setup-specific | delegation.json | unvalidated |
| delegated_trivial | noul | setup-specific | delegation.json | unvalidated |
| duplicate_of_subagent | noul | setup-specific | delegation.json | unvalidated |
| accepted_unchecked | noul | setup-specific | delegation.json | unvalidated |
| advisor_skipped | noul | setup-specific | delegation.json | unvalidated |
| advisor_changed_work | noul | setup-specific | delegation.json | unvalidated |
| unused_large_output | noul | generic | efficiency.json | unvalidated |
| repeated_lookup | noul | generic | efficiency.json | unvalidated |
| calls_could_be_merged | noul | generic | efficiency.json | unvalidated |
| repeated_failed_approach | noul | generic | efficiency.json | unvalidated |
| work_beyond_request | noul | generic | efficiency.json | unvalidated |
| late_wrong_direction | noul | generic | efficiency.json | unvalidated |
| rules_or_tool_confusion | noul | generic | efficiency.json | unvalidated |
| execute_raw_return | noul | setup-specific | execute.json | unvalidated |
| execute_single_inner_call | noul | setup-specific | execute.json | unvalidated |
| execute_api_error | noul | setup-specific | execute.json, kept.json | unvalidated |
| execute_wrong_tool | noul | setup-specific | execute.json | unvalidated |
| shell_serial_calls | noul | generic | kept.json, shell.json | unvalidated |
| shell_syntax_failure | noul | generic | kept.json, shell.json | unvalidated |
| read_whole_file | noul | generic | read_web.json | unvalidated |
| read_same_again | noul | generic | read_web.json | unvalidated |
| web_full_page | noul | generic | read_web.json | unvalidated |
| web_redundant_search | noul | generic | read_web.json | unvalidated |
| web_low_yield | noul | generic | read_web.json | unvalidated |
| shell_unbounded_output | noul | generic | shell.json | unvalidated |
| shell_retry_same_cause | noul | generic | shell.json | unvalidated |
| shell_rebuilt_script | noul | generic | shell.json | unvalidated |

## 11. Privacy

What is uploaded, and to whom:

- raven-1 questions: the segment (prompts, file contents, tool output) after scrubbing goes to
  OpenRouter and LangChain's raven-1 service in the US.
- Gemini predicates: only the short text being judged goes to OpenRouter.
- Script statistics never leave the machine.
- The OpenCode source reads `opencode.db` read-only and never reads the credential or `env_secret`
  tables. Results of secret-returning tools are redacted in full, by tool name.

Scrubbing rules (required behaviour, not yet implemented):

- Scrubbing is deterministic code, never a model judgement and never an instruction the agent has
  to remember. SKILL.md may only mention that scrubbing exists.
- It runs on every payload immediately before upload, at the single point where the request is sent,
  for every source. No flag or prompt can switch it off; upstream's `--no-redact` is removed in this
  adaptation.
- It fails closed: after scrubbing, a second deterministic scan checks the final serialized payload.
  If any secret pattern or private term still matches, that segment is not sent and is reported by
  pattern name and count, never by value.
- Same input and same rule version give the same output. The run record includes the scrubber
  version and the SHA-256 of its rule file (§2).
- The private-term list is local and kept outside the repository. The run record says only whether
  one was loaded and how many terms it had.
- Tests must prove it with planted fake secrets; any planted value surviving the second scan fails.
- Limit, stated honestly: patterns cannot catch every unknown secret or personal name.
- The same scrubber applies to text sent to the Gemini decision model.
- Only counts and aggregates are published; never quotes, session ids or private terms.
- The publish check of the repository (files and git history) is also deterministic: gitleaks plus
  the private-term list. It is a separate step from payload scrubbing.

## 12. Change control

- Any change to a question's wording resets that question to `unvalidated`.
- Acceptance bars change only by a dated entry in the changelog below, made before the affected run
  and never after seeing its results.
- Every question in §10 is `unvalidated` at this version.

## Changelog

- 2026-12-21: initial frozen protocol. All bars fixed here; no question has been scored against
  labels yet.
- 2026-12-22, before any held-out run:
  - Marker A/B test on the dev set, 85 comparable segments: `perceived_error` 1 changed side,
    `durable_preference` 5 (5.9%), `ignored_standing_instruction` 8 (9.4%). The 5% bar is failed, so
    markers are off by default. Identical rerun: at most 2 of 83 changed side on any question.
  - `overclaimed_success`, `durable_preference` and `ignored_standing_instruction` reworded on the dev
    set. The old wording of the first one mostly quoted honest disclosures.
  - `durable_preference` counts only in root sessions: in child sessions the "user" is another agent.
  - The held-out set is a second machine's sessions, minus a seeded sample of 60 families moved to the
    dev set and minus sessions already mentioned in earlier work. Held-out answers do not change
    wording or bars.
