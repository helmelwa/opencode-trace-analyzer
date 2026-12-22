# Decisions

Short record of choices that shape this repository. Each entry gives the decision, the reason and
the evidence.

## 2026-12-22

- **Decision models only: no chat-model or human labelling.**
  - Reason: the owner's decision, taken before any label was collected.
  - Evidence: `METHOD.md` §6 and the 2026-12-22 changelog entry. No labelling set or kappa result
    exists; none was collected.

- **raven-1 proposes, Gemini confirms each quote.**
  - Reason: at most 52.9% of raven's quoted findings were confirmed for any question. The 80% bar was
    carried over from the labelling protocol after the result was known (`METHOD.md` §7).
  - Evidence: held-out set of 717 segments from a second machine; 264 located quoted findings out
    of 266 (2 could not be located). Highest confirmed rate: `perceived_error` 9/17 (52.9%);
    `durable_preference` 2/4, `setup_friction` 14/80, `overclaimed_success` 5/29,
    `unverified_deliverable` 7/22, `pushed_work_to_user` 1/7,
    `ignored_standing_instruction` 7/105. `METHOD.md` §7 and §8.

- **Markers off by default (`--markers none`).**
  - Reason: the marker A/B test failed the 5% bar.
  - Evidence: 85 comparable segments on the dev set: `durable_preference` 5 changed side (5.9%),
    `ignored_standing_instruction` 8 (9.4%), `perceived_error` 1. `METHOD.md` §4 and the
    2026-12-22 changelog entry.

- **Counting by scripts only.**
  - Reason: countable facts need no model call and no upload; scripts are deterministic and local.
  - Evidence: `opencode_stats.py` and its tests; `METHOD.md` §1.

- **Scrubbing in code, always on, with exact match of local secrets.**
  - Reason: pattern rules alone missed a real password in testing, so exact matching of known
    local secret values was added; scrubbing is deterministic and fail-closed.
  - Evidence: `scripts/scrub.py` (including `verify` and known-secret collection from environment
    variables and local credential files), `scripts/scrub_rules.json`, planted fake secrets in
    `tests/test_scrub.py`, `--no-redact` removed, private terms file kept outside the repository.
    `METHOD.md` §11.

- **Upstream files kept close to the original for merging.**
  - Reason: upstream changes stay easy to pull in.
  - Evidence: base is upstream commit `0133d5a`; OpenCode code lives in separate files
    (`opencode_source.py`, `opencode_cli.py`, `opencode_stats.py`) and scrubbing in `scrub.py`,
    rather than being woven through upstream's `analyze_traces.py`.

- **Default question set.**
  - Decision: run `perceived_error`, `unverified_deliverable`, `setup_friction`,
    `overclaimed_success` and `durable_preference` by default. Keep `pushed_work_to_user` and
    `ignored_standing_instruction` off by default (few or almost no confirmed findings), and
    `task_completed` and `skill_correction` off by default (not checked).
  - Reason: confirmed rates on the held-out set, and every question still needs the confirm step.
  - Evidence: `METHOD.md` §8 and §10, `skills/agent-trace-analyzer/questions/core.json`.
