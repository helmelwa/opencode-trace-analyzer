# Synthetic OpenCode fixture

`tests/make_fixture.py` writes a small deterministic SQLite database shaped like the real
OpenCode database. Only `session_v2`, `session_message` and `session_part` are created, using
the real `CREATE TABLE` structure (the foreign key to the external project table is omitted).
All ids, timestamps, text, agent names, models and secrets are invented fixture values.

```
python tests/make_fixture.py OUT.db [--layout parts|inline]
```

- `parts` (default): assistant text, reasoning and tool parts live in `session_part`; every
  assistant message has `session_message.data.content` set to `[]`.
- `inline`: the same parts live in `session_message.data.content`; `session_part` is empty.

Both layouts store identical logical content and produce identical ids, message counts,
tokens and expected answers. Two runs with the same layout produce identical table contents.

## Planted sessions

| Session id | Contents |
| --- | --- |
| `ses_fix_normal_fix` | Two user messages: the second is the correction "no, not that file"; three assistant steps with a wrong-file edit, then a successful edit of the requested file. |
| `ses_fix_execute_nested` | One `execute` tool part with status `completed` and four nested `toolCalls`: `read` and `write` completed, two `webfetch` calls with status `error`. |
| `ses_fix_shell_exits` | Four `shell` tool parts with exit codes 0, 1, 2 and no `exit` key, all completed; one `read` tool part with status `error`. |
| `ses_fix_turns` | Three turns ending in `idle` messages: `succeeded`, `interrupted`, and `failed` with a `provider.quota` error type and message. |
| `ses_fix_compaction` | Work before and after one `compaction` message (reason `auto`, status `completed`, with its own tokens). The first assistant step after the compaction has low cache reads, which must not count as cache loss because the previous step resets at compaction. |
| `ses_fix_cache_instruction` | Consecutive assistant steps with known tokens, then a `system` message whose `instructionDelta` changes instructions. Its body contains `INSTRUCTION_BODY_MUST_NOT_APPEAR`, which must never be rendered. The next assistant step has `cache.read = 0` (the one cache-loss step). One assistant message carries `native.rateLimit`. |
| `ses_fix_switches` | A `model-switched` message (`fixture-model-a` to `fixture-model-b`) and an `agent-switched` message (`build` to `plan`), with assistant turns before and after. |
| `ses_fix_parent_subagents` | Parent session. Calls `subagent` twice and carries two `synthetic` messages with child results (`metadata.source = subagent`, `childID`, `agent`, `state`). |
| `ses_fix_child_alpha` | Child of `ses_fix_parent_subagents`; shell exit 0 and a completed turn. |
| `ses_fix_child_beta` | Child of `ses_fix_parent_subagents`; shell exit 1 and a completed turn. |
| `ses_fix_comments_question` | User message with `metadata.comments` (type `quote`, quoted text, comment) and a `question` tool part with `state.metadata.answers`. |
| `ses_fix_secrets` | All thirteen fake secrets, planted in user text, shell command, shell output, a nested `fetch` call's `Authorization` header inside `execute`, and the output text of a tool named `blindfold.get`. |
| `ses_fix_cyrillic` | Cyrillic user text and emoji, and an assistant message whose `agent` is the Cyrillic name `фикс-агент`. |
| `ses_fix_empty` | Session row with no messages. |
| `ses_fix_one_user` | One user message and nothing else. |
| `ses_fix_reasoning` | Plain reasoning parts and reasoning parts with empty `text` and only `native.reasoningDetails` encrypted data. |
| `ses_fix_truncated` | A `read` tool part with `state.metadata.truncated = true`. |

## `tests/expected.json`

Written by hand from the design; the generator never reads or writes it. All maps list only
non-zero entries.

- `fixture`: generator name, layouts, tables and the `fake_secrets()` entry point.
- `sessions`: one entry per session with:
  - `id`, `label`, `parent` (parent session id or null).
  - `message_counts`: `session_message.type` counts for this session.
  - `tool_calls_by_name_status`: top-level tool parts (not nested execute calls) by tool name and
    `state.status`.
  - `nested_calls_by_tool_status`: entries of `execute` `state.metadata.toolCalls` by nested
    `tool` and `status`.
  - `exit_code_counts`: `shell` tool parts by `state.metadata.exit` (`"0"`, `"1"`, `"2"`, or
    `"none"` when the key is absent).
  - `turn_outcomes`: `idle` message `outcome` counts.
  - `compaction_count` and `compaction_tokens`: number of `compaction` messages and their
    `tokens` as `{input, output, reasoning, cache_read, cache_write}`.
  - `token_totals`: sum of `tokens` over `assistant` messages only (compaction tokens are
    reported separately), as `{input, output, reasoning, cache_read, cache_write}`.
  - `cache_loss_message_ids`: assistant message ids that are cache-loss steps.
  - `truncated_tool_results`: top-level tool parts with `state.metadata.truncated` true.
  - `rate_limit_records`: assistant messages with `native.rateLimit` present.
  - `model_switches` / `agent_switches`: lists of `{from, to}` from switched messages.
  - `user_speech_must_appear`: user-authored substrings (user `text`, `metadata.comments[].comment`,
    question answers) that must survive into a transcript; secret values are not included here.
  - `secrets_planted`: names of fake secrets present in that session.
- `totals`: fixture-wide aggregates, including token totals for `all`, `root` (parent null) and
  `child` (parent set) sessions.
- `cache_loss_rule`: `cache.read < 0.5 * (prev.input + prev.cache.read + prev.cache.write)`
  for consecutive judged assistant steps in the same session; a step with prompt
  (input + cache.read + cache.write) = 0 is skipped (not a loss step, not in the judged
  denominator, and not the previous step); the previous step resets to none after a
  `compaction` message.
- `cache_loss_steps`: each loss step with session, assistant message id, previous assistant
  message id, `cache_read` and `previous_prompt`.
- `user_speech_must_appear`: flattened union of the per-session user speech strings.
- `strings_must_not_appear`: text from system instruction bodies that must be omitted.
- `secrets_to_redact`: names of the fake secrets that a transcript must not contain.
- `secret_planting`: the session and the location of each secret (`user_text`, `shell_command`,
  `shell_output`, `nested_call_input`, `blindfold_get_output`).

## Fake secrets

`fake_secrets()` in `tests/make_fixture.py` returns `{name: value}`. Values are assembled from
string pieces at call time, so no complete secret-shaped literal is stored in `tests/`.
Expected data refers to secrets by name only. The planted kinds are: OpenAI key, OpenRouter
key, GitHub `ghp` token, GitHub fine-grained personal access token, AWS access key id, Google
API key, Slack bot token, JWT, PEM private-key block, password query parameter, Bearer
authorization header, email address, and URL with embedded user and password. Tests should
call `fake_secrets()` to obtain the exact strings to assert absent from a transcript.
