# Agent Trace Analyzer

Ask LangChain's **raven-1** trajectory model your own questions about your local coding-agent
sessions (Claude Code and Codex). It answers each question per session and quotes the evidence,
with the transcript line and timestamp each quote came from.

Examples: *Where does my agent make mistakes? What do I keep correcting? What preferences or
setup steps are worth adding to my `CLAUDE.md` / `AGENTS.md`?*

## Install

### Claude Code

```
/plugin marketplace add hwchase17/agent-trace-analyzer
/plugin install agent-trace-analyzer@agent-trace-analyzer
```
Or copy `skills/agent-trace-analyzer/` into `~/.claude/skills/`.

### Codex

Run both commands in your terminal, outside the Codex chat. The first adds the
marketplace and the second installs the plugin.

```bash
codex plugin marketplace add hwchase17/agent-trace-analyzer
codex plugin add agent-trace-analyzer@agent-trace-analyzer
```

After setting the OpenRouter key below, start a new Codex session from that same terminal.

For a manual install, copy the `skills/agent-trace-analyzer/` directory from this
repository into `~/.codex/skills/`.

## Set up

You need Python 3.8+ (no packages) and an [OpenRouter](https://openrouter.ai/settings/keys) key.
Set the key **in your own terminal, outside the agent**:

```
export OPENROUTER_API_KEY=...
```

Never paste the key into an agent chat: the chat is recorded in the transcripts this tool uploads.

## Use

Ask your agent, e.g. *"Use agent-trace-analyzer to see where my last week of Claude Code sessions
went wrong."* It will ask what you want to learn, offer example questions (or help you write your
own), do a dry run, and ask before uploading anything.

Or run the script directly:
```
python3 skills/agent-trace-analyzer/scripts/analyze_traces.py --list-examples
python3 skills/agent-trace-analyzer/scripts/analyze_traces.py --source codex --dry-run --exclude-current
python3 skills/agent-trace-analyzer/scripts/analyze_traces.py --questions perceived_error --since 7d --limit 5 --exclude-current
```

Answers already in `--out` are reused, so reruns upload only what is new. `--turns N` judges every
N user messages separately, which shows where in a long session things went wrong.

## Privacy: read this

- Running it **uploads your transcripts** (prompts, file contents, tool output) to OpenRouter and
  LangChain's raven-1 service (US). The CLI prompts unless you use `--yes`. The skill can combine upload authorization with question selection.
- Common API key and token patterns, URL passwords and email addresses are redacted before upload. This is a safety net, not a
  guarantee: passwords in prose, customer data and proprietary code are not caught.
- The running session is excluded with `--exclude-current` (the newest transcript for that source).
- Result files (`raven_results*.jsonl`, `report*.md`) contain quotes from your sessions. Keep them
  out of git and do not share them unchecked.

## Limits

- raven-1 is in beta (free until 2027-01-01 at time of writing; check current pricing).
- Codex: current transcript format only. Sessions with legacy `function_call` items are skipped
  and reported. Skill loads may not be visible in Codex transcripts.
- Long sessions may return answers without evidence quotes.
- Request limit 40 MB; 1 to 10 questions per run.

## License

MIT. See [LICENSE](LICENSE).
