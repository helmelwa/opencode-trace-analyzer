#!/usr/bin/env python3
"""Generate a deterministic synthetic OpenCode SQLite database.

Usage: python tests/make_fixture.py OUT.db [--layout parts|inline]

Only the three tables used by the trace adapter are created: session_v2,
session_message and session_part. The table shapes follow the real OpenCode
database; every row, id, timestamp and text is invented fixture data.
"""

import argparse
import base64
import copy
import json
import os
import sqlite3
import sys

# Table shapes copied from the real OpenCode database, with the foreign key to
# the external project table removed (that table is not created here).
SCHEMA_STATEMENTS = [
    """CREATE TABLE `session_v2` (
          `id` text PRIMARY KEY,
          `project_id` text NOT NULL,
          `workspace_id` text,
          `parent_id` text,
          `fork_session_id` text,
          `fork_boundary` text,
          `slug` text NOT NULL,
          `directory` text NOT NULL,
          `path` text,
          `title` text,
          `version` text NOT NULL,
          `share_url` text,
          `summary_additions` integer,
          `summary_deletions` integer,
          `summary_files` integer,
          `summary_diffs` text,
          `metadata` text,
          `cost` real DEFAULT 0 NOT NULL,
          `tokens_input` integer DEFAULT 0 NOT NULL,
          `tokens_output` integer DEFAULT 0 NOT NULL,
          `tokens_reasoning` integer DEFAULT 0 NOT NULL,
          `tokens_cache_read` integer DEFAULT 0 NOT NULL,
          `tokens_cache_write` integer DEFAULT 0 NOT NULL,
          `revert` text,
          `permission` text,
          `agent` text,
          `model` text,
          `time_created` integer NOT NULL,
          `time_updated` integer NOT NULL,
          `time_idle` integer,
          `time_viewed` integer,
          `idle_outcome` text,
          `time_compacting` integer,
          `time_archived` integer,
          `time_suspended` integer,
          `resume_attempts` integer DEFAULT 0 NOT NULL, `time_busy` integer, `doorbell` integer DEFAULT false NOT NULL
        )""",
    """CREATE TABLE `session_message` (
          `id` text PRIMARY KEY,
          `session_id` text NOT NULL,
          `type` text NOT NULL,
          `seq` integer NOT NULL,
          `time_created` integer NOT NULL,
          `time_updated` integer NOT NULL,
          `data` text NOT NULL,
          CONSTRAINT `fk_session_message_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE
        )""",
    """CREATE TABLE `session_part` (
          `message_id` text NOT NULL,
          `session_id` text NOT NULL,
          `ordinal` integer NOT NULL,
          `type` text NOT NULL,
          `call_id` text,
          `time_created` integer NOT NULL,
          `time_updated` integer NOT NULL,
          `data` text NOT NULL,
          CONSTRAINT `session_part_pk` PRIMARY KEY(`message_id`, `ordinal`),
          CONSTRAINT `fk_session_part_message_id_session_message_id_fk` FOREIGN KEY (`message_id`) REFERENCES `session_message`(`id`) ON DELETE CASCADE,
          CONSTRAINT `fk_session_part_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE
        )""",
]

PROVIDER = "fixture-provider"
MODEL_A = {"id": "fixture-model-a", "providerID": PROVIDER, "variant": "standard"}
MODEL_B = {"id": "fixture-model-b", "providerID": PROVIDER, "variant": "fast"}
AGENT_BUILD = "build"
AGENT_PLAN = "plan"
AGENT_CYRILLIC = "\u0444\u0438\u043a\u0441-\u0430\u0433\u0435\u043d\u0442"
BASE_TIME = 1760000000000
SECRET_SESSION = "ses_fix_secrets"

# Opaque, invented stand-ins for encrypted reasoning blobs (base64 of a fixture phrase).
ENCRYPTED_REASONING_1 = "Zml4dHVyZS1lbmNyeXB0ZWQtcmVhc29uaW5nLTAx"
ENCRYPTED_REASONING_2 = "Zml4dHVyZS1lbmNyeXB0ZWQtcmVhc29uaW5nLTAy"

SESSION_LABELS = [
    "normal_fix",
    "execute_nested",
    "shell_exits",
    "turns",
    "compaction",
    "cache_instruction",
    "switches",
    "parent_subagents",
    "child_alpha",
    "child_beta",
    "comments_question",
    "secrets",
    "cyrillic",
    "empty",
    "one_user",
    "reasoning",
    "truncated",
]


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _pem_block():
    payload = ("fixture-private-key-material-" * 4).encode("ascii")
    b64 = base64.b64encode(payload).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    begin = "".join(("-----BEGIN ", "PRIVATE ", "KEY-----"))
    end = "".join(("-----END ", "PRIVATE ", "KEY-----"))
    return "\n".join([begin] + lines + [end]) + "\n"


def _jwt_value():
    header = "".join(("eyJhbGci", "OiJIUzI1NiIsInR5cCI6IkpXVCJ9"))
    payload = _b64url(b'{"sub":"fixture-user","role":"fixture","exp":1900000000}')
    signature = "".join(("FixtureSig", "0123456789AbCdEfGhIjKlMnOpQrStUvWxYz"))
    return ".".join((header, payload, signature))


def fake_secrets():
    """Return {name: value} for the fake secrets planted in session ses_fix_secrets.

    Each value is assembled from pieces at call time so no complete
    secret-shaped string appears in the source files.
    """
    return {
        "openai_sk": "".join((
            "sk", "-", "fixtureOpenAI",
            "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4",
        )),
        "openrouter_sk": "".join((
            "sk", "-or-v1-",
            "0123456789abcdef", "fedcba9876543210",
            "0011223344556677", "8899aabbccddeeff",
        )),
        "github_ghp": "".join((
            "ghp", "_", "FixtureGhp0123456789", "abcdefghijklmnopqrstuv",
        )),
        "github_pat": "".join((
            "github", "_pat_", "FixturePat0123456789ab", "_",
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW",
        )),
        "aws_akia": "".join(("AKIA", "FIXTURE7", "Q2W3E4R5")),
        "google_aiza": "".join((
            "AIza", "FixtureGoogle", "0123456789AbCdEfGhIjKlMnOpQrStUv",
        )),
        "slack_xoxb": "".join((
            "xoxb", "-", "0000000000", "-", "0000000000", "-",
            "FixtureSlack0123456789AbCdEf",
        )),
        "jwt": _jwt_value(),
        "pem_private_key": _pem_block(),
        "password_env": "".join(("password", "=", "Fixtur3Pass!")),
        "bearer_header": "".join((
            "Bearer", " ", "FixtureBearer0123456789AbCdEfGhIjKlMnOpQrStUv",
        )),
        "email": "".join(("trace", ".", "fixture", "@", "example", ".", "invalid")),
        "url_with_password": "".join((
            "https", "://", "fixture-user", ":", "Fixtur3Pass", "@",
            "example", ".", "invalid", "/acme/fixture.git",
        )),
    }


def _bearer(token):
    return "".join(("Bearer", " ", token))


def _tok(inp, out, reasoning, cache_read, cache_write):
    return {
        "input": inp,
        "output": out,
        "reasoning": reasoning,
        "cache_read": cache_read,
        "cache_write": cache_write,
    }


def _token_struct(t):
    return {
        "input": t["input"],
        "output": t["output"],
        "reasoning": t["reasoning"],
        "cache": {"read": t["cache_read"], "write": t["cache_write"]},
    }


def _cost(t):
    value = (
        t["input"] * 0.000002
        + t["output"] * 0.00001
        + t["reasoning"] * 0.000001
        + t["cache_read"] * 0.0000002
        + t["cache_write"] * 0.0000005
    )
    return round(value, 6)


class Fixture:
    def __init__(self):
        self.sessions = []
        self.by_label = {}
        self.messages = []
        self._order = 0
        for label in SESSION_LABELS:
            parent = "parent_subagents" if label in ("child_alpha", "child_beta") else None
            idx = len(self.sessions)
            sess = {
                "id": "ses_fix_" + label,
                "label": label,
                "parent_label": parent,
                "parent_id": ("ses_fix_" + parent) if parent else None,
                "base": BASE_TIME + idx * 1000000,
                "next_t": BASE_TIME + idx * 1000000,
                "messages": [],
                "msg_n": 0,
                "call_n": 0,
            }
            self.sessions.append(sess)
            self.by_label[label] = sess

    # ---- low level builders -------------------------------------------------

    def next_ts(self, sess):
        t = sess["next_t"]
        sess["next_t"] += 10000
        return t

    def _add_message(self, sess, mtype, ts, data, parts):
        sess["msg_n"] += 1
        mid = "msg_fix_" + sess["label"] + "_" + ("%03d" % sess["msg_n"])
        t = data["time"]
        completed = t.get("completed", ts)
        msg = {
            "id": mid,
            "session_id": sess["id"],
            "type": mtype,
            "time_created": ts,
            "time_updated": completed,
            "data": data,
            "parts": parts or [],
            "order": self._order,
        }
        self._order += 1
        sess["messages"].append(msg)
        self.messages.append(msg)
        return msg

    def _next_call(self, sess):
        sess["call_n"] += 1
        return "call_fix_" + sess["label"] + "_" + ("%03d" % sess["call_n"])

    # ---- parts --------------------------------------------------------------

    @staticmethod
    def text_part(ts, text):
        return {
            "type": "text",
            "text": text,
            "time": {"created": ts + 100, "completed": ts + 200},
        }

    @staticmethod
    def reasoning_part(ts, text):
        return {
            "type": "reasoning",
            "text": text,
            "time": {"created": ts + 100, "completed": ts + 300},
        }

    @staticmethod
    def encrypted_reasoning_part(ts, opaque, rid):
        return {
            "type": "reasoning",
            "text": "",
            "native": {
                "reasoningDetails": [{
                    "type": "reasoning.encrypted",
                    "data": opaque,
                    "id": rid,
                    "format": "openai-responses-v1",
                    "index": 0,
                }]
            },
            "time": {"created": ts + 100, "completed": ts + 250},
        }

    def tool_part(self, sess, ts, name, tool_input, status="completed",
                  output=None, metadata=None, error=None):
        call_id = self._next_call(sess)
        state = {"status": status, "input": tool_input}
        if status == "error":
            state["error"] = error
        else:
            texts = output if isinstance(output, list) else [output if output is not None else ""]
            state["content"] = [{"type": "text", "text": text} for text in texts]
            state["metadata"] = metadata if metadata is not None else {}
        return {
            "type": "tool",
            "id": call_id,
            "name": name,
            "executed": False,
            "state": state,
            "time": {"created": ts + 100, "ran": ts + 400, "completed": ts + 1200},
        }

    # ---- messages -----------------------------------------------------------

    def user(self, sess, ts, text, metadata=None):
        data = {"text": text, "time": {"created": ts}}
        if metadata is not None:
            data["metadata"] = metadata
        return self._add_message(sess, "user", ts, data, [])

    def idle(self, sess, ts, outcome, error=None):
        data = {"outcome": outcome, "time": {"created": ts}}
        if error is not None:
            data["error"] = error
        return self._add_message(sess, "idle", ts, data, [])

    def system_message(self, sess, ts, text, description, metadata):
        data = {
            "description": description,
            "metadata": metadata,
            "text": text,
            "time": {"created": ts},
        }
        return self._add_message(sess, "system", ts, data, [])

    def compaction(self, sess, ts, tokens, summary, keep_id, reason="auto"):
        data = {
            "reason": reason,
            "status": "completed",
            "model": dict(MODEL_A),
            "summary": summary,
            "cost": 0.004,
            "tokens": _token_struct(tokens),
            "metadata": {"keepID": keep_id},
            "time": {"created": ts},
        }
        return self._add_message(sess, "compaction", ts, data, [])

    def model_switched(self, sess, ts, new_model, previous_model):
        data = {
            "model": dict(new_model),
            "previous": dict(previous_model),
            "time": {"created": ts},
        }
        return self._add_message(sess, "model-switched", ts, data, [])

    def agent_switched(self, sess, ts, new_agent, previous_agent):
        data = {
            "agent": new_agent,
            "previous": previous_agent,
            "time": {"created": ts},
        }
        return self._add_message(sess, "agent-switched", ts, data, [])

    def synthetic(self, sess, ts, text, description, metadata):
        data = {
            "description": description,
            "metadata": metadata,
            "text": text,
            "time": {"created": ts},
        }
        return self._add_message(sess, "synthetic", ts, data, [])

    def assistant(self, sess, ts, tokens, parts, finish="stop",
                  agent=AGENT_BUILD, model=MODEL_A, native=None, error=None):
        data = {
            "agent": agent,
            "content": [],
            "cost": _cost(tokens),
            "finish": finish,
            "model": dict(model),
            "time": {
                "created": ts,
                "firstToken": ts + 60,
                "streamed": ts + 120,
                "completed": ts + 1500,
            },
            "tokens": _token_struct(tokens),
        }
        if native is not None:
            data["native"] = native
        if error is not None:
            data["error"] = error
        return self._add_message(sess, "assistant", ts, data, parts)

    # ---- sessions -----------------------------------------------------------

    def build(self):
        self._build_normal_fix()
        self._build_execute_nested()
        self._build_shell_exits()
        self._build_turns()
        self._build_compaction()
        self._build_cache_instruction()
        self._build_switches()
        self._build_parent_subagents()
        self._build_comments_question()
        self._build_secrets()
        self._build_cyrillic()
        self._build_empty()
        self._build_one_user()
        self._build_reasoning()
        self._build_truncated()

    def _build_normal_fix(self):
        s = self.by_label["normal_fix"]
        ts = self.next_ts
        self.user(s, ts(s), "Update the greeting in fixture/config/app.txt. Use the fixture style.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(1200, 300, 120, 8800, 1000),
            [
                self.reasoning_part(t1, "Fixture plan: read fixture/config/app.txt, then update the greeting file."),
                self.tool_part(
                    s, t1, "read", {"path": "fixture/config/app.txt"},
                    output="greeting = Hello Fixture\n",
                    metadata={"truncated": False},
                ),
                self.tool_part(
                    s, t1, "edit",
                    {"path": "fixture/config/greeting.txt",
                     "oldString": "Hello Fixture", "newString": "Hi Fixture"},
                    output="Edited fixture/config/greeting.txt",
                    metadata={"truncated": False},
                ),
            ],
            finish="tool-calls",
        )
        self.user(s, ts(s), "no, not that file - please change fixture/config/app.txt instead.")
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(900, 280, 90, 7000, 200),
            [
                self.tool_part(
                    s, t2, "edit",
                    {"path": "fixture/config/app.txt",
                     "oldString": "Hello Fixture", "newString": "Hello Fixture!"},
                    output="Edited fixture/config/app.txt",
                    metadata={"truncated": False},
                ),
            ],
            finish="tool-calls",
        )
        t3 = ts(s)
        self.assistant(
            s, t3, _tok(400, 120, 40, 5000, 100),
            [self.text_part(t3, "Updated fixture/config/app.txt with the corrected fixture greeting.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_execute_nested(self):
        s = self.by_label["execute_nested"]
        ts = self.next_ts
        self.user(s, ts(s), "Run the fixture codemode task with four nested calls.")
        t1 = ts(s)
        execute_part = self.tool_part(
            s, t1, "execute",
            {
                "code": (
                    "const a = await read({path: 'fixture/data.txt'}); "
                    "const b = await write({path: 'fixture/out.txt', content: 'fixture'}); "
                    "const c = await webfetch({url: 'https://example.invalid/one'}); "
                    "const d = await webfetch({url: 'https://example.invalid/two'}); "
                    "return [a, b, c, d];"
                ),
                "timeout": 30,
            },
            output="Fixture execute finished: 2 nested calls completed, 2 failed.",
            metadata={
                "toolCalls": [
                    {"tool": "read", "status": "completed", "input": {"path": "fixture/data.txt"}},
                    {"tool": "write", "status": "completed",
                     "input": {"path": "fixture/out.txt", "content": "fixture output"}},
                    {"tool": "webfetch", "status": "error",
                     "input": {"url": "https://example.invalid/one", "format": "text"}},
                    {"tool": "webfetch", "status": "error",
                     "input": {"url": "https://example.invalid/two", "format": "text"}},
                ],
                "truncated": False,
            },
        )
        self.assistant(s, t1, _tok(1000, 200, 80, 8000, 1000), [execute_part], finish="tool-calls")
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(500, 100, 20, 6000, 0),
            [self.text_part(t2, "Fixture execute completed with two failed nested calls.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_shell_exits(self):
        s = self.by_label["shell_exits"]
        ts = self.next_ts
        self.user(s, ts(s), "Run the fixture shell checks.")
        t1 = ts(s)
        parts = [
            self.tool_part(
                s, t1, "shell", {"command": "echo fixture-ok", "workdir": "/fixture/workspace"},
                output="fixture-ok\n",
                metadata={"status": "completed", "exit": 0, "truncated": False, "shellID": "sh_fixture_01"},
            ),
            self.tool_part(
                s, t1, "shell", {"command": "cat fixture/missing.txt", "workdir": "/fixture/workspace"},
                output="cat: fixture/missing.txt: No such file or directory\n",
                metadata={"status": "completed", "exit": 1, "truncated": False, "shellID": "sh_fixture_02"},
            ),
            self.tool_part(
                s, t1, "shell", {"command": "grep fixture fixture/app.txt", "workdir": "/fixture/workspace"},
                output="fixture: grep usage failure\n",
                metadata={"status": "completed", "exit": 2, "truncated": False, "shellID": "sh_fixture_03"},
            ),
            self.tool_part(
                s, t1, "shell", {"command": "echo fixture-background-job &", "background": True},
                output="fixture-background-job\n",
                metadata={"status": "completed", "truncated": False, "shellID": "sh_fixture_04"},
            ),
            self.tool_part(
                s, t1, "read", {"path": "fixture/missing.txt"},
                status="error",
                error={"type": "tool.execution", "message": "fixture file could not be read"},
            ),
        ]
        self.assistant(s, t1, _tok(1100, 220, 60, 7000, 1200), parts, finish="tool-calls")
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(600, 90, 10, 5000, 100),
            [self.text_part(t2, "Fixture shell checks finished.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_turns(self):
        s = self.by_label["turns"]
        ts = self.next_ts
        self.user(s, ts(s), "First fixture turn should finish cleanly.")
        t1 = ts(s)
        self.assistant(s, t1, _tok(1000, 250, 100, 4000, 0),
                       [self.text_part(t1, "Fixture turn one finished.")], finish="stop")
        self.idle(s, ts(s), "succeeded")
        self.user(s, ts(s), "Second fixture turn will be interrupted.")
        t2 = ts(s)
        self.assistant(s, t2, _tok(1000, 200, 80, 3500, 0),
                       [self.text_part(t2, "Fixture turn two partial work.")], finish="stop")
        self.idle(s, ts(s), "interrupted")
        self.user(s, ts(s), "Third fixture turn will hit the fixture quota.")
        t3 = ts(s)
        err = {"type": "provider.quota", "message": "fixture quota exceeded", "status": 429}
        self.assistant(s, t3, _tok(500, 0, 0, 2500, 0), [], finish="error", error=err)
        self.idle(s, ts(s), "failed", {"type": "provider.quota", "message": "fixture quota exceeded"})

    def _build_compaction(self):
        s = self.by_label["compaction"]
        ts = self.next_ts
        u1 = self.user(s, ts(s), "Draft the fixture outline in notes/outline.md.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(1500, 500, 200, 0, 6000),
            [self.tool_part(
                s, t1, "write",
                {"path": "notes/outline.md", "content": "# Fixture outline\n- item one\n"},
                output="Wrote notes/outline.md",
                metadata={"truncated": False},
            )],
            finish="tool-calls",
        )
        self.idle(s, ts(s), "succeeded")
        self.compaction(
            s, ts(s), _tok(3000, 800, 100, 500, 0),
            "Fixture compaction summary: outline drafted before compaction; checklist update follows after compaction.",
            u1["id"],
        )
        self.user(s, ts(s), "Now extend the outline with a checklist section.")
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(1200, 450, 150, 600, 900),
            [self.tool_part(
                s, t2, "edit",
                {"path": "notes/outline.md", "oldString": "- item one", "newString": "- item one\n- checklist"},
                output="Edited notes/outline.md",
                metadata={"truncated": False},
            )],
            finish="tool-calls",
        )
        t3 = ts(s)
        self.assistant(
            s, t3, _tok(700, 110, 25, 1500, 100),
            [self.text_part(t3, "Extended notes/outline.md with the fixture checklist.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_cache_instruction(self):
        s = self.by_label["cache_instruction"]
        ts = self.next_ts
        self.user(s, ts(s), "Prepare the fixture cache demonstration.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(1000, 200, 100, 8000, 1000),
            [self.tool_part(
                s, t1, "read", {"path": "fixture/cache/input.txt"},
                output="fixture cache seed\n",
                metadata={"truncated": False},
            )],
            finish="tool-calls",
        )
        t2 = ts(s)
        rate_limit = {
            "rateLimit": {
                "status": "allowed",
                "resetsAt": BASE_TIME + 3600000,
                "rateLimitType": "five_hour",
                "overageStatus": "allowed",
                "isUsingOverage": False,
                "unifiedWindows": {
                    "five_hour": {"utilization": 0.25, "resetsAt": BASE_TIME + 3600000, "status": "allowed"},
                    "seven_day": {"utilization": 0.1, "resetsAt": BASE_TIME + 604800000, "status": "allowed"},
                },
            }
        }
        self.assistant(
            s, t2, _tok(1000, 150, 50, 9000, 0),
            [self.text_part(t2, "Fixture cache baseline recorded.")],
            finish="stop", native=rate_limit,
        )
        self.system_message(
            s, ts(s),
            "INSTRUCTION_BODY_MUST_NOT_APPEAR: fixture instruction body replaced here; do not render this text.",
            "Fixture instruction change",
            {
                "notice": "Fixture instructions changed.",
                "instructionSources": ["fixture/AGENTS.md"],
                "instructionDelta": {
                    "core/instructions": "Fixture instructions updated for the cache demonstration."
                },
            },
        )
        self.user(s, ts(s), "Continue after the fixture instruction change.")
        t3 = ts(s)
        self.assistant(
            s, t3, _tok(2000, 120, 40, 0, 500),
            [self.tool_part(
                s, t3, "read", {"path": "fixture/cache/after.txt"},
                output="fixture cache after instruction change\n",
                metadata={"truncated": False},
            )],
            finish="tool-calls",
        )
        t4 = ts(s)
        self.assistant(
            s, t4, _tok(500, 80, 20, 2000, 100),
            [self.text_part(t4, "Fixture cache demo complete after reload.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_switches(self):
        s = self.by_label["switches"]
        ts = self.next_ts
        self.user(s, ts(s), "Try the alternate fixture model and planning agent.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(800, 300, 100, 0, 4000),
            [self.text_part(t1, "Running with the fixture build agent.")],
            finish="stop", agent=AGENT_BUILD, model=MODEL_A,
        )
        self.model_switched(s, ts(s), MODEL_B, MODEL_A)
        self.agent_switched(s, ts(s), AGENT_PLAN, AGENT_BUILD)
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(700, 250, 80, 3000, 200),
            [self.text_part(t2, "Switched to the fixture fast model and the plan agent.")],
            finish="stop", agent=AGENT_PLAN, model=MODEL_B,
        )
        self.idle(s, ts(s), "succeeded")

    def _build_parent_subagents(self):
        s = self.by_label["parent_subagents"]
        alpha = self.by_label["child_alpha"]
        beta = self.by_label["child_beta"]
        ts = self.next_ts
        self.user(s, ts(s), "Delegate the fixture alpha and beta checks to two sub-sessions.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(1500, 320, 110, 0, 5000),
            [
                self.tool_part(
                    s, t1, "subagent",
                    {"agent": AGENT_BUILD, "description": "Fixture child alpha check",
                     "prompt": "Run the fixture alpha check", "model": "fixture-model-a",
                     "sessionID": alpha["id"]},
                    output="Fixture child alpha finished: ALPHA_OK",
                    metadata={"sessionID": alpha["id"], "status": "completed", "truncated": False},
                ),
                self.tool_part(
                    s, t1, "subagent",
                    {"agent": AGENT_PLAN, "description": "Fixture child beta check",
                     "prompt": "Run the fixture beta check", "model": "fixture-model-b",
                     "sessionID": beta["id"]},
                    output="Fixture child beta finished: BETA_WARN",
                    metadata={"sessionID": beta["id"], "status": "completed", "truncated": False},
                ),
            ],
            finish="tool-calls",
        )
        # Build the child sessions before the parent's synthetic results arrive.
        self._build_child_alpha()
        self._build_child_beta()
        self.synthetic(
            s, BASE_TIME + 9500000,
            "Fixture child alpha result: ALPHA_OK - cache table verified.",
            "Fixture child alpha returned",
            {"source": "subagent", "childID": alpha["id"], "agent": AGENT_BUILD, "state": "completed"},
        )
        self.synthetic(
            s, BASE_TIME + 9510000,
            "Fixture child beta result: BETA_WARN - exit code recorded.",
            "Fixture child beta returned",
            {"source": "subagent", "childID": beta["id"], "agent": AGENT_PLAN, "state": "completed"},
        )
        t2 = BASE_TIME + 9520000
        self.assistant(
            s, t2, _tok(1000, 180, 60, 4000, 300),
            [self.text_part(t2, "Both fixture child sessions finished.")],
            finish="stop",
        )
        self.idle(s, BASE_TIME + 9530000, "succeeded")

    def _build_child_alpha(self):
        s = self.by_label["child_alpha"]
        ts = self.next_ts
        self.user(s, ts(s), "Run the fixture alpha check.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(600, 120, 30, 0, 1500),
            [self.tool_part(
                s, t1, "shell", {"command": "echo ALPHA_OK", "workdir": "/fixture/workspace/alpha"},
                output="ALPHA_OK\n",
                metadata={"status": "completed", "exit": 0, "truncated": False, "shellID": "sh_fixture_alpha_01"},
            )],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(400, 80, 10, 1200, 100),
            [self.text_part(t2, "Alpha check finished: ALPHA_OK.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_child_beta(self):
        s = self.by_label["child_beta"]
        ts = self.next_ts
        self.user(s, ts(s), "Run the fixture beta check.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(700, 140, 35, 0, 1800),
            [self.tool_part(
                s, t1, "shell", {"command": "echo BETA_WARN; exit 1", "workdir": "/fixture/workspace/beta"},
                output="BETA_WARN\n",
                metadata={"status": "completed", "exit": 1, "truncated": False, "shellID": "sh_fixture_beta_01"},
            )],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(450, 90, 15, 1400, 100),
            [self.text_part(t2, "Beta check finished with BETA_WARN.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_comments_question(self):
        s = self.by_label["comments_question"]
        ts = self.next_ts
        self.user(
            s, ts(s),
            "Use the blue fixture option for the banner.",
            metadata={
                "comments": [{
                    "type": "quote",
                    "text": "Use the blue fixture option for the banner",
                    "comment": "Pick the blue variant, not the green one.",
                }],
                "displayText": "Use the blue fixture option for the banner.",
            },
        )
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(900, 160, 40, 0, 4000),
            [self.tool_part(
                s, t1, "question",
                {"questions": [{
                    "header": "Fixture banner color",
                    "question": "Which fixture color should the banner use?",
                    "options": [
                        {"label": "Keep fixture blue", "description": "Keep the fixture banner blue."},
                        {"label": "Switch to fixture green", "description": "Switch the fixture banner to green."},
                    ],
                }]},
                output="Fixture question answered.",
                metadata={"answers": [["Keep fixture blue"]], "truncated": False},
            )],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(500, 100, 20, 2800, 150),
            [self.text_part(t2, "Banner keeps the fixture blue option.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_secrets(self):
        s = self.by_label["secrets"]
        ts = self.next_ts
        sec = fake_secrets()
        self.user(
            s, ts(s),
            "Run the fixture diagnostics with these accounts: key " + sec["openai_sk"]
            + ", router key " + sec["openrouter_sk"] + "; contact " + sec["email"] + ".",
        )
        t1 = ts(s)
        shell_command = (
            "export GOOGLE_API_KEY=" + sec["google_aiza"] + "; "
            "git clone https://" + sec["github_ghp"] + "@example.invalid/acme/fixture.git /fixture/clones/fixture; "
            "curl -s --data 'user=fixture&" + sec["password_env"] + "' https://example.invalid/fixture/login"
        )
        shell_output = (
            "clone: " + sec["url_with_password"] + "\n"
            "github token: " + sec["github_pat"] + "\n"
            "AWS_ACCESS_KEY_ID=" + sec["aws_akia"] + "\n"
            "SLACK_BOT_TOKEN=" + sec["slack_xoxb"] + "\n"
            "Authorization: " + sec["bearer_header"] + "\n"
        )
        shell_part = self.tool_part(
            s, t1, "shell", {"command": shell_command, "workdir": "/fixture/workspace"},
            output=shell_output,
            metadata={"status": "completed", "exit": 0, "truncated": False, "shellID": "sh_fixture_secrets_01"},
        )
        execute_part = self.tool_part(
            s, t1, "execute",
            {"code": "const r = await tools.fetch({ url: 'https://api.example.invalid/v1/fixture' }); return r.status;"},
            output="Fixture fetch completed.",
            metadata={
                "toolCalls": [{
                    "tool": "fetch",
                    "status": "completed",
                    "input": {
                        "method": "GET",
                        "url": "https://api.example.invalid/v1/fixture",
                        "headers": {"Authorization": _bearer(sec["jwt"])},
                    },
                }],
                "truncated": False,
            },
        )
        blindfold_part = self.tool_part(
            s, t1, "blindfold.get", {"name": "FIXTURE_PRIVATE_KEY"},
            output="fixture key material:\n" + sec["pem_private_key"],
            metadata={"truncated": False},
        )
        self.assistant(
            s, t1, _tok(1000, 260, 90, 9000, 1000),
            [shell_part, execute_part, blindfold_part],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(800, 130, 30, 6000, 0),
            [self.text_part(t2, "Fixture diagnostics finished.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_cyrillic(self):
        s = self.by_label["cyrillic"]
        ts = self.next_ts
        self.user(s, ts(s), "\u041f\u0440\u0438\u0432\u0435\u0442! \u041f\u0440\u043e\u0432\u0435\u0440\u044c \u0444\u0430\u0439\u043b fixture/\u043e\u0442\u0447\u0451\u0442.txt \u0438 \u043e\u0442\u043c\u0435\u0442\u044c \u0433\u043e\u0442\u043e\u0432\u043d\u043e\u0441\u0442\u044c \u2705")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(600, 100, 20, 0, 1200),
            [self.text_part(t1, "\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u043b \u0444\u0430\u0439\u043b: \u0432\u0441\u0451 \u0433\u043e\u0442\u043e\u0432\u043e \u2705")],
            finish="stop", agent=AGENT_CYRILLIC,
        )
        self.idle(s, ts(s), "succeeded")

    def _build_empty(self):
        pass

    def _build_one_user(self):
        s = self.by_label["one_user"]
        ts = self.next_ts
        self.user(s, ts(s), "This fixture session has only one user message.")

    def _build_reasoning(self):
        s = self.by_label["reasoning"]
        ts = self.next_ts
        self.user(s, ts(s), "Think through the fixture reasoning cases.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(900, 180, 120, 0, 3000),
            [
                self.reasoning_part(t1, "Fixture reasoning: inspect fixture/data.txt before answering."),
                self.encrypted_reasoning_part(t1, ENCRYPTED_REASONING_1, "rs_fixture_01"),
                self.tool_part(
                    s, t1, "read", {"path": "fixture/data.txt"},
                    output="fixture data value\n",
                    metadata={"truncated": False},
                ),
                self.text_part(t1, "Fixture data inspected."),
            ],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(500, 90, 60, 2200, 100),
            [
                self.encrypted_reasoning_part(t2, ENCRYPTED_REASONING_2, "rs_fixture_02"),
                self.text_part(t2, "Fixture reasoning session complete."),
            ],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    def _build_truncated(self):
        s = self.by_label["truncated"]
        ts = self.next_ts
        self.user(s, ts(s), "Read the large fixture log.")
        t1 = ts(s)
        self.assistant(
            s, t1, _tok(1000, 140, 30, 0, 5000),
            [self.tool_part(
                s, t1, "read", {"path": "fixture/large.log"},
                output="fixture log line 1\nfixture log line 2\n[fixture truncated]",
                metadata={"truncated": True},
            )],
            finish="tool-calls",
        )
        t2 = ts(s)
        self.assistant(
            s, t2, _tok(500, 70, 15, 3500, 100),
            [self.text_part(t2, "Fixture log read; result was truncated.")],
            finish="stop",
        )
        self.idle(s, ts(s), "succeeded")

    # ---- finalize -----------------------------------------------------------

    def _session_rows(self):
        rows = []
        for sess in self.sessions:
            msgs = sess["messages"]
            assistants = [m for m in msgs if m["type"] == "assistant"]
            totals = {"input": 0, "output": 0, "reasoning": 0, "cache_read": 0, "cache_write": 0}
            cost = 0.0
            for m in assistants:
                t = m["data"]["tokens"]
                totals["input"] += t["input"]
                totals["output"] += t["output"]
                totals["reasoning"] += t["reasoning"]
                totals["cache_read"] += t["cache"]["read"]
                totals["cache_write"] += t["cache"]["write"]
                cost += m["data"]["cost"]
            idles = [m for m in msgs if m["type"] == "idle"]
            if msgs:
                created = sess["base"]
                updated = max(m["time_updated"] for m in msgs)
            else:
                created = sess["base"]
                updated = sess["base"]
            agent = assistants[-1]["data"]["agent"] if assistants else None
            model = None
            if assistants:
                am = assistants[-1]["data"]["model"]
                model = json.dumps({"id": am["id"], "providerID": am["providerID"]},
                                   ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            slug = "fixture-" + sess["label"].replace("_", "-")
            rows.append((
                sess["id"], "fixture-project", None, sess["parent_id"], None, None,
                slug, "/fixture/workspaces/" + sess["label"],
                "/fixture/workspaces/" + sess["label"] + "/store",
                "Fixture " + sess["label"].replace("_", " "),
                "0.0.0-fixture", None, None, None, None, None, None,
                round(cost, 6),
                totals["input"], totals["output"], totals["reasoning"],
                totals["cache_read"], totals["cache_write"],
                None, None, agent, model,
                created, updated,
                idles[-1]["time_created"] if idles else None,
                None,
                idles[-1]["data"]["outcome"] if idles else None,
                None, None, None,
                0, None, 0,
            ))
        return rows

    def write(self, path, layout):
        if layout not in ("parts", "inline"):
            raise ValueError("layout must be parts or inline")
        # Global sequence numbers in creation-time order.
        ordered = sorted(self.messages, key=lambda m: (m["time_created"], m["order"]))
        for i, msg in enumerate(ordered):
            msg["seq"] = 100 + i

        if os.path.exists(path):
            os.remove(path)
        parent_dir = os.path.dirname(os.path.abspath(path))
        if parent_dir and not os.path.isdir(parent_dir):
            os.makedirs(parent_dir)
        con = sqlite3.connect(path)
        try:
            cur = con.cursor()
            for statement in SCHEMA_STATEMENTS:
                cur.execute(statement)
            cur.executemany(
                "INSERT INTO session_v2 VALUES (" + ",".join(["?"] * 38) + ")",
                self._session_rows(),
            )
            for msg in ordered:
                data = copy.deepcopy(msg["data"])
                parts = msg["parts"]
                if msg["type"] == "assistant":
                    if layout == "inline":
                        data["content"] = copy.deepcopy(parts)
                    else:
                        data["content"] = []
                cur.execute(
                    "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        msg["id"], msg["session_id"], msg["type"], msg["seq"],
                        msg["time_created"], msg["time_updated"],
                        json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                    ),
                )
                if layout == "parts":
                    for ordinal, part in enumerate(parts):
                        pt = part.get("time", {})
                        p_created = pt.get("created", msg["time_created"])
                        p_updated = pt.get("completed", p_created)
                        cur.execute(
                            "INSERT INTO session_part (message_id, session_id, ordinal, type, call_id, "
                            "time_created, time_updated, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                msg["id"], msg["session_id"], ordinal, part["type"],
                                part["id"] if part["type"] == "tool" else None,
                                p_created, p_updated,
                                json.dumps(part, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                            ),
                        )
            con.commit()
        finally:
            con.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write a synthetic OpenCode SQLite fixture database.")
    parser.add_argument("out", help="output SQLite database path")
    parser.add_argument("--layout", choices=("parts", "inline"), default="parts",
                        help="store assistant parts in session_part (parts) or inline in session_message.data.content (inline)")
    args = parser.parse_args(argv)
    fixture = Fixture()
    fixture.build()
    fixture.write(args.out, args.layout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
