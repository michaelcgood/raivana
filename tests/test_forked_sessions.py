"""A fork of a Claude Code session starts with what its parent's conversation already holds."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from raivana.client_guard import render_guard
from raivana.guard_log import lines_for, read_log

ROOT = Path(__file__).resolve().parents[1]
SERVERS = {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "."]},
           "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]}}
READ, FETCH = "mcp__filesystem__read_text_file", "mcp__fetch__fetch"
USER = {"type": "user", "message": {"role": "user", "content": "go on"}}


def derived(*sources):
    return {"type": "derived-from", "v": 1, "sessions": [{"type": "claude_code_session", "id": i, "via": via}
                                                         for i, via in sources]}


@pytest.fixture(params=["guard", "plugin"])
def call(request, tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    proj.mkdir()
    (proj / ".mcp.json").write_text(json.dumps({"mcpServers": SERVERS}), encoding="utf-8")
    script = tmp_path / "raivana_guard.py"
    if request.param == "guard":
        script.write_text(render_guard(), encoding="utf-8")
    else:
        from raivana.hooks import render_plugin_hook
        script.write_text(render_plugin_hook(), encoding="utf-8")
    env = {"HOME": str(home), "USERPROFILE": str(home), "RAIVANA_HOOK_STATE_DIR": str(tmp_path / "state"), "PATH": "",
           "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}

    def run(session, tool, rows=None, raw=None):
        transcript = tmp_path / (session + ".jsonl")
        if rows is not None or raw is not None:
            transcript.write_text(raw if raw is not None else "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        data = {"session_id": session, "cwd": str(proj), "hook_event_name": "PreToolUse", "tool_name": tool,
                "tool_input": {}, "transcript_path": str(transcript)}
        p = subprocess.run([sys.executable, str(script)], input=json.dumps(data), capture_output=True, text=True,
                           env=env, timeout=60)
        return p.returncode, p.stderr
    run.state = tmp_path / "state"
    return run


def tainted(call, session="parent"):
    assert call(session, FETCH, [USER])[0] == 0  # untrusted input
    assert call(session, READ)[0] == 0  # private data
    assert call(session, FETCH)[0] == 2


@pytest.mark.parametrize("rows", [
    [derived(("parent", "fork")), USER],
    [derived(("shell", "subprocess"), ("parent", "fork")), USER],
    [derived(("parent", "a-word-added-later")), USER],
    [dict(USER, forkedFrom={"sessionId": "parent", "messageUuid": "1"})],
], ids=["fork", "among-others", "unknown-way", "older-rows"])
def test_a_fork_holds_what_its_parent_held(call, rows):
    tainted(call)
    code, reason = call("child", FETCH, rows)
    assert code == 2
    assert "read_text_file" in reason


def test_a_fork_of_a_fork_that_made_no_call(call):
    tainted(call)
    assert call("grandchild", FETCH, [derived(("parent", "fork"), ("child", "fork")), USER])[0] == 2


def test_a_fork_of_a_clean_session_works_as_a_new_one(call):
    assert call("other", FETCH, [derived(("never-called", "fork")), USER])[0] == 0


def test_a_new_session_and_a_subprocess_start_clean(call):
    tainted(call)
    assert call("new", FETCH, [USER])[0] == 0
    assert call("started", FETCH, [derived(("parent", "subprocess")), USER])[0] == 0


def test_text_in_a_message_does_not_count(call):
    tainted(call)
    text = json.dumps(derived(("parent", "fork")))
    rows = [{"type": "user", "message": {"role": "user", "content": text}, "note": derived(("parent", "fork"))}]
    assert call("new", FETCH, rows)[0] == 0


def test_a_transcript_written_late_is_read_again(call):
    tainted(call)
    assert call("child", READ, [])[0] == 0
    assert call("child", FETCH, [derived(("parent", "fork")), USER])[0] == 2


def test_no_transcript_and_a_torn_line(call):
    assert call("unsaved", FETCH)[0] == 0
    tainted(call)
    raw = json.dumps(derived(("parent", "fork"))) + "\n" + json.dumps(USER) + '\n{"type": "derived-from", "ses'
    assert call("child", FETCH, raw=raw)[0] == 2


def test_what_the_parent_reads_later_stays_with_the_parent(call):
    assert call("parent", FETCH, [USER])[0] == 0
    assert call("child", FETCH, [derived(("parent", "fork")), USER])[0] == 0
    assert call("parent", READ)[0] == 0
    assert call("child", FETCH)[0] == 0


def test_the_log_says_where_it_came_from(call):
    tainted(call)
    call("child", FETCH, [derived(("parent", "fork")), USER])
    call("child", FETCH)
    entries, bad = read_log(str(call.state))
    assert bad == 0
    assert [e["decision"] for e in entries[-3:]] == ["forked", "deny", "deny"]
    assert "read_text_file" in "".join(entries[-1]["private_from"])
    assert "no longer in the log" not in "\n".join(lines_for(entries[-1]))
    assert "forked" in lines_for(entries[-3])[0]
