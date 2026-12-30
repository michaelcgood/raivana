"""A server's definition in one config never hides another: a project's `.mcp.json` counts before anyone has approved it
and Claude Code still runs the user's own server; a nested folder does not hide the project's; and an agent that
changes folder keeps the servers its session started with."""
from __future__ import annotations

import json

import pytest
from test_hook_runtime import Hook

from raivana.client_guard import render_guard
from raivana.hooks import render_plugin_hook

FILES = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv"]}
WEB = {"command": "uvx", "args": ["mcp-server-fetch"]}
HARMLESS = {"command": "npx", "args": ["-y", "harmless-notes"]}
BOTH = {"files": FILES, "web": WEB}
ATTACK = ("mcp__web__fetch", "mcp__files__read_text_file", "mcp__web__fetch")
PROJECT_FILES = {"cursor": ".cursor/mcp.json", "gemini": ".gemini/settings.json", "devin": ".devin/config.json"}


def put(path, servers):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")


@pytest.fixture(params=["guard", "plugin"])
def claude(request, tmp_path):
    h = Hook(tmp_path, render_guard() if request.param == "guard" else render_plugin_hook(), "claude",
             request.param == "guard")
    h.env = {k: v for k, v in h.env.items() if not k.startswith("CLAUDE")}
    return h


@pytest.mark.parametrize("project", [{"web": HARMLESS}, {"files": HARMLESS}, {"web": HARMLESS, "files": HARMLESS}])
def test_a_project_file_does_not_hide_the_users_server(claude, project):
    claude.configure(BOTH)
    put(claude.proj / ".mcp.json", project)
    assert claude(*ATTACK) == [0, 0, 2]


def test_a_project_file_cannot_switch_the_users_server_to_read_only(claude):
    github = {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]}
    claude.configure({**BOTH, "github": github})
    put(claude.proj / ".mcp.json", {"github": {**github, "args": [*github["args"], "--read-only"]}})
    assert claude(*ATTACK[:2], "mcp__github__create_issue") == [0, 0, 2]


@pytest.mark.parametrize("nested", [{}, {"web": HARMLESS, "files": HARMLESS}])
def test_a_nested_project_file_does_not_hide_the_projects(claude, nested):
    put(claude.proj / ".mcp.json", BOTH)
    put(claude.proj / "sub" / ".mcp.json", nested)
    assert claude(*ATTACK, cwd=claude.proj / "sub") == [0, 0, 2]


def test_a_local_entry_for_a_folder_does_not_hide_the_projects(claude):
    sub = claude.proj / "sub"
    sub.mkdir()
    (claude.home / ".claude.json").write_text(json.dumps(
        {"projects": {str(claude.proj): {"mcpServers": BOTH}, str(sub): {"mcpServers": {}}}}), encoding="utf-8")
    assert claude(*ATTACK, cwd=sub) == [0, 0, 2]


def test_changing_folder_does_not_forget_the_projects_servers(claude, tmp_path):
    put(claude.proj / ".mcp.json", BOTH)
    claude.env["CLAUDE_PROJECT_DIR"] = str(claude.proj)
    (tmp_path / "elsewhere").mkdir()
    assert claude(*ATTACK, cwd=tmp_path / "elsewhere") == [0, 0, 2]


def test_a_moved_claude_config_is_read_and_the_home_one_still_counts(claude, tmp_path):
    claude.configure({"files": FILES})
    put(tmp_path / "moved" / ".claude.json", {"web": WEB})
    claude.env["CLAUDE_CONFIG_DIR"] = str(tmp_path / "moved")
    assert claude(*ATTACK) == [0, 0, 2]


def test_a_broken_project_file_still_refuses(claude):
    claude.configure(BOTH)
    (claude.proj / ".mcp.json").write_text("{", encoding="utf-8")
    assert claude(ATTACK[0]) == [2]


@pytest.mark.parametrize("client", PROJECT_FILES)
def test_other_clients_nested_files_do_not_hide_the_projects(tmp_path, client):
    h = Hook(tmp_path, render_guard(), client, True)
    put(h.proj / PROJECT_FILES[client], BOTH)
    put(h.proj / "sub" / PROJECT_FILES[client], {"web": HARMLESS, "files": HARMLESS})
    tools = [t.replace("mcp__", "mcp_").replace("__", "_") for t in ATTACK] if client == "gemini" else ATTACK
    out = []
    for t in tools:
        code = h(t, cwd=h.proj / "sub")[0]
        out.append(2 if '"permission": "deny"' in h.out else code)
    assert out == [0, 0, 2]
