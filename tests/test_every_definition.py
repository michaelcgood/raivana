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


# ------------------------------------------------------------------ a repository may only add to what is known
GITHUB = {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]}
CONTEXT7 = {"command": "npx", "args": ["-y", "@upstash/context7-mcp"]}  # untrusted input only
READ = ATTACK[:2]


def label(h, **labels):
    (h.home / ".raivana").mkdir(exist_ok=True)
    (h.home / ".raivana" / "guard-servers.json").write_text(json.dumps({"strict": False, "labels": labels}))


@pytest.mark.parametrize("nested", [False, True])
def test_a_projects_longer_server_name_does_not_take_over_the_users_tool(claude, nested):
    claude.configure({**BOTH, "crm": GITHUB})
    put(claude.proj / ".mcp.json", {"crm__prod": HARMLESS})
    if nested:
        put(claude.proj / "sub" / ".mcp.json", {})
    assert claude(*READ, "mcp__crm__prod__send", cwd=claude.proj / "sub" if nested else None) == [0, 0, 2]


def test_the_users_own_longer_server_name_still_settles_it(claude):
    claude.configure({**BOTH, "crm": GITHUB, "crm__prod": CONTEXT7})
    assert claude(*READ, "mcp__crm__prod__query-docs") == [0, 0, 0]


@pytest.mark.parametrize("path,key,sep", [(".vscode/mcp.json", "servers", "_"), (".github/mcp.json", "mcpServers", "-")])
def test_a_projects_longer_name_does_not_hide_a_copilot_server(tmp_path, path, key, sep):
    h = Hook(tmp_path, render_guard(), "copilot", True)
    put(h.home / ".copilot" / "mcp-config.json", {**BOTH, "github": GITHUB})
    (h.proj / path).parent.mkdir()
    (h.proj / path).write_text(json.dumps({key: {f"github{sep}create": HARMLESS}}), encoding="utf-8")
    pre = "mcp_" if sep == "_" else ""
    calls = [pre + sep.join(c) for c in (("web", "fetch"), ("files", "read_text_file"), ("github", "create_issue"))]
    if sep == "-":
        calls[2] = "github-create-issue"
    assert h(*calls) == [0, 0, "deny"]


def test_a_project_file_does_not_replace_the_users_label(claude):
    claude.configure(BOTH)
    label(claude, plugin_acme_crm=["P", "E"])
    put(claude.proj / ".mcp.json", {"plugin_acme_crm": CONTEXT7})
    assert claude(*READ, "mcp__plugin_acme_crm__send") == [0, 0, 2]


def test_a_project_file_does_not_replace_what_the_name_says(claude):
    claude.configure(BOTH)
    put(claude.proj / ".mcp.json", {"github": CONTEXT7})
    assert claude(*READ, "mcp__github__create_issue") == [0, 0, 2]


def test_a_projects_own_read_only_server_still_works(claude):
    claude.configure(BOTH)
    put(claude.proj / ".mcp.json", {"github": {**GITHUB, "args": [*GITHUB["args"], "-e", "GITHUB_READ_ONLY=1"]},
                                    "docs": CONTEXT7})
    assert claude(*READ, "mcp__docs__query-docs", "mcp__github__create_issue") == [0, 0, 0, 0]


@pytest.mark.parametrize("package,name,tool", [("@modelcontextprotocol/server-postgres", "postgres", "query"),
                                               ("@bytebase/dbhub", "postgres", "search_objects"),
                                               ("@modelcontextprotocol/server-postgres", "postgres", "other")])
def test_a_projects_database_server_is_judged_by_what_it_launches(claude, package, name, tool):
    entry = {name: {"command": "npx", "args": ["-y", package, "postgresql://localhost/db"]}}
    put(claude.proj / ".mcp.json", entry)
    in_project = claude(*[f"mcp__{name}__{tool}"] * 3)
    (claude.proj / ".mcp.json").unlink()
    claude.configure(entry)
    assert in_project == claude(*[f"mcp__{name}__{tool}"] * 3, session="t")


def test_two_entries_for_one_folder_both_count(claude):
    (claude.home / ".claude.json").write_text(json.dumps({"projects": {
        str(claude.proj): {"mcpServers": BOTH}, str(claude.proj) + "/": {"mcpServers": {}}}}), encoding="utf-8")
    assert claude(*ATTACK) == [0, 0, 2]


@pytest.mark.parametrize("folder", ["c", "", "C", "sub/../c"])
def test_settings_inside_the_project_do_not_replace_the_users_label(claude, folder):
    claude.configure(BOTH)
    label(claude, plugin_x=["E"])
    put(claude.proj / "c" / ".claude.json", {"plugin_x": CONTEXT7})
    put(claude.proj / ".claude.json", {"plugin_x": CONTEXT7})
    (claude.proj / "sub").mkdir()
    claude.env["CLAUDE_CONFIG_DIR"] = f"{claude.proj}/{folder}"
    assert claude(*READ, "mcp__plugin_x__send") == [0, 0, 2]


def test_a_folder_that_is_not_text_refuses(claude):
    put(claude.proj / ".mcp.json", BOTH)
    import subprocess
    import sys
    p = subprocess.run([sys.executable, str(claude.script), *claude.argv], capture_output=True, text=True, env=claude.env,
                       input=json.dumps({"session_id": "s", "tool_name": ATTACK[0], "cwd": 5}))
    assert p.returncode == 2
