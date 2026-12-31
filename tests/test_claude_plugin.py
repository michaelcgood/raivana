"""The Claude Code plugin: its manifest files and its zero-config hook, run as Claude Code runs it."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana import __version__
from raivana.cli import main
from raivana.hooks import PLUGIN_MATCHER, render_plugin_hook

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "integrations" / "claude-code"
SCRIPT = PLUGIN / "hooks" / "raivana_guard.py"
pytestmark = pytest.mark.skipif(not PLUGIN.is_dir(), reason="the plugin is not part of the sdist")

POSTGRES = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://db/app"]}
FETCH = {"command": "uvx", "args": ["mcp-server-fetch"]}
GITHUB = {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"]}


def test_committed_hook_script_is_up_to_date():
    assert SCRIPT.read_text(encoding="utf-8") == render_plugin_hook(), \
        "run: python scripts/build_claude_plugin.py"


def test_plugin_and_marketplace_manifests():
    plugin = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())
    assert plugin["name"] == "raivana"
    assert plugin["version"] == __version__
    assert (PLUGIN / plugin["icon"]).is_file()
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    entry = next(p for p in market["plugins"] if p["name"] == "raivana")
    assert (ROOT / entry["source"]).resolve() == PLUGIN.resolve()
    hooks = json.loads((PLUGIN / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"]
    assert hooks[0]["matcher"] == PLUGIN_MATCHER
    cmd = hooks[0]["hooks"][0]
    assert cmd["onFailure"] == "block" and "${CLAUDE_PLUGIN_ROOT}/hooks/raivana_guard.py" in cmd["command"]


def test_commands_run_an_installed_raivana_and_download_nothing():
    commands = sorted((PLUGIN / "commands").glob("*.md"))
    assert {c.stem: re.findall(r"`(raivana [^`]*)`", c.read_text(encoding="utf-8"))[0] for c in commands} == {
        "scan": "raivana scan $ARGUMENTS", "sync": "raivana hook sync $ARGUMENTS"}
    for cmd in commands:
        text = cmd.read_text(encoding="utf-8")
        assert not re.search(r"\b(uvx|pipx|npx|uv|pip) ", text), cmd.name
        assert "Do not install it yourself" in text, cmd.name


def test_hook_script_uses_only_the_standard_library():
    src = SCRIPT.read_text(encoding="utf-8")
    imports = {line.split()[1].split(".")[0] for line in src.splitlines() if line.startswith(("import ", "from "))}
    assert imports <= {"datetime", "hashlib", "json", "os", "re", "sys", "tempfile"}


@pytest.fixture
def env(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    project = tmp_path / "work" / "app"
    project.mkdir(parents=True)
    return {"home": home, "project": project, "state": tmp_path / "state", "table": tmp_path / "table.json"}


def write_claude_json(env, user=None, local=None):
    data = {"mcpServers": user or {}}
    if local:
        data["projects"] = {str(env["project"]): {"mcpServers": local}}
    (env["home"] / ".claude.json").write_text(json.dumps(data), encoding="utf-8")


def call(env, tool, session="s1", cwd=None):
    payload = {"session_id": session, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {},
               "cwd": str(cwd or env["project"])}
    environ = {**os.environ, "HOME": str(env["home"]), "USERPROFILE": str(env["home"]),
               "RAIVANA_HOOK_STATE_DIR": str(env["state"]), "RAIVANA_HOOK_TABLE": str(env["table"])}
    return subprocess.run([sys.executable, str(SCRIPT)], input=json.dumps(payload), capture_output=True, text=True,
                          env=environ, timeout=30)


def decisions(env):
    path = env["state"] / "decisions.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_allow_then_deny_across_two_servers(env):
    write_claude_json(env, user={"postgres": POSTGRES, "fetch": FETCH})
    assert call(env, "mcp__postgres__query").returncode == 0  # rows: private data and untrusted input
    second = call(env, "mcp__fetch__fetch")
    assert second.returncode == 2
    assert "private data (from mcp__postgres__query)" in second.stderr
    assert "untrusted input (from mcp__postgres__query)" in second.stderr
    assert [d["decision"] for d in decisions(env)] == ["allow", "deny"]


def test_a_new_session_starts_clean(env):
    write_claude_json(env, user={"postgres": POSTGRES, "fetch": FETCH})
    for tool in ("mcp__postgres__query", "mcp__fetch__fetch"):
        call(env, tool, session="a")
    assert call(env, "mcp__fetch__fetch", session="b").returncode == 0


def test_servers_are_matched_by_command_not_name(env):
    write_claude_json(env, user={"db": POSTGRES, "web": FETCH})
    call(env, "mcp__db__query")
    call(env, "mcp__web__fetch")
    assert call(env, "mcp__web__fetch").returncode == 2


def test_an_unknown_server_is_not_governed(env):
    write_claude_json(env, user={"mystery": {"command": "node", "args": ["server.js"]}})
    assert call(env, "mcp__mystery__anything").returncode == 0
    assert decisions(env) == []


def test_synced_table_covers_servers_the_manifests_do_not(env):
    write_claude_json(env, user={"crm": {"command": "node", "args": ["crm.js"]}, "fetch": FETCH})
    env["table"].write_text(json.dumps({"crm": {"tools": {}, "default": ["P"], "finding": "heuristic:database"}}))
    call(env, "mcp__crm__lookup")
    call(env, "mcp__fetch__fetch")
    assert call(env, "mcp__fetch__fetch").returncode == 2


def test_project_mcp_json_is_found_from_a_subdirectory(env):
    write_claude_json(env, user={"fetch": FETCH})
    (env["project"] / ".mcp.json").write_text(json.dumps({"mcpServers": {"pg": POSTGRES}}))
    sub = env["project"] / "src" / "pkg"
    sub.mkdir(parents=True)
    call(env, "mcp__pg__query", cwd=sub)
    call(env, "mcp__fetch__fetch", cwd=sub)
    assert call(env, "mcp__fetch__fetch", cwd=sub).returncode == 2


def test_local_scope_overrides_user_scope(env):
    write_claude_json(env, user={"gh": {"command": "node", "args": ["other.js"]}}, local={"gh": GITHUB})
    for tool in ("mcp__gh__get_file_contents", "mcp__gh__get_issue"):
        call(env, tool)
    assert call(env, "mcp__gh__create_issue").returncode == 2


def test_read_only_switch_removes_egress(env):
    ro = {**GITHUB, "args": [*GITHUB["args"], "--read-only"]}
    write_claude_json(env, user={"github": ro, "postgres": POSTGRES, "fetch": FETCH})
    call(env, "mcp__postgres__query")
    call(env, "mcp__fetch__fetch")
    assert call(env, "mcp__github__create_issue").returncode == 0


def test_an_unreadable_config_fails_closed(env):
    (env["home"] / ".claude.json").write_text("{not json", encoding="utf-8")
    r = call(env, "mcp__fetch__fetch")
    assert r.returncode == 2
    assert "fail closed" in r.stderr


def test_no_claude_json_means_nothing_governed(env):
    assert call(env, "mcp__fetch__fetch").returncode == 0


def test_hook_sync_writes_the_table_the_plugin_reads(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "fetch": FETCH, "pg": POSTGRES, "mystery": {"command": "node", "args": ["server.js"]}}}))
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "table.json"
    r = CliRunner().invoke(main, ["hook", "sync", "-o", str(out)])
    assert r.exit_code == 0, r.output
    table = json.loads(out.read_text())
    assert table["fetch"]["finding"] == "manifest:fetch" and table["fetch"]["tools"]["fetch"] == ["E", "U"]
    assert table["pg"]["tools"]["query"] == ["P", "U"]
    assert "mystery" not in table
