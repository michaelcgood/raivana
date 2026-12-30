"""`raivana guard`: the one guard script, run as each client runs it, and its installer."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana import __version__
from raivana.cli import main
from raivana.client_guard import CLIENTS, GUARD_FILE, config_path, detect, install, installed, render_guard, uninstall

ROOT = Path(__file__).resolve().parents[1]
FILESYSTEM = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "."]}
FETCH = {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]}
# a server whose name says nothing: the manifest is matched from its package
BROWSER = {"command": "npx", "args": ["-y", "@playwright/mcp@0.0.41"]}


@pytest.fixture
def env(tmp_path, monkeypatch):
    home, proj, state = tmp_path / "home", tmp_path / "proj", tmp_path / "state"
    home.mkdir()
    proj.mkdir()
    script = tmp_path / GUARD_FILE
    script.write_text(render_guard(), encoding="utf-8")
    environ = {"HOME": str(home), "USERPROFILE": str(home), "RAIVANA_HOOK_STATE_DIR": str(state),
               "PATH": "", "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv("COPILOT_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return {"home": home, "proj": proj, "state": state, "script": script, "environ": environ}


def run(env, client, payload, raw=None):
    args = [sys.executable, str(env["script"])] + (["--client", client] if client else [])
    p = subprocess.run(args, input=raw if raw is not None else json.dumps(payload), capture_output=True, text=True,
                       env=env["environ"], timeout=60)
    return p.returncode, p.stdout, p.stderr


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


# ------------------------------------------------------------------------------------- one payload per client
def payload(client, env, session, server, tool):
    proj = str(env["proj"])
    if client in ("claude", "codex", "devin"):
        return {"session_id": session, "cwd": proj, "hook_event_name": "PreToolUse",
                "tool_name": f"mcp__{server}__{tool}", "tool_input": {}}
    if client == "gemini":
        ctx = {"filesystem": FILESYSTEM, "fetch": FETCH}.get(server, {})
        return {"session_id": session, "cwd": proj, "hook_event_name": "BeforeTool",
                "tool_name": f"mcp_{server}_{tool}", "tool_input": {},
                "mcp_context": {"server_name": server, "tool_name": tool, **ctx}}
    if client == "cursor":
        cfg = {"filesystem": FILESYSTEM, "fetch": FETCH}.get(server, {})
        return {"conversation_id": session, "workspace_roots": [proj], "hook_event_name": "beforeMCPExecution",
                "tool_name": tool, "tool_input": "{}", "mcp_server_name": server,
                "command": " ".join([cfg.get("command", ""), *cfg.get("args", [])]).strip()}
    if client == "copilot":
        return {"sessionId": session, "cwd": proj, "toolName": f"{server}-{tool}", "toolArgs": "{}"}
    raise ValueError(client)


def configure(client, env, servers):
    """Each client's own MCP config, so the guard finds the servers the way it would on a real machine."""
    home, proj = env["home"], env["proj"]
    if client == "claude":
        write(proj / ".mcp.json", {"mcpServers": servers})
    elif client == "codex":
        lines = []
        for name, cfg in servers.items():
            lines += [f"[mcp_servers.{name}]", f"command = {json.dumps(cfg['command'])}",
                      f"args = {json.dumps(cfg['args'])}", ""]
        write(home / ".codex" / "config.toml", "\n".join(lines))
    elif client == "cursor":
        write(proj / ".cursor" / "mcp.json", {"mcpServers": servers})
    elif client == "gemini":
        write(proj / ".gemini" / "settings.json", {"mcpServers": servers})
    elif client == "copilot":
        write(proj / ".vscode" / "mcp.json", "// VS Code mcp.json is JSONC\n" + json.dumps({"servers": servers}))
    elif client == "devin":
        write(home / ".codeium" / "windsurf" / "mcp_config.json", {"mcpServers": servers})


def is_deny(client, code, out):
    if client == "cursor":
        assert code == 0
        return json.loads(out)["permission"] == "deny"
    if client == "copilot":  # structured denial is read on exit 0
        assert code == 0
        return bool(out) and json.loads(out)["permissionDecision"] == "deny"
    if code == 2:
        return True
    assert code == 0 and out == ""
    return False


@pytest.mark.parametrize("client", CLIENTS)
def test_trifecta_is_refused_in_every_client(env, client):
    configure(client, env, {"filesystem": FILESYSTEM, "fetch": FETCH})
    read = payload(client, env, "s1", "filesystem", "read_text_file")
    fetch = payload(client, env, "s1", "fetch", "fetch")
    assert not is_deny(client, *run(env, client, read)[:2])  # private data
    assert not is_deny(client, *run(env, client, fetch)[:2])  # untrusted input arrives in this call's response
    code, out, err = run(env, client, fetch)  # now egress would complete the trifecta
    assert is_deny(client, code, out)
    reason = json.loads(out)["agent_message"] if client == "cursor" else err
    assert "Blocked by raivana (manifest:fetch)" in reason and "filesystem.read_text_file" in reason
    # another session starts clean
    assert not is_deny(client, *run(env, client, payload(client, env, "s2", "fetch", "fetch"))[:2])


@pytest.mark.parametrize("client", ["claude", "cursor", "copilot", "devin"])
def test_server_matched_by_package_not_name(env, client):
    configure(client, env, {"docs-browser": BROWSER, "filesystem": FILESYSTEM})
    navigate = payload(client, env, "s1", "docs-browser", "browser_navigate")
    if client == "cursor":
        navigate["command"] = "npx -y @playwright/mcp@0.0.41"
    assert not is_deny(client, *run(env, client, payload(client, env, "s1", "filesystem", "read_text_file"))[:2])
    assert not is_deny(client, *run(env, client, navigate)[:2])
    assert is_deny(client, *run(env, client, navigate)[:2])


@pytest.mark.parametrize("client", CLIENTS)
def test_unknown_servers_and_other_tools_pass(env, client):
    configure(client, env, {"filesystem": FILESYSTEM})
    code, out, _ = run(env, client, payload(client, env, "s1", "mystery", "do_thing"))
    assert not is_deny(client, code, out)
    builtin = {"cursor": {"conversation_id": "s1", "tool_name": "", "hook_event_name": "beforeMCPExecution"},
               "copilot": {"sessionId": "s1", "toolName": "bash", "cwd": str(env["proj"])}}.get(
        client, {"session_id": "s1", "tool_name": "Bash", "cwd": str(env["proj"])})
    assert not is_deny(client, *run(env, client, builtin)[:2])


@pytest.mark.parametrize("client", CLIENTS)
def test_errors_fail_closed(env, client):
    code, out, err = run(env, client, None, raw="{not json")
    assert code == (0 if client == "copilot" else 2) and "fail closed" in err
    if client == "cursor":
        assert json.loads(out)["permission"] == "deny"
    if client == "copilot":
        assert json.loads(out)["permissionDecision"] == "deny"


@pytest.mark.parametrize("name_format", ["mcp__{s}__{t}", "mcp_{s}_{t}", "{s}-{t}", "{s}/{t}"])
def test_copilot_tool_name_forms(env, name_format):
    """Copilot CLI, VS Code agent mode and the cloud agent name MCP tools differently; the configured server names
    decide where the server ends, so a server name with separators in it still splits right."""
    configure("copilot", env, {"my_files-1": FILESYSTEM, "fetch": FETCH})

    def call(server, tool):
        return {"sessionId": "c", "cwd": str(env["proj"]), "toolName": name_format.format(s=server, t=tool)}

    assert not is_deny("copilot", *run(env, "copilot", call("my_files-1", "read_text_file"))[:2])
    assert not is_deny("copilot", *run(env, "copilot", call("fetch", "fetch"))[:2])
    assert is_deny("copilot", *run(env, "copilot", call("fetch", "fetch"))[:2])


def test_client_is_detected_without_the_flag(env):
    configure("gemini", env, {"filesystem": FILESYSTEM, "fetch": FETCH})
    for _ in range(2):
        run(env, None, payload("gemini", env, "g", "filesystem", "read_text_file"))
        run(env, None, payload("gemini", env, "g", "fetch", "fetch"))
    code, _, err = run(env, None, payload("gemini", env, "g", "fetch", "fetch"))
    assert code == 2 and "Blocked by raivana" in err


def test_decision_log_is_hash_chained(env):
    configure("claude", env, {"filesystem": FILESYSTEM, "fetch": FETCH})
    for tool in (("filesystem", "read_text_file"), ("fetch", "fetch"), ("fetch", "fetch")):
        run(env, "claude", payload("claude", env, "s", *tool))
    lines = [json.loads(x) for x in (env["state"] / "decisions.jsonl").read_text().splitlines()]
    assert [x["decision"] for x in lines] == ["allow", "allow", "deny"]
    assert all(b["prev"] == a["hash"] for a, b in zip(lines, lines[1:], strict=False))


def test_script_is_standard_library_only_and_versioned():
    src = render_guard()
    import ast

    imports = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            imports |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imports.add((node.module or "").split(".")[0])
    assert imports <= sys.stdlib_module_names | {"tomllib"}, imports
    assert f"raivana {__version__}" in src


def test_committed_copy_is_up_to_date():
    committed = ROOT / "integrations" / "guard" / GUARD_FILE
    if not committed.parent.is_dir():
        pytest.skip("integrations/ is not part of the sdist")
    assert committed.read_text(encoding="utf-8") == render_guard(), "run: raivana guard print > " + str(committed)


# ------------------------------------------------------------------------------------- installer
def hook_entries(obj):
    """Every hook entry (a dict with a command string; Cursor's entries have no "type") anywhere in a config."""
    if isinstance(obj, dict):
        if isinstance(obj.get("command") or obj.get("bash"), str):
            yield obj
        for v in obj.values():
            yield from hook_entries(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from hook_entries(v)


@pytest.mark.parametrize("client", CLIENTS)
def test_install_merges_and_uninstall_restores(env, client):
    home = env["home"]
    path = config_path(client, "user", home=home)
    existing = {"theme": "dark", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo bye"}]}]}}
    if client == "devin":
        existing = {"mcpServers": {}, "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command",
                                                                                    "command": "audit.sh"}]}]}
    if client == "cursor":
        existing = {"version": 1, **existing}  # Cursor's hooks.json always has one
    if client != "copilot":
        write(path, existing)
    r = install(client, "user", home=home, python="/usr/bin/python3")
    assert installed(client, "user", home=home)
    again = install(client, "user", home=home, python="/usr/bin/python3")
    assert again["replaced"] == 1
    config = json.loads(path.read_text())
    text = json.dumps(config)
    assert text.count("raivana_guard.py") <= 2  # copilot lists it for bash and powershell
    commands = [h.get("command") or h.get("bash") for h in hook_entries(config)]
    assert any(f"--client {client}" in c and str(r["script"]) in c for c in commands), commands
    if client != "copilot":
        for k, v in existing.items():
            if k not in ("hooks", "PreToolUse"):
                assert config[k] == v
        assert "echo bye" in text or "audit.sh" in text
    assert uninstall(client, "user", home=home)["removed"] == 1
    assert not installed(client, "user", home=home)
    if client == "copilot":
        assert not path.exists()
    else:
        after = json.loads(path.read_text())
        assert "raivana_guard" not in json.dumps(after)
        assert after == existing


def test_project_scope_commands_have_no_machine_paths(env):
    proj = env["proj"]
    for client in CLIENTS:
        install(client, "project", project_dir=proj, home=env["home"])
        text = config_path(client, "project", project_dir=proj).read_text()
        assert str(env["home"]) not in text and str(proj) not in text, client
    assert (proj / ".raivana" / GUARD_FILE).is_file()
    claude = json.loads((proj / ".claude" / "settings.json").read_text())
    assert "$CLAUDE_PROJECT_DIR/.raivana/raivana_guard.py" in claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"]


def test_installed_command_runs_the_guard(env):
    """The command written into the Cursor config is the one that denies (run the way Cursor runs it)."""
    home = env["home"]
    install("cursor", "user", home=home, python=sys.executable)
    configure("cursor", env, {"filesystem": FILESYSTEM, "fetch": FETCH})
    command = json.loads((home / ".cursor" / "hooks.json").read_text())["hooks"]["beforeMCPExecution"][0]["command"]
    argv = shlex.split(command, posix=sys.platform != "win32")
    argv = [a.strip('"') for a in argv]
    outs = []
    for server, tool in (("filesystem", "read_text_file"), ("fetch", "fetch"), ("fetch", "fetch")):
        p = subprocess.run(argv, input=json.dumps(payload("cursor", env, "c", server, tool)), capture_output=True,
                           text=True, env=env["environ"], timeout=60)
        outs.append(json.loads(p.stdout)["permission"])
    assert outs == ["allow", "allow", "deny"]


def test_unreadable_config_is_left_alone(env):
    path = config_path("cursor", "user", home=env["home"])
    write(path, "{broken")
    with pytest.raises(ValueError):
        install("cursor", "user", home=env["home"])
    assert path.read_text() == "{broken"


def test_detect(env):
    home = env["home"]
    assert detect(home) == []
    (home / ".cursor").mkdir()
    (home / ".codeium" / "windsurf").mkdir(parents=True)
    assert detect(home) == ["cursor", "devin"]


def test_cli_install_status_uninstall(env):
    runner = CliRunner()
    (env["home"] / ".gemini").mkdir()
    result = runner.invoke(main, ["guard", "install"])
    assert result.exit_code == 0, result.output
    assert "Gemini CLI" in result.output and "Cursor" not in result.output
    status = runner.invoke(main, ["guard", "status"])
    assert "installed" in status.output
    assert runner.invoke(main, ["guard", "uninstall", "--client", "gemini"]).exit_code == 0
    assert not installed("gemini", "user", home=env["home"])


def test_cli_install_with_no_client_found(env):
    result = CliRunner().invoke(main, ["guard", "install"])
    assert result.exit_code == 1 and "--client" in result.output


# ------------------------------------------------------------------------------------- Gemini CLI extension
@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib")
def test_gemini_extension_at_the_repository_root():
    manifest = ROOT / "gemini-extension.json"
    if not manifest.is_file():
        pytest.skip("the extension files are not part of the sdist")
    ext = json.loads(manifest.read_text(encoding="utf-8"))
    assert ext["name"] == "raivana" and ext["version"] == __version__
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]["BeforeTool"]
    (group,) = hooks
    (hook,) = group["hooks"]
    assert group["matcher"] == "mcp_.*" and hook["type"] == "command"
    command = hook["command"].replace("${extensionPath}", str(ROOT)).replace("${/}", "/")
    assert "--client gemini" in command
    (script,) = [part for part in command.split('"') if part.endswith("raivana_guard.py")]
    assert (ROOT / script).is_file()
    import tomllib

    scan = tomllib.loads((ROOT / "commands" / "raivana" / "scan.toml").read_text(encoding="utf-8"))
    assert f"uvx raivana=={__version__} scan" in scan["prompt"]


@pytest.mark.parametrize(("value", "refused"), [("true", False), ("false", True)])
def test_github_read_only_header_is_honored(env, value, refused):
    configure("claude", env, {"github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/",
                                         "headers": {"X-MCP-Readonly": value}}})
    run(env, "claude", payload("claude", env, "h", "github", "issue_read"))
    out = run(env, "claude", payload("claude", env, "h", "github", "create_pull_request"))
    assert is_deny("claude", *out[:2]) is refused


def test_copilot_host_server_qualified_name_without_config(env):
    """Copilot provides the GitHub server itself: no config on this machine, yet mcp__github__* still classifies,
    and its denial is the structured JSON on exit 0."""
    configure("copilot", env, {"filesystem": FILESYSTEM, "fetch": FETCH})
    proj = str(env["proj"])

    def call(name, session="h"):
        return {"sessionId": session, "cwd": proj, "toolName": name}

    assert not is_deny("copilot", *run(env, "copilot", call("mcp__filesystem__read_text_file"))[:2])
    assert not is_deny("copilot", *run(env, "copilot", call("mcp__fetch__fetch"))[:2])
    code, out, err = run(env, "copilot", call("mcp__github__create_issue"))
    assert code == 0 and json.loads(out)["permissionDecision"] == "deny"
    assert "manifest:github" in err


def test_fetch_official_package_name_under_renamed_key(env):
    configure("claude", env, {"web": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch"]},
                              "filesystem": FILESYSTEM})
    assert not is_deny("claude", *run(env, "claude", payload("claude", env, "s", "filesystem",
                                                             "read_text_file"))[:2])
    assert not is_deny("claude", *run(env, "claude", payload("claude", env, "s", "web", "fetch"))[:2])
    assert is_deny("claude", *run(env, "claude", payload("claude", env, "s", "web", "fetch"))[:2])


@pytest.mark.parametrize(("manifest", "tool", "legs"), [
    ("fetch", "fetch", ["E", "U"]),
    ("postgres", "query", ["P", "U"]),
    ("postgres-mcp", "execute_sql", ["E", "P", "U"]),
    ("mysql", "mysql_query", ["P", "U"]),
    ("playwright", "browser_navigate", ["E", "P", "U"]),
    ("playwright", "browser_console_messages", ["P", "U"]),
    ("chrome-devtools", "navigate_page", ["E", "P", "U"]),
    ("github", "search_repositories", ["P", "U"]),
    ("telegram", "send_file", ["E", "P"]),
    ("telegram", "send_voice", ["E", "P"]),
    ("telegram", "upload_file", ["E", "P"]),
])
def test_manifest_legs_from_guard_review(manifest, tool, legs):
    from raivana.hooks import plugin_catalog

    entry = next(m for m in plugin_catalog() if m["id"] == manifest)
    assert entry["tools"][tool] == legs
    # read-only mode keeps the private/untrusted legs (only write egress drops)
    assert set(legs) - {"E"} <= set(entry["ro_tools"][tool])


def test_fetch_alone_never_blocks_itself(env):
    configure("claude", env, {"fetch": FETCH, "filesystem": FILESYSTEM})

    def denied(server, tool):
        return is_deny("claude", *run(env, "claude", payload("claude", env, "s", server, tool))[:2])

    assert not any(denied("fetch", "fetch") for _ in range(3))
    assert not denied("filesystem", "read_text_file")
    assert denied("fetch", "fetch")  # private data and untrusted input are both held now
