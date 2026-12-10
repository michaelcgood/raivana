"""MCP config discovery and parsing across Claude Desktop, Claude Code, Cursor and VS Code formats."""

import json
from pathlib import Path

import pytest

from raivana.nhi import redact
from raivana.nhi.collectors import mcp

STRIPE = "sk" + "_live_" + "51Qf" + "T" * 24
GHP = "gh" + "p_" + "R" * 36


@pytest.fixture(autouse=True)
def _salt(tmp_path, monkeypatch):
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path / "rh"))
    redact.reset_salt_cache()


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


@pytest.fixture
def workstation(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "repo"
    _write(home / "Library/Application Support/Claude/claude_desktop_config.json", {"mcpServers": {
        "stripe": {"command": "npx", "args": ["-y", "@stripe/mcp", "--tools=all"], "env": {"STRIPE_SECRET_KEY": STRIPE}},
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", str(home)]},
    }})
    _write(home / ".claude.json", {"mcpServers": {"time": {"command": "uvx", "args": ["mcp-server-time==0.6.2"]}},
                                   "projects": {str(proj): {"mcpServers": {
                                       "db": {"command": "uvx", "args": [
                                           "mcp-server-postgres",
                                           "postgres://app:Pa55word99@prod-db.internal/ledger"]}}}}})
    _write(home / ".cursor/mcp.json", {"mcpServers": {"github": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": GHP}}}})
    _write(proj / ".vscode/mcp.json", """{
      // VS Code allows comments and trailing commas
      "inputs": [{"id": "tok", "type": "promptString", "password": true}],
      "servers": {
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp",
                   "headers": {"Authorization": "Bearer ${input:tok}"}},
        "shell": {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/acme/mcp-shell:latest"]},
      },
    }""")
    _write(proj / ".mcp.json", {"mcpServers": {"sentry": {"type": "http", "url": "https://mcp.sentry.dev/mcp"}}})
    return home, proj


def _by_name(entities):
    return {e.name: e for e in entities}


def test_discovers_every_client_and_scope(workstation):
    home, proj = workstation
    res = mcp.collect(project_dirs=(str(proj),), home=str(home))
    ents = _by_name(res.entities)
    assert set(ents) == {"stripe", "fs", "time", "db", "github", "remote", "shell", "sentry"}
    assert ents["stripe"].metadata["client"] == "claude_desktop"
    assert ents["remote"].metadata["client"] == "vscode" and ents["remote"].metadata["transport"] == "http"
    assert ents["db"].metadata["config_scope"].startswith("project-local:")
    assert ents["stripe"].metadata["config_path"].startswith("~/Library/")  # home path never leaks
    assert all(e.role == "ai_agent" and e.source == "mcp" for e in ents.values())


def test_plaintext_secrets_flagged_and_redacted(workstation):
    home, proj = workstation
    ents = _by_name(mcp.collect(project_dirs=(str(proj),), home=str(home)).entities)
    blob = json.dumps([e.model_dump(mode="json") for e in ents.values()])
    assert STRIPE not in blob and GHP not in blob and "Pa55word99" not in blob
    assert ents["stripe"].has_plaintext_secret and ents["stripe"].secrets[0].location == "env.STRIPE_SECRET_KEY"
    assert ents["stripe"].secrets[0].kind == "stripe_live_key"
    assert ents["github"].secrets[0].kind == "github_token"
    assert ents["db"].secrets[0].kind == "postgres_url_password"
    assert not ents["remote"].has_plaintext_secret  # ${input:tok} is a reference
    assert ents["remote"].metadata["header_names"] == ["Authorization"]
    assert ents["stripe"].metadata["env_var_names"] == ["STRIPE_SECRET_KEY"]


def test_pinning_and_capabilities(workstation):
    home, proj = workstation
    ents = _by_name(mcp.collect(project_dirs=(str(proj),), home=str(home)).entities)
    assert ents["stripe"].metadata["pinned"] is False and "unpinned_package" in ents["stripe"].metadata["flags"]
    assert ents["github"].metadata["pinned"] is True
    assert ents["time"].metadata["pinned"] is True
    assert ents["shell"].metadata["pinned"] is False  # docker :latest
    assert "broad_filesystem" in ents["fs"].metadata["flags"] and ents["fs"].is_wildcard
    db = ents["db"]
    assert "database_access" in db.metadata["flags"]
    assert {(p.action, p.tier) for p in db.permissions} >= {("write", "production"), ("delete", "production")}
    assert all("Pa55word99" not in p.resource for p in db.permissions)
    assert "arbitrary_execution" not in ents["sentry"].metadata["flags"]


@pytest.mark.parametrize("command,args,pinned", [
    ("npx", ["-y", "@scope/pkg"], False),
    ("npx", ["-y", "@scope/pkg@1.2.3"], True),
    ("npx", ["pkg@latest"], False),
    ("pnpm", ["dlx", "pkg@2.0.0"], True),
    ("uvx", ["mcp-server-git"], False),
    ("uvx", ["--from", "mcp-server-git==0.6.2", "mcp-server-git"], True),
    ("docker", ["run", "-i", "--rm", "img@sha256:abc"], True),
    ("node", ["server.js"], None),
])
def test_package_spec(command, args, pinned):
    assert mcp.package_spec(command, args)[2] is pinned


def test_display_path_is_posix_and_home_relative():
    assert mcp._display_path("C:\\Users\\dana\\.cursor\\mcp.json", Path("C:\\Users\\dana")) == "~/.cursor/mcp.json"
    assert mcp._display_path("/home/dana/x/.mcp.json", Path("/home/dana")) == "~/x/.mcp.json"
    assert mcp._display_path("/home/danaX/.mcp.json", Path("/home/dana")) == "/home/danaX/.mcp.json"


def test_jsonc_and_bad_files(tmp_path):
    assert mcp.strip_jsonc('{"a": "http://x//y", /* c */ "b": [1,2,],}') == '{"a": "http://x//y",  "b": [1,2]}'
    proj = tmp_path / "p"
    _write(proj / ".mcp.json", "{ not json")
    res = mcp.collect(project_dirs=(str(proj),), home=str(tmp_path / "nohome"))
    assert not res.entities and any("could not parse" in w for w in res.warnings)


def test_windows_appdata_paths(tmp_path):
    locs = mcp.config_locations(tmp_path, (), appdata=tmp_path / "AppData/Roaming")
    assert any(loc.path.as_posix().endswith("Roaming/Claude/claude_desktop_config.json") for loc in locs)
