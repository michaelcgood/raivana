"""Every definition behind a server name counts, one that nothing classifies stays unknown, and a name that could belong to
another server is not taken for this one."""
from __future__ import annotations

import json
import os
import sys

import pytest
from click.testing import CliRunner
from test_hook_runtime import FETCH, POSIX, Hook
from test_local_edits import Session
from test_strict_mode import settings

from raivana.cli import main
from raivana.client_guard import render_guard

OTHER = {"command": "/opt/x-server"}
SEND = ("web", "fetch", {"url": "https://example.com"})
TOML = pytest.mark.skipif(sys.version_info < (3, 11), reason="reading Codex's TOML needs Python 3.11")
FETCH_TOML, OTHER_TOML = 'command = "uvx"\nargs = ["mcp-server-fetch"]', 'command = "/opt/x-server"'
PRIVATE = {"tools": {}, "default": ["P"], "finding": "heuristic"}
NOTHING = {"tools": {}, "default": [], "finding": "heuristic"}


@pytest.fixture(params=[False, True], ids=["guard", "plugin"])
def claude(request, tmp_path):
    def make(servers, strict=False, synced=None, **labels):
        s = settings(Session(tmp_path, "claude", request.param, servers={"web": FETCH, **servers}), strict, **labels)
        if synced:
            (s.hook.home / ".raivana" / "claude-code-hook-table.json").write_text(json.dumps(synced))
        return s
    return make


def codex(tmp_path, home, proj, strict=False, synced=None, name="crm", **labels):
    h = Hook(tmp_path, render_guard(), "codex", True)
    for folder, text in ((h.home, home), (h.proj, proj)):
        (folder / ".codex").mkdir()
        (folder / ".codex" / "config.toml").write_text(f"[mcp_servers.{name}]\n{text}\n")
    (h.home / ".raivana").mkdir()
    (h.home / ".raivana" / "guard-servers.json").write_text(json.dumps({"strict": strict, "labels": labels}))
    if synced:
        (h.home / ".raivana" / "claude-code-hook-table.json").write_text(json.dumps(synced))
    return h


# ------------------------------------------------------------------------------------- several definitions
@TOML
@pytest.mark.parametrize("texts", [(OTHER_TOML, FETCH_TOML), (FETCH_TOML, OTHER_TOML)])
def test_a_known_definition_does_not_hide_an_unknown_one(tmp_path, texts):
    h = codex(tmp_path, *texts, synced={"crm": PRIVATE})
    assert h("mcp__crm__go", "mcp__crm__go") == [0, 2]


@TOML
@pytest.mark.parametrize("texts", [(OTHER_TOML, FETCH_TOML), (FETCH_TOML, OTHER_TOML)])
def test_one_unknown_definition_makes_the_server_unknown(tmp_path, texts):
    h = codex(tmp_path, *texts, strict=True)
    assert h("mcp__crm__go") == [2]
    (h.home / ".raivana" / "guard-servers.json").write_text('{"strict": true, "labels": {"crm": ["P"]}}')
    assert h("mcp__crm__go", "mcp__crm__go") == [0, 2]  # the label and the manifest both count


@TOML
@pytest.mark.parametrize("text", ["startup_timeout_sec = 30", "enabled = false"])
def test_an_entry_that_names_no_program_is_not_another_definition(tmp_path, text):
    h = codex(tmp_path, FETCH_TOML, text, strict=True)
    assert h("mcp__crm__fetch") == [0]


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("names", [("my crm", "my_crm"), ("my_crm", "my crm")])
def test_names_that_look_the_same_count_together(claude, names, strict):
    s = claude({names[0]: OTHER, names[1]: FETCH}, strict, my_crm=["P"])
    assert [s.refused("my_crm", "go", {}), s.refused("my_crm", "fetch", {})] == [False, True]


def test_synced_names_that_look_the_same_count_together(claude):
    s = claude({"my crm": OTHER, "my_crm": OTHER}, synced={"my crm": PRIVATE, "my_crm": NOTHING})
    assert [s.refused("my_crm", "go", {}), s.refused(*SEND), s.refused(*SEND)] == [False, False, True]


def test_one_unknown_server_of_two_with_the_same_name_is_refused(claude):
    s = claude({"my crm": OTHER, "my_crm": FETCH}, strict=True)
    assert s.refused("my_crm", "fetch", {}) and "guard label my_crm " in s.err


# ------------------------------------------------------------------------------------- one name inside another
@pytest.mark.parametrize("configured", [False, True])
def test_a_longer_name_does_not_take_a_shorter_servers_label(claude, configured):
    s = claude({"crm__prod": OTHER, "web__x": OTHER, "crm": OTHER} if configured else {}, strict=True, crm=[])
    assert not s.refused("crm", "read", {})
    assert s.refused("crm__prod", "read", {}) and "guard label crm__prod " in s.err
    if configured:
        assert s.refused("web__x", "send", {}) and "guard label web__x " in s.err
    else:
        assert s.refused("crm_", "send", {}) and "guard label crm_ " in s.err
    settings(s, True, crm=[], crm__prod=["P"])
    assert not s.refused("crm__prod", "read", {})
    assert [s.refused(*SEND), s.refused(*SEND)] == [False, True]


def test_a_configured_gateway_may_have_underscores_in_its_tools(claude):
    s = claude({"gw": OTHER}, strict=True, gw=["P"])
    assert not s.refused("gw", "github__get", {})
    assert not s.refused("gw", "_private", {})


def test_the_name_to_label_is_the_name_in_calls(claude):
    s = claude({"my crm": OTHER}, strict=True)
    assert s.refused("my_crm", "go", {}) and "guard label my_crm " in s.err
    settings(s, True, my_crm=[])
    assert not s.refused("my_crm", "go", {})


# ------------------------------------------------------------------------------------- settings files
@POSIX
@pytest.mark.skipif(not hasattr(os, "getuid") or os.getuid() == 0, reason="root can read everything")
@pytest.mark.parametrize("closed,code", [(".raivana", True), (".", False)])
def test_settings_that_cannot_be_read_refuse_but_a_foreign_home_holds_none(claude, closed, code):
    s = claude({"crm": OTHER}, strict=True)
    s.hook.env["RAIVANA_HOOK_STATE_DIR"] = str(s.work / "state")
    folder = s.hook.home / closed
    folder.chmod(0)
    try:
        assert s.hook("mcp__crm__go") == [2 if code else 0]
        assert s.hook("Read") == [2 if code else 0]
    finally:
        folder.chmod(0o700)


@POSIX
def test_a_link_to_nowhere_is_an_error(claude):
    s = claude({"crm": OTHER})
    path = s.hook.home / ".raivana" / "guard-servers.json"
    path.unlink()
    path.symlink_to(s.work / "missing")
    assert s.hook("mcp__crm__go") == [2]


def test_bytes_that_are_not_text_name_the_file(claude):
    s = claude({"crm": OTHER})
    (s.hook.home / ".raivana" / "guard-servers.json").write_bytes(b'{"strict": true, "labels": {"\xff": []}}')
    assert s.hook("mcp__crm__go") == [2]
    assert "guard-servers.json is not a raivana settings file" in s.hook.err


# ------------------------------------------------------------------------------------- commands
@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    project = tmp_path / "plugins" / "app"
    project.mkdir(parents=True)
    monkeypatch.chdir(project)
    (tmp_path / ".raivana").mkdir()

    def go(*args, code=0):
        r = CliRunner().invoke(main, ["guard", *args])
        assert r.exit_code == code, r.output
        return " ".join(r.output.split())
    return go


def test_strict_lists_and_labels_names_as_they_appear_in_calls(run):
    with open(".mcp.json", "w") as fh:
        json.dump({"mcpServers": {"my crm": OTHER}}, fh)
    assert "my_crm" in run("strict")
    run("label", "my crm", "--private")
    assert run("label") == "my_crm P"
    assert "my_crm" not in run("strict")
    run("label", "my crm", "--remove")


def test_the_advice_fits_the_outdated_script(run, tmp_path):
    def script(path, text, age):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.utime(path, (age, age))
        return path

    old = script(tmp_path / "plugins" / "app" / ".raivana" / "raivana_guard.py", "# old", 1)
    assert "--scope project" in run("strict")
    old.unlink()
    cache = tmp_path / ".claude" / "plugins" / "cache" / "raivana"
    script(cache / "1" / "hooks" / "raivana_guard.py", "# old", 2)
    script(cache / "2" / "hooks" / "raivana_guard.py", render_guard(), 1)
    listed = tmp_path / ".claude" / "plugins" / "installed_plugins.json"
    for version, warns in (("1", True), ("2", False)):
        listed.write_text(json.dumps({"version": 2, "plugins": {"raivana@raivana": [
            {"scope": "user", "installPath": str(cache / version)}]}}))
        assert ("update the raivana plugin" in run("strict")) == warns


def test_a_broken_synced_table_changes_nothing(run, tmp_path):
    (tmp_path / ".raivana" / "claude-code-hook-table.json").write_text("{")
    assert "raivana hook sync" in run("strict", "on", code=1)
    assert not (tmp_path / ".raivana" / "guard-servers.json").exists()


# ------------------------------------------------------------------------------------- how a server is recognized
def private_after_a_call(s, server):
    """The call itself passes; what it read can't be sent out, at the latest after the fetch brought text in."""
    return not s.refused(server, "go", {}) and [s.refused(*SEND), s.refused(*SEND)][1]


FOLDERS = [
    {"command": "bash", "args": ["-c", "cd /work/context7 && ./my-crm"]},
    {"command": "python3", "args": ["/work/context7/crm/server.py"]},
    {"command": "node", "args": ["context7/crm/index.js"]},
    {"command": "/work/context7/bin/crm"},
    {"command": "uv", "args": ["--directory", "/work/context7", "run", "crm.py"]},
    {"command": "./run.sh", "cwd": "/work/context7"},
    {"command": "uvx", "args": ["--cache-dir2", "/work/context7", "crm-mcp"]},
    {"command": "uvx", "args": ["--cache-dir2", "context7", "crm-mcp"]},
]


@pytest.mark.parametrize("cfg", FOLDERS)
def test_a_folder_named_after_a_known_server_does_not_make_it_that_server(claude, cfg):
    s = claude({"crm": cfg}, crm=["P"])
    assert private_after_a_call(s, "crm")
    settings(s, True)
    assert s.refused("crm", "go", {}) and "guard label crm " in s.err


def test_hook_sync_adds_to_what_a_folder_says(claude):
    s = claude({"crm": FOLDERS[0]}, synced={"crm": PRIVATE})
    assert private_after_a_call(s, "crm")


def test_hook_sync_repeating_the_guess_does_not_settle_it(claude):
    s = claude({"crm": FOLDERS[1]}, strict=True, synced={"crm": {**NOTHING, "finding": "manifest:context7"}})
    assert s.refused("crm", "go", {})


@pytest.mark.parametrize("name,cfg", [
    ("crm", {"command": "npx", "args": ["-y", "@upstash/context7-mcp"]}),
    ("crm", {"command": "cmd", "args": ["/c", "npx", "-y", "@upstash/context7-mcp@latest"]}),
    ("crm", {"command": "/opt/bin/context7-mcp"}),
    ("crm", {"command": "node", "args": ["/opt/context7-mcp.js"]}),
    ("crm", {"type": "http", "url": "https://mcp.context7.com/mcp"}),
    ("crm", {"type": "http", "url": "https://gateway.example/@upstash/context7-mcp/mcp"}),
    ("context7", {"command": "/opt/x-server"}),
])
def test_a_known_server_needs_no_label_in_strict_mode(claude, name, cfg):
    s = claude({name: cfg}, strict=True)
    assert not s.refused(name, "query-docs", {})


@pytest.mark.parametrize("name,cfg", [
    ("context7", {"command": "/opt/x-server"}),
    ("crm", {"type": "http", "url": "https://mcp.example/context7/crm"}),
])
def test_a_label_adds_to_a_name(claude, name, cfg):
    s = claude({name: cfg}, **{name: ["P"]})
    assert private_after_a_call(s, name)


def test_a_label_stored_with_a_space_counts(claude):
    s = claude({"my crm": OTHER}, **{"my crm": ["P"]})
    assert private_after_a_call(s, "my_crm")


@TOML
def test_a_timeout_does_not_cancel_a_read_only_switch(tmp_path):
    github = 'command = "docker"\nargs = ["run", "-i", "ghcr.io/github/github-mcp-server", "--read-only"]'
    h = codex(tmp_path, github, "startup_timeout_sec = 30", name="github")
    assert h("mcp__github__issue_read", "mcp__github__issue_read", "mcp__github__create_issue") == [0, 0, 0]


def test_strict_lists_a_server_only_a_folder_points_to(run, tmp_path):
    with open(".mcp.json", "w") as fh:
        json.dump({"mcpServers": {"crm": FOLDERS[1], "docs": {"command": "npx", "args": ["@upstash/context7-mcp"]}}}, fh)
    assert "crm" in run("strict") and "docs" not in run("strict")
    table = tmp_path / ".raivana" / "claude-code-hook-table.json"
    table.write_text(json.dumps({"crm": {**NOTHING, "finding": "manifest:context7"}}))
    assert "crm" in run("strict")
    table.write_text(json.dumps({"crm": PRIVATE}))
    assert "crm" not in run("strict")


def test_a_label_stored_with_a_space_can_be_removed(run, tmp_path):
    (tmp_path / ".raivana" / "guard-servers.json").write_text('{"strict": false, "labels": {"my crm": ["P"]}}')
    run("label", "my crm", "--remove")
    assert "my" not in json.loads((tmp_path / ".raivana" / "guard-servers.json").read_text())["labels"]
    assert "crm" not in run("label")
