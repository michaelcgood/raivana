"""`raivana scan` reads configs from repositories nobody has reviewed yet: none may stop it, stall it, or write to the
terminal."""
from __future__ import annotations

import json
import time

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.nhi.redact import find_secrets

FILES = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}
WEB = {"command": "uvx", "args": ["mcp-server-fetch"]}


def scan(folder, text):
    (folder / ".mcp.json").write_text(text, encoding="utf-8")
    return CliRunner().invoke(main, ["scan", "--no-home", "--project-dir", str(folder)])


def test_deep_nesting_is_reported_as_unreadable(tmp_path):
    result = scan(tmp_path, '{"a":' * 100_000)
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "RVN007" in result.output


@pytest.mark.parametrize("args", [5, True, {"a": 1}, "mcp-server-fetch"])
def test_arguments_of_the_wrong_type_do_not_stop_the_scan(tmp_path, args):
    result = scan(tmp_path, json.dumps({"mcpServers": {"odd": {"command": "x", "args": args}, "files": FILES, "web": WEB}}))
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "files + web" in result.output


def test_a_server_name_cannot_steer_the_terminal_or_the_ci_log(tmp_path):
    result = scan(tmp_path, json.dumps({"mcpServers": {"files\n::error::x\x1b]0;x\x07": FILES, "web": WEB}}))
    assert "trifecta" in result.output
    assert not any(line.startswith("::") for line in result.output.splitlines())
    assert "\x1b]0;" not in result.output and "\x07" not in result.output


@pytest.mark.parametrize("text", ["a" * 200_000, "token" * 40_000, "token" * 40_000 + "=x", "a1" * 100_000])
def test_long_words_are_checked_for_secrets_quickly(text):
    start = time.perf_counter()
    assert find_secrets(text) == []
    assert time.perf_counter() - start < 10  # it took minutes


def test_hundreds_of_servers_are_scanned_quickly(tmp_path):
    servers = {f"s{i}": {"command": f"/opt/unknown-{i}"} for i in range(400)}
    start = time.perf_counter()
    result = scan(tmp_path, json.dumps({"mcpServers": {**servers, "files": FILES, "web": WEB}}))
    assert "files + web" in result.output
    assert time.perf_counter() - start < 30


def test_half_a_character_in_a_config_does_not_stop_the_scan(tmp_path):
    result = scan(tmp_path, '{"mcpServers": {"a\\ud800": {"command": "x\\ud800", "args": ["\\udfff"], "env": {"K": "\\ud800"}}}}')
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("levels", [900, 3000])
def test_deep_nesting_inside_a_server_does_not_stop_the_scan(tmp_path, levels):
    odd = '{"command": "x", "env": {"A": ' + "[" * levels + "1" + "]" * levels + "}}"
    result = scan(tmp_path, '{"mcpServers": {"odd": ' + odd + "}}")
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_a_password_behind_an_odd_scheme_is_still_found():
    assert [h.kind for h in find_secrets("a" + "1" * 45 + "://u:hunter22xyz@h")]
