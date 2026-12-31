"""The hook command of the Claude Code plugin, as Claude's plugin directory checks it."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "integrations" / "claude-code"


@pytest.mark.parametrize("file", ["integrations/claude-code/hooks/hooks.json", "hooks/hooks.json"])
def test_no_quotes_inside_a_quoted_command_substitution(file):
    """`claude plugin validate --strict` reads "$(sh "${CLAUDE_PLUGIN_ROOT}/x")" as a placeholder without quotes."""
    (event,) = json.loads((ROOT / file).read_text())["hooks"].values()
    assert '"$(' not in event[0]["hooks"][0]["command"]


@pytest.mark.skipif(os.name == "nt", reason="runs the hook with /bin/sh")
def test_the_plugin_hook_never_approves_a_call(tmp_path):
    """It refuses a call or says nothing: Claude Code's own permission prompt still decides."""
    command = json.loads((PLUGIN / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    env = {"HOME": str(tmp_path), "CLAUDE_PLUGIN_ROOT": str(PLUGIN), "RAIVANA_HOOK_STATE_DIR": str(tmp_path / "state"),
           "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
    calls = [("mcp__github__get_file_contents", {"owner": "a", "repo": "b", "path": "c"}, 0),
             ("mcp__fetch__fetch", {"url": "https://else.example/"}, None), ("Read", {"file_path": "x"}, 0)]
    for tool, given, expected in calls:
        data = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": given, "cwd": str(tmp_path)}
        out = subprocess.run(["/bin/sh", "-c", command], input=json.dumps(data), capture_output=True, text=True, env=env,
                             cwd=tmp_path, timeout=30)
        assert out.stdout == ""
        assert out.returncode in (0, 2) if expected is None else out.returncode == expected
    broken = subprocess.run(["/bin/sh", "-c", command], input="{", capture_output=True, text=True, env=env, cwd=tmp_path, timeout=30)
    assert (broken.stdout, broken.returncode) == ("", 2)
