"""The command written to a client's settings must name an interpreter that will still be there later.

`uvx raivana guard install` runs in an environment in uv's cache, whose bin folder uvx puts first on PATH. Clearing the
cache deletes it. The hook then cannot start, and Codex and Gemini CLI let the call run.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana import doctor_claude, hooks
from raivana.cli import main
from raivana.client_guard import CLIENTS, config_path, entry_problem, install

posix = pytest.mark.skipif(os.name == "nt", reason="uses shell scripts as stand-in interpreters")


def python_at(folder: Path, version: str | None = "3 12", name: str = "python3") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / name
    p.write_text(f"#!/bin/sh\necho {version}\n" if version else "#!/bin/sh\nexit 1\n")
    p.chmod(0o755)
    return p


def environment(root: Path) -> Path:
    """A virtual environment like the one uvx makes."""
    p = python_at(root / "bin")
    (root / "pyvenv.cfg").write_text("home = /somewhere\n")
    return p


@pytest.fixture
def path(monkeypatch):
    return lambda *folders: monkeypatch.setenv("PATH", os.pathsep.join(str(f) for f in folders))


@posix
def test_the_environment_uvx_puts_first_is_passed_over(tmp_path, path):
    uvx, system = environment(tmp_path / "cache" / "archive-v0" / "abc"), python_at(tmp_path / "usr" / "bin")
    path(uvx.parent, system.parent)
    assert hooks.python_command() == str(system)


@posix
def test_an_interpreter_that_does_not_run_is_passed_over(tmp_path, path):
    stub, system = python_at(tmp_path / "stub", version=None), python_at(tmp_path / "usr" / "bin")
    path(stub.parent, system.parent)
    assert hooks.python_command() == str(system)


@posix
def test_a_relative_or_empty_folder_on_path_is_passed_over(tmp_path, path, monkeypatch):
    python_at(tmp_path / "here")
    system = python_at(tmp_path / "usr" / "bin")
    monkeypatch.chdir(tmp_path)
    path("here", "", system.parent)
    assert hooks.python_command() == str(system)


@posix
def test_with_no_other_python_it_uses_the_one_the_environment_was_made_from(tmp_path, path, monkeypatch):
    path(environment(tmp_path / "env").parent)
    base = python_at(tmp_path / "uv" / "cpython-3.13.5-linux-x86_64-gnu" / "bin", name="python3.13")
    monkeypatch.setattr(sys, "_base_executable", str(base), raising=False)
    assert hooks.python_command() == str(base)
    (tmp_path / "uv" / "cpython-3.13-linux-x86_64-gnu").symlink_to(base.parent.parent)
    assert hooks.python_command() == str(tmp_path / "uv" / "cpython-3.13-linux-x86_64-gnu" / "bin" / "python3.13")


@posix
def test_a_python_that_can_read_codex_settings_comes_first(tmp_path, path, monkeypatch):
    env, old = environment(tmp_path / "env"), python_at(tmp_path / "usr" / "bin", "3 9")
    newer, too_old = python_at(tmp_path / "opt" / "bin", "3 11"), python_at(tmp_path / "ancient", "3 8")
    base = python_at(tmp_path / "uv" / "bin", "3 13")
    monkeypatch.setattr(sys, "_base_executable", str(base), raising=False)
    path(env.parent, too_old.parent, old.parent, newer.parent)
    assert hooks.python_command() == str(newer)
    path(env.parent, too_old.parent, old.parent)
    assert hooks.python_command() == str(base)
    monkeypatch.setattr(sys, "_base_executable", str(python_at(tmp_path / "uv310" / "bin", "3 10")), raising=False)
    assert hooks.python_command() == str(old)


@posix
def test_python_3_10_names_the_environments_own_copy_as_its_base(tmp_path, path, monkeypatch):
    env, root = environment(tmp_path / "env"), tmp_path / "uv" / "cpython-3.10.22-linux-x86_64-gnu"
    path(env.parent)
    base = python_at(root / "bin", "3 10")
    monkeypatch.setattr(sys, "_base_executable", str(env), raising=False)
    monkeypatch.setattr(sys, "base_prefix", str(root))
    assert hooks.python_command() == str(base)


def test_the_nix_store_and_environments_are_short_lived(tmp_path):
    assert hooks.short_lived("/nix/store/abc-python3-3.12/bin/python3") == (os.name != "nt")
    assert not hooks.short_lived("/run/current-system/sw/bin/python3")
    (tmp_path / "Scripts").mkdir()
    (tmp_path / "pyvenv.cfg").write_text("")
    assert hooks.short_lived(str(tmp_path / "Scripts" / "python.exe"))


def test_the_chosen_python_runs_here():
    p = hooks.python_command()
    assert os.path.isabs(p) and subprocess.run([p, "-c", "print(1)"], capture_output=True, text=True).stdout.strip() == "1"


@posix
@pytest.mark.parametrize("client", CLIENTS)
def test_status_shows_a_guard_whose_python_is_gone(tmp_path, monkeypatch, client):
    monkeypatch.setenv("HOME", str(tmp_path))
    uvx = environment(tmp_path / "cache" / "abc")
    install(client, "user", home=tmp_path, python=str(uvx))
    assert "can be deleted" in (entry_problem(client, "user", home=tmp_path) or "")
    uvx.unlink()
    assert "is gone" in (entry_problem(client, "user", home=tmp_path) or "")
    assert "does not run" in CliRunner().invoke(main, ["guard", "status"], env={"COLUMNS": "400"}).output.replace("\n", " ")
    install(client, "user", home=tmp_path)  # installing again repairs it
    assert entry_problem(client, "user", home=tmp_path) is None
    assert str(uvx) not in config_path(client, "user", home=tmp_path).read_text()


@pytest.mark.parametrize("client", CLIENTS)
def test_the_committed_project_config_has_no_path_to_check(tmp_path, client):
    install(client, "project", tmp_path, home=tmp_path)
    assert entry_problem(client, "project", tmp_path, home=tmp_path) is None


@posix
def test_doctor_shows_an_exported_hook_whose_python_is_gone(tmp_path):
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    uvx = environment(tmp_path / "cache" / "abc")
    script = tmp_path / ".claude" / "hooks" / hooks.HOOK_FILE
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "mcp__x__.*", "hooks": [
        {"type": "command", "command": f'"{uvx}" "{script}"', "timeout": 10, "onFailure": "block"}]}]}}))

    def status() -> list[str]:
        return [c.status for c in doctor_claude.check_settings(tmp_path / "p", tmp_path) if c.name == "raivana hook interpreter"]
    assert status() == ["WARN"]
    uvx.unlink()
    assert status() == ["FAIL"]
