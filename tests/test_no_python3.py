"""A hook that starts plain `python3` can't run where none works, so install and status say so."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana import hooks
from raivana.cli import main
from raivana.client_guard import CLIENTS

posix = pytest.mark.skipif(os.name == "nt", reason="uses shell scripts as programs")
PLAIN = 'python3 "x/raivana_guard.py" --client codex'


def program(folder: Path, body: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "python3"
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return path


def works(folder: Path) -> Path:
    return program(folder, f'exec "{sys.executable}" "$@"')


@pytest.fixture
def place(monkeypatch, tmp_path):
    """A project folder, a home folder and an empty PATH."""
    for name in ("home", "project", "empty"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.chdir(tmp_path / "project")
    return tmp_path


@pytest.mark.parametrize("client", CLIENTS)
def test_install_and_status_for_a_project_warn(place, client):
    installed = CliRunner().invoke(main, ["guard", "install", "--client", client, "--scope", "project"])
    assert installed.exit_code == 0, installed.output
    assert "python3 is not on the PATH" in " ".join(installed.output.split())
    status = " ".join(CliRunner().invoke(main, ["guard", "status", "--scope", "project"]).output.split())
    assert "python3 is not on the PATH" in status
    assert "install Python 3.11 or later" in status and "run raivana guard install again" not in status


@posix
@pytest.mark.parametrize("command", [PLAIN, 'cd "${CLAUDE_PLUGIN_ROOT}"; python3 hooks/raivana_guard.py'])
@pytest.mark.parametrize("project_file", [False, True])
def test_a_python3_that_works_is_no_problem(place, monkeypatch, command, project_file):
    assert "not on the PATH" in (hooks.python_problem(command, project_file=project_file) or "")
    works(place / "bin")
    monkeypatch.setenv("PATH", f"{place / 'empty'}{os.pathsep}{place / 'bin'}")
    assert hooks.python_problem(command, project_file=project_file) is None


@posix
def test_one_in_a_virtual_environment_does_not_count(place, monkeypatch):
    works(place / "venv" / "bin")
    (place / "venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    monkeypatch.setenv("PATH", str(place / "venv" / "bin"))
    assert "only in a virtual environment" in (hooks.python_problem(PLAIN, project_file=True) or "")
    works(place / "bin")
    monkeypatch.setenv("PATH", f"{place / 'venv' / 'bin'}{os.pathsep}{place / 'bin'}")
    assert hooks.python_problem(PLAIN, project_file=True) is None


@posix
@pytest.mark.parametrize("body", ["echo Python was not found; exit 49", "echo 3 6; echo /usr/bin/python3"])
def test_one_that_does_not_run_or_is_too_old_is_a_problem(place, monkeypatch, body):
    program(place / "bin", body)
    monkeypatch.setenv("PATH", str(place / "bin"))
    assert "does not work" in (hooks.python_problem(PLAIN, project_file=True) or "")


@posix
def test_one_in_the_project_is_never_started(place, monkeypatch):
    program(place / "project" / "bin", f"touch {place / 'started'}")
    monkeypatch.setenv("PATH", str(place / "project" / "bin"))
    assert "not on the PATH" in (hooks.python_problem(PLAIN, project_file=True) or "")
    assert not (place / "started").exists()


def test_other_commands_are_left_alone(place):
    assert hooks.python_problem("npx something") is None
