"""A hook that starts plain `python3` can't run where there is none, so install and status say so."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from raivana import hooks
from raivana.cli import main
from raivana.client_guard import CLIENTS


@pytest.fixture
def no_python3(monkeypatch, tmp_path):
    monkeypatch.setattr(hooks.shutil, "which", lambda name, *a, **k: None if name == "python3" else f"/usr/bin/{name}")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / "project").mkdir()
    monkeypatch.chdir(tmp_path / "project")


@pytest.mark.parametrize("client", CLIENTS)
def test_install_and_status_for_a_project_warn(no_python3, client):
    installed = CliRunner().invoke(main, ["guard", "install", "--client", client, "--scope", "project"])
    assert installed.exit_code == 0, installed.output
    assert "no python3" in " ".join(installed.output.split())
    status = CliRunner().invoke(main, ["guard", "status", "--scope", "project"])
    assert "no python3" in " ".join(status.output.split())


@pytest.mark.parametrize("command", ['python3 "x/raivana_guard.py" --client codex', 'cd "${CLAUDE_PLUGIN_ROOT}"; python3 hooks/raivana_guard.py'])
@pytest.mark.parametrize("project_file", [False, True])
def test_a_plain_python3_is_a_problem_only_when_there_is_none(monkeypatch, command, project_file):
    monkeypatch.setattr(hooks.shutil, "which", lambda name, *a, **k: "/usr/bin/python3")
    assert hooks.python_problem(command, project_file=project_file) is None
    monkeypatch.setattr(hooks.shutil, "which", lambda name, *a, **k: None)
    assert "no python3" in (hooks.python_problem(command, project_file=project_file) or "")


def test_other_commands_are_left_alone(monkeypatch):
    monkeypatch.setattr(hooks.shutil, "which", lambda name, *a, **k: None)
    assert hooks.python_problem("npx something") is None
