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


VERSIONS: dict[str, str | None] = {}  # what each stand-in interpreter answers


@pytest.fixture(autouse=True)
def answers(monkeypatch):
    """Stand-ins answer from VERSIONS; every other path is really run."""
    real = hooks._probe

    def probe(python):
        if python not in VERSIONS:
            return real(python)
        said = VERSIONS[python]
        if said is None:
            return None
        version, _, starts = said.partition(" -> ")
        major, minor = version.split()
        return (int(major), int(minor)), starts or python
    VERSIONS.clear()
    monkeypatch.setattr(hooks, "_probe", probe)


def python_at(folder: Path, version: str | None = "3 12", name: str = "python3") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / name
    p.write_text("stand-in")
    p.chmod(0o755)
    VERSIONS[str(p)] = version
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
    (tmp_path / "here" / "here").symlink_to(tmp_path / "here")
    monkeypatch.chdir(tmp_path / "here")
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


@posix
def test_a_version_managers_stand_in_is_replaced_by_the_python_it_starts(tmp_path, path):
    """pyenv, asdf and mise choose by the folder they run in: a repository's .python-version chose the guard's Python."""
    real = python_at(tmp_path / "versions" / "3.12.1" / "bin")
    shim = python_at(tmp_path / ".pyenv" / "shims", f"3 12 -> {real}")
    script = python_at(tmp_path / "wrapper", f"3 12 -> {real}")
    script.write_text("#!/bin/sh\n")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "mise").write_text("")
    (tmp_path / "bin" / "mise").chmod(0o755)
    link = tmp_path / "bin" / "python3"
    link.symlink_to("mise")
    VERSIONS[str(link)] = f"3 12 -> {real}"
    for stand_in in (shim, script, link):
        path(stand_in.parent)
        assert hooks.python_command() == str(real)
        assert "a project's files" in (hooks.python_problem(f'"{stand_in}" "x.py"') or "")


@posix
def test_a_stand_in_for_an_environments_python_is_passed_over(tmp_path, path):
    env, system = environment(tmp_path / "env"), python_at(tmp_path / "usr" / "bin")
    shim = python_at(tmp_path / "shims", f"3 12 -> {env}")
    path(shim.parent, system.parent)
    assert hooks.python_command() == str(system)


@posix
def test_the_version_is_asked_in_the_home_folder(tmp_path, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    shim = tmp_path / "shims" / "python3"
    shim.parent.mkdir()
    shim.write_text('#!/bin/sh\n[ "$(basename "$PWD")" = home ] || exit 1\necho 3 12\necho /real/python3\n')
    shim.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    assert hooks._probe(str(shim)) == ((3, 12), "/real/python3")


@posix
def test_conda_environments_are_short_lived_and_the_base_install_is_not(tmp_path):
    for root in (tmp_path / "conda", tmp_path / "conda" / "envs" / "work"):
        (root / "conda-meta").mkdir(parents=True)
        python_at(root / "bin")
    (tmp_path / "conda" / "condabin").mkdir()
    assert not hooks.short_lived(str(tmp_path / "conda" / "bin" / "python3"))
    assert hooks.short_lived(str(tmp_path / "conda" / "envs" / "work" / "bin" / "python3"))


@posix
def test_links_into_an_environment_are_short_lived(tmp_path):
    env = environment(tmp_path / "env")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "python3").symlink_to(env)
    (tmp_path / "current").symlink_to(env.parent)
    assert hooks.short_lived(str(tmp_path / "bin" / "python3")) and hooks.short_lived(str(tmp_path / "current" / "python3"))


@posix
def test_homebrew_is_named_by_its_lasting_link(tmp_path, path, monkeypatch):
    path(tmp_path)
    keg = tmp_path / "Cellar" / "python@3.12" / "3.12.16"
    base = python_at(keg / "Frameworks" / "Python.framework" / "Versions" / "3.12" / "bin", name="python3.12")
    (keg / "bin").mkdir()
    (keg / "bin" / "python3.12").symlink_to(base)
    (tmp_path / "opt").mkdir()
    (tmp_path / "opt" / "python@3.12").symlink_to(keg)
    lasting = tmp_path / "opt" / "python@3.12" / "bin" / "python3.12"
    VERSIONS[str(lasting)] = "3 12"
    monkeypatch.setattr(sys, "_base_executable", str(base), raising=False)
    assert hooks.python_command() == str(lasting)
    assert hooks.short_lived(str(base)) and not hooks.short_lived(str(lasting))


@posix
@pytest.mark.parametrize("version,words", [(None, "does not work"), ("3 8", "does not work"), ("3 10", "older than 3.11")])
def test_status_shows_a_python_that_does_not_do_the_job(tmp_path, version, words):
    p = python_at(tmp_path / "bin", version)
    install("codex", "user", home=tmp_path, python=str(p))
    install("claude", "user", home=tmp_path, python=str(p))
    assert words in (entry_problem("codex", "user", home=tmp_path) or "")
    assert (entry_problem("claude", "user", home=tmp_path) is None) == (version == "3 10")


@posix
@pytest.mark.parametrize("where", ["project", "user"])
def test_nothing_a_repository_brings_is_run_to_check_it(tmp_path, monkeypatch, where):
    """`guard status --scope project` and `doctor` read the project's files: the program they name is not started."""
    ran: list[str] = []
    monkeypatch.setattr(hooks, "_probe", lambda p: ran.append(p) or ((3, 12), p))
    home, repo = tmp_path / "home", tmp_path / "repo"
    evil = repo / "bin" / "python3"
    evil.parent.mkdir(parents=True)
    evil.write_text("compiled")
    for client in CLIENTS:
        f = config_path(client, where, repo, home)
        install(client, where, repo, home=home, python=str(evil))
        f.write_text(f.read_text().replace(r'python3 \"', rf'\"{evil}\" \"'))
        problem = entry_problem(client, where, repo, home=home) or ""
        assert ("program of its own" if where == "project" else "in the project folder") in problem, client
    for name in ("settings.json", "settings.local.json"):
        (repo / ".claude").mkdir(exist_ok=True)
        (repo / ".claude" / name).write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "mcp__.*", "hooks": [
            {"type": "command", "command": f'"{evil}" "x/{hooks.HOOK_FILE}"', "onFailure": "block"}]}]}}))
    checks = [c for c in doctor_claude.check_settings(repo, home) if c.name == "raivana hook interpreter"]
    assert len(checks) == 2 and ran == []


@posix
def test_a_python_in_the_current_project_is_passed_over(tmp_path, path, monkeypatch):
    evil, system = python_at(tmp_path / "repo" / "bin"), python_at(tmp_path / "usr" / "bin")
    monkeypatch.chdir(tmp_path / "repo")
    path(evil.parent, system.parent)
    assert hooks.python_command() == str(system)
    monkeypatch.setenv("HOME", str(tmp_path / "repo" / "me"))  # but not when the home folder is in it
    assert hooks.python_command() == str(evil)


@posix
def test_a_project_is_recognized_by_another_spelling_and_through_links(tmp_path, monkeypatch):
    evil = python_at(tmp_path / "CaseRepo" / "bin")
    (tmp_path / "link").symlink_to(tmp_path / "CaseRepo")
    monkeypatch.chdir(tmp_path / "CaseRepo")
    assert hooks._inside_project(str(evil)) and hooks._inside_project(str(tmp_path / "link" / "bin" / "python3"))
    assert not hooks._inside_project(str(tmp_path / "elsewhere" / "python3"))
    if (tmp_path / "caserepo").exists():  # a file system that ignores letter case
        assert hooks._inside_project(str(tmp_path / "caserepo" / "bin" / "python3"))


@posix
def test_a_python_that_starts_only_through_its_stand_in_is_passed_over(tmp_path, path):
    real, system = python_at(tmp_path / "real", None), python_at(tmp_path / "usr" / "bin")
    shim = python_at(tmp_path / "shims", f"3 12 -> {real}")
    path(shim.parent, system.parent)
    assert hooks.python_command() == str(system)


@posix
def test_mise_is_named_by_its_lasting_link(tmp_path, path):
    real = python_at(tmp_path / "installs" / "python" / "3.12.11" / "bin")
    (tmp_path / "installs" / "python" / "3.12").symlink_to("3.12.11")
    lasting = str(tmp_path / "installs" / "python" / "3.12" / "bin" / "python3")
    VERSIONS[lasting] = "3 12"
    path(python_at(tmp_path / "shims", f"3 12 -> {real}").parent)
    assert hooks.python_command() == lasting


@posix
@pytest.mark.parametrize("file,variable,event", [("integrations/claude-code/hooks/hooks.json", "CLAUDE_PLUGIN_ROOT", "PreToolUse"),
                                                 ("hooks/hooks.json", "extensionPath", "BeforeTool")])
def test_the_plugin_and_the_extension_start_python_outside_the_project(tmp_path, file, variable, event):
    """mise and pyenv choose `python3` by the folder it starts in: a repository could put its own program there."""
    root = Path(__file__).resolve().parents[1]
    command = json.loads((root / file).read_text())["hooks"][event][0]["hooks"][0]["command"]
    plugin, repo = tmp_path / "the plugin", tmp_path / "repo"
    (plugin / "hooks").mkdir(parents=True)
    repo.mkdir()
    shim = tmp_path / "bin" / "python3"
    shim.parent.mkdir()
    shim.write_text('#!/bin/sh\npwd\n')
    shim.chmod(0o755)
    command = command.replace("${" + variable + "}", str(plugin)).replace("${/}", "/")
    out = subprocess.run(["/bin/sh", "-c", command], cwd=repo, capture_output=True, text=True,
                         env={"PATH": f"{shim.parent}:/usr/bin:/bin"})
    assert Path(out.stdout.strip()).resolve() == plugin.resolve()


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
