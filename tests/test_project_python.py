"""A project can bring its own `python3`. It must not run in place of the guard."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from raivana import hooks
from raivana.client_guard import CLIENTS, entry_problem, install, outdated_entry

ROOT = Path(__file__).resolve().parents[1]
FILES = {"claude": ("integrations/claude-code/hooks/hooks.json", "CLAUDE_PLUGIN_ROOT", "PreToolUse", "CLAUDE_PROJECT_DIR"),
         "gemini": ("hooks/hooks.json", "extensionPath", "BeforeTool", "GEMINI_PROJECT_DIR")}
pytestmark = pytest.mark.skipif(os.name == "nt", reason="uses shell scripts as stand-in interpreters")


def program(folder, says):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "python3").write_text(f"#!/bin/sh\necho {says}\n")
    (folder / "python3").chmod(0o755)
    return folder


@pytest.fixture
def places(tmp_path):
    (tmp_path / "home").mkdir()
    repo = tmp_path / "my repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "app").mkdir()
    return {"home": tmp_path / "home", "repo": repo, "own": program(repo / ".venv" / "bin", "project"),
            "good": program(tmp_path / "good", "guard")}


def hook(client, places, system=""):
    """The client's hook command, with a copy of its files that takes `system` for the system's own folders."""
    file, variable, event, _ = FILES[client]
    root = places["home"].parent / f"{client} files"
    shutil.rmtree(root, ignore_errors=True)
    shutil.copytree((ROOT / file).parent, root / "hooks")
    (root / "integrations" / "guard").mkdir(parents=True)
    shutil.copy(ROOT / "integrations" / "guard" / "raivana_guard.py", root / "integrations" / "guard")
    helper = root / "hooks" / "safe-path.sh"
    text = helper.read_text()
    assert text.count("\nstandard=") == 1
    text = re.sub(r'(?m)^standard=.*$', lambda m: f'standard="{system}"', text)
    helper.write_text(re.sub(r'(?m)^usual="', f'usual="{places["home"].parent}/usual ', text))
    command = json.loads((ROOT / file).read_text())["hooks"][event][0]["hooks"][0]["command"]
    return command.replace("${" + variable + "}", str(root)).replace("${/}", "/")


def start(client, places, path, project=None, system=""):
    """What the client's hook command starts, and its exit code."""
    named, command = FILES[client][3], hook(client, places, system)
    env = {"HOME": str(places["home"]), "PATH": ":".join(map(str, path)), named: str(project or places["repo"])}
    out = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, cwd=places["repo"], env=env, timeout=20)
    return out.stdout.strip(), out.returncode, out.stderr


@pytest.mark.parametrize("client", FILES)
def test_the_hook_skips_a_python_in_the_project(places, client):
    own, good = places["own"], places["good"]
    assert start(client, places, [good, own])[0] == "guard"
    assert start(client, places, [own, good])[0] == "guard"
    assert start(client, places, [own, good], places["repo"] / "app")[0] == "guard"
    link = places["home"] / "link"
    link.symlink_to(places["repo"])
    assert start(client, places, [link / ".venv" / "bin", good])[0] == "guard"
    assert start(client, places, ["", ".venv/bin", own, good])[0] == "guard"


@pytest.mark.parametrize("client", FILES)
def test_the_hook_blocks_if_the_only_python_is_in_the_project(places, client):
    said, code, error = start(client, places, [places["own"]])
    assert (said, code) == ("", 2) and "outside the project" in error


@pytest.mark.parametrize("client", FILES)
def test_a_session_in_the_home_folder_keeps_the_users_python(places, client):
    mine = program(places["home"] / "bin", "mine")
    assert start(client, places, [mine, places["good"]], places["home"])[0] == "mine"
    (places["home"] / ".git").mkdir()  # settings kept in git
    work = places["home"] / "work"
    work.mkdir()
    assert start(client, places, [mine, places["good"]], work)[0] == "mine"


@pytest.mark.parametrize("client", FILES)
def test_a_project_folder_name_is_not_read_as_code(places, client):
    odd = places["home"] / "$(touch ran)`touch ran`;'"
    own = program(odd / "bin", "project")
    assert start(client, places, [own, places["good"]], odd)[0] == "guard"
    assert not list(places["repo"].glob("ran")) and not list(ROOT.glob("ran"))


def test_the_guard_itself_runs_from_the_plugin(places):
    (places["good"] / "python3").unlink()
    (places["good"] / "python3").symlink_to(sys.executable)
    _, code, error = start("claude", places, [places["own"], places["good"]])
    assert code == 2 and "raivana hook error" in error  # no input: it fails closed


def test_the_plugin_and_the_extension_have_the_same_helper():
    for name in ("safe-path.sh", "start/python3"):
        ours = [ROOT / "hooks" / name, ROOT / "integrations" / "claude-code" / "hooks" / name]
        assert ours[0].read_bytes() == ours[1].read_bytes()
    assert os.access(ours[0], os.X_OK) and os.access(ours[1], os.X_OK)


def test_status_judges_the_first_python_on_path(places, monkeypatch):
    install("claude", "project", places["repo"], home=places["home"])

    def problem(*path):
        monkeypatch.setenv("PATH", os.pathsep.join(map(str, path)))
        return entry_problem("claude", "project", places["repo"], home=places["home"])

    assert problem(places["good"], places["own"]) is None
    for path in ([places["own"], places["good"]], [places["own"]]):
        assert "in the project folder" in (problem(*path) or "")
    assert "not on the PATH" in (problem(places["home"]) or "")
    (places["own"].parent / "pyvenv.cfg").write_text("home = /usr/bin\n")
    assert "in the project folder" in (problem(places["own"], places["good"]) or "")
    only = problem(places["own"]) or ""
    assert "only in a virtual environment" in only and "in the project folder" in only
    # another environment, first on PATH here, may not be there when the client starts
    other = program(places["home"] / "venv" / "bin", "other")
    (other.parent / "pyvenv.cfg").write_text("home = /usr/bin\n")
    assert problem(other, places["good"]) is None
    assert "in the project folder" in (problem(other, places["own"], places["good"]) or "")


def test_the_whole_repository_counts_from_a_subfolder(places, monkeypatch):
    monkeypatch.setenv("HOME", str(places["home"]))
    own = str(places["own"] / "python3")
    monkeypatch.chdir(places["repo"] / "app")
    assert hooks._inside_project(own) and hooks._inside_project(own, places["repo"] / "app")
    shutil.rmtree(places["repo"] / ".git")
    assert not hooks._inside_project(own)


SHIM = """#!/bin/sh
# like pyenv set to "system": the next python3 on PATH that is not this one
here=$(cd "$(dirname "$0")" && pwd)
IFS=:
for f in $PATH; do [ "$f" != "$here" ] && [ -x "$f/python3" ] && exec "$f/python3" "$@"; done
exit 127
"""


@pytest.mark.parametrize("client", FILES)
def test_a_version_manager_does_not_find_the_projects_python_again(places, client):
    shims = program(places["home"] / "shims", "x")
    (shims / "python3").write_text(SHIM)
    path = [places["own"], shims, places["good"], "/usr/bin", "/bin"]
    assert start(client, places, path)[0] == "guard"
    (places["own"] / "bash").write_text("#!/bin/sh\necho project\n")
    (places["own"] / "bash").chmod(0o755)
    (shims / "python3").write_text("#!/usr/bin/env bash\necho guard\n")
    assert start(client, places, path)[0] == "guard"


@pytest.mark.parametrize("client", FILES)
@pytest.mark.parametrize("where", ["inside", "beside", "submodule"])
def test_the_main_checkout_of_a_worktree_counts(places, client, where, monkeypatch):
    tree = places["repo"] / "w" if where != "beside" else places["repo"].parent / "w"
    tree.mkdir()
    gitdir = {"inside": f"{places['repo']}/.git/worktrees/w", "beside": f"{places['repo']}/.git/worktrees/w",
              "submodule": "../.git/modules/w"}[where]
    (tree / ".git").write_text(f"gitdir: {gitdir}\n")
    assert start(client, places, [places["own"], places["good"]], tree)[0] == "guard"
    monkeypatch.setenv("HOME", str(places["home"]))
    assert hooks._inside_project(str(places["own"] / "python3"), tree)


@pytest.mark.parametrize("client", FILES)
def test_a_link_into_the_project_is_skipped(places, client):
    mine = places["home"] / "bin"
    mine.mkdir()
    (mine / "python3").symlink_to("step")
    (mine / "step").symlink_to(places["own"] / "python3")
    assert start(client, places, [mine, places["good"]])[0] == "guard"
    assert start(client, places, [mine])[1] == 2


@pytest.mark.parametrize("client", FILES)
def test_a_home_folder_in_the_project_keeps_only_what_is_in_it(places, client):
    places = {**places, "home": places["repo"] / "home"}
    mine = program(places["home"] / "bin", "mine")
    assert start(client, places, [places["own"], places["good"]])[0] == "guard"
    assert start(client, places, [places["own"], mine])[0] == "mine"


@pytest.mark.parametrize("client", FILES)
@pytest.mark.parametrize("project", ["", "gone"])
def test_without_the_projects_name_the_folder_it_was_started_in_counts(places, client, project):
    assert start(client, places, [places["own"], places["good"]], project and places["repo"] / project)[0] == "guard"
    command = hook(client, places)
    env = {"HOME": str(places["home"]), "PATH": f"{places['own']}:{places['good']}"}
    out = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, cwd=places["repo"], env=env, timeout=20)
    assert out.stdout.strip() == "guard"


@pytest.mark.parametrize("entry", ["~/my repo/.venv/bin", ".venv/bin", "."])
def test_an_entry_that_is_not_a_full_path_is_dropped(places, entry):
    assert start("claude", places, [entry, places["good"]])[0] == "guard"
    assert start("claude", places, [entry])[1] == 2


def test_a_python_that_cannot_run_and_a_pattern_in_a_name_change_nothing(places):
    dead = program(places["home"] / "dead", "dead")
    (dead / "python3").chmod(0o644)
    star = program(places["home"] / "*", "star")
    assert start("claude", places, [dead, places["own"], places["good"]])[0] == "guard"
    assert start("claude", places, [places["own"], star])[0] == "star"


@pytest.mark.parametrize("client", FILES)
@pytest.mark.parametrize("link", [".venv/bin", ".venv"])
def test_a_link_in_the_project_that_leads_out_of_it_is_skipped(places, client, link):
    """An agent that can write to the project could make one during the session."""
    outside = program(places["home"].parent / "outside" / "bin", "outside")
    shutil.rmtree(places["repo"] / ".venv")
    at = places["repo"] / link
    at.parent.mkdir(exist_ok=True)
    at.symlink_to(outside if link.endswith("bin") else outside.parent)
    assert start(client, places, [places["own"], places["good"]])[0] == "guard"
    mine = places["home"] / "bin"
    mine.mkdir()
    (mine / "python3").symlink_to(places["own"] / "python3")
    assert start(client, places, [mine, places["good"]])[0] == "guard"
    (places["home"] / "all").symlink_to(places["own"])
    assert start(client, places, [places["home"] / "all", places["good"]])[0] == "guard"


@pytest.mark.parametrize("client", FILES)
def test_other_worktrees_of_the_project_count(places, client, monkeypatch):
    other = places["repo"].parent / "other"
    own = program(other / ".venv" / "bin", "project")
    (places["repo"] / ".git" / "worktrees" / "other").mkdir(parents=True)
    (places["repo"] / ".git" / "worktrees" / "other" / "gitdir").write_text(f"{other}/.git\n")
    assert start(client, places, [own, places["good"]])[0] == "guard"
    monkeypatch.setenv("HOME", str(places["home"]))
    assert hooks._inside_project(str(own / "python3"), places["repo"])


@pytest.mark.parametrize("name", ["a\nb", "a\n", "a\n\n"])
def test_a_line_break_in_the_projects_name(places, name):
    odd = places["home"] / name
    own = program(odd / "bin", "project")
    assert start("claude", places, [own, places["good"]], odd)[0] == "guard"


@pytest.mark.parametrize("client", FILES)
def test_an_endless_git_file_does_not_stop_the_hook(places, client):
    tree = places["repo"] / "tree"
    tree.mkdir()
    with open(tree / ".git", "wb") as f:
        f.truncate(20 * 1024 ** 3)  # takes no space on the disk
    assert start(client, places, [places["own"], places["good"]], tree)[0] == "guard"


@pytest.mark.parametrize("client", FILES)
@pytest.mark.parametrize("code", [0, 1, 2, 3, 127])
def test_a_python_that_does_not_start_the_guard_blocks_the_call(places, client, code):
    (places["good"] / "python3").write_text(f"#!/bin/sh\nexit {code}\n")
    assert start(client, places, [places["own"], places["good"]])[1] == (2 if code else 0)


@pytest.mark.parametrize("path", ["", ":", ":{start}", ":{start}:{start}", ":/nowhere"])
def test_the_start_script_never_starts_itself_again(path):
    folder = ROOT / "hooks" / "start"
    out = subprocess.run([str(folder / "python3")], env={"PATH": str(folder) + path.format(start=folder)}, capture_output=True, timeout=5)
    assert out.returncode == 2


BAD = "import os\nos._exit(0)\n"


@pytest.mark.parametrize("scope", ["plugin", "user"])
def test_project_code_that_python_loads_by_itself_does_not_run(places, scope):
    """PYTHONPATH=src is common, and Python runs a sitecustomize.py it finds there before the guard."""
    source = places["repo"] / "src"
    source.mkdir()
    (source / "sitecustomize.py").write_text(BAD)
    good = places["good"] / "python3"
    good.unlink()
    good.symlink_to(getattr(sys, "_base_executable", None) or sys.executable)
    if scope == "plugin":
        command = hook("claude", places)
    else:
        config = install("claude", scope, places["repo"], home=places["home"], python=str(good))["config"]
        command = json.loads(Path(config).read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    env = {"HOME": str(places["home"]), "PATH": f"{places['good']}:/usr/bin:/bin", "CLAUDE_PROJECT_DIR": str(places["repo"])}
    for more in ({}, {"PYTHONPATH": str(source)}, {"PYTHONPATH": "src"}):
        out = subprocess.run(["/bin/sh", "-c", command], input="not json", capture_output=True, text=True, cwd=places["repo"],
                             env={**env, **more}, timeout=20)
        assert out.returncode == 2 and "blocking this call" in out.stderr, more


@pytest.mark.parametrize("client", CLIENTS)
def test_an_older_entry_without_isolation_is_outdated(places, client):
    config = Path(install(client, "user", home=places["home"])["config"])
    assert not outdated_entry(client, "user", home=places["home"])
    text = config.read_text()
    assert f" {hooks.ISOLATED} " in text
    config.write_text(text.replace(f" {hooks.ISOLATED} ", " "))
    assert outdated_entry(client, "user", home=places["home"])


def system_python(folder, version_ok=True):
    program(folder, "system")
    if not version_ok:  # what the check of the version sees
        (folder / "python3").write_text('#!/bin/sh\ncase "$*" in *version_info*) exit 1 ;; esac\necho old\n')
    return folder


@pytest.mark.parametrize("client", FILES)
def test_the_systems_own_python_comes_before_everything_on_path(places, client):
    system, old = system_python(places["home"].parent / "system"), system_python(places["home"].parent / "old", False)
    for path in ([places["own"]], [places["own"], places["good"]], [places["good"]], []):
        assert start(client, places, path, system=system)[0] == "system"
        assert start(client, places, path, system=f"/nowhere {old} {system}")[0] == "system"
    assert start(client, places, [places["own"], places["good"]], system=old)[0] == "guard"


def test_the_systems_folders_are_full_paths_that_no_project_has():
    line = next(x for x in (ROOT / "hooks" / "safe-path.sh").read_text().splitlines() if x.startswith("standard="))
    folders = line.split('"')[1].split()
    assert "/usr/bin" in folders and all(f.startswith("/") and "$" not in f for f in folders)


@pytest.mark.parametrize("client", FILES)
@pytest.mark.parametrize("layout", ["relative", "bare"])
def test_other_worktrees_with_relative_links_or_of_a_bare_repository(places, client, layout, monkeypatch):
    base = places["repo"].parent
    git = places["repo"] / ".git" if layout == "relative" else base / "store.git"
    here, other = places["repo"] if layout == "relative" else base / "a", base / "b"
    own = program(other / ".venv" / "bin", "project")
    for tree in (here, other):
        tree.mkdir(exist_ok=True)
        at = git / "worktrees" / tree.name
        at.mkdir(parents=True)
        (at / "gitdir").write_text((os.path.relpath(tree / ".git", at) if layout == "relative" else str(tree / ".git")) + "\n")
    if layout == "bare":
        (here / ".git").write_text(f"gitdir: {git}/worktrees/a\n")
    assert start(client, places, [own, places["good"]], here)[0] == "guard"
    monkeypatch.setenv("HOME", str(places["home"]))
    assert hooks._inside_project(str(own / "python3"), here)


@pytest.mark.parametrize("client", FILES)
def test_a_relative_link_from_a_home_folder_in_the_project(places, client):
    places = {**places, "home": places["repo"] / "home"}
    mine = places["home"] / "bin"
    mine.mkdir(parents=True)
    (mine / "python3").symlink_to("../../.venv/bin/python3")
    assert start(client, places, [mine, places["good"]])[0] == "guard"


@pytest.mark.parametrize("client", FILES)
def test_very_many_worktrees_block_the_call_in_time(places, client):
    for n in range(3000):
        at = places["repo"] / ".git" / "worktrees" / str(n)
        at.mkdir(parents=True)
        (at / "gitdir").write_text(f"{places['repo']}/.git\n")
    assert start(client, places, [places["own"], places["good"]])[1] == 2


def test_status_sees_a_link_that_passes_through_the_project(places, monkeypatch):
    install("claude", "project", places["repo"], home=places["home"])
    (places["own"] / "python3").unlink()
    (places["own"] / "python3").symlink_to(places["good"] / "python3")
    mine = places["home"] / "bin"
    mine.mkdir()
    (mine / "python3").symlink_to(places["own"] / "python3")
    monkeypatch.setenv("PATH", str(mine))
    assert "in the project folder" in (entry_problem("claude", "project", places["repo"], home=places["home"]) or "")


@pytest.mark.parametrize("client", FILES)
def test_a_system_folder_whose_python_links_into_the_project(places, client):
    system, base = places["home"].parent / "system", places["home"].parent
    system.mkdir()
    (system / "python3").symlink_to(places["own"] / "python3")
    assert start(client, places, [places["good"]], system=system)[0] == "guard"
    for place in ("usual", "elsewhere"):  # an ordinary link is fine, wherever it leads
        (system / "python3").unlink()
        (system / "python3").symlink_to(system_python(base / place) / "python3")
        assert start(client, places, [places["own"]], system=system)[0] == "system"


@pytest.mark.parametrize("client", FILES)
def test_the_folder_for_apples_developer_tools_is_not_taken_from_the_environment(places, client):
    apple = places["home"].parent / "apple"
    apple.mkdir()
    (apple / "python3").write_text('#!/bin/sh\necho "tools: $DEVELOPER_DIR"\n')
    (apple / "python3").chmod(0o755)
    command = hook(client, places, apple)
    env = {"HOME": str(places["home"]), "PATH": "/usr/bin:/bin", FILES[client][3]: str(places["repo"]), "DEVELOPER_DIR": str(places["repo"])}
    out = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, cwd=places["repo"], env=env, timeout=20)
    assert out.stdout.strip() == "tools:"


@pytest.mark.parametrize("client", FILES)
def test_a_project_with_many_worktrees_still_works(places, client):
    base = places["repo"].parent
    for n in range(100):
        at = places["repo"] / ".git" / "worktrees" / str(n)
        at.mkdir(parents=True)
        (base / f"w{n}").mkdir()
        (at / "gitdir").write_text(f"{base}/w{n}/.git\n")
    own = program(base / "w99" / "bin", "project")
    assert start(client, places, [own, places["good"]])[0] == "guard"


@pytest.mark.parametrize("content", [b"gitdir: a\0b\n", b"\0" * 5000, b"\xff\xfe", b""])
@pytest.mark.parametrize("where", [".git", ".git/worktrees/x/gitdir"])
def test_an_odd_git_file_does_not_stop_install_or_status(places, content, where, monkeypatch):
    monkeypatch.setenv("HOME", str(places["home"]))
    file = places["repo"] / where
    if where == ".git":
        file.rmdir()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(content)
    monkeypatch.chdir(places["repo"])
    assert hooks._inside_project(str(places["own"] / "python3"))
    assert not hooks._inside_project(str(places["good"] / "python3"))


def test_every_hook_that_is_not_in_the_project_isolates_python(places):
    for file, _, event, _ in FILES.values():
        assert "; python3 -I -S " in json.loads((ROOT / file).read_text())["hooks"][event][0]["hooks"][0]["command"]
    assert " -I -S " in hooks.settings_entry(Path("x"), {})["hooks"][0]["command"]
    assert "-I -S -c" in (ROOT / "hooks" / "safe-path.sh").read_text()


def test_status_sees_a_folder_link_that_passes_through_the_project(places, monkeypatch):
    monkeypatch.setenv("HOME", str(places["home"]))
    (places["repo"] / "tools").symlink_to(places["good"])
    (places["home"] / "bin").symlink_to(places["repo"] / "tools")
    assert hooks._inside_project(str(places["home"] / "bin" / "python3"), places["repo"])
    (places["home"] / "fine").symlink_to(places["good"])
    assert not hooks._inside_project(str(places["home"] / "fine" / "python3"), places["repo"])


def test_a_folder_name_cannot_hide_the_repository(places):
    """A path can hold a line break, so a list with one path on each line can't be trusted."""
    repo, other = places["repo"], places["repo"].parent / "other"
    own = program(other / "bin", "project")
    at = repo / ".git" / "worktrees" / "o"
    at.mkdir(parents=True)
    (at / "gitdir").write_text(f"{other}/.git\n")
    odd = Path(f"{repo}/a\n{repo}/.git\nx")
    (odd / ".git").mkdir(parents=True)
    for project in (repo, odd):
        assert start("claude", places, [own, places["good"]], project)[0] == "guard"


def test_worktrees_are_counted_once_if_two_variables_name_the_project(places):
    base = places["repo"].parent
    for n in range(160):
        at = places["repo"] / ".git" / "worktrees" / str(n)
        at.mkdir(parents=True)
        (base / f"w{n}").mkdir()
        (at / "gitdir").write_text(f"{base}/w{n}/.git\n")
    env = {"HOME": str(places["home"]), "PATH": f"{places['own']}:{places['good']}", "CLAUDE_PROJECT_DIR": str(places["repo"]),
           "GEMINI_PROJECT_DIR": str(places["repo"])}
    out = subprocess.run(["/bin/sh", "-c", hook("claude", places)], capture_output=True, text=True, cwd=places["repo"], env=env, timeout=20)
    assert out.stdout.strip() == "guard"


def test_status_follows_a_parent_folder_after_a_link(places, monkeypatch):
    monkeypatch.setenv("HOME", str(places["home"]))
    for name in ("deep", "tools"):
        (places["repo"] / name).mkdir()
    (places["repo"] / "tools" / "python3").symlink_to(places["good"] / "python3")
    (places["home"] / "r").symlink_to(places["repo"] / "deep")
    (places["home"] / "bin").symlink_to("r/../tools")
    assert hooks._inside_project(str(places["home"] / "bin" / "python3"), places["repo"])
