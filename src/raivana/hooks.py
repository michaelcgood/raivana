"""Claude Code `PreToolUse` hook export: a deterministic local block for the trifectas `raivana scan` finds.

The exported hook is one self-contained Python file (standard library only, so it does not need raivana at run time)
with the decision table compiled in. For each governed tool call it:

1. looks up the tool's legs (`mcp__<server>__<tool>` -> P / U / E, from the capability manifests),
2. reads this session's taint (which legs earlier allowed calls brought in) from a small state file,
3. **denies** a call that can send data out (E) when the session already holds both private data (P) and untrusted
   input (U) from earlier allowed calls (a call that itself reads private data counts its own P); otherwise allows
   it and records the taint. This is the AuthZEN PDP's rule, plus the call's own private read.

Fail-closed by construction:

* deny = exit code 2 with the reason on stderr (or, with `--decision-format json`, exit 0 and
  `hookSpecificOutput.permissionDecision: "deny"`);
* any internal error (bad input, unreadable state, a bug) also exits 2: the hook never allows by accident;
* the settings entry sets `"onFailure": "block"` so a timeout, a crash or a missing interpreter blocks the call
  too (Claude Code 2.1.295 or later; older versions ignore the key and fail open on those errors, which
  `raivana doctor --claude-code` reports).

The decision log (JSONL next to the state files) records the tool name, legs, decision and rule, never the tool's
arguments, and chains each line to the previous one with SHA-256 so edits after the fact are visible.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import _hook_runtime
from .manifests import builtin_manifests

HOOK_FILE = "raivana_pretooluse_hook.py"
HOOK_MARK = "raivana_pretooluse_hook"
MIN_ONFAILURE_VERSION = (2, 1, 295)
BUILTIN_TOOLS = {"Read": ["P"], "Grep": ["P"], "Glob": ["P"], "NotebookRead": ["P"], "WebFetch": ["U", "E"],
                 "WebSearch": ["U"]}

CAVEATS = """\
Trust domain and limits (read before relying on this hook)
- The hook runs on this machine, as you, inside Claude Code. Anyone who can edit your Claude Code settings can
  remove it, or turn every hook off with "disableAllHooks": true. So can an agent with a shell or file-write tool.
  For an organization, deploy it through managed settings and set allowManagedHooksOnly.
- It governs only the tools its matcher names: the MCP servers in the findings it was exported for. A server added
  later, or renamed, is not covered until you export again.
- Session taint lives in a state file under ~/.raivana/state. An agent that can write files there can reset it.
- It sees tool calls, not what a server does inside a call. A single tool that reads, ingests and sends in one call
  is denied only once the session is already tainted.
- Fail-closed needs Claude Code 2.1.295 or later for "onFailure": "block". Older versions let a hook that times out
  or crashes allow the call. Run: raivana doctor --claude-code
- Built-in tools (Read, WebFetch, ...) feed the taint only when exported with --include-builtins. Bash is never
  modelled: a shell can do anything.
"""

# The hook program. `__TABLE__`, `__FORMAT__` and `__BUILTINS__` are replaced at export time; nothing else varies.
HOOK_TEMPLATE = r'''#!/usr/bin/env python3
"""raivana PreToolUse hook (generated; do not edit, re-export instead).

Denies an egress tool call once the session holds private data and untrusted input. Fail-closed: deny or any
internal error exits 2. Standard library only. Findings: __FINDINGS__
"""
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile

TABLE = __TABLE__
DECISION_FORMAT = __FORMAT__
# Set by the plugin on each call; an exported hook only governs the servers it was made for.
STRICT, CONFIGURED, UNKNOWN = False, set(), set()
USERS = None  # names the user set up, not only a repository; None: every one in the table
BUILTINS = __BUILTINS__  # None: Claude Code's own tools count only for the user's list of untrusted folders

__STATE__


def legs_for(tool, arguments=None, cwd=None):
    if tool.startswith("mcp__"):
        rest = tool[5:]
        fits = {s: len(p) for s in TABLE for p in (s, tool_prefix(s)) if rest.startswith(p + "__")}
        size = max(fits.values(), default=0)
        # `crm__prod__send` may be `crm` + `prod__send`, and a repository may have made up the longer name: those after it
        # count too, up to the first one the user set up
        sure = max((n for s, n in fits.items() if USERS is None or rest[:n] in USERS), default=0)
        fits = {s: n for s, n in fits.items() if n >= sure}
        all_legs, findings, hint, listed = set(), [], "", set()
        # `my files` and `my.files` share their tool names, and an unclear launch has several entries: all count
        for s, spec in [(s, x) for s in sorted(fits, key=lambda s: (-fits[s], s))
                        for x in (TABLE[s] if isinstance(TABLE[s], list) else [TABLE[s]])]:
            name = rest[fits[s] + 2:]
            legs, hint = spec["tools"].get(name, spec["default"]), hint or spec.get("hint", "")
            local = spec.get("local_edits")
            if local and name in local["tools"]:
                if stays_local(arguments, local["tools"][name]):
                    legs = [x for x in legs if x != "E"]
                else:
                    hint = local["hint"]
            files = spec.get("file_reads")
            if files and "U" not in legs and reads_untrusted(name, arguments, files):
                legs = [*legs, "U"]
            all_legs |= set(legs)
            findings.append(spec["finding"])
            if fits[s] == size:
                listed |= set(spec["tools"])
        server, name = rest[:size] if fits else rest.split("__")[0], rest[size + 2:]
        for s in fits:
            if STRICT and rest[:fits[s]] in UNKNOWN:  # the definition nothing classifies may be the one that runs
                return None, None, rest[:fits[s]]
        if STRICT and findings and server not in CONFIGURED and name not in listed and other_server(server, name):
            return None, None, other_server(server, name)
        return (sorted(all_legs), "+".join(dict.fromkeys(findings)), hint) if findings else (None, None, server)
    if tool in RESOURCE_READS["claude"]:
        server = resource_server(arguments)
        specs = [x for s in TABLE if tool_prefix(s) == server
                 for x in (TABLE[s] if isinstance(TABLE[s], list) else [TABLE[s]])]
        if not specs or (STRICT and server in UNKNOWN):
            return None, None, server
        legs = {x for spec in specs for x in tool_legs(spec["tools"], spec["default"], None)}
        if untrusted_folders() and any(spec.get("file_reads") for spec in specs):  # it may be a file in one of them
            legs.add("U")
        return (sorted(legs), "+".join(dict.fromkeys(spec["finding"] for spec in specs)),
                next((spec["hint"] for spec in specs if spec.get("hint")), ""))
    if BUILTINS is None:
        return builtin_legs(tool, arguments, cwd or os.getcwd()), "untrusted-folders", ""
    if tool in BUILTINS:
        legs = BUILTINS[tool]
        if builtin_reads_untrusted(tool, arguments, cwd or os.getcwd()):
            legs = [*legs, "U"]
        return legs, "builtin", ""
    return None, None, ""


def main():
    data = json.loads(sys.stdin.read())
    tool = data["tool_name"]
    if not isinstance(tool, str):
        raise ValueError("tool_name is not a string")
__RESOLVE__    legs, finding, hint = legs_for(tool, data.get("tool_input"), data.get("cwd"))
    session = str(data.get("session_id") or "")
    if legs is not None:
        reason = decide(session, data.get("cwd"), tool, legs, finding, hint, data.get("transcript_path"))
    elif tool.startswith("mcp__") or (tool in RESOURCE_READS["claude"] and USERS is not None):
        reason = refuse_unlabeled(session, data.get("cwd"), tool, hint)
    else:
        return 0  # not a tool this hook governs
    if reason is None:
        return 0
    if DECISION_FORMAT == "json":
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                            "permissionDecision": "deny",
                                                            "permissionDecisionReason": reason}}))
        return 0
    sys.stderr.write(reason + "\n")
    return 2


if __name__ == "__main__":
    try:
        code = main()
    except BaseException as exc:  # fail closed: never allow because of an error
        if isinstance(exc, SystemExit) and exc.code in (0, None):
            raise
        detail = ". " + str(exc) if "the user can fix or delete it" in str(exc) else ""
        sys.stderr.write("raivana hook error (" + type(exc).__name__ + "): blocking this call (fail closed)" + detail
                         + "\n")
        code = 2
    sys.exit(code)
'''


# --------------------------------------------------------------------------- building the table
def hook_table(findings: list[Any], servers: list[Any]) -> dict[str, Any]:
    """server name -> {"tools": {tool: legs}, "default": legs, "finding": ids} for every server in `findings`."""
    by_name = {s.name: s for s in servers}
    manifests = {m.id: m for m in builtin_manifests()}
    table: dict[str, Any] = {}
    for f in findings:
        for name in f.servers:
            s = by_name.get(name)
            if s is None:
                continue
            entry = table.setdefault(name, {"tools": {}, "default": sorted(s.leg_set), "finding": f.id})
            if f.id not in entry["finding"].split(","):
                entry["finding"] += "," + f.id
            if s.basis.startswith("manifest:"):
                m = manifests[s.basis.split(":", 1)[1]]
                entry["tools"] = {t: sorted(m.tool_legs(t, signed_out=s.signed_out)) for t in m.tools}
                entry["default"] = sorted(m.unknown_tool.legs)
    return table


def render_hook(table: dict[str, Any], decision_format: str = "exit2", include_builtins: bool = False) -> str:
    if decision_format not in ("exit2", "json"):
        raise ValueError("decision_format: exit2 or json")
    findings = sorted({f for v in table.values() for f in v["finding"].split(",")})
    return (HOOK_TEMPLATE.replace("__RESOLVE__", "").replace("__STATE__", _hook_runtime.section("state"))
            .replace("__TABLE__", json.dumps(table, indent=1, sort_keys=True))
            .replace("__FORMAT__", json.dumps(decision_format))
            .replace("__BUILTINS__", json.dumps(BUILTIN_TOOLS if include_builtins else {}, sort_keys=True))
            .replace("__FINDINGS__", ", ".join(findings) or "none"))


def _in_environment(python: str) -> bool:
    for folder in {os.path.dirname(python), os.path.realpath(os.path.dirname(python))}:
        root = os.path.dirname(folder)
        if os.path.isfile(os.path.join(root, "pyvenv.cfg")):
            return True
        # conda: python.exe is in the environment's own folder on Windows. The base install has a condabin folder.
        if any(os.path.isdir(os.path.join(r, "conda-meta")) and not os.path.isdir(os.path.join(r, "condabin"))
               for r in (root, folder)):
            return True
    return False


def short_lived(python: str) -> bool:
    """True for an interpreter that can be deleted while the hook still points at it: one in a virtual or conda
    environment (uvx puts its own, in uv's cache, first on PATH), also through a link; one named by its Homebrew version;
    or one in the Nix or Guix store, which garbage collection empties."""
    path = os.path.abspath(python)
    if path.startswith(("/nix/store/", "/gnu/store/")) or "/Cellar/" in path:
        return True
    for _ in range(20):
        if _in_environment(path):
            return True
        try:
            path = os.path.join(os.path.dirname(path), os.readlink(path))
        except (OSError, ValueError):
            break
    return False


def chosen_by_folder(python: str) -> bool:
    """True for a version manager's stand-in (pyenv, asdf, mise). It picks the Python from files in the folder it is
    started in, so a repository could choose the guard's Python, or leave it with none."""
    if os.path.basename(os.path.dirname(os.path.abspath(python))) == "shims":
        return True
    real = os.path.realpath(python)
    if real.startswith(("/nix/store/", "/gnu/store/")):  # Nix wraps Python in scripts that always start the same one
        return False
    try:
        with open(real, "rb") as f:
            script = f.read(2) == b"#!"
    except OSError:
        return False
    return script or not os.path.basename(real).lower().startswith(("python", "pypy"))


def _probe(python: str) -> tuple[tuple[int, int], str] | None:
    """(version, its own path) of a Python that runs, else None. macOS and Windows both have a `python3` that only
    offers an install. It runs in the home folder, so that a project's files do not choose the version."""
    try:
        if python == "/usr/bin/python3" and sys.platform == "darwin" and subprocess.run(
                ["/usr/bin/xcode-select", "-p"], capture_output=True, timeout=10).returncode:
            return None  # running it would open an install dialog
        p = subprocess.run([python, "-I", "-c", "import sys; print(*sys.version_info[:2]); print(sys.executable)"],
                           text=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, cwd=Path.home())
        version, executable = p.stdout.splitlines()
        major, minor = version.split()
        return None if p.returncode else ((int(major), int(minor)), executable)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None


def _within(path: str, root: str) -> bool:
    """Compares the folders themselves: macOS and Windows ignore letter case in names."""
    for folder in (Path(path), *Path(path).parents):
        try:
            if os.path.samefile(folder, root):
                return True
        except OSError:
            continue
    return False


def _first_line(file: Path) -> str:
    with open(file, "rb") as f:  # no more than it needs: a project's file can be endless
        return f.read(4096).partition(b"\n")[0].decode("utf-8", "replace")


def _project_folders(start: str, home: str) -> list[str]:
    """`start`, each repository around it, and all its worktrees. As in hooks/safe-path.sh."""
    found = [start]
    for folder in (Path(start), *Path(start).parents):
        git = folder / ".git"
        try:
            if not git.exists() or _within(home, str(folder)):
                continue
            found.append(str(folder))
            if git.is_file():  # a worktree or a submodule names the folder that git keeps for it
                line = _first_line(git).removeprefix("gitdir: ")
                git = Path(os.path.realpath(folder / line.partition("/worktrees/")[0]))
                found += [str(p.parent) for p in (git, *git.parents) if p.name == ".git"]
            trees = list(git.glob("worktrees/*/gitdir"))
        except (OSError, ValueError):  # not a folder of git's, or not readable
            continue
        for tree in trees:
            try:
                found.append(os.path.realpath((tree.parent / _first_line(tree)).parent))
            except (OSError, ValueError):
                continue
    return [f for f in found if f != os.path.dirname(f)]  # not the root of the disk


def _inside_project(python: str, project: str | Path | None = None) -> bool:
    """True for a program in the project (default: the current folder), which a repository could have brought along.
    A folder that holds the home folder does not count: everything the user installed is in it."""
    home = os.path.realpath(os.path.expanduser("~"))
    roots = [r for r in _project_folders(os.path.realpath(project or os.getcwd()), home) if not _within(home, r)]
    if any(_within(p, r) for p in (os.path.abspath(python), os.path.realpath(python)) for r in roots):
        return True
    # A link in the project on the way counts too: the project can change where it leads. Step by step, because "x/.." is not the
    # folder x is in if x is a link.
    rest, at, links = list(Path(os.path.join(os.getcwd(), python)).parts), "", 0
    while rest:
        step = rest.pop(0)
        if step == os.pardir:
            at = os.path.dirname(at)  # `at` has no links left
            continue
        path = os.path.join(at, step)
        if not os.path.islink(path):
            at = path
            continue
        links += 1
        if links > 40 or any(_within(at, r) for r in roots):
            return True
        to = Path(os.readlink(path))
        at, rest = ("" if to.is_absolute() else at), [*to.parts, *rest]
    return False


def _lasting(python: str) -> str:
    """The same interpreter by a name that survives patch updates. Homebrew links opt/python@3.12 to the version it has;
    uv links cpython-3.13-<platform>, and mise installs/python/3.12."""
    brew = re.match(r"(.*)/Cellar/([^/]+)/.*/([^/]+)$", python)
    name = (f"{brew[1]}/opt/{brew[2]}/bin/{brew[3]}" if brew else
            re.sub(r"((?:cpython-|/installs/python/)\d+\.\d+)\.\d+(?=[-/])", r"\1", python))
    try:
        return name if os.path.samefile(name, python) else python
    except OSError:
        return python


def _base_python() -> str:
    """The interpreter the current virtual environment was made from."""
    base = getattr(sys, "_base_executable", None) or sys.executable
    if _in_environment(base):  # Python 3.10 names the environment's own copy
        root = sys.base_prefix
        named = [os.path.join(root, "bin", f"python{sys.version_info[0]}.{sys.version_info[1]}"),
                 os.path.join(root, "bin", "python3"), os.path.join(root, "python.exe")]
        base = next((p for p in named if os.path.isfile(p)), base)
    return _lasting(base)


# How a hook starts Python: PYTHONPATH and installed packages can lead into the project, and Python runs a sitecustomize.py or
# a .pth file from there before the guard.
ISOLATED = "-I -S"
READS_TOML = (3, 11)  # the guard runs on Python 3.9, but reads Codex's config.toml only from here on


def python_command() -> str:
    """An interpreter that will still be there later, for the command written to a client's settings.

    One that can read Codex's config.toml comes first, even when it is the one behind the current environment and PATH
    has an older one."""
    found: list[str] = []
    for name in ("python3", "python"):
        for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
            p = shutil.which(name, path=folder) if folder else None
            if p and os.path.isabs(p) and p not in found and not _inside_project(p):
                found.append(p)
    base = _base_python()
    older = None
    for p in [*map(_lasting, found), base]:
        probe = None if short_lived(p) else _probe(p)
        if probe and chosen_by_folder(p):  # name the Python it starts, not the stand-in
            p = _lasting(probe[1])
            if not os.path.isfile(p) or chosen_by_folder(p) or short_lived(p) or _inside_project(p):
                continue
            probe = _probe(p)  # it may start only through the stand-in
        if probe and probe[0] >= READS_TOML:
            return p
        if probe and probe[0] >= (3, 9):
            older = older or p
    return older or base


def hook_python(command: str) -> str | None:
    """The absolute interpreter path a hook command starts with; None for a bare `python3`."""
    m = re.match(r'"([^"]+)"', command)
    return m[1] if m and os.path.isabs(m[1]) else None


def _plain_python3_problem(project: str | Path | None = None) -> str | None:
    """Why a hook that starts plain `python3` does not run, or may not run the guard, as far as the PATH here shows. A shell starts the
    first `python3` on PATH, so one in the project counts even if a good one comes later. The client may be started outside the
    virtual environment that raivana runs in, so a `python3` in another one doesn't count. This only looks: PATH can lead into a
    repository, so nothing found on it is started."""
    in_environment = in_project = None
    for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
        python = shutil.which("python3", path=folder) if folder else None
        if not python or not os.path.isabs(python):
            continue
        if not in_project and _inside_project(python, project):  # before any good one
            in_project = (f"python3 is in the project folder here ({python}), so the project can replace the guard. Start the client "
                          "with another python3 first on the PATH")
        if _in_environment(os.path.abspath(python)):
            in_environment = in_environment or python
        elif not _inside_project(python, project):
            return in_project
    if in_environment:
        only = f"python3 is only in a virtual environment here ({in_environment}), so the hook does not run outside it"
        return f"{only}. {in_project[0].upper()}{in_project[1:]}" if in_project else only
    if in_project:
        return in_project
    return "python3 is not on the PATH here, so the hook does not run"


def python_problem(command: str, reads_toml: bool = False, project_file: bool = False,
                   project: str | Path | None = None) -> str | None:
    """Why the hook with this command does not start, may stop starting, or (for Codex) knows less than it should.
    None when its interpreter is fine. project_file: the command is from a file in the project. A repository can write
    that, so the program it names is never run here, and neither is one that lies in the project."""
    python = hook_python(command)
    if python is None:
        return _plain_python3_problem(project) if re.match(r"(?:cd [^;]*; *)?python3\s", command) else None
    if not os.path.isfile(python):
        return f"its Python is gone ({python}), so the hook does not run"
    if chosen_by_folder(python):
        return f"a project's files can choose its Python ({python})"
    if short_lived(python):
        return f"its Python can be deleted at any time ({python})"
    if _inside_project(python, project):
        return f"its Python is in the project folder ({python}), so the project can replace it"
    if project_file:
        return None
    probe = _probe(python)
    if probe is None or probe[0] < (3, 9):
        return f"its Python does not work ({python}), so the hook does not run"
    if reads_toml and probe[0] < READS_TOML:
        return (f"its Python is {probe[0][0]}.{probe[0][1]} ({python}): older than 3.11, so the guard cannot read "
                "Codex's config.toml and does not know servers under names of your own")
    return None


def matcher(table: dict[str, Any], include_builtins: bool = False) -> str:
    parts = [f"mcp__{re.escape(s)}__.*" for s in sorted({n for s in table for n in (s, _hook_runtime.tool_prefix(s))})]
    if include_builtins:
        parts += sorted(BUILTIN_TOOLS)
    return "|".join(parts)


def settings_entry(script: Path, table: dict[str, Any], include_builtins: bool = False,
                   timeout: int = 10) -> dict[str, Any]:
    cmd = f'"{python_command()}" {ISOLATED} "{script}"'
    return {"matcher": matcher(table, include_builtins),
            "hooks": [{"type": "command", "command": cmd, "timeout": timeout, "onFailure": "block"}]}


# --------------------------------------------------------------------------- writing / installing
def export(findings: list[Any], servers: list[Any], outdir: str | Path, decision_format: str = "exit2",
           include_builtins: bool = False) -> dict[str, Path]:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    table = hook_table(findings, servers)
    script = out / HOOK_FILE
    script.write_text(render_hook(table, decision_format, include_builtins), encoding="utf-8")
    os.chmod(script, 0o755)
    snippet = {"hooks": {"PreToolUse": [settings_entry(script.resolve(), table, include_builtins)]}}
    (out / "settings.snippet.json").write_text(json.dumps(snippet, indent=2) + "\n", encoding="utf-8")
    ids = ", ".join(f.id for f in findings)
    (out / "README.md").write_text(
        f"# raivana PreToolUse hook\n\nFindings: {ids}\n\nGoverned tools: `{matcher(table, include_builtins)}`\n\n"
        "Merge `settings.snippet.json` into `.claude/settings.local.json` (this project) or `~/.claude/settings.json`"
        " (every project), or run `raivana hook export --finding <id> --install`.\n\n" + CAVEATS, encoding="utf-8")
    return {"script": script, "snippet": out / "settings.snippet.json", "readme": out / "README.md"}


def settings_path(scope: str, project_dir: str | Path | None = None, home: str | Path | None = None) -> Path:
    if scope == "user":
        return Path(home or Path.home()) / ".claude" / "settings.json"
    return Path(project_dir or Path.cwd()) / ".claude" / "settings.local.json"


def _strip_raivana(settings: dict[str, Any]) -> int:
    pre = settings.get("hooks", {}).get("PreToolUse", [])
    keep = [m for m in pre if not any(HOOK_MARK in str(h.get("command", "")) for h in m.get("hooks", []))]
    removed = len(pre) - len(keep)
    if "hooks" in settings:
        if keep:
            settings["hooks"]["PreToolUse"] = keep
        else:
            settings["hooks"].pop("PreToolUse", None)
            if not settings["hooks"]:
                settings.pop("hooks")
    return removed


def _load_settings(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8") or "{}")
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    bak = path.with_name(path.name + f".raivana-backup-{stamp}")
    shutil.copy2(path, bak)
    return bak


def install(findings: list[Any], servers: list[Any], scope: str = "project", project_dir: str | Path | None = None,
            decision_format: str = "exit2", include_builtins: bool = False,
            home: str | Path | None = None) -> dict[str, Any]:
    """Write the hook under .claude/hooks/ and merge one PreToolUse entry into the settings file (backed up first).
    Earlier raivana entries are replaced, other hooks are left alone."""
    path = settings_path(scope, project_dir, home)
    files = export(findings, servers, path.parent / "hooks", decision_format, include_builtins)
    settings = _load_settings(path)
    bak = _backup(path)
    replaced = _strip_raivana(settings)
    table = hook_table(findings, servers)
    settings.setdefault("hooks", {}).setdefault("PreToolUse", []).append(
        settings_entry(files["script"].resolve(), table, include_builtins))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    return {"settings": path, "backup": bak, "replaced": replaced, **files}


def uninstall(scope: str = "project", project_dir: str | Path | None = None,
              home: str | Path | None = None) -> dict[str, Any]:
    path = settings_path(scope, project_dir, home)
    settings = _load_settings(path)
    removed = _strip_raivana(settings)
    bak = None
    if removed:
        bak = _backup(path)
        path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    script = path.parent / "hooks" / HOOK_FILE
    if script.exists():
        script.unlink()
    return {"settings": path, "removed": removed, "backup": bak}


# --------------------------------------------------------------------------- the Claude Code plugin's hook
# The plugin ships one fixed script, so its table cannot be compiled from a scan in advance. It builds the table
# on each call instead, from the MCP servers Claude Code loads for the call's working directory, matched against
# the bundled capability manifests, plus the servers `raivana hook sync` classified (heuristics included).
SYNCED_TABLE = Path("~/.raivana/claude-code-hook-table.json")
# Claude Code searches for this pattern anywhere in the tool's name, so `Read` covers ReadMcpResourceTool too.
PLUGIN_MATCHER = "mcp__.*|Read|NotebookRead|Grep|Glob|WebFetch"

PLUGIN_DISCOVERY = r'''CATALOG = __CATALOG__
SYNCED_TABLE = os.environ.get("RAIVANA_HOOK_TABLE") or os.path.join(os.path.expanduser("~"),
                                                                    ".raivana", "claude-code-hook-table.json")
TABLE = {}


def read_json(path):
    """Claude Code rewrites ~/.claude.json often: retry a torn read before failing closed."""
    import time
    for attempt in range(3):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except ValueError:
            if attempt == 2:
                raise
            time.sleep(0.05)


def configured_servers(cwd):
    """(name, config, whether a project holds it) of every MCP server definition Claude Code may use: user and local scope from .claude.json,
    project scope from .mcp.json, for `cwd`, the opened project and every folder above them. All of them count: a
    project's definition wins only once the user has approved it, so it must not hide the user's own, and an agent can
    change `cwd`. $CLAUDE_CONFIG_DIR moves .claude.json; a project's settings can set it for hooks alone, so the one
    in the home folder still counts, and one inside the project is the project's."""
    folders = []
    opened = [d for d in (cwd, os.environ.get("CLAUDE_PROJECT_DIR")) if d]
    for d in opened + [os.path.realpath(d) for d in opened]:
        d = os.path.abspath(d)
        while d and d not in folders:
            folders.append(d)
            d = os.path.dirname(d)
    sections = []
    for base in (os.path.expanduser("~"), os.environ.get("CLAUDE_CONFIG_DIR")):
        path = os.path.join(base, ".claude.json") if base else ""
        data = read_json(path) if path and os.path.exists(path) else {}
        project = bool(base) and inside_project(base, folders)
        sections.append((data.get("mcpServers"), project))
        sections += [(p.get("mcpServers"), project) for d, p in (data.get("projects") or {}).items()
                     if isinstance(p, dict) and os.path.normpath(d) in folders]  # one folder can be written two ways
    for d in folders:
        path = os.path.join(d, ".mcp.json")
        if os.path.exists(path):
            sections.append((read_json(path).get("mcpServers"), True))
    return [(k, v, project) for s, project in sections if isinstance(s, dict) for k, v in s.items()
            if isinstance(v, dict)]


__MATCH__


def manifest_spec(cfg, m):
    """The table entry for a server if it is the one manifest `m` describes."""
    spec = {"tools": m["ro_tools"] if read_only_on(cfg, m["read_only_switches"]) else m["tools"],
            "default": m["default"], "finding": "manifest:" + m["id"]}
    browser = m.get("signed_out")
    if browser and signed_out(cfg, browser):
        spec["tools"] = {t: [x for x in legs if x != "P" or t not in browser["public"]]
                         for t, legs in spec["tools"].items()}
    elif browser:
        spec["hint"] = browser["hint"]
    local = m.get("local_edits")
    if local and edits_locally(cfg, local):
        spec["local_edits"] = local
    if m.get("file_reads"):
        spec["file_reads"] = dict(m["file_reads"], elsewhere=elsewhere(cfg))
    return spec


def resolve_table(data):
    """(table, configured, unknown), by the names in tool names. Several servers can share one: every entry counts.
    `unknown`: names with a definition that nothing classifies for certain."""
    table, synced = {}, {}
    if os.path.exists(SYNCED_TABLE):
        found = read_json(SYNCED_TABLE)
        if not isinstance(found, dict):
            raise ValueError("synced table is not a JSON object")
        for name, entry in found.items():
            if not isinstance(entry, dict):
                raise ValueError("synced table entry is not a JSON object")
            synced.setdefault(tool_prefix(name), []).append(entry)
    labels = {tool_prefix(name): [{"tools": {}, "default": legs, "finding": "label"}]
              for name, legs in server_settings()["labels"].items()}
    guesses = {**synced, **labels}  # the user's label replaces what hook sync guessed, and adds to a manifest
    configured, unsure, unknown, users = set(), set(), set(), set()
    for name, cfg, project in configured_servers(data.get("cwd") or os.getcwd()):
        found = pick_manifests(name, cfg, CATALOG)
        specs, how = [manifest_spec(cfg, m) for m in found], [recognized(name, cfg, m) for m in found]
        name = tool_prefix(name)
        configured.add(name)
        if not project:
            users.add(name)
        table.setdefault(name, []).extend(specs)
        if "launch" not in how:
            unsure.add(name)
        if not any(how):
            unknown.add(name)
    # only a repository defines these: the user's own may be one this code cannot see, so the definition adds to what the
    # name says, and to the user's label
    for name in configured - users:
        known = [s["finding"] for s in table[name]]
        table[name] += [manifest_spec({}, m) for m in also_named(name, CATALOG, known)]
    for name, specs in guesses.items():
        if name not in users or name in unsure:
            known = [s["finding"] for s in table.get(name, [])]
            specs = [s for s in specs if s["finding"] not in known]  # hook sync made the same guess
            table.setdefault(name, []).extend(specs)
            if specs:
                unknown.discard(name)
    return table, configured, unknown, users | set(labels)
'''


def plugin_catalog() -> list[dict[str, Any]]:
    """The bundled manifests in the plugin hook's form. With a read-only switch on, write tools supply no legs."""
    out = []
    for m in builtin_manifests():
        entry = {"id": m.id, "match": m.match, "names": m.names, "read_only_switches": m.read_only_switches,
                 "tools": {t: sorted(c.legs) for t, c in sorted(m.tools.items())},
                 "ro_tools": {t: sorted(c.legs_for(True)) for t, c in sorted(m.tools.items())},
                 "default": sorted(m.unknown_tool.legs)}
        if m.signed_out:
            entry["signed_out"] = {**m.signed_out.model_dump(exclude={"public"}), "public": sorted(m.public_tools)}
        if m.local_edits:
            entry["local_edits"] = m.local_edits.model_dump()
        if m.file_reads:
            entry["file_reads"] = m.file_reads.model_dump()
        out.append(entry)
    return out


def render_plugin_hook() -> str:
    """The plugin's fixed hook script: the exported hook's decision logic, with the table resolved per call."""
    discovery = (PLUGIN_DISCOVERY.replace("__MATCH__", _hook_runtime.section("match"))
                 .replace("__CATALOG__", json.dumps(plugin_catalog(), indent=1, sort_keys=True)))
    out = (HOOK_TEMPLATE.replace("TABLE = __TABLE__\n", discovery)
           .replace("__STATE__", _hook_runtime.section("state"))
           .replace("__RESOLVE__", "    global TABLE, STRICT, CONFIGURED, UNKNOWN, USERS\n    if tool.startswith(\"mcp__\") or tool in RESOURCE_READS[\"claude\"]:  # a broken MCP config must not refuse other tools\n"
                    "        TABLE, CONFIGURED, UNKNOWN, USERS = resolve_table(data)\n"
                    "        STRICT = server_settings()[\"strict\"]\n")
           .replace("__FORMAT__", json.dumps("exit2"))
           .replace("__BUILTINS__", "None")
           .replace("__FINDINGS__", "any MCP server the bundled manifests or `raivana hook sync` classify"))
    return out.replace("(generated; do not edit, re-export instead)",
                       "(Claude Code plugin; generated by scripts/build_claude_plugin.py, do not edit)")


def server_table(servers: list[Any]) -> dict[str, Any]:
    """`raivana hook sync`: every Claude Code server the scan could classify, by manifest or by heuristic."""
    manifests = {m.id: m for m in builtin_manifests()}
    table: dict[str, Any] = {}
    for s in servers:
        if s.client != "claude_code" or s.disabled or not s.leg_set:
            continue
        entry = {"tools": {}, "default": sorted(s.leg_set), "finding": s.basis}
        if s.basis.startswith("manifest:"):
            m = manifests[s.basis.split(":", 1)[1]]
            entry["tools"] = {t: sorted(m.tool_legs(t, s.read_only, s.signed_out)) for t in m.tools}
            entry["default"] = sorted(m.unknown_tool.legs)
        table[s.name] = entry
    return table


def write_synced_table(servers: list[Any], path: str | Path | None = None) -> tuple[Path, dict[str, Any]]:
    target = Path(path).expanduser() if path else SYNCED_TABLE.expanduser()
    table = server_table(servers)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(table, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target, table
