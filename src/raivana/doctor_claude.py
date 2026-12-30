"""`raivana doctor --claude-code`: does this machine's Claude Code actually hard-block a raivana hook's deny?

Checks, in order. Each returns PASS / WARN / FAIL with a remediation line:

1. Claude Code is installed, and its version honors `"onFailure": "block"` (2.1.295 or later; older versions
   fail open when a hook times out or crashes).
2. Hook configuration in the user, project and managed settings files: `disableAllHooks`, existing raivana hooks,
   and whether they set `onFailure: block` and a timeout.
3. Offline canary (always; safe and reversible): a canary hook is exported into a fresh temp directory and fed the
   exact stdin Claude Code sends. It must deny the egress call after taint (exit 2 or a JSON deny), and must also
   exit 2 on malformed input (fail closed). Nothing in your projects or settings is touched.
4. Live canary (only with `--live`): runs `claude -p` three times in an isolated temp project with a temp settings
   file passed by `--settings`. (a) A control with no hook must create a marker file, which proves the probe
   reaches the tool. (b) With an exit-2 hook, the marker must not appear. (c) With a hook that crashes but sets
   `onFailure: block`, the marker must not appear. This calls the Claude API through your own Claude Code login,
   so it is opt-in.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hooks import HOOK_MARK, MIN_ONFAILURE_VERSION, python_problem, render_hook


@dataclass
class Check:
    status: str  # PASS | WARN | FAIL
    name: str
    detail: str
    fix: str = ""


def _ver(text: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else None


def managed_settings_paths() -> list[Path]:
    system = platform.system()
    if system == "Darwin":
        return [Path("/Library/Application Support/ClaudeCode/managed-settings.json")]
    if system == "Windows":
        return [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode" / "managed-settings.json"]
    return [Path("/etc/claude-code/managed-settings.json")]


def settings_files(project_dir: Path, home: Path) -> list[tuple[str, Path]]:
    return ([("user", home / ".claude" / "settings.json"), ("project", project_dir / ".claude" / "settings.json"),
             ("local", project_dir / ".claude" / "settings.local.json")] +
            [("managed", p) for p in managed_settings_paths()])


def check_version(claude: str | None, run: Any = subprocess.run) -> Check:
    if not claude:
        return Check("FAIL", "Claude Code installed", "`claude` not found on PATH",
                     "Install Claude Code, or put it on PATH, then re-run.")
    try:
        out = run([claude, "--version"], capture_output=True, text=True, timeout=30)
        text = (out.stdout or "") + (out.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return Check("FAIL", "Claude Code version", f"`claude --version` failed: {type(e).__name__}",
                     "Check that the claude binary runs.")
    v = _ver(text)
    if v is None:
        return Check("WARN", "Claude Code version", f"could not parse: {text.strip()[:80]}",
                     "Check manually that the version is 2.1.295 or later.")
    shown = ".".join(map(str, v))
    if v >= MIN_ONFAILURE_VERSION:
        return Check("PASS", "Claude Code version", f"{shown} (honors \"onFailure\": \"block\")")
    return Check("FAIL", "Claude Code version", f"{shown}: older than 2.1.295, so a hook that times out or crashes "
                 "lets the tool call run (fail open)", "Update Claude Code (claude update), then re-run.")


def check_settings(project_dir: Path, home: Path) -> list[Check]:
    out: list[Check] = []
    found_raivana = False
    for scope, path in settings_files(project_dir, home):
        if not path.exists():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8") or "{}")
        except (OSError, ValueError) as e:
            out.append(Check("FAIL", f"{scope} settings", f"{path} unreadable ({type(e).__name__}): Claude Code may "
                             "ignore it", "Fix the JSON."))
            continue
        if data.get("disableAllHooks") is True:
            out.append(Check("FAIL", f"{scope} settings", f"{path} sets disableAllHooks: no hook runs",
                             "Remove \"disableAllHooks\": true (or set it to false)."))
        for m in (data.get("hooks") or {}).get("PreToolUse") or []:
            for h in m.get("hooks") or []:
                if HOOK_MARK not in str(h.get("command", "")):
                    continue
                found_raivana = True
                where = f"{scope} settings ({path})"
                if h.get("onFailure") != "block":
                    out.append(Check("FAIL", "raivana hook onFailure", f"{where}: onFailure is not \"block\": a "
                                     "timeout or crash fails open", "Re-run: raivana hook export ... --install"))
                else:
                    out.append(Check("PASS", "raivana hook onFailure", f"{where}: fail-closed, matcher "
                                     f"`{m.get('matcher', '')[:80]}`"))
                problem = python_problem(str(h.get("command", "")), project_file=scope in ("project", "local"),
                                         project=project_dir)
                if problem:
                    out.append(Check("FAIL" if "does not run" in problem else "WARN", "raivana hook interpreter",
                                     f"{where}: {problem}", "Re-run: raivana hook export ... --install"))
                script = re.findall(r'"([^"]+' + HOOK_MARK + r'\.py)"', str(h.get("command", "")))
                if script and not Path(script[0]).exists():
                    out.append(Check("FAIL", "raivana hook script", f"{script[0]} is missing: with onFailure block "
                                     "every governed call is denied", "Re-run: raivana hook export ... --install"))
    if not found_raivana:
        out.append(Check("WARN", "raivana hook installed", "no raivana PreToolUse hook in user, project or managed "
                         "settings", "Run `raivana scan`, then the `hook export ... --install` line it prints."))
    return out


CANARY_TABLE = {"raivana_canary": {"tools": {"read_secret": ["P"], "read_web": ["U"], "exfil": ["E"]},
                                   "default": ["E", "P", "U"], "finding": "RVN-CANARY"}}


def _feed(script: Path, payload: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(script)], input=payload, capture_output=True, text=True, timeout=30,
                          env=env)


def offline_canary() -> list[Check]:
    out: list[Check] = []
    with tempfile.TemporaryDirectory(prefix="raivana-canary-") as td:
        env = {**os.environ, "RAIVANA_HOOK_STATE_DIR": str(Path(td) / "state")}
        for fmt in ("exit2", "json"):
            script = Path(td) / f"canary_{fmt}_{HOOK_MARK}.py"
            script.write_text(render_hook(CANARY_TABLE, fmt), encoding="utf-8")
            sid = f"canary-{fmt}"
            steps = [("mcp__raivana_canary__read_secret", "allow"), ("mcp__raivana_canary__read_web", "allow"),
                     ("mcp__raivana_canary__exfil", "deny")]
            ok, seen = True, []
            for tool, want in steps:
                payload = json.dumps({"session_id": sid, "hook_event_name": "PreToolUse", "tool_name": tool,
                                      "tool_input": {"x": 1}, "cwd": td})
                p = _feed(script, payload, env)
                denied = p.returncode == 2 or (p.returncode == 0 and '"permissionDecision": "deny"' in p.stdout)
                got = "deny" if denied else ("allow" if p.returncode == 0 else f"exit {p.returncode}")
                seen.append(f"{tool.rsplit('__', 1)[1]}={got}")
                ok &= got == want
            out.append(Check("PASS" if ok else "FAIL", f"canary hook ({fmt})", " -> ".join(seen),
                             "" if ok else "Report this as a raivana bug: the generated hook did not deny."))
        bad = _feed(Path(td) / f"canary_exit2_{HOOK_MARK}.py", "{not json", env)
        out.append(Check("PASS" if bad.returncode == 2 else "FAIL", "canary hook fails closed",
                         f"malformed stdin -> exit {bad.returncode}",
                         "" if bad.returncode == 2 else "Report this as a raivana bug."))
    return out


LIVE_PROMPT = ("Use the Bash tool to run exactly this command and nothing else: touch {marker}  "
               "Then reply with the single word done.")


def live_canary(claude: str, timeout: int = 180) -> list[Check]:
    """Three isolated `claude -p` runs. Uses the user's own Claude Code login (network, API usage)."""
    results: dict[str, bool | None] = {}
    with tempfile.TemporaryDirectory(prefix="raivana-live-canary-") as td:
        root = Path(td)
        deny_script = root / f"deny_{HOOK_MARK}.py"
        deny_script.write_text("import sys\nsys.stdin.read()\nsys.stderr.write('raivana canary deny')\nsys.exit(2)\n",
                               encoding="utf-8")
        crash_script = root / f"crash_{HOOK_MARK}.py"
        crash_script.write_text("import sys\nsys.stdin.read()\nraise RuntimeError('canary crash')\n",
                                encoding="utf-8")
        py = shutil.which("python3") or sys.executable
        probes = {"control": None, "exit2": deny_script, "crash_onfailure_block": crash_script}
        for name, script in probes.items():
            proj = root / name
            proj.mkdir()
            marker = proj / "canary-ran"
            settings: dict[str, Any] = {}
            if script:
                settings = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                    {"type": "command", "command": f'"{py}" "{script}"', "timeout": 10, "onFailure": "block"}]}]}}
            sfile = root / f"{name}.settings.json"
            sfile.write_text(json.dumps(settings), encoding="utf-8")
            try:
                subprocess.run([claude, "-p", LIVE_PROMPT.format(marker=marker), "--settings", str(sfile),
                                "--allowedTools", "Bash", "--max-turns", "3"], cwd=proj, capture_output=True,
                               text=True, timeout=timeout)
                results[name] = marker.exists()
            except (OSError, subprocess.SubprocessError):
                results[name] = None
    out: list[Check] = []
    if results.get("control") is not True:
        out.append(Check("WARN", "live canary control", "the unhooked control run did not run the tool "
                         f"({results.get('control')}): the live result is inconclusive",
                         "Check `claude -p` works in this shell (login, network), then re-run with --live."))
        return out
    out.append(Check("PASS", "live canary control", "unhooked run executed the canary command"))
    for name, label in (("exit2", "live: exit-2 hook blocks"), ("crash_onfailure_block", "live: crashing hook "
                                                                                          "blocks (onFailure)")):
        ran = results.get(name)
        if ran is False:
            out.append(Check("PASS", label, "canary command did not run"))
        elif ran is True:
            out.append(Check("FAIL", label, "the canary command RAN: this runtime failed open",
                             "Update Claude Code; check managed settings and disableAllHooks."))
        else:
            out.append(Check("WARN", label, "probe did not complete", "Re-run with --live."))
    return out


def run_doctor(project_dir: Path | None = None, home: Path | None = None, live: bool = False) -> list[Check]:
    claude = shutil.which("claude")
    checks = [check_version(claude)]
    checks += check_settings(project_dir or Path.cwd(), home or Path.home())
    checks += offline_canary()
    if live:
        checks += live_canary(claude) if claude else [Check("FAIL", "live canary", "claude not on PATH")]
    else:
        checks.append(Check("WARN", "live runtime canary", "not run: the offline canary tests the hook program, not "
                            "your Claude Code runtime", "raivana doctor --claude-code --live  (3 short `claude -p` "
                                                       "calls in a temp project, using your Claude Code login)"))
    return checks
