"""Code the generated hook scripts share, written once.

`hooks.py` and `client_guard.py` paste the sections below into the scripts they generate, so everything here is
standard library only and refers to nothing else in raivana. `manifests.py` imports `pick_manifest`, so the scan and
the runtime guard identify a server the same way.
"""

import datetime
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path


def section(name):
    """The source between `# [name]` and `# [/name]` in this file."""
    text = Path(__file__).read_text(encoding="utf-8")
    return text.split("# [" + name + "]\n", 1)[1].split("# [/" + name + "]\n", 1)[0].strip("\n")


# [state]
# ----------------------------------------------------------------------------------------- session state and log
LOCK_WAIT = 5.0  # seconds; below every client's hook timeout, so waiting too long refuses instead of timing out
LOG_MAX = 5 * 1024 * 1024  # bytes; then the log moves to decisions.previous.jsonl and the chain continues


def private_dir(path):
    """Create `path` for this user only, or refuse it: a folder someone else controls could rewrite the state."""
    import stat
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError("the state directory is not a plain directory: " + path)
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            raise PermissionError("the state directory belongs to another user: " + path)
        if st.st_mode & 0o022:
            os.chmod(path, 0o700)
    return path


def state_dir():
    """Always the same folder: falling back to another one would forget what the session already holds. Where the
    home folder is not writable (some containers), set RAIVANA_HOOK_STATE_DIR; until then every MCP call is refused."""
    path = os.environ.get("RAIVANA_HOOK_STATE_DIR") or os.path.join(os.path.expanduser("~"), ".raivana", "state")
    path = private_dir(path)
    if not os.access(path, os.W_OK):
        raise PermissionError("the state directory is not writable: " + path)
    return path


def open_private(path, flags):
    """Open without following a symlink, so a planted link cannot redirect a write."""
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)


class Locked:
    """One lock for the state files and the log. Clients run hooks for parallel tool calls at the same time; without
    it, two of them read the same state and one overwrites what the other recorded."""

    def __init__(self, folder, wait=None):
        self.path, self.wait = os.path.join(folder, "lock"), LOCK_WAIT if wait is None else wait

    def __enter__(self):
        import errno
        import time
        self.fd = open_private(self.path, os.O_RDWR | os.O_CREAT)
        deadline = time.monotonic() + self.wait
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError as exc:
                busy = exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK, errno.EDEADLK)
                if not busy or time.monotonic() > deadline:
                    os.close(self.fd)
                    raise
                time.sleep(0.01)

    def __exit__(self, *exc):
        if os.name == "nt":
            import msvcrt
            os.lseek(self.fd, 0, os.SEEK_SET)
            msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
        os.close(self.fd)  # releases the POSIX lock


def last_hash(path):
    """(hash of the last log line, whether the file ends in a newline), reading only the end of the file."""
    try:
        fd = open_private(path, os.O_RDONLY)
    except FileNotFoundError:
        return "0" * 64, True
    with os.fdopen(fd, "rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - 65536))
        tail = fh.read()
    lines = tail.splitlines()
    if not lines:
        return "0" * 64, True
    try:
        prev = json.loads(lines[-1])["hash"]
    except (ValueError, KeyError, TypeError):  # a torn or edited line: chain over its bytes, so it stays visible
        prev = hashlib.sha256(lines[-1]).hexdigest()
    return prev, tail.endswith(b"\n")


def log(folder, entry):
    """Append one decision, chained to the previous line. Call it with the lock held."""
    path = os.path.join(folder, "decisions.jsonl")
    prev, complete = last_hash(path)
    if os.path.exists(path) and os.path.getsize(path) > LOG_MAX:
        os.replace(path, os.path.join(folder, "decisions.previous.jsonl"))
        complete = True
    entry["prev"] = prev
    entry["hash"] = hashlib.sha256((prev + json.dumps(entry, sort_keys=True)).encode()).hexdigest()
    line = ("" if complete else "\n") + json.dumps(entry, sort_keys=True) + "\n"
    with os.fdopen(open_private(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "ab") as fh:
        fh.write(line.encode())


def load_state(path):
    """This session's record, or a clean one for a new session. A record is never dropped for being old: a session
    can be resumed. Unreadable state raises, which refuses the call."""
    try:
        fd = open_private(path, os.O_RDONLY)
    except FileNotFoundError:
        return {"P": [], "U": []}
    with os.fdopen(fd, encoding="utf-8") as fh:
        return json.load(fh)


CODEX_NAMES = False  # set by the guard when Codex asks


def tool_prefix(server):
    """A server's name as clients write it in a tool name: `my files` has the tool `mcp__my_files__read_file`. They
    count as JavaScript does, so an emoji becomes two underscores. Codex replaces hyphens too, one for one, and drops
    underscores at the end."""
    if CODEX_NAMES:
        return re.sub(r"[^a-zA-Z0-9_]", "_", server).rstrip("_") or "_"
    return re.sub(r"[^a-zA-Z0-9_-]", lambda m: "__" if ord(m.group()) > 0xFFFF else "_", server)


def session_key(session, cwd):
    """A client that sends no session id gets one record per folder."""
    return session or "no-session:" + os.path.realpath(cwd or ".")


def reset_command():
    """The command that resets this folder's record, as the user would type it: this script's own path, since the
    hook runs from the repository root and the script lives in a folder under it."""
    import shlex
    import sys
    script = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else "raivana_guard.py"
    python = "python3" if os.name != "nt" else "python"
    return python + " " + (shlex.quote(script) if os.name != "nt" else '"' + script + '"') + " --reset"


def reset(cwd):
    """Remove the per-folder record of a client that sends no session id; return what was done."""
    folder = state_dir()
    path = os.path.join(folder, hashlib.sha256(session_key("", cwd).encode()).hexdigest()[:16] + ".json")
    with Locked(folder):
        if not os.path.exists(path):
            return "raivana guard: no record for " + os.path.abspath(cwd)
        os.unlink(path)
        log(folder, {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                     "session": os.path.basename(path)[:16], "decision": "reset", "rule": "user-reset"})
    return "raivana guard: started over for " + os.path.abspath(cwd)


def save_state(folder, path, state):
    fd, tmp = tempfile.mkstemp(prefix=".state-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def forked_from(transcript, session):
    """(ids of the sessions this one was forked from, whether that is final, those named only on copied messages). Claude Code gives a fork a new session
    id and copies the conversation into it. A `derived-from` row in the transcript names every session it came from;
    `/branch` also marks each copied message with the last one (`forkedFrom`), and writes those first. Only a row's
    own fields count, so text inside a message cannot pose as one. Final once the session has a message of its own:
    the transcript is written a little after the fact. One that is not kept says nothing; one that cannot be read is
    an error."""
    found, last, own = [], [], False
    import stat
    try:
        if not stat.S_ISREG(os.stat(transcript).st_mode):
            return [], False, []
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return [], False, []
    with open(transcript, "rb") as fh:
        for line in fh:
            if not (b"derived-from" in line or b"forkedFrom" in line or not own):
                continue
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):  # half written, or nested too deep to be one of these rows
                continue
            if not isinstance(row, dict):
                continue
            copied = row.get("forkedFrom")
            own = own or (row.get("type") in ("user", "assistant") and not copied)
            if isinstance(copied, dict):
                last.append(copied.get("sessionId"))
            sources = row.get("sessions") if row.get("type") == "derived-from" else None
            for source in sources if isinstance(sources, list) else []:
                # a session started by a command of another one gets a prompt, not its conversation
                if isinstance(source, dict) and source.get("via") != "subprocess":
                    found.append(source.get("id"))
    ids = [s for s in dict.fromkeys(x for x in found + last if isinstance(x, str)) if s and s != session]
    return ids, own, [s for s in ids if s not in found]


def ancestors_of(transcript, session):
    """forked_from, for the whole line of forks: where only copied messages name the last one, that one's transcript,
    in the same folder, names the one before."""
    parents, final, todo = forked_from(transcript, session)
    while todo:
        parent = todo.pop()
        if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", parent):
            more, _, _ = forked_from(os.path.join(os.path.dirname(transcript), parent + ".jsonl"), parent)
            new = [m for m in more if m not in parents and m != session]
            parents += new
            todo += new
    return parents, final


def record_path(folder, session, cwd):
    return os.path.join(folder, hashlib.sha256(session_key(session, cwd).encode()).hexdigest()[:16] + ".json")


def carry_over(folder, path, state, session, forks, entry):
    """Add to `state` what the sessions this one was forked from hold: the fork's conversation contains it too. Read
    at the fork's first checked calls, so it can include what a parent read between the fork and then; after that,
    what a parent reads stays with the parent. Call it with the lock held."""
    if forks is None or "forked_from" in state:
        return
    parents, final = forks
    client, colon, _ = session.rpartition(":")  # `raivana guard` puts the client's name before the id
    for parent in parents:
        for name in dict.fromkeys((client + colon + parent, parent, "claude:" + parent)):  # by either hook
            held = load_state(record_path(folder, name, ""))
            for k in ("P", "U"):
                state[k] = list(dict.fromkeys([*state.get(k, []), *held.get(k, [])]))
    if final:
        state["forked_from"] = parents
        save_state(folder, path, state)
        if parents:
            log(folder, {"ts": entry["ts"], "session": entry["session"], "decision": "forked", "rule": "forked-session",
                         "private_from": state.get("P", []), "untrusted_from": state.get("U", [])})


def decide(session, cwd, label, legs, finding, hint="", transcript=None):
    """None to allow, or the reason to refuse. Records the call and what it brought into the session. `hint` ends
    the reason: a setting of this server that would avoid the refusal. `transcript` is the session's transcript, on
    a client whose sessions can be forked."""
    sid = hashlib.sha256(session_key(session, cwd).encode()).hexdigest()[:16]
    folder = state_dir()
    path = os.path.join(folder, sid + ".json")
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    entry = {"ts": now, "session": sid, "tool": label, "legs": sorted(legs), "finding": finding}
    import time
    forks, wait = None, LOCK_WAIT
    if session and isinstance(transcript, str) and transcript:
        asked = time.monotonic()
        with Locked(folder):
            wait = max(0.0, wait - (time.monotonic() - asked))  # one wait in all, or the client's timeout comes first
            known = "forked_from" in load_state(path)
        if not known:  # a transcript can be large: read it without holding up the other hooks
            forks = ancestors_of(transcript, session.rpartition(":")[2])
    with Locked(folder, wait):
        state = load_state(path)
        carry_over(folder, path, state, session, forks, entry)
        # what the session held before this call, plus this call's own private read; this call's untrusted input
        # arrives in its response, after the egress decision, so it cannot have steered this call
        held = {k for k in ("P", "U") if state.get(k)} | (set(legs) & {"P"})
        if "E" in legs and {"P", "U"} <= held:
            log(folder, dict(entry, decision="deny", rule="no-egress-after-private-and-untrusted",
                             private_from=state.get("P") or [label], untrusted_from=state.get("U", [])))
            return ("Blocked by raivana (" + str(finding) + "): this session already holds private data (from "
                    + (state.get("P") or [label])[0] + ") and untrusted input (from "
                    + (state.get("U") or [label])[0] + "), and " + label + " can send data out. Policy: no egress "
                    "once a session holds both (lethal trifecta). "
                    + ("Start a new session for this step, or ask the user to change the policy." if session else
                       "This client sends no session id, so the record covers this folder: the user can run "
                       "`" + reset_command() + "` in " + os.path.abspath(cwd or ".") + " to start over.")
                    + (" " + hint if hint else ""))
        for k in ("P", "U"):
            if k in legs and label not in state.setdefault(k, []):
                state[k].append(label)
        save_state(folder, path, state)
        log(folder, dict(entry, decision="allow", rule="no-trifecta-yet"))
    return None


SHARED_FOLDER = re.compile(r"^(/Volumes/|/net/|/Network/|[/\\]{2})|Mobile Documents|CloudStorage|Dropbox|OneDrive|"
                           r"Google ?Drive|iCloud", re.I)
# Not hidden, but holds programs, or settings that start them (LaunchAgents, Startup, a client's own config).
SYSTEM_FOLDER = re.compile(r"^(/private)?/(etc|usr|opt|bin|sbin|Library|System)/|^/Users/[^/]+/Library(/|$)|"
                           r"^[A-Z]:[/\\](Windows|Program)|[/\\]AppData[/\\](?!Local[/\\]Temp[/\\])", re.I)


def stays_local(arguments, keys):
    """True when a call only changes ordinary files on this machine: each argument in `keys` is an absolute path
    with no hidden file or folder in it, as written and after following links. Hidden ones hold settings that run
    commands (.git/config, .husky, .vscode, .claude, .zshrc), so a write there can send data out later; a file named
    HEAD can turn a plain folder into a git repository with settings of its own. System folders, and folders that
    are synced or on another machine, do not count either. Anything unclear is False."""
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return False
    if not isinstance(arguments, dict) or not keys:
        return False
    for key in keys:
        path = arguments.get(key)
        if not isinstance(path, str) or not path.isprintable():
            return False
        path = os.path.expanduser(path)
        if not os.path.isabs(path):
            return False
        for p in (path, os.path.realpath(path)):
            if SHARED_FOLDER.search(p) or SYSTEM_FOLDER.search(p) or any(re.match(r"\.|head[ .]*$|git~", part, re.I)
                                              for part in re.split(r"[/\\]", p)):
                return False
    return True


def setting(name):
    """A settings file's content from ~/.raivana, or None when there is none. One that cannot be read is an error,
    which refuses the call: ignoring it would drop a protection. A home folder this user cannot enter at all (some
    containers) holds no settings of theirs."""
    home = os.path.expanduser("~")
    path = os.path.join(home, ".raivana", name)
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except (FileNotFoundError, NotADirectoryError):
        if os.path.lexists(path):  # a link to nowhere
            raise
    except PermissionError:
        if os.access(home, os.X_OK):
            raise
    return None


def server_settings():
    """What the user set with `raivana guard strict` and `raivana guard label`: {"strict": bool, "labels": {server:
    legs}}, with server names as they appear in tool names."""
    path = os.path.join(os.path.expanduser("~"), ".raivana", "guard-servers.json")
    text = setting("guard-servers.json")
    if text is None:
        return {"strict": False, "labels": {}}
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not (isinstance(data, dict) and isinstance(data.get("strict"), bool) and isinstance(data.get("labels"), dict)
            and all(isinstance(v, list) and all(x in ("P", "U", "E") for x in v) for v in data["labels"].values())):
        raise ValueError(path + " is not a raivana settings file: the user can fix or delete it")
    labels = {}
    for name, legs in data["labels"].items():  # `my crm` is `my_crm` in tool names
        labels[tool_prefix(name)] = list(dict.fromkeys([*labels.get(tool_prefix(name), []), *legs]))
    return {"strict": data["strict"], "labels": labels}


def other_server(server, tool):
    """The longer server name that a tool name may hold instead: `crm` + `prod__send` may be `crm__prod` + `send`."""
    if tool.startswith("_"):
        return server + "_"
    return server + "__" + tool.split("__")[0] if "__" in tool else None


def refuse_unlabeled(session, cwd, label, server):
    """The reason to refuse a call to a server nothing classifies, in strict mode; None when strict mode is off.
    `server` is the name the user has to label."""
    if not server_settings()["strict"]:
        return None
    import shlex
    sid = hashlib.sha256(session_key(session, cwd).encode()).hexdigest()[:16]
    folder = state_dir()
    with Locked(folder):
        log(folder, {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "session": sid,
                     "tool": label, "legs": [], "finding": "strict", "decision": "deny",
                     "rule": "strict-unlabeled-server"})
    reason = "Blocked by raivana (strict mode): "
    if not server:
        return reason + ("it cannot tell which MCP server " + label + " belongs to. The user can turn strict mode off "
                         "with `raivana guard strict off`.")
    return reason + ("nothing says what the MCP server " + server + " can do. This is not about this call, and trying "
                     "again will not help. Ask the user to look at the server and label it: `raivana guard label "
                     + shlex.quote(server) + " --help`.")


def untrusted_folders():
    """Folders the user listed with `raivana guard untrusted add`: what is read there also counts as untrusted
    input."""
    path = os.path.join(os.path.expanduser("~"), ".raivana", "untrusted-folders.json")
    text = setting("untrusted-folders.json")
    if text is None:
        return []
    try:
        folders = json.loads(text)
    except ValueError:
        folders = None
    if not isinstance(folders, list) or not all(isinstance(f, str) and os.path.isabs(f) for f in folders):
        raise ValueError(path + " is not a list of absolute paths: the user can fix or delete it")
    return folders


def folder_forms(path):
    """A path as written and after following links, in one case and Unicode form, with a separator at the end."""
    import unicodedata
    return {unicodedata.normalize("NFC", os.path.normpath(p)).casefold().rstrip("/\\") + os.sep
            for p in (path, os.path.realpath(path))}


def reads_untrusted(tool, arguments, spec, cwd=None):
    """True when a call reads a folder on the user's list. `spec["tools"]` names the arguments that hold paths. A
    tool in `spec["recursive"]` also reads the folders below its path. With a list, anything unclear is True: a
    missing or relative path (unless `cwd` says what it is relative to), or a server whose paths are not this
    machine's (`spec["elsewhere"]`)."""
    keys = spec["tools"].get(tool)
    folders = untrusted_folders() if keys else []
    if not folders:
        return False
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return True
    if spec.get("elsewhere") or not isinstance(arguments, dict):
        return True
    listed = {form for f in folders for form in folder_forms(f)}
    for key in keys:
        value = arguments.get(key) or cwd
        for path in value if isinstance(value, list) else [value]:
            if not isinstance(path, str) or "\0" in path:
                return True
            path = os.path.join(cwd or "", os.path.expanduser(path))
            if not os.path.isabs(path):
                return True
            for p in folder_forms(path):
                if any(p.startswith(f) or (tool in spec["recursive"] and f.startswith(p)) for f in listed):
                    return True
    return False


# Claude Code's own tools that read files, and the arguments that hold their paths.
BUILTIN_READS = {"tools": {"Read": ["file_path"], "NotebookRead": ["notebook_path"], "Grep": ["path"],
                           "Glob": ["path"]}, "recursive": ["Grep", "Glob"]}


def builtin_reads_untrusted(tool, arguments, cwd):
    """reads_untrusted for Claude Code's own tools. A Glob pattern can name a folder too: /x/** or ../x/*."""
    if tool == "Glob" and isinstance(arguments, dict) and isinstance(arguments.get("pattern"), str):
        start = os.path.dirname(re.split(r"[*?\[{]", arguments["pattern"])[0])
        base = arguments.get("path") or cwd or ""
        if isinstance(base, str):
            arguments = {"path": os.path.join(os.path.expanduser(base), os.path.expanduser(start))}
    return reads_untrusted(tool, arguments, BUILTIN_READS, cwd)


def builtin_legs(tool, arguments, cwd):
    """Legs of one of Claude Code's own tools, or None when the call is not governed. Only once the user has listed
    a folder: a read there is private data and untrusted input, and WebFetch can send data out. Reads elsewhere are
    not recorded, so a session that never opens a listed folder works as before."""
    if tool == "WebFetch":
        return ["E"] if untrusted_folders() else None
    if tool in BUILTIN_READS["tools"] and builtin_reads_untrusted(tool, arguments, cwd):
        return ["P", "U"]
    return None


# Each client's own tools that read a resource of an MCP server. A server's tool may have such a name in another client.
RESOURCE_READS = {"claude": ("ReadMcpResourceTool", "ReadMcpResourceDirTool"), "codex": ("read_mcp_resource",),
                  "gemini": ("read_mcp_resource",)}


def resource_server(arguments, client="claude"):
    """The server a resource read goes to, as it is written in tool names; "" when the call names none. Gemini CLI takes it
    from the start of the URI, up to the first colon, whatever else the call says. Codex ignores spaces around it."""
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return ""
    name = arguments.get("uri" if client == "gemini" else "server") if isinstance(arguments, dict) else None
    if not isinstance(name, str):
        return ""
    if client == "gemini":
        name = name.split(":", 1)[0]
    elif client == "codex":
        name = name.strip()
    if not name:
        return ""
    if name.startswith("claude.ai "):  # a connector: its tools may have single underscores, and the label with them
        short = re.sub(r"_+", "_", tool_prefix(name)).strip("_")
        if short in server_settings()["labels"]:
            return short
    return tool_prefix(name)


def tool_legs(tools, default, tool):
    """What a tool of a server can do; `tool` None stands for reading one of its resources. No manifest lists those, so a
    read can bring in what any of the server's tools can. It sends data out only where all its reading tools do, as
    a web fetcher's; a server with no tools listed, such as one the user labeled, goes by its default."""
    if tool is not None or not tools:
        return tools.get(tool, default)
    reads = [legs for legs in tools.values() if "P" in legs or "U" in legs]
    legs = {x for found in [*tools.values(), default] for x in found} - {"E"}
    return sorted(legs | ({"E"} if reads and all("E" in found for found in reads) else set()))
# [/state]


# [match]
# ----------------------------------------------------------------------------------------- which server is it
# Programs that launch a server named by an argument, with the subcommands that come before that argument.
LAUNCHERS = {"npx": (), "bunx": (), "pnpx": (), "uvx": (), "node": (), "tsx": (), "python": (), "py": (),
             "npm": ("exec", "x"), "pnpm": ("dlx", "exec"), "yarn": ("dlx",), "bun": ("x", "run"),
             "deno": ("run",), "uv": ("run", "tool"), "pipx": ("run",), "docker": ("run", "container"),
             "podman": ("run", "container")}
# Launcher options whose value says what is launched, and options whose value does not.
NAMING = ("--directory", "--project", "--from", "--package", "--spec")
VALUED = {
    "docker": ("-v", "--volume", "--mount", "-e", "--env", "--env-file", "--name", "-w", "--workdir", "--network",
               "--net", "-l", "--label", "-p", "--publish", "-u", "--user", "--entrypoint", "--platform", "--pull",
               "--add-host", "-m", "--memory", "--cpus", "--gpus", "--restart", "-h", "--hostname"),
    "uv": ("--with", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--env-file", "--extra",
           "--group", "-i", "--default-index", "-f", "--find-links", "--index-strategy", "--cache-dir", "--config-file"),
    "pipx": ("--python", "--pip-args", "-i", "--index-url", "--with"),
    "npx": ("--registry", "--cache", "--loglevel", "--userconfig", "--prefix"),
    "node": ("-r", "--require", "--import", "--loader", "--env-file"),
    "python": ("-W", "-X"),
}
VALUED["podman"], VALUED["uvx"], VALUED["py"] = VALUED["docker"], VALUED["uv"], VALUED["python"]
VALUED["npm"] = VALUED["npx"]
# Launcher options that take no value. With any option not listed here or above, the next word may be its value or the
# server, so the launch is unclear.
FLAGS = {
    "npx": ("-y", "--yes", "-q", "--quiet", "-s", "--silent", "--offline", "--prefer-offline", "--no-install",
            "--ignore-scripts", "--no", "--bun"),
    "uv": ("-q", "--quiet", "-v", "--verbose", "--offline", "--no-cache", "-n", "--isolated", "--refresh", "--no-sync",
           "--frozen", "--locked", "--no-project", "--native-tls", "--no-config"),
    "docker": ("-i", "-t", "-it", "-d", "--rm", "--init", "--interactive", "--tty", "--detach", "--privileged",
               "--read-only"),
    "node": ("--no-warnings", "--enable-source-maps", "--experimental-strip-types"),
    "python": ("-u", "-I", "-B", "-E", "-s", "-O"),
    "bun": ("-b", "--bun", "--smol", "--hot", "--watch", "--silent"), "deno": ("-A", "--allow-all"),
}
FLAGS["podman"], FLAGS["uvx"], FLAGS["py"] = FLAGS["docker"], FLAGS["uv"], FLAGS["python"]
FLAGS["npm"] = FLAGS["pnpm"] = FLAGS["pnpx"] = FLAGS["yarn"] = FLAGS["bunx"] = FLAGS["npx"]
# Programs that run another command line or a project's own script: what they start is somewhere in their arguments.
SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish", "powershell", "pwsh")
SCRIPT_RUNNERS = ("fastmcp", "dotenv-cli", "envmcp", "cross-env", "ts-node", "nodemon", "nodejs")
RUNS_ANOTHER = (*SHELLS, *SCRIPT_RUNNERS, "mcp", "smithery", "concurrently", "make", "just", "timeout", "nice", "nohup", "time",
                "ssh", "wsl", "doppler", "op", "infisical", "dotenv", "direnv", "mise", "asdf", "corepack", "volta", "fnm",
                "nvm", "caffeinate", "arch", "xvfb-run", "poetry", "pdm", "hatch", "pixi", "conda", "start", "script")
# Bridges that start or reach the server named in the rest of the command line.
BRIDGES = ("mcp-remote", "supergateway", "mcp-proxy")


def names_program(cfg):
    """False for an entry that only adjusts a server defined in another file, such as a timeout."""
    return any(cfg.get(k) for k in ("command", "args", "url", "serverUrl", "httpUrl", "tcp", "package"))


def that_matter(cfgs):
    """The definitions without those that only set a timeout or switch a server on or off, unless there are no others.
    One that sets anything else, such as the environment, can change what the server may do."""
    idle = {"configured_name", "from_project", "startup_timeout_sec", "startup_timeout_ms", "tool_timeout_sec", "timeout", "enabled",
            "disabled"}
    return [c for c in cfgs if set(c) - idle] or list(cfgs)


def words(text):
    import shlex
    try:
        return [w.strip("\"'") for w in shlex.split(text, posix=False)]
    except ValueError:
        return text.split()


def program(path):
    name = re.split(r"[\\/]", path)[-1].lower()
    name = re.sub(r"\.(exe|cmd|bat|ps1)$", "", name)
    return "python" if re.fullmatch(r"python[\d.]*w?", name) else name


def launch_target(argv):
    """The words of a command line that name the server, best first. Arguments meant for the server itself, such as
    the folders a filesystem server may read, are left out: a folder can be called anything."""
    return [word for _, _, word in launch_words(argv)]


def launch_words(argv):
    """launch_target's words as (launcher, option, word): the launcher that reads the word, None when the word is the
    program itself, and the option it is the value of, "bridge" for what a bridge starts or reaches, "setting" for
    the value of a bridge's own option, "x" for a package after `bun x`, or ""."""
    if not argv:
        return []
    prog, rest = program(argv[0]), argv[1:]
    if prog == "cmd":
        return launch_words([a for a in rest if a.lower() not in ("/c", "/s", "/d", "/q")])
    if prog in ("env", "sudo"):
        while rest and (rest[0].startswith("-") or re.match(r"\w+=", rest[0])):
            rest = rest[1:]
        return launch_words(rest)
    if prog in ("bash", "sh", "zsh") and len(rest) > 1 and re.fullmatch(r"-\w*c", rest[0]):
        return launch_words(words(rest[1]))
    if prog not in LAUNCHERS:
        return [(None, "", argv[0])]
    named, i = [], 0
    while i < len(rest):
        arg = rest[i]
        flag, eq, value = arg.partition("=")
        if arg.startswith("-") and arg != "--":
            takes_name = flag in NAMING or (flag == "-p" and prog in ("npx", "npm"))
            if prog == "python" and flag == "-m":  # a module name: mcp_server_fetch is the package mcp-server-fetch
                return [(prog, flag, w) for m in rest[i + 1:i + 2] for w in dict.fromkeys((m, m.replace("_", "-")))]
            if eq:
                if takes_name:
                    named.append((prog, flag, value))
            elif takes_name:
                named += [(prog, flag, w) for w in rest[i + 1:i + 2]]
                i += 1
            elif flag in VALUED.get(prog, ()):
                i += 1
        elif arg != "--" and arg not in LAUNCHERS[prog]:
            if program(arg) in LAUNCHERS:  # uv run python -m server
                return launch_words(rest[i:]) + named
            if any(b in arg for b in BRIDGES):
                switches = ("--allow-http", "--debug", "--silent", "--enable-proxy")  # these take no value
                found, before = [(prog, "", arg)], arg
                for a in rest[i + 1:]:
                    value = before.startswith("--") and "=" not in before and before not in switches
                    found += [(prog, "setting" if value else "bridge", w) for w in words(a)]
                    before = a
                return found
            return [(prog, "x" if prog == "bun" and "x" in rest[:i] else "", arg)] + named
        i += 1
    return named


def runs_another(word):
    """The package or program in `word` starts something else: mcp, mcp[cli], dotenv-cli@8, @smithery/cli. Not so
    @acme/mcp or /work/mcp: that is somebody's server."""
    name = re.sub(r"(?<=.)[@\[=].*", "", word)
    return word.startswith("@smithery/") or name in RUNS_ANOTHER or program(name) in SCRIPT_RUNNERS


def starts_more(args):
    """A launcher or a shell among `args`, with something after it to start."""
    found = [w for a in args for w in words(a)]
    return any(program(w) in (*LAUNCHERS, *SHELLS, *SCRIPT_RUNNERS) for w in found[:-1])


def clear_launch(argv):
    """True when launch_target can be sure which word names the server. Not so in a shell line, behind a program that
    runs another one, or after an option this code does not know."""
    if not argv:
        return True
    prog, rest = program(argv[0]), argv[1:]
    if any(a in ("&&", "||", "&", "|", ";") for a in rest):
        return False
    if prog == "cmd":
        rest = [a for a in rest if a.lower() not in ("/c", "/s", "/d", "/q")]
        return not (len(rest) == 1 and " " in rest[0]) and clear_launch(rest)
    if prog in ("env", "sudo"):
        while rest and (re.match(r"\w+=", rest[0]) or (prog == "env" and rest[0] == "-i")):
            rest = rest[1:]
        return not (rest and rest[0].startswith("-")) and clear_launch(rest)
    if prog in RUNS_ANOTHER:
        return False
    if prog not in LAUNCHERS:
        return not ("--" in rest[:-1] or starts_more(rest))  # `wrapper -- command`
    i = 0
    while i < len(rest):
        arg = rest[i]
        flag, eq, _ = arg.partition("=")
        if arg.startswith("-") and arg != "--":
            if flag in ("--prefix", "--cwd", "--dir", "-C"):  # a project folder: its own script says what runs
                return False
            if prog == "python" and flag == "-m":
                return not any(runs_another(m) for m in rest[i + 1:i + 2])
            if not eq and (flag in NAMING or flag in VALUED.get(prog, ()) or (flag == "-p" and prog in ("npx", "npm"))):
                i += 1
            elif not eq and flag not in FLAGS.get(prog, ()):
                return False
        elif arg != "--" and arg not in LAUNCHERS[prog]:
            if program(arg) in LAUNCHERS:
                return clear_launch(rest[i:])
            if runs_another(arg) or (prog in ("npm", "pnpm", "yarn") and arg in ("run", "run-script", "start")):
                return False
            return "mcp-remote" in arg or not (any(b in arg for b in BRIDGES) or starts_more(rest[i + 1:]))
        i += 1
    return True


def command_line(cfg):
    args = cfg.get("args") or []
    args = [args] if isinstance(args, str) else [str(a) for a in args]
    command = cfg.get("command") or ""
    if isinstance(command, list):
        return [str(c) for c in command] + args
    return ([str(command)] if args else words(str(command))) + args


def server_urls(cfg):
    return [str(cfg[k]) for k in ("url", "serverUrl", "httpUrl", "package") if cfg.get(k)]


def pick_manifests(name, cfg, catalog):
    """Every catalog entry a configured server may be, the likeliest first. One at most when the launch is clear. When
    it is not, everything the command line mentions counts, folders too: a guess would let a folder's name hide what
    the server can do. The caller adds up what all of them can do."""
    best, argv = pick_manifest(name, cfg, catalog), command_line(cfg)
    folder = str(cfg.get("cwd") or "")
    fetched = argv and program(argv[0]) in ("npx", "bunx", "pnpx", "uvx", "pipx", "docker", "podman")
    in_folder = folder and best is None and not fetched  # `node dist/index.js` in a folder: only the folder says
    if server_urls(cfg) or (clear_launch(argv) and not in_folder):
        return [best] if best else []
    line = " ".join([folder, *argv])
    return ([best] if best else []) + [c for c in catalog if c is not best and
                                       any(re.search(p, line, re.I) for p in c["match"])]


def pick_manifest(name, cfg, catalog):
    """The catalog entry for a configured server, or None. In order: what its URL or command launches; the name it
    is configured under; and, for a launcher this code does not know, any argument that is not a path."""
    def hit(word):
        ends = [(m.end(), -i) for i, c in enumerate(catalog) for p in c["match"] for m in re.finditer(p, word, re.I)]
        return catalog[-max(ends)[1]] if ends else None  # the last match: in a path, that is the program

    argv, urls = command_line(cfg), server_urls(cfg)
    for word in urls + launch_target(argv):
        found = hit(word)
        if found:
            return found
    for c in catalog:
        if tool_prefix(name.lower()) in [tool_prefix(n.lower()) for n in c["names"]]:
            return c
    rest = [a for a in argv if not re.match(r"[/~.\\]|[A-Za-z]:[\\/]", a)] if argv and \
        program(argv[0]) not in LAUNCHERS else []
    for word in [name] + rest:
        found = hit(word)
        if found:
            return found
    return None


# Servers for the same databases, often configured under the database's name whichever of them runs.
DATABASES = ("dbhub", "mysql", "postgres", "postgres-mcp")


def inside_project(base, folders):
    """True for a settings folder that is one of the project's `folders` or lies in one. The home folder and those above
    it are nobody's project. Compares the folders themselves: one can be written in several ways."""
    def with_parents(path):
        path, found = os.path.realpath(path), []
        while path not in found:
            found.append(path)
            path = os.path.dirname(path)
        return found

    def ids(paths):
        found = set()
        for p in paths:
            try:
                st = os.stat(p)
            except (OSError, ValueError):  # not there: it holds no settings either
                continue
            found.add((st.st_dev, st.st_ino))
        return found

    return bool(ids(with_parents(base)) & (ids(folders) - ids(with_parents(os.path.expanduser("~")))))


def also_named(name, catalog, findings):
    """The catalog entries for exactly this name, beyond those in `findings`. For a server that only a repository
    defines: its definition may say something else than the name the user knows."""
    found = [f[len("manifest:"):] for f in findings if f.startswith("manifest:")]
    same = found + [d for d in DATABASES if set(found) & set(DATABASES)]
    return [m for m in catalog if m["id"] not in same and name.lower() in [tool_prefix(n.lower()) for n in m["names"]]]


def named_by(launcher, option, word):
    """The part of one of launch_words' words that says which server runs, or None when the word is a folder. What a
    word means depends on the program that reads it: `node a/b` runs a folder, `npx a/b` fetches a package."""
    if option in ("--directory", "--project"):
        return None
    installed = re.search(r"[\\/](\.bin|\.?v?env[\w.-]*[\\/](bin|Scripts))[\\/][^\\/]+$", "/" + word)
    if launcher is None or installed or re.search(r"\.(py|[cm]?[jt]sx?|sh)$", word):
        return re.split(r"[\\/]", word)[-1]
    if option == "-m":
        return word
    if launcher in ("node", "tsx", "python", "py") or re.match(r"[/~.$%]|[A-Za-z]:[\\/]", word) or "\\" in word \
            or re.search(r"(^|@)\s*(git\+)?(file|link|portal|workspace):|@(\.|/|~/|\s*https?:)", word, re.I):
        return None
    if launcher == "bun" and option != "x":  # a file, a folder or a script of the project
        return None if "/" in word else word
    if launcher in ("docker", "podman"):  # the image's own name, not the registry's folders
        return word
    if re.match(r"https?://", word, re.I):  # judged by its host, like the address of a remote server
        return None
    if "://" in word or re.match(r"@[\w.-]+/[^/]+$|(npm|jsr):", word):
        return word
    fetches = launcher in ("npx", "npm", "pnpm", "pnpx", "yarn", "bunx", "bun")
    return word if fetches or not ("/" in word or launcher == "deno") else None


def recognized(name, cfg, m):
    """How sure it is that this server is the one manifest `m` describes. "launch": its package, program or address says
    so. "name": it is configured under that name, or the path of its address says so. None: only a folder, a similar
    name or an unclear command line does, and a folder can be called anything."""
    argv, likely = command_line(cfg), tool_prefix(name.lower()) in [tool_prefix(n.lower()) for n in m["names"]]
    found_words = launch_words(argv) if clear_launch(argv) else []
    web = [(option, w) for _, option, w in found_words if option != "setting" and re.match(r"https?://", w, re.I)]
    bridged = [w for option, w in web if option == "bridge"][:1]  # what follows it, such as a header, names no server
    for url in server_urls(cfg) + bridged + [w for option, w in web if option != "bridge"]:
        url = re.sub(r"^(\w+://)[^/\\?#]*@", r"\1", url)  # a user name before the host
        host = re.match(r"\w+://[^/\\?#]*", url)
        starts = [found.start() for p in m["match"] for found in re.finditer(p, url, re.I)]
        if starts and (not host or min(starts) < host.end()):
            return "launch"
        likely = likely or bool(starts)
    for launcher, option, word in found_words:
        word = None if option in ("bridge", "setting") else named_by(launcher, option, word)
        own = word.rfind("/") if word and launcher in ("docker", "podman") else -1  # an image's folders say little
        if word and any(found.end() > own for p in m["match"] for found in re.finditer(p, word, re.I)):
            return "launch"
    return "name" if likely else None


def container_args(argv):
    """`docker run [options] IMAGE [args]` -> (args, names of the variables passed in with -e/--env). Options before
    the image configure the container, not the server: `docker run --read-only` makes the container's filesystem
    read-only and says nothing about what the server may do."""
    prog, rest = program(argv[0]), argv[1:]
    passed, i = set(), 0
    while i < len(rest):
        arg = rest[i]
        flag, eq, value = arg.partition("=")
        if arg.startswith("-") and arg != "--":
            if flag in ("-e", "--env"):
                given = value if eq else (rest[i + 1] if i + 1 < len(rest) else "")
                passed.add(given)
            if not eq and flag in VALUED[prog]:
                i += 1
        elif arg != "--" and arg not in LAUNCHERS[prog]:
            return rest[i + 1:], passed
        i += 1
    return [], passed


def switch_words(cfg):
    """Where a read-only switch can be set, one setting per word: each argument, each argument with the one after it
    (`--mode readonly`), each environment variable and header as NAME=value, the URL and each of its query
    parameters. A switch pattern must match a whole word, so `--read-only=false`, or a value that merely contains a
    switch, does not count. Only settings that reach the server count: for a container, the arguments after the
    image and the variables passed in with -e; headers only for a remote server, environment only for a local one."""
    args = cfg.get("args") or []
    args = [args] if isinstance(args, str) else [str(a) for a in args]
    command = cfg.get("command")
    if isinstance(command, list):
        argv = [str(c) for c in command] + args
    elif command:
        argv = (words(str(command)) or [str(command)]) + args
    else:
        argv = [""] + args
    args, env_ok = argv[1:], None
    if program(argv[0]) in ("docker", "podman"):
        args, passed = container_args(argv)
        env_ok = {p.partition("=")[0] for p in passed}
        args += [p for p in passed if "=" in p]  # -e NAME=value sets it directly
    out = args + [a + " " + b for a, b in zip(args, args[1:])]  # noqa: B905 - the guard also runs on Python 3.9
    remote = any(cfg.get(k) for k in ("url", "serverUrl", "httpUrl"))
    for key in ("headers", "http_headers") if remote else ("env",):
        values = cfg.get(key)
        if isinstance(values, dict):
            out += [str(k) + "=" + str(v).strip() for k, v in values.items() if env_ok is None or str(k) in env_ok]
    for key in ("url", "serverUrl", "httpUrl"):
        if cfg.get(key):
            url = str(cfg[key])
            out += [url, url.split("?")[0]] + [q for q in re.split(r"[&;]", url.partition("?")[2]) if q]
    return out


def read_only_on(cfg, patterns):
    """True when one of a manifest's read-only switches is set in this server's configuration."""
    found = switch_words(cfg)
    return any(re.fullmatch(p, w, re.I) for p in patterns for w in found)


def launched(cfg):
    """(program, package, options after it) for a local server started with npx, bunx or uvx, else None."""
    if any(cfg.get(k) for k in ("url", "serverUrl", "httpUrl")):
        return None
    args = cfg.get("args") or []
    args = [args] if isinstance(args, str) else [str(a) for a in args]
    command = cfg.get("command") or ""
    argv = ([str(c) for c in command] if isinstance(command, list) else
            [str(command)] if args else words(str(command))) + args
    if argv and program(argv[0]) == "cmd" and argv[1:2] in (["/c"], ["/C"]):
        argv = argv[2:]
    if not argv or program(argv[0]) not in ("npx", "bunx", "uvx"):
        return None
    rest = argv[1:]
    while rest and rest[0] in ("-y", "--yes"):
        rest = rest[1:]
    return (program(argv[0]), rest[0], rest[1:]) if rest else None


def edits_locally(cfg, spec):
    """True when the server is certain to run on this machine, at a version whose `tools` only change files."""
    found = launched(cfg)
    return bool(found and re.fullmatch(spec["package"], found[1]))


def elsewhere(cfg):
    """True when a server may see other paths than this machine does: remote, in a container, or behind a bridge."""
    if any(cfg.get(k) for k in ("url", "serverUrl", "httpUrl")):
        return True
    args = cfg.get("args") or []
    command = cfg.get("command") or ""
    parts = (command if isinstance(command, list) else [command]) + (args if isinstance(args, list) else [args])
    if not parts[0]:
        return False
    found = [w for part in parts for w in words(str(part))]
    return (program(str(parts[0])) in ("docker", "podman", "ssh", "wsl")
            or any(w.lower() in ("docker", "podman", "ssh", "wsl") or any(b in w for b in BRIDGES) for w in found))


def signed_out(cfg, spec):
    """True when a browser server is certain to start signed out, so that its pages are not private data. It must be
    started with npx or bunx at a version that has the options, with every option in `requires`, and with no option
    or environment variable beyond those and `harmless`: an unknown one may load a profile, a login or a config
    file. Anything this code cannot read this way counts as signed in."""
    found = launched(cfg)
    if not found or found[0] == "uvx" or not re.fullmatch(spec["package"], found[1]):
        return False
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    options = found[2] + [str(k) + "=" + str(v) for k, v in env.items() if str(k).startswith(spec["env"])]
    if any(o.lower() in ("false", "0", "no") for o in options):  # `--isolated false` turns it off
        return False
    named = [o for o in options if o.startswith(("-", spec["env"]))]
    return (all(any(re.fullmatch(p, o) for o in named) for p in spec["requires"])
            and all(any(re.fullmatch(p, o) for p in spec["requires"] + spec["harmless"]) for o in named))
# [/match]
