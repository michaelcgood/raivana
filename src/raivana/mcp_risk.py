"""Which locally configured MCP servers combine into a lethal trifecta in one agent session.

Input: the MCP server entities `raivana.nhi.collectors.mcp` reads from local client configs (already redacted). Each
server gets its trifecta legs from a capability manifest when one matches (`raivana.manifests`), otherwise from the
collector's capability heuristic (lower confidence, labelled as such):

* **P** reads private data
* **U** ingests content an outsider can write (where a prompt injection arrives)
* **E** sends data out or changes state

Servers that one client loads together form a session: a client's user-level servers plus, for each project it
knows about, that project's servers. A finding is a smallest set of enabled servers in one session that covers all
three legs (`single_server` when one server does it alone). Deterministic: the same configs always give the same
findings, ids and order. Nothing is executed and nothing leaves the machine.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

from ._hook_runtime import recognized
from .manifests import LEGS, CapabilityManifest, builtin_manifests, match_server

CLIENT_LABEL = {"claude_code": "Claude Code", "claude_desktop": "Claude Desktop", "cursor": "Cursor",
                "vscode": "VS Code", "copilot_cli": "Copilot CLI", "windsurf": "Windsurf", "gemini_cli": "Gemini CLI",
                "codex": "Codex", "opencode": "opencode", "goose": "Goose", "cline": "Cline", "kilo_code": "Kilo Code",
                "continue": "Continue", "zed": "Zed", "kiro": "Kiro", "amazon_q": "Amazon Q Developer",
                "junie": "JetBrains Junie", "qwen_code": "Qwen Code", "crush": "Crush", "amp": "Amp",
                "lm_studio": "LM Studio", "librechat": "LibreChat", "mcp": "MCP client"}
HOOK_CLIENTS = {"claude_code"}  # clients with a PreToolUse hook raivana can export
# scan client -> `raivana guard --client` value, for the clients whose pre-tool hook the guard speaks (VS Code's
# agent mode runs Copilot hooks; Windsurf is now Devin Desktop)
GUARD_CLIENTS = {"cursor": "cursor", "codex": "codex", "gemini_cli": "gemini", "copilot_cli": "copilot",
                 "vscode": "copilot", "windsurf": "devin"}
# the project config file each guard client reads, to get from a project session back to its folder
PROJECT_CONFIGS = (".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".mcp.json")
LEG_PHRASE = {"P": "can read private data", "U": "pulls in content an outsider can write",
              "E": "can send data out or change state"}
OWASP_REFS = ["ASI02:2026", "ASI03:2026"]

# collector resource type (+ write capability) -> legs, used only when no manifest matches
HEURISTIC = {
    "filesystem": ("P", "E"), "database": ("P", "E"), "repository": ("PU", "E"), "host": ("PU", "E"),
    "browser": ("U", "E"), "payments": ("P", "E"), "cloud": ("P", "E"), "messaging": ("PU", "E"),
    "saas": ("PU", "E"), "observability": ("P", ""),
}
UTILITY_U = re.compile(r"(^|[^a-z])(fetch|search|brave|tavily|exa|firecrawl|crawl|scrape|web)([^a-z]|$)", re.I)


@dataclass
class ServerLegs:
    name: str
    client: str
    session: str  # "user" or the project scope label
    config_path: str
    basis: str  # "manifest:<id>", "heuristic:<resource type>" or "unknown"
    legs: dict[str, list[str]] = field(default_factory=dict)  # leg -> tools / reasons
    read_only: bool = False
    signed_out: bool = False  # a browser that starts with no profile, login or config file
    disabled: bool = False
    guessed: bool = False  # only a folder or an unclear command line points to the manifest

    @property
    def leg_set(self) -> set[str]:
        return {k for k, v in self.legs.items() if v}


@dataclass
class TrifectaFinding:
    id: str
    kind: str  # cross_server | single_server
    client: str
    session: str
    servers: list[str]
    legs: dict[str, list[str]]  # leg -> "server: tool/reason"
    confidence: str  # manifest | heuristic
    reason: str
    fix_command: str
    owasp: list[str] = field(default_factory=lambda: list(OWASP_REFS))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _blob(md: dict[str, Any], name: str) -> str:
    return " ".join([name, str(md.get("command") or ""), *map(str, md.get("args") or []), str(md.get("url") or ""),
                     str(md.get("package") or "")])


def server_legs(entity: Any, manifests: tuple[CapabilityManifest, ...] | None = None) -> ServerLegs:
    md = entity.metadata
    out = ServerLegs(entity.name, md.get("client", ""), _session_label(md), md.get("config_path", ""), "unknown",
                     disabled=bool(md.get("disabled")))
    m = match_server(entity.name, md, manifests)
    if m:
        out.read_only = m.read_only(md)
        out.basis = f"manifest:{m.id}"
        out.guessed = not recognized(entity.name, md, {"match": m.match, "names": m.names})
        out.signed_out = m.starts_signed_out(md)
        out.legs = m.legs(out.read_only, out.signed_out)
        return out
    perms = list(entity.permissions)
    rtype = perms[0].resource_type if perms else None
    writes = any(p.action in ("write", "execute", "delete") for p in perms)
    if rtype in HEURISTIC:
        base, egress = HEURISTIC[rtype]
        legs = {leg: [f"{rtype} server (heuristic)"] for leg in base}
        if writes and egress:
            legs["E"] = [f"{rtype} server with write access (heuristic)"]
        out.basis, out.legs = f"heuristic:{rtype}", legs
    elif rtype == "utility" and UTILITY_U.search(_blob(md, entity.name)):
        out.basis, out.legs = "heuristic:utility", {"U": ["web fetch / search server (heuristic)"]}
    return out


def _session_label(md: dict[str, Any]) -> str:
    scope = md.get("config_scope") or "user"
    if scope == "project":
        return f"project:{md.get('config_path', '')}"
    return scope


def sessions(servers: list[ServerLegs]) -> dict[tuple[str, str], list[ServerLegs]]:
    """(client, session label) -> enabled servers loaded together. User-level servers join every project session."""
    out: dict[tuple[str, str], list[ServerLegs]] = {}
    for client in sorted({s.client for s in servers}):
        mine = [s for s in servers if s.client == client and not s.disabled]
        user = [s for s in mine if s.session == "user"]
        projects = sorted({s.session for s in mine if s.session != "user"})
        if user:
            out[(client, "user")] = user
        for p in projects:
            out[(client, p)] = user + [s for s in mine if s.session == p]
    return out


def _fid(client: str, session: str, names: list[str]) -> str:
    return "RVN-" + hashlib.sha256("\0".join([client, session, *sorted(names)]).encode()).hexdigest()[:8].upper()


def _reason(client: str, combo: list[ServerLegs], assign: dict[str, ServerLegs]) -> str:
    who = CLIENT_LABEL.get(client, client)
    if len(combo) == 1:
        s = combo[0]
        return (f"`{s.name}` alone gives an agent in {who} all three legs: it {LEG_PHRASE['P']}, "
                f"{LEG_PHRASE['U']}, and {LEG_PHRASE['E']}. Text planted where it reads (an issue, a page, a "
                f"message) can tell the agent to copy private data out through the same server.")
    parts = [f"`{assign[leg].name}` {LEG_PHRASE[leg]}" for leg in LEGS]
    return (f"In one {who} session, " + "; ".join(parts) + ". A prompt injection that arrives through "
            f"`{assign['U'].name}` can make the agent read private data and then use `{assign['E'].name}` to send "
            "it out or change state, with no human step in between.")


def _install_target(session: str) -> str:
    """Where the hook must go to cover the session: user settings for user-level servers, else that project."""
    if session == "user":
        return "--scope user"
    path = session.split(":", 1)[1] if ":" in session else session
    if session.startswith("project:") and path.endswith(".mcp.json"):
        path = path.rsplit("/", 1)[0] or "."
    return f"--project-dir {_shell_path(path)}"


def _guard_fix(command_prefix: str, client: str, session: str) -> str:
    fix = f"{command_prefix} guard install --client {GUARD_CLIENTS[client]}"
    if session == "user":
        return fix
    path = session.split(":", 1)[1] if ":" in session else session
    folder = next((path[:-len(rel)].rstrip("/") or "." for rel in PROJECT_CONFIGS if path.endswith("/" + rel)),
                  path.rsplit("/", 1)[0] if "/" in path else ".")
    return f"{fix} --scope project --project-dir {_shell_path(folder)}"


def _shell_path(path: str) -> str:
    """Quote for a POSIX shell but keep a leading ~/ outside the quotes so the shell still expands it."""
    if path.startswith("~/"):
        return "~/" + shlex.quote(path[2:])
    return shlex.quote(path)


def find_trifectas(servers: list[ServerLegs], command_prefix: str = "raivana") -> list[TrifectaFinding]:
    findings: list[TrifectaFinding] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for (client, session), members in sessions(servers).items():
        members = sorted(members, key=lambda s: s.name)
        minimal: set[frozenset[str]] = set()
        for size in (1, 2, 3):
            # in a smallest set, a pair has no server with all three legs, and each of three servers has one leg only
            able = [s for s in members if size == 1 or 0 < len(s.leg_set) < (3 if size == 2 else 2)]
            for combo in itertools.combinations(able, size):
                names = frozenset(s.name for s in combo)
                if any(frozenset(m) in minimal for n in range(1, len(names) + 1)
                       for m in itertools.combinations(names, n)):
                    continue
                union = set().union(*(s.leg_set for s in combo))
                if not set(LEGS) <= union:
                    continue
                if size > 1 and any(set(LEGS) <= set().union(*(s.leg_set for s in combo if s is not x))
                                    for x in combo):
                    continue
                minimal.add(names)
                key = (client, tuple(sorted(names)))
                if key in seen:  # the same user-level combo shows up in every project session: report it once
                    continue
                seen.add(key)
                assign = {leg: next(s for s in combo if leg in s.leg_set) for leg in LEGS}
                legs = {leg: [f"{s.name}: {', '.join(s.legs[leg][:4])}" for s in combo if leg in s.leg_set]
                        for leg in LEGS}
                conf = "manifest" if all(s.basis.startswith("manifest") for s in combo) else "heuristic"
                fid = _fid(client, session, sorted(names))
                if client in HOOK_CLIENTS:
                    fix = f"{command_prefix} hook export --finding {fid} --install {_install_target(session)}"
                elif client in GUARD_CLIENTS:
                    fix = _guard_fix(command_prefix, client, session)
                else:
                    fix = f"{command_prefix} scan --export-evidence raivana-evidence"
                findings.append(TrifectaFinding(fid, "single_server" if size == 1 else "cross_server", client,
                                                session, sorted(names), legs, conf, _reason(client, list(combo),
                                                                                            assign), fix))
    return findings


def analyze(entities: list[Any], command_prefix: str = "raivana",
            manifests: tuple[CapabilityManifest, ...] | None = None) -> dict[str, Any]:
    ms = manifests if manifests is not None else builtin_manifests()
    servers = [server_legs(e, ms) for e in entities if getattr(e, "source", "mcp") == "mcp"]
    return {"servers": servers, "findings": find_trifectas(servers, command_prefix)}
