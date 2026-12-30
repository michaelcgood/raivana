"""Local MCP server configuration collector (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf,
Gemini CLI, Codex, opencode, Goose, Cline, Kilo Code, Continue, Zed, Kiro, Amazon Q, JetBrains Junie, Qwen Code,
Crush, Amp, LM Studio, LibreChat).

Reads JSON / JSONC / TOML config files only; never starts a server, never follows a command. Every value that could
hold a secret (env, headers, args, URL) goes through `redact.inspect` before it is stored.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..models import Action, EntityType, NHIEntity, Permission, RedactedSecret
from ..redact import inspect
from .base import CollectorResult, tier_of


@dataclass(frozen=True)
class ConfigLocation:
    client: str
    path: Path
    key: str  # where the servers are: "mcpServers", "servers", "mcp_servers", "mcp" (opencode, Crush),
    #           "extensions" (Goose), "context_servers" (Zed), "amp.mcpServers"; Continue keeps a list
    scope: str  # "user" or "project"


def _appdata() -> Path | None:
    v = os.environ.get("APPDATA")
    return Path(v) if v else None


def _codex_home(home: Path) -> Path:
    v = os.environ.get("CODEX_HOME")
    return Path(v).expanduser() if v else home / ".codex"


# VS Code extensions that keep their MCP servers in the editor's global storage
VSCODE_EXTENSIONS = [("cline", "saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
                     ("kilo_code", "kilocode.kilo-code/settings/mcp_settings.json")]

# project files, relative to a project folder: (client, path, key)
PROJECT_FILES = [
    ("claude_code", ".mcp.json", "mcpServers"),
    ("cursor", ".cursor/mcp.json", "mcpServers"),
    ("vscode", ".vscode/mcp.json", "servers"),
    ("gemini_cli", ".gemini/settings.json", "mcpServers"),
    ("opencode", "opencode.json", "mcp"),
    ("opencode", "opencode.jsonc", "mcp"),
    ("opencode", ".opencode/opencode.json", "mcp"),
    ("opencode", ".opencode/opencode.jsonc", "mcp"),
    ("kilo_code", ".kilocode/mcp.json", "mcpServers"),
    ("kilo_code", ".kilo/mcp.json", "mcpServers"),
    ("kiro", ".kiro/settings/mcp.json", "mcpServers"),
    ("amazon_q", ".amazonq/mcp.json", "mcpServers"),
    ("junie", ".junie/mcp/mcp.json", "mcpServers"),
    ("qwen_code", ".qwen/settings.json", "mcpServers"),
    ("zed", ".zed/settings.json", "context_servers"),
    ("crush", "crush.json", "mcp"),
    ("crush", ".crush.json", "mcp"),
    ("librechat", "librechat.yaml", "mcpServers"),
]
CONTINUE_BLOCKS = ".continue/mcpServers"  # one YAML or JSON file per server block


def config_locations(home: Path | None = None, project_dirs: tuple[Path, ...] = (),
                     appdata: Path | None = None) -> list[ConfigLocation]:
    """Every known config location (existing or not) for this machine plus the given project directories. Continue's
    per-server block files are listed only when they exist."""
    home = home or Path.home()
    appdata = appdata if appdata is not None else _appdata()
    vscode_storage = [home / "Library/Application Support/Code/User/globalStorage",
                      home / ".config/Code/User/globalStorage"]
    locs = [
        ConfigLocation("claude_desktop", home / "Library/Application Support/Claude/claude_desktop_config.json",
                       "mcpServers", "user"),
        ConfigLocation("claude_desktop", home / ".config/Claude/claude_desktop_config.json", "mcpServers", "user"),
        ConfigLocation("claude_code", home / ".claude.json", "mcpServers", "user"),
        ConfigLocation("cursor", home / ".cursor/mcp.json", "mcpServers", "user"),
        ConfigLocation("vscode", home / "Library/Application Support/Code/User/mcp.json", "servers", "user"),
        ConfigLocation("vscode", home / ".config/Code/User/mcp.json", "servers", "user"),
        ConfigLocation("copilot_cli", home / ".copilot/mcp-config.json", "mcpServers", "user"),
        ConfigLocation("windsurf", home / ".codeium/windsurf/mcp_config.json", "mcpServers", "user"),
        ConfigLocation("gemini_cli", home / ".gemini/settings.json", "mcpServers", "user"),
        ConfigLocation("codex", _codex_home(home) / "config.toml", "mcp_servers", "user"),
        ConfigLocation("opencode", home / ".config/opencode/opencode.json", "mcp", "user"),
        ConfigLocation("opencode", home / ".config/opencode/opencode.jsonc", "mcp", "user"),
        ConfigLocation("goose", home / ".config/goose/config.yaml", "extensions", "user"),
        ConfigLocation("cline", home / ".cline/data/settings/cline_mcp_settings.json", "mcpServers", "user"),
        ConfigLocation("continue", home / ".continue/config.yaml", "mcpServers", "user"),
        ConfigLocation("zed", home / ".config/zed/settings.json", "context_servers", "user"),
        ConfigLocation("kiro", home / ".kiro/settings/mcp.json", "mcpServers", "user"),
        ConfigLocation("amazon_q", home / ".aws/amazonq/mcp.json", "mcpServers", "user"),
        ConfigLocation("junie", home / ".junie/mcp/mcp.json", "mcpServers", "user"),
        ConfigLocation("qwen_code", home / ".qwen/settings.json", "mcpServers", "user"),
        ConfigLocation("crush", home / ".config/crush/crush.json", "mcp", "user"),
        ConfigLocation("amp", home / ".config/amp/settings.json", "amp.mcpServers", "user"),
        ConfigLocation("lm_studio", home / ".lmstudio/mcp.json", "mcpServers", "user"),
    ]
    if appdata:
        locs += [
            ConfigLocation("claude_desktop", appdata / "Claude/claude_desktop_config.json", "mcpServers", "user"),
            ConfigLocation("vscode", appdata / "Code/User/mcp.json", "servers", "user"),
            ConfigLocation("goose", appdata / "Block/goose/config/config.yaml", "extensions", "user"),
            ConfigLocation("zed", appdata / "Zed/settings.json", "context_servers", "user"),
        ]
        vscode_storage.append(appdata / "Code/User/globalStorage")
    for storage in vscode_storage:
        locs += [ConfigLocation(client, storage / rel, "mcpServers", "user") for client, rel in VSCODE_EXTENSIONS]
    for proj in project_dirs:
        locs += [ConfigLocation(client, proj / rel, key, "project") for client, rel, key in PROJECT_FILES]
        blocks = proj / CONTINUE_BLOCKS
        if blocks.is_dir():
            locs += [ConfigLocation("continue", f, "mcpServers", "project") for f in sorted(blocks.iterdir())
                     if f.suffix.lower() in (".yaml", ".yml", ".json") and f.is_file()]
    seen, out = set(), []
    for loc in locs:
        key = (loc.client, str(loc.path))
        if key not in seen:
            seen.add(key)
            out.append(loc)
    return out


# file name (or parent folder/name) -> client, for a config file named explicitly (raivana scan PATH)
FILE_CLIENTS = {".mcp.json": "claude_code", ".claude.json": "claude_code", ".cursor/mcp.json": "cursor",
                ".vscode/mcp.json": "vscode", "claude_desktop_config.json": "claude_desktop",
                "mcp-config.json": "copilot_cli", "mcp_config.json": "windsurf", ".gemini/settings.json": "gemini_cli",
                ".codex/config.toml": "codex", "config.toml": "codex", "opencode.json": "opencode",
                "opencode.jsonc": "opencode", "goose/config.yaml": "goose", "cline_mcp_settings.json": "cline",
                "mcp_settings.json": "kilo_code", ".kilocode/mcp.json": "kilo_code", ".kilo/mcp.json": "kilo_code",
                ".continue/config.yaml": "continue", ".zed/settings.json": "zed", "zed/settings.json": "zed",
                "settings/mcp.json": "kiro", ".amazonq/mcp.json": "amazon_q", "amazonq/mcp.json": "amazon_q",
                ".qwen/settings.json": "qwen_code", "crush.json": "crush", ".crush.json": "crush",
                "amp/settings.json": "amp", ".lmstudio/mcp.json": "lm_studio", "librechat.yaml": "librechat"}
CLIENT_KEYS = {"vscode": "servers", "codex": "mcp_servers", "opencode": "mcp", "crush": "mcp", "goose": "extensions",
               "zed": "context_servers", "amp": "amp.mcpServers"}


def file_location(path: Path) -> ConfigLocation:
    """The location of a config file named explicitly. Its servers form one project-scoped session; a file whose
    name no client uses is read as a generic MCP client config (`mcpServers`, or VS Code's `servers`)."""
    client = FILE_CLIENTS.get(f"{path.parent.name}/{path.name}") or FILE_CLIENTS.get(path.name, "mcp")
    if client == "mcp" and path.parent.name == "mcpServers" and path.parent.parent.name == ".continue":
        client = "continue"
    key = CLIENT_KEYS.get(client, "mcpServers")
    if client == "mcp":
        try:
            data = load_config(path)
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict) and "mcpServers" not in data and ("servers" in data or "mcp" in data):
            key = "servers"
    return ConfigLocation(client, path, key, "project")


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, respecting string literals (VS Code mcp.json is JSONC)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_config(path: Path) -> dict[str, Any]:
    """JSON / JSONC, YAML for a .yaml file (Goose, Continue, LibreChat), or TOML for a .toml file (Codex). TOML needs
    Python 3.11+ (tomllib); on 3.10 it raises ValueError("... needs Python 3.11 ..."), reported as a warning only."""
    if path.suffix.lower() in (".yaml", ".yml"):
        import yaml

        try:
            return yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"invalid YAML: {e}") from e
    if path.suffix.lower() == ".toml":
        try:
            import tomllib
        except ModuleNotFoundError as e:  # Python 3.10
            raise ValueError("reading TOML configs needs Python 3.11 or later") from e  # message is checked by collect()
        return tomllib.loads(path.read_text(encoding="utf-8-sig"))
    try:
        return json.loads(strip_jsonc(path.read_text(encoding="utf-8-sig")))
    except RecursionError as e:
        raise ValueError("nested too deep") from e


# --------------------------------------------------------------------------- package / pinning
RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi", "docker": "docker",
           "podman": "docker", "deno": "npm"}
FLAG_WITH_VALUE = {"--from", "-p", "--package", "--python", "--with", "-e", "--env", "--name", "-v", "--volume",
                   "--network", "--entrypoint", "-w", "--workdir", "--env-file", "--mount", "--platform", "-u",
                   "--user"}
VERSION_RE = re.compile(r"^v?\d+(\.\d+){0,3}([\-+.][0-9A-Za-z.\-]+)?$")


def _runner(command: str, args: list[str]) -> tuple[str, list[str]]:
    base = Path(command.replace("\\", "/")).name.lower().removesuffix(".cmd").removesuffix(".exe")
    if base in ("pnpm", "yarn", "bun") and args[:1] == ["dlx"]:
        return "npx", args[1:]
    if base == "pipx" and args[:1] == ["run"]:
        return "pipx", args[1:]
    if base in ("docker", "podman") and args[:1] == ["run"]:
        return base, args[1:]
    if base == "deno" and args[:1] == ["run"]:
        return "deno", args[1:]
    return base, args


def npm_package_flag(args: list[str]) -> str | None:
    """The package in `npx -p PKG command`: npx installs PKG, and the first bare word is only the command to run."""
    for i, a in enumerate(args):
        if a in ("-p", "--package") and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--package="):
            return a.partition("=")[2]
        if not a.startswith("-") and a != "dlx":
            return None
    return None


def package_spec(command: str, args: list[str]) -> tuple[str | None, str | None, bool | None]:
    """(runner, package_spec, pinned). pinned is None when the command is not a package runner."""
    runner, rest = _runner(command, args)
    if runner not in RUNNERS:
        return None, None, None
    spec, skip = None, False
    for i, a in enumerate(rest):
        if skip:
            skip = False
            continue
        if runner in ("uvx", "pipx") and a in ("--from",) and i + 1 < len(rest):
            spec = rest[i + 1]
            break
        if a in FLAG_WITH_VALUE:
            skip = True
            continue
        if a.startswith("-"):
            continue
        spec = a
        break
    if not spec:
        return runner, None, None
    eco = RUNNERS[runner]
    if eco == "npm":
        name = spec[4:] if spec.startswith("npm:") else spec
        at = name.rfind("@")
        version = name[at + 1:] if at > 0 else ""
        pinned = bool(version) and bool(VERSION_RE.match(version))
    elif eco == "pypi":
        m = re.search(r"(==|@)\s*([^\s,;]+)$", spec)
        pinned = m is not None and bool(VERSION_RE.match(m.group(2)))
    else:  # docker
        if "@sha256:" in spec:
            pinned = True
        else:
            tag = spec.rsplit("/", 1)[-1].partition(":")[2]
            pinned = bool(tag) and tag != "latest"
    return runner, spec, pinned


# --------------------------------------------------------------------------- capabilities
BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "/Users", "/home", "/root",
               "/etc", "/var", "${userHome}", "${workspaceFolder}/.."}
READONLY_FLAG_RE = re.compile(r"(--?read[-_]?only|readonly=true|--no-write|mode=ro|:ro$)", re.I)
DB_URL_RE = re.compile(r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|snowflake|"
                       r"clickhouse)://[^\s'\"]+", re.I)

# (pattern on package/name/command/url, resource_type, default action, read-only by default)
KNOWN_SERVERS: list[tuple[re.Pattern[str], str, Action, bool]] = [
    (re.compile(r"server-filesystem|(^|[^a-z])filesystem([^a-z]|$)|file-?system", re.I), "filesystem", "write", False),
    (re.compile(r"@modelcontextprotocol/server-postgres", re.I), "database", "read", True),
    (re.compile(r"postgres|mysql|sqlite|mongo|redis|supabase|neon|snowflake|bigquery|clickhouse|database|"
                r"(^|[^a-z])db([^a-z]|$)|mssql|dynamodb", re.I), "database", "write", False),
    (re.compile(r"github|gitlab|bitbucket", re.I), "repository", "write", False),
    (re.compile(r"(^|[^a-z])(shell|terminal|bash|exec|command|desktop-commander|run-?command|ssh)([^a-z]|$)", re.I),
     "host", "execute", False),
    (re.compile(r"puppeteer|playwright|browser|selenium", re.I), "browser", "execute", False),
    (re.compile(r"stripe|paypal|braintree|adyen|plaid", re.I), "payments", "write", False),
    (re.compile(r"(^|[^a-z])(aws|gcp|azure|kubernetes|k8s|kubectl|terraform|cloudflare|vercel|heroku)([^a-z]|$)",
                re.I), "cloud", "write", False),
    (re.compile(r"slack|gmail|email|outlook|teams|discord", re.I), "messaging", "write", False),
    (re.compile(r"notion|jira|linear|confluence|asana|google-?drive|gdrive|sharepoint|salesforce|hubspot|"
                r"zendesk", re.I), "saas", "write", False),
    (re.compile(r"sentry|datadog|grafana", re.I), "observability", "read", True),
    (re.compile(r"(^|[^a-z])(fetch|time|memory|sequential-?thinking|everything|brave-search|search)([^a-z]|$)", re.I),
     "utility", "read", True),
]


def _capabilities(name: str, command: str, args: list[str], url: str, env_text: str,
                  home: Path) -> tuple[list[Permission], list[str], dict[str, Any]]:
    """Infer what a server can touch from its name/package/args. Returns (permissions, flags, extra metadata)."""
    blob = " ".join([name, command, *args, url])
    readonly_flag = any(READONLY_FLAG_RE.search(a) for a in args) or bool(READONLY_FLAG_RE.search(env_text))
    perms: list[Permission] = []
    flags: list[str] = []
    extra: dict[str, Any] = {}
    matched: tuple[str, Action, bool] | None = None
    for pat, rtype, action, ro_default in KNOWN_SERVERS:
        if pat.search(blob):
            matched = (rtype, action, ro_default)
            break
    db_urls = [m.group(0) for m in DB_URL_RE.finditer(" ".join([*args, env_text, url]))]
    if db_urls and (not matched or matched[0] != "database"):
        matched = ("database", "write", False)
    if not matched:
        if url:
            perms.append(Permission(action="read", resource_type="remote_api", resource=_host(url), scope="remote MCP"))
            flags.append("unknown_capabilities")
        return perms, flags, extra
    rtype, action, ro_default = matched
    if readonly_flag or ro_default:
        action = "read"
    tier = tier_of(" ".join(db_urls), blob) if rtype in ("database", "cloud", "payments") else None
    if rtype == "filesystem":
        roots = [a for a in args if not a.startswith("-") and _looks_path(a) and "server-filesystem" not in a]
        extra["filesystem_roots"] = [_display_path(r, home) for r in roots]
        broad = [r for r in roots if _is_broad(r, home)]
        if broad:
            flags.append("broad_filesystem")
        for r in roots or ["*"]:
            perms.append(Permission(action=action, resource_type="filesystem", resource=_display_path(r, home),
                                    wildcard=_is_broad(r, home), scope=f"filesystem {action} on {_display_path(r, home)}"))
        if action != "read" and "--allow-delete" in args:
            perms.append(Permission(action="delete", resource_type="filesystem", resource="*", scope="filesystem"))
    elif rtype == "database":
        flags.append("database_access")
        targets = [_db_target(u) for u in db_urls] or ["*"]
        for t in targets:
            perms.append(Permission(action=action, resource_type="database", resource=t, tier=tier,
                                    scope="database"))
        if action == "write":
            perms.append(Permission(action="delete", resource_type="database", resource=targets[0], tier=tier,
                                    scope="database (DDL/DML)"))
    else:
        perms.append(Permission(action=action, resource_type=rtype, resource=_host(url) if url else rtype,
                                tier=tier, scope=rtype))
    if action in ("write", "execute"):
        flags.append("write_capable")
    if rtype == "host":
        flags.append("arbitrary_execution")
    return perms, flags, extra


def _host(url: str) -> str:
    m = re.match(r"[a-z]+://([^/?#@]*@)?([^/?#]+)", url, re.I)
    return m.group(2) if m else url


def _db_target(url: str) -> str:
    """postgres://user:<redacted>@host:5432/db -> postgres://host/db (no user, no password)."""
    m = re.match(r"([a-z0-9+]+)://(?:[^@/]*@)?([^/?#]+)(/[^?#]*)?", url, re.I)
    return f"{m.group(1)}://{m.group(2)}{m.group(3) or ''}" if m else "database"


def _looks_path(a: str) -> bool:
    return a.startswith(("/", "~", ".", "$", "%")) or bool(re.match(r"^[A-Za-z]:[\\/]", a)) or "/" in a


def _display_path(p: str, home: Path) -> str:
    """Home-relative, forward-slash form (~/...), identical on macOS, Linux and Windows inventories."""
    q, hs = p.replace("\\", "/"), str(home).replace("\\", "/").rstrip("/")
    if hs and (q == hs or q.startswith(hs + "/")):
        return "~" + q[len(hs):]
    return q


def _is_broad(p: str, home: Path) -> bool:
    q = p.rstrip("/\\") or "/"
    if p in BROAD_PATHS or q in BROAD_PATHS or q in (str(home), str(home.parent)):
        return True
    return bool(re.fullmatch(r"[A-Za-z]:[\\/]?", p))


# --------------------------------------------------------------------------- collector
def _writable(value: Any, depth: int = 0) -> Any:
    """Half a character (`"\\ud800"` in JSON) cannot be printed or saved: replace it.
    No client nests settings deeply: what lies deeper than 20 levels is dropped."""
    if depth > 20:
        return None
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode()
    if isinstance(value, dict):
        return {_writable(k): _writable(v, depth + 1) for k, v in value.items()}
    return [_writable(v, depth + 1) for v in value] if isinstance(value, list) else value


def _entity(loc: ConfigLocation, name: str, cfg: dict[str, Any], home: Path, scope_label: str) -> NHIEntity:
    cfg = _writable(cfg)
    name = re.sub(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", "?", name)  # a config from a repository: keep it from steering a terminal or CI log
    secrets: list[RedactedSecret] = []

    def clean(location: str, key: str | None, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        safe, found = inspect(location, key, value)
        secrets.extend(found)
        return safe

    command = str(cfg.get("command") or "")
    given = cfg.get("args") or []
    raw_args = [str(a) for a in (given if isinstance(given, list) else [given]) if a is not None]
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or "")
    env = cfg.get("env") or {}
    headers = cfg.get("headers") or cfg.get("http_headers") or {}

    args = [clean(f"args[{i}]", None, a) for i, a in enumerate(raw_args)]
    safe_url = clean("url", None, url) if url else ""
    safe_command = clean("command", None, command)
    safe_env = {k: clean(f"env.{k}", k, v) for k, v in env.items()} if isinstance(env, dict) else {}
    safe_headers = {k: clean(f"headers.{k}", k, v) for k, v in headers.items()} if isinstance(headers, dict) else {}

    runner, spec, pinned = package_spec(command, raw_args)
    if spec:
        spec = clean("package", None, spec)
    transport = cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio")
    env_text = " ".join(str(v) for v in safe_env.values())
    perms, flags, extra = _capabilities(name, safe_command, args, safe_url, env_text, home)
    if pinned is False:
        flags.append("unpinned_package")
    if url.startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", url):
        flags.append("unencrypted_remote")
    if secrets:
        flags.append("plaintext_secret")
    path_display = _display_path(str(loc.path), home)
    return NHIEntity(
        id=f"mcp:{loc.client}:{scope_label}:{name}",
        name=name,
        source="mcp",
        type=EntityType.MCP_SERVER,
        role="ai_agent",
        permissions=perms,
        has_plaintext_secret=bool(secrets),
        secrets=secrets,
        metadata={
            "client": loc.client,
            "config_path": path_display,
            "config_scope": loc.scope if scope_label == loc.scope else scope_label,
            "transport": transport,
            "command": safe_command,
            "args": args,
            "url": safe_url,
            "runner": runner,
            "package": spec,
            "pinned": pinned,
            "env_var_names": sorted(safe_env),
            "header_names": sorted(safe_headers),
            "env": safe_env,
            "headers": safe_headers,
            "disabled": bool(cfg.get("disabled", False)),
            "flags": sorted(set(flags)),
            **extra,
        },
    )


def _standard(cfg: dict[str, Any]) -> dict[str, Any]:
    """One server entry in the common shape (command, args, env, url, headers, type, disabled) from the shapes other
    clients use: opencode's command list and `environment`, Goose's `cmd`/`envs`/`uri`, Zed's older
    `command: {path, args, env}`."""
    cfg = dict(cfg)
    command = cfg.get("command")
    if isinstance(command, list):  # opencode: "command": ["npx", "-y", "pkg"]
        parts = [str(c) for c in command if c is not None]
        cfg["command"], cfg["args"] = (parts[0] if parts else ""), parts[1:] + list(cfg.get("args") or [])
    elif isinstance(command, dict):  # Zed before 0.190: "command": {"path", "args", "env"}
        cfg["command"] = command.get("path") or ""
        cfg.setdefault("args", command.get("args") or [])
        cfg.setdefault("env", command.get("env") or {})
    if "cmd" in cfg and not cfg.get("command"):  # Goose
        cfg["command"] = cfg.get("cmd") or ""
    for alias in ("environment", "envs"):  # opencode, Goose
        if isinstance(cfg.get(alias), dict) and not cfg.get("env"):
            cfg["env"] = cfg[alias]
    if cfg.get("uri") and not cfg.get("url"):  # Goose
        cfg["url"] = cfg["uri"]
    if cfg.get("enabled") is False:  # Codex, opencode v1, Goose: `enabled: false` turns a server off
        cfg["disabled"] = True
    if cfg.get("type") == "local":  # opencode
        cfg["type"] = "stdio"
    elif cfg.get("type") == "remote":
        cfg["type"] = "http"
    return cfg


def servers_in(loc: ConfigLocation, data: dict[str, Any]) -> dict[str, Any]:
    """name -> raw server entry, wherever this client keeps them."""
    servers = data.get(loc.key)
    if loc.key == "amp.mcpServers" and not isinstance(servers, dict):
        servers = (data.get("amp") or {}).get("mcpServers")
    if not isinstance(servers, dict) and loc.key == "servers":
        servers = (data.get("mcp") or {}).get("servers")  # VS Code settings.json style
    if loc.key == "mcp" and isinstance(servers, dict) and isinstance(servers.get("servers"), dict) and \
            all(isinstance(v, dict) for v in servers["servers"].values()):
        servers = servers["servers"]  # opencode v2: mcp.servers.<name>
    if isinstance(servers, list):  # Continue: a list of {name, command, ...}
        servers = {str(s.get("name") or f"server-{i + 1}"): s for i, s in enumerate(servers) if isinstance(s, dict)}
    if loc.key == "extensions" and isinstance(servers, dict):  # Goose: built-in extensions are not MCP servers
        servers = {n: c for n, c in servers.items()
                   if isinstance(c, dict) and c.get("type") not in ("builtin", "platform", "frontend", "inline_python")}
    return servers if isinstance(servers, dict) else {}


def parse_config(loc: ConfigLocation, data: dict[str, Any], home: Path) -> list[NHIEntity]:
    out: list[NHIEntity] = []
    for name, cfg in servers_in(loc, data).items():
        if isinstance(cfg, dict):
            out.append(_entity(loc, str(name), _standard(cfg), home, loc.scope))
    if loc.client == "claude_code" and loc.path.name == ".claude.json":
        for proj, pcfg in (data.get("projects") or {}).items():
            for name, cfg in ((pcfg or {}).get("mcpServers") or {}).items():
                if isinstance(cfg, dict):
                    label = f"project-local:{_display_path(proj, home)}"
                    out.append(_entity(loc, name, cfg, home, label))
    return out


def collect(project_dirs: tuple[str, ...] = (), home: str | None = None,
            include_home: bool = True, config_files: tuple[str, ...] = ()) -> CollectorResult:
    """Read MCP servers from the user-level configs (unless include_home is false), the known config files of each
    project directory, and any config files named explicitly."""
    res = CollectorResult("mcp")
    h = Path(home) if home else Path.home()
    projects = tuple(Path(p).expanduser().resolve() for p in project_dirs)
    locs = config_locations(h, projects) if include_home else \
        [loc for loc in config_locations(h, projects) if loc.scope == "project"]
    known = {loc.path.resolve() for loc in locs}
    for f in config_files:
        path = Path(f).expanduser().resolve()
        if path not in known:
            known.add(path)
            locs.append(file_location(path))
    found = 0
    for loc in locs:
        if not loc.path.is_file():
            continue
        found += 1
        try:
            data = load_config(loc.path)
        except (OSError, ValueError) as e:
            shown = _display_path(str(loc.path), h)
            res.warnings.append(f"could not parse {shown}: {type(e).__name__}")
            if not isinstance(e, OSError) and "needs Python 3.11" not in str(e):  # a broken file, not this machine
                res.unreadable.append({"path": shown, "error": type(e).__name__, "line": getattr(e, "lineno", None)})
            continue
        if not isinstance(data, dict):
            continue
        res.entities.extend(parse_config(loc, data, h))
    if not found:
        res.warnings.append("no MCP client config files found" +
                            ("" if projects or config_files else " (use --project-dir to include repository configs)"))
    return res
