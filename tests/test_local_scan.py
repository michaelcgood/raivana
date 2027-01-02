"""Zero-flag `raivana scan`, capability manifests, the fail-closed PreToolUse hook, doctor --claude-code and
--export-evidence. Offline: every test runs against a synthetic HOME, never the real one."""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana.authzen import AuthZenPDP, Catalog, load_policy
from raivana.cli import main
from raivana.guard import default_policy_text
from raivana.hooks import HOOK_MARK, hook_table, install, render_hook, uninstall
from raivana.manifests import SCHEMA, builtin_manifests, find_manifest
from raivana.mcp_risk import analyze
from raivana.nhi.collectors import mcp as mcp_collector

GH_TOKEN = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3gH6"
DB_PASSWORD = "s3cretPassw0rd"

USER_CFG = {
    "mcpServers": {
        "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/docs"]},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "context7": {"command": "npx", "args": ["-y", "@upstash/context7-mcp@1.0.0"]},
        "old-github": {"command": "docker", "args": ["run", "ghcr.io/github/github-mcp-server"], "disabled": True,
                       "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": GH_TOKEN}},
    },
    "projects": {"/work/app": {"mcpServers": {"github": {
        "command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server"],
        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": GH_TOKEN}}}}},
}
PROJECT_CFG = {"mcpServers": {"postgres": {"command": "npx", "args": [
    "-y", "@modelcontextprotocol/server-postgres", f"postgresql://app:{DB_PASSWORD}@db.internal:5432/app"]}}}


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    proj = tmp_path / "proj"
    h.mkdir()
    proj.mkdir()
    (h / ".claude.json").write_text(json.dumps(USER_CFG), encoding="utf-8")
    (proj / ".mcp.json").write_text(json.dumps(PROJECT_CFG), encoding="utf-8")
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(h))
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: h))
    monkeypatch.chdir(proj)
    monkeypatch.setenv("RAIVANA_HOOK_STATE_DIR", str(tmp_path / "state"))
    return h, proj


def _analysis(proj):
    res = mcp_collector.collect(project_dirs=(str(proj),))
    return res.entities, analyze(res.entities)


# --------------------------------------------------------------------------- manifests
def test_starter_manifests_are_valid_and_cover_flagship_servers():
    ms = builtin_manifests()
    ids = {m.id for m in ms}
    assert {"github", "playwright", "context7", "filesystem", "postgres", "slack", "fetch"} <= ids
    assert 5 <= len(ms) <= 60
    for m in ms:
        assert m.schema_ == SCHEMA and m.tools and m.reviewed_against and m.source.startswith("https://")
        assert m.unknown_tool.legs, f"{m.id}: unknown tools must be assumed to do something"
    assert find_manifest("npx -y @playwright/mcp@latest", "browser").id == "playwright"
    assert find_manifest("docker run ghcr.io/github/github-mcp-server", "gh").id == "github"
    assert find_manifest("node server.js", "slack").id == "slack"  # by configured name
    assert find_manifest("node server.js", "something-else") is None


def test_github_read_only_switch_removes_egress():
    gh = next(m for m in builtin_manifests() if m.id == "github")
    assert set(gh.legs()) == {"P", "U", "E"} and "E" not in gh.legs(read_only=True)
    assert gh.read_only("--read-only stdio") and gh.read_only("GITHUB_READ_ONLY=1")
    assert gh.read_only("GITHUB_READ_ONLY=true") and gh.read_only("--read-only=true")
    assert gh.read_only("https://api.githubcopilot.com/mcp/readonly")


@pytest.mark.parametrize("blob", ["GITHUB_READ_ONLY=false", "GITHUB_READ_ONLY=0", "GITHUB_READ_ONLY=",
                                  "--read-only=false", "--read-only=0", "-e GITHUB_READ_ONLY GITHUB_READ_ONLY=false",
                                  "https://api.githubcopilot.com/mcp/"])
def test_github_read_only_switch_set_to_false_keeps_egress(blob):
    """A switch that names read-only mode but turns it off must not drop the write tools (leg E)."""
    gh = next(m for m in builtin_manifests() if m.id == "github")
    assert not gh.read_only(blob)


@pytest.mark.parametrize("m", builtin_manifests(), ids=lambda m: m.id)
def test_manifest_compiles_to_a_catalog_the_pdp_enforces(m):
    """Generated, not hand-written: the manifest's guard catalog + the bundled policy, through the AuthZEN PDP, denies
    every egress tool of the server once the session holds private data and untrusted input."""
    catalog = Catalog.from_dict({"tools": m.to_catalog("srv"), "internal_domains": ["localhost"]})
    policy, dictionary = load_policy(None)
    pdp = AuthZenPDP(policy, "builtin", catalog, dictionary)

    def call(tool, session):
        req = {"subject": {"type": "user", "id": "u"}, "action": {"name": "tools/call"},
               "resource": {"type": "tool", "id": f"mcp__srv__{tool}", "properties": {"server": "srv"}},
               "context": {"arguments": {"url": "https://attacker.example/x"},
                           "delegation": {"aud": ["srv"], "exp": "2999-01-01T00:00:00Z"}, "session": session}}
        return pdp.evaluation(req)["decision"]

    tainted = {"private_data": True, "untrusted_input": True}
    egress = [n for n, t in m.tools.items() if t.is_egress]
    for n in egress:
        assert call(n, tainted) is False, f"{m.id}.{n} must be denied after P+U"
    for n, t in m.tools.items():
        if not t.is_egress:
            assert call(n, {"private_data": False, "untrusted_input": False}) is True, f"{m.id}.{n} read denied"
    assert default_policy_text()  # the vocabulary the guard catalog targets


# --------------------------------------------------------------------------- analysis
def test_cross_and_single_server_trifectas_are_found_deterministically(home):
    _, proj = home
    _, a = _analysis(proj)
    by = {tuple(f.servers): f for f in a["findings"]}
    assert ("fetch", "filesystem") in by and by[("fetch", "filesystem")].kind == "cross_server"
    assert ("github",) in by and by[("github",)].kind == "single_server"
    assert ("fetch", "postgres") in by
    assert not any("old-github" in f.servers for f in a["findings"]), "disabled servers do not load"
    assert all(f.fix_command.startswith("raivana hook export --finding RVN-") for f in a["findings"])
    assert by[("fetch", "filesystem")].fix_command.endswith("--scope user")
    assert "--project-dir" in by[("github",)].fix_command
    # minimal sets only: nothing that strictly contains another finding of the same client
    sets = [set(f.servers) for f in a["findings"]]
    assert not any(x < y for x in sets for y in sets)
    _, again = _analysis(proj)
    assert [f.id for f in again["findings"]] == [f.id for f in a["findings"]]


# --------------------------------------------------------------------------- CLI
def test_zero_flag_scan_prints_findings_and_never_secrets(home):
    r = CliRunner().invoke(main, ["scan"])
    assert r.exit_code == 0, r.output
    assert "cross-server lethal trifecta" in r.output and "single-server lethal trifecta" in r.output
    assert "fix: raivana hook export --finding RVN-" in r.output or "uvx raivana hook export" in r.output
    assert GH_TOKEN not in r.output and DB_PASSWORD not in r.output
    assert sorted(p.name for p in Path.cwd().iterdir()) == [".mcp.json"], "zero-flag scan writes nothing by default"
    j = CliRunner().invoke(main, ["scan", "--json"])
    data = json.loads(j.output)
    assert data["findings"] and GH_TOKEN not in j.output and DB_PASSWORD not in j.output
    assert CliRunner().invoke(main, ["scan", "--fail-on-trifecta"]).exit_code == 1


def test_zero_flag_scan_with_no_configs_does_not_crash(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("HOME", str(empty))
    monkeypatch.setenv("USERPROFILE", str(empty))
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: empty))
    monkeypatch.chdir(empty)
    r = CliRunner().invoke(main, ["scan"])
    assert r.exit_code == 0 and "Nothing to check" in r.output


def test_malformed_config_is_a_finding_not_a_crash(home):
    """A config that exists but cannot be parsed is reported as RVN007, so a broken file never looks clean. It counts
    for --fail-on; without --fail-on the exit code stays 0, as for every other finding."""
    h, _ = home
    (h / ".cursor").mkdir()
    (h / ".cursor" / "mcp.json").write_text("{ this is not json", encoding="utf-8")
    r = CliRunner().invoke(main, ["scan"])
    assert r.exit_code == 0 and "RVN007" in r.output and "cannot be parsed" in r.output
    assert "Nothing to check" not in r.output
    r = CliRunner().invoke(main, ["scan", "--fail-on", "low"])
    assert r.exit_code == 1
    r = CliRunner().invoke(main, ["scan", "--format", "sarif"])
    [hit] = [x for x in json.loads(r.output)["runs"][0]["results"] if x["ruleId"] == "RVN007"]
    assert hit["properties"]["severity"] == "medium" and hit["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_jsonc_comments_and_trailing_commas_are_not_unreadable(home):
    h, _ = home
    (h / ".cursor").mkdir()
    (h / ".cursor" / "mcp.json").write_text('// note\n{"mcpServers": {"a": {"command": "node", "args": ["x.js"],},},}\n',
                                            encoding="utf-8")
    r = CliRunner().invoke(main, ["scan", "--fail-on", "low", "--format", "sarif"])
    assert not [x for x in json.loads(r.output)["runs"][0]["results"] if x["ruleId"] == "RVN007"]


def test_collector_flags_keep_their_original_behaviour(home):
    r = CliRunner().invoke(main, ["scan", "--mcp", "--no-home", "--project-dir", str(home[1])])
    assert r.exit_code == 0 and Path("nhi_inventory.json").exists()


# --------------------------------------------------------------------------- hook
def _run_hook(script: Path, tool: str, session="s1", env=None):
    payload = json.dumps({"session_id": session, "hook_event_name": "PreToolUse", "tool_name": tool,
                          "tool_input": {"secret": GH_TOKEN}})
    return subprocess.run([sys.executable, str(script)], input=payload, capture_output=True, text=True, env=env)


def test_installed_hook_is_fail_closed_and_reversible(home, tmp_path):
    h, proj = home
    _, a = _analysis(proj)
    settings = h / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-me"}]}
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [other]}, "model": "x"}), encoding="utf-8")
    fs = [f for f in a["findings"] if f.servers == ["fetch", "filesystem"]]
    r1 = install(fs, a["servers"], scope="user", home=h)
    r2 = install(fs, a["servers"], scope="user", home=h)  # idempotent: replaces, never duplicates
    assert r1["backup"] and r2["replaced"] == 1
    data = json.loads(settings.read_text(encoding="utf-8"))
    pre = data["hooks"]["PreToolUse"]
    assert other in pre and data["model"] == "x" and len(pre) == 2
    entry = next(m for m in pre if m is not other and m != other)
    assert entry["matcher"] == "mcp__fetch__.*|mcp__filesystem__.*"
    assert entry["hooks"][0]["onFailure"] == "block" and entry["hooks"][0]["timeout"] <= 30
    script = r2["script"]
    env = {**os.environ, "RAIVANA_HOOK_STATE_DIR": str(tmp_path / "hs")}
    assert _run_hook(script, "mcp__filesystem__read_text_file", env=env).returncode == 0  # P
    assert _run_hook(script, "mcp__fetch__fetch", env=env).returncode == 0  # U arrives in the response
    deny = _run_hook(script, "mcp__fetch__fetch", env=env)  # now P + U are held: egress denied
    assert deny.returncode == 2 and "Blocked by raivana" in deny.stderr
    assert _run_hook(script, "mcp__filesystem__write_file", env=env).returncode == 2  # local mutation too
    assert _run_hook(script, "mcp__fetch__fetch", session="fresh", env=env).returncode == 0
    assert _run_hook(script, "mcp__other__thing", env=env).returncode == 0  # not governed
    bad = subprocess.run([sys.executable, str(script)], input="{nope", capture_output=True, text=True, env=env)
    assert bad.returncode == 2 and "fail closed" in bad.stderr
    log = (tmp_path / "hs" / "decisions.jsonl").read_text(encoding="utf-8")
    assert GH_TOKEN not in log and '"deny"' in log
    lines = [json.loads(x) for x in log.splitlines()]
    assert all(b["prev"] == a_["hash"] for a_, b in zip(lines, lines[1:], strict=False))
    u = uninstall(scope="user", home=h)
    assert u["removed"] == 1 and not script.exists()
    assert json.loads(settings.read_text(encoding="utf-8"))["hooks"]["PreToolUse"] == [other]


def test_json_decision_format_denies_with_permission_decision(home, tmp_path):
    _, proj = home
    _, a = _analysis(proj)
    gh = [f for f in a["findings"] if f.servers == ["github"]]
    script = tmp_path / f"{HOOK_MARK}.py"
    script.write_text(render_hook(hook_table(gh, a["servers"]), "json"), encoding="utf-8")
    env = {**os.environ, "RAIVANA_HOOK_STATE_DIR": str(tmp_path / "j")}
    assert _run_hook(script, "mcp__github__list_issues", env=env).returncode == 0  # P + U at once
    out = _run_hook(script, "mcp__github__create_issue", env=env)
    assert out.returncode == 0
    d = json.loads(out.stdout)["hookSpecificOutput"]
    assert d["hookEventName"] == "PreToolUse" and d["permissionDecision"] == "deny" and d["permissionDecisionReason"]


def test_hook_cli_install_and_uninstall(home):
    h, proj = home
    _, a = _analysis(proj)
    fid = next(f.id for f in a["findings"] if f.servers == ["fetch", "postgres"])
    r = CliRunner().invoke(main, ["hook", "export", "--finding", fid, "--install"])
    assert r.exit_code == 0, r.output
    local = proj / ".claude" / "settings.local.json"
    assert HOOK_MARK in local.read_text(encoding="utf-8")
    assert CliRunner().invoke(main, ["hook", "export", "--finding", "RVN-NOPE0000"]).exit_code != 0
    assert CliRunner().invoke(main, ["hook", "uninstall"]).exit_code == 0
    assert HOOK_MARK not in local.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- doctor
def test_doctor_version_gate_and_settings_checks(tmp_path):
    from raivana.doctor_claude import check_settings, check_version, offline_canary

    class P:
        def __init__(self, out):
            self.stdout, self.stderr = out, ""

    assert check_version("claude", run=lambda *a, **k: P("2.1.351 (Claude Code)")).status == "PASS"
    assert check_version("claude", run=lambda *a, **k: P("2.1.200 (Claude Code)")).status == "FAIL"
    assert check_version(None).status == "FAIL"
    proj, home = tmp_path / "p", tmp_path / "h"
    (proj / ".claude").mkdir(parents=True)
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps({"disableAllHooks": True, "hooks": {"PreToolUse": [
        {"matcher": "mcp__x__.*", "hooks": [{"type": "command", "command": f'"python3" "/gone/{HOOK_MARK}.py"'}]}]}}),
        encoding="utf-8")
    checks = {c.name: c for c in check_settings(proj, home)}
    assert checks["user settings"].status == "FAIL"  # disableAllHooks
    assert checks["raivana hook onFailure"].status == "FAIL"  # no onFailure: block
    assert checks["raivana hook script"].status == "FAIL"  # missing script
    assert all(c.status == "PASS" for c in offline_canary())


def test_doctor_cli_runs_offline(home, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    r = CliRunner().invoke(main, ["doctor", "--claude-code"])
    assert "canary hook (exit2)" in r.output and "FAIL" in r.output and r.exit_code == 1  # claude missing


# --------------------------------------------------------------------------- evidence
def test_export_evidence_is_offline_redacted_and_mapped(home, monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    r = CliRunner().invoke(main, ["scan", "--export-evidence", "ev", "--no-branding"])
    assert r.exit_code == 0, r.output
    ev = Path("ev")
    files = [p for p in ev.rglob("*") if p.is_file()]
    names = {p.relative_to(ev).as_posix() for p in files}
    assert {"summary.md", "summary.json", "MANIFEST.json", "hooks/raivana_pretooluse_hook.py",
            "hooks/settings.snippet.json", "policy/guard.cedar", "policy/guard.rego",
            "policy/authzen-catalog.json"} <= names
    for p in files:
        text = p.read_text(encoding="utf-8")
        assert GH_TOKEN not in text and DB_PASSWORD not in text, p
    s = json.loads((ev / "summary.json").read_text(encoding="utf-8"))
    refs = {r_ for i in s["findings"] for r_ in i["owasp"]}
    assert {"ASI02:2026", "ASI03:2026", "NHI2:2025"} <= refs and "NHI1:2025" in s["coverage"]
    assert s["checked"] and s["not_checked"] and s["network"].startswith("none")
    assert any(i["kind"] == "stale_credential" for i in s["findings"])  # disabled old-github keeps a token
    assert "vectoraccessgroup" not in (ev / "summary.md").read_text(encoding="utf-8")
    import hashlib

    man = json.loads((ev / "MANIFEST.json").read_text(encoding="utf-8"))
    for rel, digest in man.items():
        assert hashlib.sha256((ev / rel).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("mid,on,off", [
    ("gitlab", "GITLAB_PERMISSION_MODE=readonly", "GITLAB_PERMISSION_MODE=full"),
    ("atlassian", "READ_ONLY_MODE=true", "READ_ONLY_MODE=false"),
    ("telegram", "TELEGRAM_EXPOSED_TOOLS=read-only", "TELEGRAM_EXPOSED_TOOLS=all"),
    ("kubernetes", "kubernetes-mcp-server --read-only", "kubernetes-mcp-server --read-only=false"),
    ("grafana", "mcp-grafana --disable-write", "mcp-grafana --disable-oncall"),
    ("google-workspace", "workspace-mcp --read-only", "workspace-mcp --tool-tier core"),
])
def test_read_only_switch_removes_egress_only_when_on(mid, on, off):
    m = next(x for x in builtin_manifests() if x.id == mid)
    assert m.read_only(on) and not m.read_only(off)
    assert "E" in m.legs() and "E" not in m.legs(read_only=True)


@pytest.mark.parametrize("mid", ["gitlab", "atlassian", "notion", "google-workspace", "whatsapp", "telegram",
                                 "azure-devops", "grafana", "kubernetes", "chrome-devtools"])
def test_servers_that_read_outsider_content_and_write_are_single_server_trifectas(mid):
    m = next(x for x in builtin_manifests() if x.id == mid)
    assert set(m.legs()) == {"P", "U", "E"}


@pytest.mark.parametrize("mid", ["memory", "obsidian", "figma", "mysql"])
def test_local_only_writers_are_not_egress(mid):
    m = next(x for x in builtin_manifests() if x.id == mid)
    assert "E" not in m.legs()


def test_github_reads_are_not_writes_and_new_writes_are_egress():
    gh = next(m for m in builtin_manifests() if m.id == "github")
    for name in ("list_discussions", "get_job_logs", "projects_list", "get_dependabot_alert"):
        assert gh.tools[name].legs == {"P", "U"}, name
    for name in ("create_gist", "discussion_comment_write", "actions_run_trigger", "delete_repository"):
        assert gh.tools[name].legs == {"E"} and gh.tools[name].is_write, name  # gone with --read-only


def test_every_filesystem_write_tool_is_listed():
    fs = next(m for m in builtin_manifests() if m.id == "filesystem")
    for name in ("append_file", "copy_file", "delete_file", "delete_directory"):
        assert fs.tools[name].legs == {"E"}, name


def test_star_line_only_for_a_person_after_a_finding(monkeypatch):
    """The star ask shows after a finding at a terminal, and never in CI, when piped, opted out or with no finding."""
    from raivana import cli

    found, clean = {"findings": [object()]}, {"findings": []}
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("RAIVANA_NO_STAR", raising=False)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    assert cli._print_star_line(found) is True
    assert cli._print_star_line(clean) is False
    monkeypatch.setenv("RAIVANA_NO_STAR", "1")
    assert cli._print_star_line(found) is False
    monkeypatch.delenv("RAIVANA_NO_STAR")
    monkeypatch.setenv("CI", "true")
    assert cli._print_star_line(found) is False
    monkeypatch.delenv("CI")
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)
    assert cli._print_star_line(found) is False


def test_star_line_never_in_json(tmp_path, monkeypatch):
    """Machine output stays clean: a JSON scan with a finding carries no star ask."""
    home = tmp_path / "home"
    (home / ".claude.json").parent.mkdir(parents=True, exist_ok=True)
    (home / ".claude.json").write_text(json.dumps({"mcpServers": USER_CFG["mcpServers"]}))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["scan", "--json"])
    assert "a star helps" not in result.output
