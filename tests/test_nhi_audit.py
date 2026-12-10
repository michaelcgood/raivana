"""Baseline evaluation, written-policy mapping, collectors with fake clients, CLI and the bundled demo."""

import datetime as dt
import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.nhi import redact
from raivana.nhi.baseline import baseline_rules
from raivana.nhi.collectors import aws, entra, github, okta
from raivana.nhi.collectors.base import ReadOnlyClient, ReadOnlyHTTP, ReadOnlyViolation
from raivana.nhi.evaluator import audit, blast_radius
from raivana.nhi.models import Credential, EntityType, Inventory, NHIEntity, Permission, Severity
from raivana.nhi.policy import clean_markdown, match_hygiene, parse_policy
from raivana.nhi.report import render_html, render_markdown

AS_OF = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path / "rh"))
    redact.reset_salt_cache()


def ago(days):
    return AS_OF - dt.timedelta(days=days)


def inv(*ents):
    return Inventory(generated_at=AS_OF, generator="test", entities=list(ents))


def admin_key(owner=None):
    return NHIEntity(id="arn:aws:iam::1:user/prod-admin", name="prod-admin", source="aws", type=EntityType.IAM_USER,
                     owner=owner, permissions=[Permission(action="admin", scope="AdministratorAccess", wildcard=True,
                                                          tier="production")],
                     credentials=[Credential(kind="access_key", id_hint="AKIA...ABCD", created_at=ago(400),
                                             last_used=ago(1))])


def findings_for(result, entity_id):
    return {f.rule_id: f for f in result.findings if f.entity_id == entity_id}


# --------------------------------------------------------------------------- baseline
def test_baseline_flags_unowned_production_admin_key():
    r = audit(inv(admin_key()), as_of=AS_OF)
    got = findings_for(r, "arn:aws:iam::1:user/prod-admin")
    assert got["NHI-B01"].severity == Severity.CRITICAL and got["NHI-B01"].remediation_action == "assign_owner"
    assert got["NHI-B02"].severity == Severity.CRITICAL
    assert got["NHI-B03"].severity == Severity.HIGH and "400 days old" in got["NHI-B03"].evidence[0]
    assert all(f.clause_origin == "baseline" for f in r.findings)


def test_owned_least_privilege_fresh_identity_is_clean():
    e = NHIEntity(id="r", name="reader", source="aws", type=EntityType.IAM_ROLE, owner="a@x.example",
                  last_used=ago(2), permissions=[Permission(action="read", resource_type="bucket", resource="arn:b")])
    assert audit(inv(e), as_of=AS_OF).findings == []


def test_baseline_mcp_rules():
    e = NHIEntity(id="m", name="db", source="mcp", type=EntityType.MCP_SERVER, role="ai_agent",
                  has_plaintext_secret=True,
                  secrets=[{"location": "env.DB", "kind": "postgres_url_password", "length": 9, "fingerprint": "a" * 12}],
                  permissions=[Permission(action="write", resource_type="database", resource="postgres://h/db",
                                          tier="production")],
                  metadata={"client": "cursor", "config_path": "~/.cursor/mcp.json", "pinned": False,
                            "command": "npx", "package": "pg-mcp", "flags": ["write_capable"]})
    got = findings_for(audit(inv(e), as_of=AS_OF), "m")
    assert got["NHI-B06"].severity == Severity.CRITICAL and got["NHI-B06"].remediation_action == "move_to_vault"
    assert got["NHI-B07"].severity == Severity.HIGH
    assert got["NHI-B08"].remediation_action == "pin"
    assert "NHI-B01" not in got  # local MCP servers are owned by the workstation user


def test_expiry_idle_and_expired_checks():
    e = NHIEntity(id="sp", name="app", source="entra", type=EntityType.SERVICE_PRINCIPAL, owner="o@x.example",
                  permissions=[Permission(action="read", resource_type="sites", resource="Graph")],
                  credentials=[Credential(kind="client_secret", created_at=ago(30), expires_at=ago(-700)),
                               Credential(kind="client_secret", created_at=ago(400), expires_at=ago(10),
                                          status="expired"),
                               Credential(kind="api_token", created_at=ago(10), last_used=ago(120))])
    got = findings_for(audit(inv(e), as_of=AS_OF), "sp")
    assert {"NHI-B04", "NHI-B05", "NHI-B09"} <= set(got)
    assert got["NHI-B09"].severity == Severity.LOW


def test_baseline_ids_are_unique():
    ids = [r.id for r in baseline_rules()]
    assert len(ids) == len(set(ids)) == 9


# --------------------------------------------------------------------------- written policy
@pytest.mark.parametrize("text,check,params", [
    ("All service accounts must have a named human owner.", "owner_required", None),
    ("API keys must be rotated every 30 days.", "max_credential_age", {"days": 30}),
    ("Keys must be rotated quarterly.", "max_credential_age", {"days": 90}),
    ("Credentials unused for 45 days must be disabled.", "max_idle", {"days": 45}),
    ("Client secrets must expire within 6 months.", "must_expire", {"max_lifetime_days": 180}),
    ("No plaintext credentials may be stored in MCP configuration files.", "no_plaintext_secrets", None),
    ("AI agents must not hold administrator or wildcard permissions.", "least_privilege", None),
    ("MCP servers must run pinned versions.", "pinned_packages", None),
])
def test_hygiene_clause_mapping(text, check, params):
    m = {x.check: x for x in match_hygiene(text)}
    assert check in m
    if params:
        assert all(m[check].params[k] == v for k, v in params.items())


def test_markdown_cleanup_joins_wrapped_lines():
    md = "# Title\n\nThis policy governs how agents\nmay access data.\n\n- First rule\n- Second rule:\n\n| a | b |\n"
    assert clean_markdown(md).splitlines() == ["This policy governs how agents may access data.", "First rule."]


def test_written_policy_overrides_baseline_and_access_rule_is_evaluated():
    policy = """# AI policy
- API keys must be rotated every 30 days.
- AI agents must only have read-only access to production data.
- Employees should complete annual AI training.
"""
    parsed = parse_policy(policy)
    status = {c.text: c.status for c in parsed.clauses}
    assert status["API keys must be rotated every 30 days."] == "checked"
    assert status["AI agents must only have read-only access to production data."] == "access_rule"
    assert status["Employees should complete annual AI training."] == "not_checkable"
    agent = NHIEntity(id="a", name="claims-agent", source="aws", type=EntityType.IAM_ROLE, role="ai_agent",
                      owner="o@x.example", last_used=ago(1),
                      permissions=[Permission(action="write", resource_type="bucket", resource="arn:aws:s3:::prod",
                                              tier="production", scope="s3:PutObject")],
                      credentials=[Credential(kind="access_key", created_at=ago(45), last_used=ago(1))])
    reader = agent.model_copy(update={"id": "b", "name": "reader", "credentials": [], "permissions": [
        Permission(action="read", resource_type="bucket", resource="arn:aws:s3:::prod", tier="production")]})
    r = audit(inv(agent, reader), parsed, as_of=AS_OF)
    got = findings_for(r, "a")
    rot = next(f for f in got.values() if f.rule_title.startswith("Credential older"))
    assert rot.clause_origin == "written_policy" and "45 days old (limit 30)" in rot.evidence[0]
    acc = next(f for f in got.values() if f.rule_title == "Access violates written policy")
    assert acc.clause == "AI agents must only have read-only access to production data."
    assert "Deny" in acc.evidence[-1]
    assert not [f for f in r.findings if f.entity_id == "b"]  # read-only agent conforms


def test_wildcard_admin_covers_policy_resources():
    parsed = parse_policy("AI agents cannot delete production databases.")
    e = NHIEntity(id="x", name="agent", source="okta", type=EntityType.OKTA_API_TOKEN, role="ai_agent",
                  owner="o@x.example", permissions=[Permission(action="admin", resource_type="any", wildcard=True)])
    r = audit(inv(e), parsed, baseline=False, as_of=AS_OF)
    assert [f.rule_title for f in r.findings] == ["Access violates written policy"]
    other = e.model_copy(update={"id": "y", "permissions": [
        Permission(action="admin", resource_type="ai_model", resource="*", wildcard=True)]})
    assert not audit(inv(other), parsed, baseline=False, as_of=AS_OF).findings  # sagemaker:* is not a database


# --------------------------------------------------------------------------- collectors (fake clients)
class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **_):
        return self.pages


class FakeIAM:
    def __init__(self):
        self.calls = []

    def get_paginator(self, op):
        self.calls.append(op)
        data = {
            "list_users": [{"Users": [{"UserName": "deployer", "Arn": "arn:aws:iam::111122223333:user/deployer",
                                       "CreateDate": ago(500)}]}],
            "list_access_keys": [{"AccessKeyMetadata": [{"AccessKeyId": "AKIA" + "Q" * 16, "Status": "Active",
                                                         "CreateDate": ago(500)}]}],
            "list_user_tags": [{"Tags": []}],
            "list_attached_user_policies": [{"AttachedPolicies": [{"PolicyName": "AdministratorAccess",
                                                                   "PolicyArn": "arn:aws:iam::aws:policy/Admin"}]}],
            "list_user_policies": [{"PolicyNames": []}],
            "list_groups_for_user": [{"Groups": []}],
            "list_roles": [{"Roles": [
                {"RoleName": "claims-agent", "Arn": "arn:aws:iam::111122223333:role/claims-agent", "Path": "/",
                 "CreateDate": ago(100), "AssumeRolePolicyDocument": {"Statement": [
                     {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}}]}},
                {"RoleName": "human-sso", "Arn": "arn:aws:iam::111122223333:role/human-sso", "Path": "/",
                 "AssumeRolePolicyDocument": {"Statement": [{"Principal": {"Federated": "arn:saml"}}]}}]}],
            "list_attached_role_policies": [{"AttachedPolicies": []}],
            "list_role_policies": [{"PolicyNames": ["s3"]}],
            "list_role_tags": [{"Tags": [{"Key": "Owner", "Value": "ml@x.example"}]}],
        }[op]
        return FakePaginator(data)

    def get_access_key_last_used(self, AccessKeyId):
        return {"AccessKeyLastUsed": {"LastUsedDate": ago(3)}}

    def get_role(self, RoleName):
        return {"Role": {"RoleLastUsed": {"LastUsedDate": ago(1)}, "Tags": [{"Key": "Owner", "Value": "ml@x.example"}]}}

    def get_role_policy(self, RoleName, PolicyName):
        return {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "s3:*",
                                                  "Resource": "arn:aws:s3:::prod-claims/*"}]}}

    def delete_access_key(self, **_):  # pragma: no cover - must never be reachable
        raise AssertionError("write call reached the client")


class FakeSession:
    def __init__(self):
        self.iam = FakeIAM()

    def client(self, name):
        return self.iam


def test_aws_collector_read_only_and_normalized():
    res = aws.collect(session=FakeSession())
    assert res.error is None
    ents = {e.name: e for e in res.entities}
    assert set(ents) == {"deployer", "claims-agent"}  # human SSO role skipped
    dep = ents["deployer"]
    assert dep.is_admin and dep.owner is None and dep.credentials[0].id_hint == "AKIA...QQQQ"
    agent = ents["claims-agent"]
    assert agent.role == "ai_agent" and agent.owner == "ml@x.example"
    assert any(p.wildcard and p.action == "write" for p in agent.permissions)
    assert "AKIA" + "Q" * 16 not in json.dumps(res.entities[0].model_dump(mode="json"))


def test_read_only_guards():
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyClient(FakeIAM()).delete_access_key(AccessKeyId="x")
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyClient(FakeIAM()).get_paginator("delete_users")
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyHTTP("https://api.example.com").request("DELETE", "/x")
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyHTTP("https://api.example.com").request("POST", "/x")


class FakeHTTP:
    """Stands in for ReadOnlyHTTP: routes GETs to canned JSON, records calls, refuses anything else."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _lookup(self, path):
        for prefix, data in self.routes.items():
            if path.startswith(prefix):
                return data
        from raivana.nhi.collectors.base import HTTPError

        raise HTTPError(404, "https://fake" + path)

    def get(self, path, params=None):
        self.calls.append(path)
        return self._lookup(path)

    def paginate(self, path, params=None, items_key=None, limit=10_000):
        data = self.get(path, params)
        return iter(data.get(items_key, []) if items_key else data)


def test_github_collector():
    http = FakeHTTP({
        "/orgs/acme/installations": {"installations": [{"app_slug": "acme-ai-reviewer", "app_id": 1, "id": 9,
                                                        "repository_selection": "all", "created_at": "2026-01-01T00:00:00Z",
                                                        "permissions": {"contents": "write", "metadata": "read"}}]},
        "/orgs/acme/repos": [{"full_name": "acme/api", "visibility": "private"}],
        "/repos/acme/api/keys": [{"id": 7, "title": "prod deploy", "read_only": False,
                                  "created_at": "2022-01-01T00:00:00Z"}],
    })
    res = github.collect(org="acme", http=http)
    ents = {e.type: e for e in res.entities}
    assert ents[EntityType.GITHUB_APP].role == "ai_agent" and ents[EntityType.GITHUB_APP].is_wildcard
    key = ents[EntityType.DEPLOY_KEY]
    assert key.permissions[0].action == "write" and key.permissions[0].tier == "production"
    assert any("not readable" in w for w in res.warnings)  # PAT endpoints 404 -> warning, not failure


def test_okta_collector():
    http = FakeHTTP({
        "/api/v1/api-tokens": [{"id": "00Tabc", "name": "scim", "userId": "u1", "created": "2025-01-01T00:00:00Z"}],
        "/api/v1/users/u1": {"profile": {"login": "it@x.example"}},
        "/api/v1/apps/0oa1/grants": [{"scopeId": "okta.users.manage"}],
        "/api/v1/apps/0oa1/credentials/secrets": [{"id": "s1", "status": "ACTIVE", "created": "2024-01-01T00:00:00Z"}],
        "/api/v1/apps": [{"id": "0oa1", "label": "hr-sync", "settings": {"oauthClient": {"application_type": "service"}}},
                         {"id": "0oa2", "label": "web", "settings": {"oauthClient": {"application_type": "web"}}}],
    })
    res = okta.collect(http=http)
    ents = {e.name: e for e in res.entities}
    assert ents["scim"].owner == "it@x.example" and ents["scim"].is_admin
    assert ents["hr-sync"].is_admin and ents["hr-sync"].credentials[0].kind == "client_secret"
    assert "web" not in ents


def test_entra_collector():
    role_id = "741f803b-c850-494e-b5df-cde7c675a1ca"
    http = FakeHTTP({
        "/v1.0/servicePrincipals(appId=": {"id": "graph-sp", "appRoles": [{"id": role_id,
                                                                            "value": "User.ReadWrite.All"}]},
        "/v1.0/applications": {"value": [{"appId": "a1", "displayName": "finance-ai-assistant",
                                          "createdDateTime": "2025-01-01T00:00:00Z",
                                          "passwordCredentials": [{"keyId": "k1", "hint": "Q~f",
                                                                   "startDateTime": "2025-01-01T00:00:00Z",
                                                                   "endDateTime": "2027-01-01T00:00:00Z"}],
                                          "requiredResourceAccess": [{"resourceAppId": "00000003-0000-0000-c000-000000000000",
                                                                      "resourceAccess": [{"id": role_id, "type": "Role"}]}],
                                          "owners": []}]},
        "/v1.0/servicePrincipals/sp1/appRoleAssignments": {"value": [{"resourceId": "graph-sp", "appRoleId": role_id}]},
        "/v1.0/servicePrincipals/sp1/memberOf": {"value": [{"@odata.type": "#microsoft.graph.directoryRole",
                                                            "displayName": "Global Administrator"}]},
        "/v1.0/servicePrincipals": {"value": [{"id": "sp1", "appId": "a1", "displayName": "finance-ai-assistant",
                                               "owners": [{"@odata.type": "#microsoft.graph.user",
                                                           "userPrincipalName": "cfo@x.example"}]}]},
    })
    res = entra.collect(http=http)
    app, sp = res.entities
    assert app.role == "ai_agent" and app.owner is None and app.permissions[0].scope == "User.ReadWrite.All"
    assert sp.owner == "cfo@x.example" and any(p.scope == "directory role: Global Administrator" for p in sp.permissions)
    assert any("sign-in activity" in w for w in res.warnings)


def test_missing_credentials_are_reported_not_raised(monkeypatch):
    for k in ("GITHUB_TOKEN", "RAIVANA_GITHUB_TOKEN", "OKTA_ORG_URL", "OKTA_API_TOKEN", "ENTRA_ACCESS_TOKEN",
              "ENTRA_TENANT_ID", "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    assert "GITHUB_TOKEN" in github.collect(org="acme").error
    assert "OKTA_API_TOKEN" in okta.collect().error
    assert "ENTRA" in entra.collect().error


# --------------------------------------------------------------------------- CLI, report, demo
def test_cli_scan_audit_report(tmp_path):
    proj = tmp_path / "repo"
    (proj / ".cursor").mkdir(parents=True)
    (proj / ".cursor/mcp.json").write_text(json.dumps({"mcpServers": {"gh": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "gh" + "p_" + "Z" * 36}}}}))
    policy = tmp_path / "policy.md"
    policy.write_text("- No plaintext credentials may be stored in MCP configuration files.\n")
    r = CliRunner()
    inv_p, fnd_p, rep_p = tmp_path / "inv.json", tmp_path / "f.json", tmp_path / "r.html"
    res = r.invoke(main, ["scan", "--mcp", "--no-home", "--project-dir", str(proj), "--out", str(inv_p)])
    assert res.exit_code == 0, res.output
    assert "Z" * 36 not in inv_p.read_text() and "Z" * 36 not in res.output
    res = r.invoke(main, ["audit", "--policy", str(policy), "--inventory", str(inv_p), "--out", str(fnd_p),
                          "--fail-on", "critical"])
    assert res.exit_code == 1, res.output  # plaintext GitHub token is critical
    f = json.loads(fnd_p.read_text())
    assert any(x["rule_id"] == "P1" and x["clause_origin"] == "written_policy" for x in f["findings"])
    res = r.invoke(main, ["report", "--findings", str(fnd_p), "--out", str(rep_p)])
    assert res.exit_code == 0, res.output
    assert "<html" in rep_p.read_text() and "Z" * 36 not in rep_p.read_text()
    res = r.invoke(main, ["report", "--findings", str(fnd_p), "--format", "md", "--out", str(tmp_path / "r.md")])
    assert (tmp_path / "r.md").read_text().startswith("# ")


def test_cli_scan_needs_a_collector():
    res = CliRunner().invoke(main, ["scan"])
    assert res.exit_code == 2 and "choose at least one collector" in res.output


def test_report_without_source_or_findings_errors():
    res = CliRunner().invoke(main, ["report"])
    assert res.exit_code == 2 and "--findings" in res.output


def test_demo_audit_headless(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda *a, **k: opened.append(a))
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--no-pdf"])
    assert res.exit_code == 0, res.output
    assert not opened and not (tmp_path / "audit_report.pdf").exists()
    html = (tmp_path / "audit_report.html").read_text()
    for section in ("Executive summary", "Top 10 highest-risk", "Policy vs. reality", "30-day remediation plan"):
        assert section in html
    assert "Vector Access Group" in html and "<script src" not in html and "https://cdn" not in html
    data = json.loads((tmp_path / "audit_findings.json").read_text())
    assert 25 <= len(data["entities"]) <= 30
    sev = {f["severity"] for f in data["findings"]}
    assert {"CRITICAL", "HIGH", "MEDIUM", "LOW"} <= sev
    crit = {(f["entity_name"], f["rule_title"]) for f in data["findings"] if f["severity"] == "CRITICAL"}
    assert ("prod-deploy-admin", "Unowned non-human identity") in crit
    assert ("stripe", "Plaintext secret in local AI client config") in crit
    assert (tmp_path / "audit_report.md").is_file()


def test_demo_fixture_is_stable_and_packaged():
    ex = ROOT / "examples" / "nhi_demo"
    pkg = ROOT / "src" / "raivana" / "data" / "nhi" / "demo"
    for name in ("ai_access_policy.md", "sample_nhi_inventory.json"):
        assert (ex / name).read_text() == (pkg / name).read_text(), f"{name}: run build_demo_inventory.py"
    inventory = Inventory.load(str(ex / "sample_nhi_inventory.json"))
    assert {e.source for e in inventory.entities} == {"aws", "github", "okta", "entra", "mcp"}
    assert not redact.leaks(json.loads((ex / "sample_nhi_inventory.json").read_text()))
    r = audit(inventory, parse_policy((ex / "ai_access_policy.md").read_text()), as_of=inventory.generated_at)
    assert 75 <= blast_radius(r) <= 95
    assert "Quillfeather" in render_html(r) and "Blast radius score" in render_markdown(r)


def _verify_engines_available() -> bool:
    try:
        import cedarpy  # noqa: F401
    except ImportError:
        return False
    return shutil.which("opa") is not None


def test_demo_audit_pdf_is_automatic_but_optional(tmp_path, monkeypatch):
    monkeypatch.setattr("raivana.report.find_browser", lambda: None)
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open"])
    assert res.exit_code == 0, res.output
    assert "skipping audit_report.pdf" in res.output and not (tmp_path / "audit_report.pdf").exists()
    assert "Print > Save as PDF" in " ".join(res.output.split())


def test_demo_audit_policy_to_code_proof(tmp_path):
    """Section 5: the synthetic standard compiles, its planted conflict/redundancy are found, code verifies."""
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--no-pdf"])
    assert res.exit_code == 0, res.output
    code = tmp_path / "policy_code"
    for name in ("policy.txt", "qf-agent-access.raivana.json", "qf-agent-access.cedar", "qf-agent-access.rego",
                 "policy_proof.json"):
        assert (code / name).is_file(), name
    proof = json.loads((code / "policy_proof.json").read_text())
    assert proof["synthetic"] is True and proof["engine"] == "rules" and len(proof["rules"]) == 5
    kinds = {f["kind"]: f for f in proof["findings"]}
    assert kinds["conflict"]["rules"] == ["r1", "r2"]
    assert kinds["conflict"]["witness"]["resource"] == {"type": "customer", "tier": "production"}
    assert kinds["redundant"]["rules"] == ["r5", "r4"]
    ex = proof["example"]
    assert ex["rule"] == "r2" and "forbid" in ex["cedar"] and ex["rego"].startswith("#") and "r2 if {" in ex["rego"]
    assert json.loads(ex["ir"])["effect"] == "Deny"
    for v in proof["verification"]:
        assert v["error"] is None and not v["mismatches"], v
        if v["available"]:
            assert v["checked"] == proof["requests"] == 300
    html = (tmp_path / "audit_report.html").read_text()
    assert "6. Policy-to-code &amp; conflict verification" in html and "SYNTHETIC DEMO" in html
    assert html.index("30-day remediation plan") < html.index("5. Remediation policy-as-code") \
        < html.index("6. Policy-to-code") < html.index("Appendix")
    md = (tmp_path / "audit_report.md").read_text()
    assert "## 6. Policy-to-code & conflict verification (SYNTHETIC DEMO)" in md and "Concrete request" in md
    # the report's reproduce commands work on the written files
    ir = str(code / "qf-agent-access.raivana.json")
    chk = CliRunner().invoke(main, ["check", ir])
    assert chk.exit_code == 0 and "conflict" in chk.output and "redundant" in chk.output


def test_committed_sample_report_matches_demo(tmp_path):
    if not _verify_engines_available():
        pytest.skip("the committed sample shows Cedar and OPA verification: needs cedarpy and opa")
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--format", "html", "--no-pdf"])
    assert res.exit_code == 0, res.output
    committed = (ROOT / "examples" / "nhi_demo" / "sample_audit_report.html").read_text()
    assert (tmp_path / "audit_report.html").read_text() == committed, \
        "regenerate: raivana demo-audit --format html --no-open --no-pdf and copy audit_report.html to examples/nhi_demo/"
