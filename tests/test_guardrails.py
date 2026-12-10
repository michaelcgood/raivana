"""Per-finding remediation guardrails: compiled offline inside `raivana audit` / `demo-audit` and verified."""

import json
import shutil
import socket

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.nhi import redact
from raivana.nhi.models import AuditResult
from raivana.nhi.proof import build_remediation, guardrail_statement, subject_attributes


def _engines() -> bool:
    try:
        import cedarpy  # noqa: F401
    except ImportError:
        return False
    return shutil.which("opa") is not None


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path / "rh"))
    redact.reset_salt_cache()


@pytest.fixture
def offline(monkeypatch):
    """Any attempt to open a network connection fails the test."""
    def refuse(*a, **k):
        raise AssertionError(f"network access attempted: {a}")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    for var in ("ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "GOOGLE_APPLICATION_CREDENTIALS"):
        monkeypatch.delenv(var, raising=False)


def test_demo_audit_compiles_and_verifies_every_high_and_critical_finding(tmp_path, offline):
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--no-pdf"])
    assert res.exit_code == 0, res.output
    assert "Policy-to-code remediation" in res.output
    code = tmp_path / "remediation_policy"
    rem = json.loads((code / "remediation_proof.json").read_text())
    findings = json.loads((tmp_path / "audit_findings.json").read_text())["findings"]
    hi = {f["id"] for f in findings if f["severity"] in ("HIGH", "CRITICAL")}
    assert {p["finding"] for p in rem["findings"]} == hi, "every high/critical finding gets a guardrail"
    assert rem["engine"] == "rules" and not rem["untranslated"] and not rem["skipped"]
    assert not [a for a in rem["analysis"] if a["kind"] == "conflict"]
    for p in rem["findings"]:
        assert p["guardrail"], p
        assert p["engines"]["raivana"]["decision"] == "Deny" and p["guardrail"] in p["engines"]["raivana"]["rules"]
        assert p["status"] in (("verified",) if _engines() else ("verified", "not_blocked")), p
    if _engines():
        assert rem["counts"]["verified"] == len(hi)
        for p in rem["findings"]:
            assert p["engines"]["cedar"]["decision"] == p["engines"]["rego"]["decision"] == "Deny"
            assert p["guardrail"] in p["engines"]["cedar"]["rules"] and p["guardrail"] in p["engines"]["rego"]["rules"]
    for rule in rem["rules"]:
        assert "forbid" in rule["cedar"] and f"{rule['id']} if {{" in rule["rego"], rule["id"]
    for name in ("guardrails.txt", "nhi-remediation-guardrails.cedar", "nhi-remediation-guardrails.rego",
                 "nhi-remediation-guardrails.raivana.json"):
        assert (code / name).is_file(), name
    html = (tmp_path / "audit_report.html").read_text()
    assert "5. Remediation policy-as-code" in html
    first = rem["findings"][0]
    assert f'href="#{first["guardrail"]}"' in html and f'id="{first["guardrail"]}"' in html
    assert rem["rules"][0]["statement"] in html
    # the reproduce commands printed in the report work on the written files
    ir = str(code / "nhi-remediation-guardrails.raivana.json")
    assert CliRunner().invoke(main, ["check", ir]).exit_code == 0


def test_guardrail_statements_name_the_identity_facts():
    from raivana.nhi.models import AuditFinding, EntityType, NHIEntity, Severity

    e = NHIEntity(id="m", name="stripe", source="mcp", type=EntityType.MCP_SERVER, role="ai_agent",
                  has_plaintext_secret=True, metadata={"pinned": False})
    f = AuditFinding(id="F-1", rule_id="P9", rule_title="t", severity=Severity.CRITICAL, entity_id="m",
                     entity_name="stripe", source="mcp", entity_type=EntityType.MCP_SERVER, clause="c",
                     clause_origin="baseline", evidence=[], remediation="r", remediation_action="move_to_vault",
                     check="no_plaintext_secrets")
    assert guardrail_statement(f, e)[0] == "Plaintext-configured AI agents cannot access anything."
    f2 = f.model_copy(update={"check": "max_credential_age", "check_params": {"days": 30}})
    assert "credential age greater than 30" in guardrail_statement(f2, e)[0]
    attrs = subject_attributes(e, None)
    assert attrs["secret_storage"] == "plaintext" and attrs["package_pinning"] == "unpinned"
    assert attrs["owner_status"] == "unowned" and attrs["nhi_type"] == "mcp_server"


def test_audit_command_writes_guardrails_and_keeps_exit_codes(tmp_path, offline):
    from importlib import resources

    demo = resources.files("raivana") / "data" / "nhi" / "demo"
    inv = tmp_path / "inv.json"
    inv.write_text((demo / "sample_nhi_inventory.json").read_text())
    pol = tmp_path / "policy.md"
    pol.write_text((demo / "ai_access_policy.md").read_text())
    out = tmp_path / "audit" / "audit_findings.json"
    base = ["audit", "--policy", str(pol), "--inventory", str(inv), "--out", str(out), "--as-of", "2026-12-01"]
    res = CliRunner().invoke(main, base)
    assert res.exit_code == 0, res.output
    assert (tmp_path / "audit" / "remediation_policy" / "remediation_proof.json").is_file()
    assert "plain-English guardrails compiled offline to Cedar + Rego" in res.output
    assert CliRunner().invoke(main, [*base, "--fail-on", "critical"]).exit_code == 1
    res = CliRunner().invoke(main, [*base, "--out", str(tmp_path / "b" / "f.json"), "--no-guardrails"])
    assert res.exit_code == 0 and not (tmp_path / "b" / "remediation_policy").exists()


def test_no_high_findings_means_no_guardrails():
    r = AuditResult.model_validate({"generated_at": "2026-12-01T00:00:00Z", "generator": "t"})
    assert build_remediation(r) is None
