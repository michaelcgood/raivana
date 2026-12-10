"""OWASP NHI Top 10 / Agentic Top 10 mapping, and the report's --no-branding footer toggle."""

import json

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.nhi import frameworks as fw
from raivana.nhi import redact
from raivana.nhi.baseline import CHECKS, baseline_rules
from raivana.nhi.models import AuditResult, EntityType, NHIEntity
from raivana.nhi.report import ATTRIBUTION, BRAND, BRAND_URL, CONTACT_PITCH, render_html, render_markdown


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path / "rh"))
    monkeypatch.delenv("RAIVANA_REPORT_CONTACT_URL", raising=False)
    redact.reset_salt_cache()


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo")
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(out), "--no-open", "--no-pdf"])
    assert res.exit_code == 0, res.output
    return out


def ent(role="service_account", type_=EntityType.IAM_USER, **meta):
    return NHIEntity(id="x", name="x", source="aws", type=type_, role=role, metadata=meta)


# --------------------------------------------------------------------------- constants and mapping
def test_constants_are_the_full_published_lists():
    assert list(fw.NHI_TOP10) == [f"NHI{i}:2025" for i in range(1, 11)]
    assert list(fw.AGENTIC_TOP10) == [f"ASI{i:02d}:2026" for i in range(1, 11)]
    assert fw.NHI_TOP10["NHI1:2025"] == "Improper Offboarding"
    assert fw.NHI_TOP10["NHI5:2025"] == "Overprivileged NHI"
    assert fw.NHI_TOP10["NHI7:2025"] == "Long-Lived Secrets"
    mapped = {i for ids in [*fw.CHECK_NHI.values(), *fw.CHECK_AGENTIC.values(), *fw.MCP_AGENTIC.values()]
              for i in ids} | set(fw.EXEC_FLAG_AGENTIC) | set(fw.RUNTIME_GUARD)
    assert mapped <= set(fw.NHI_TOP10) | set(fw.AGENTIC_TOP10), "mapping uses an ID not in the constants"


def test_every_check_maps_to_an_nhi_risk():
    for check in [*CHECKS, "access_rule"]:
        assert fw.CHECK_NHI.get(check), f"{check} has no OWASP NHI mapping"
    for spec in baseline_rules():
        assert fw.map_finding(spec.check, ent()), spec.id


def test_agentic_ids_only_for_agents_and_mcp_servers():
    ids = lambda refs: [r.id for r in refs]  # noqa: E731
    assert ids(fw.map_finding("least_privilege", ent())) == ["NHI5:2025"]
    assert ids(fw.map_finding("least_privilege", ent("ai_agent"))) == ["NHI5:2025", "ASI03:2026"]
    assert ids(fw.map_finding("least_privilege", ent("ai_agent", EntityType.MCP_SERVER))) == \
        ["NHI5:2025", "ASI02:2026", "ASI03:2026"]
    assert ids(fw.map_finding("write_scope", ent("ai_agent", EntityType.MCP_SERVER, flags=["arbitrary_execution"]))) \
        == ["NHI5:2025", "ASI02:2026", "ASI05:2026"]
    assert ids(fw.map_finding("pinned_packages", ent("ai_agent", EntityType.MCP_SERVER))) == \
        ["NHI3:2025", "ASI04:2026"]
    assert fw.map_finding(None, ent()) == []


# --------------------------------------------------------------------------- JSON / HTML / Markdown
def test_findings_json_carries_framework_ids(demo):
    data = json.loads((demo / "audit_findings.json").read_text())
    assert data["schema_version"] == "1.1"
    for f in data["findings"]:
        assert f["check"] in fw.CHECK_NHI, f
        assert f["frameworks"] and f["frameworks"][0]["framework"] == fw.OWASP_NHI, f
        for ref in f["frameworks"]:
            table = fw.NHI_TOP10 if ref["framework"] == fw.OWASP_NHI else fw.AGENTIC_TOP10
            assert table[ref["id"]] == ref["title"]
    assert any(r["id"].startswith("ASI") for f in data["findings"] for r in f["frameworks"])


def test_html_report_has_badges_and_coverage_table(demo):
    html = (demo / "audit_report.html").read_text()
    assert "Framework coverage summary" in html
    for fid, title in [*fw.NHI_TOP10.items(), *fw.AGENTIC_TOP10.items()]:
        assert f"<b>{fid.split(':')[0]}</b>" in html, fid  # every ID has a coverage row
        assert title.replace("&", "&amp;") in html
    assert '<span class="fw" title="Overprivileged NHI">NHI5:2025 Overprivileged NHI</span>' in html
    assert 'class="fw asi"' in html
    assert "not checked automatically" in html  # uncovered risks are labeled, not hidden


def test_markdown_report_lists_framework_ids(demo):
    md = (demo / "audit_report.md").read_text()
    assert "### Framework coverage summary" in md and "| NHI7:2025 | Long-Lived Secrets |" in md
    assert "  - OWASP: NHI" in md


def test_schema_1_0_findings_are_backfilled(demo, tmp_path):
    data = json.loads((demo / "audit_findings.json").read_text())
    data["schema_version"] = "1.0"
    for f in data["findings"]:
        for k in ("check", "check_params", "frameworks"):
            f.pop(k)
    old = tmp_path / "old.json"
    old.write_text(json.dumps(data))
    fresh = AuditResult.load(str(demo / "audit_findings.json"))
    back = fw.annotate(AuditResult.load(str(old)))
    assert [(f.check, f.frameworks) for f in back.findings] == [(f.check, f.frameworks) for f in fresh.findings]
    res = CliRunner().invoke(main, ["report", "--findings", str(old), "--out", str(tmp_path / "r.html")])
    assert res.exit_code == 0, res.output
    assert "NHI5:2025" in (tmp_path / "r.html").read_text()


# --------------------------------------------------------------------------- branding
def test_branding_is_on_by_default(demo):
    html = (demo / "audit_report.html").read_text()
    assert '<div class="brandbar"><b>Vector Access Group</b>' in html and "Prepared by <b>Vector Access Group" in html
    assert ATTRIBUTION in html and "Need an executive NHI &amp; AI Agent access readout" in html
    assert f'<a href="{BRAND_URL}">Vector Access Group</a>' in html
    md = (demo / "audit_report.md").read_text()
    assert f"{ATTRIBUTION} {CONTACT_PITCH} ({BRAND_URL})" in md


@pytest.mark.parametrize("cmd", ["report", "demo-audit"])
def test_no_branding_strips_all_vendor_branding(demo, tmp_path, cmd):
    if cmd == "report":
        args = ["report", "--findings", str(demo / "audit_findings.json"), "--out", str(tmp_path / "audit_report.html"),
                "--no-branding"]
    else:
        args = ["demo-audit", "--out", str(tmp_path), "--no-open", "--no-pdf", "--format", "html", "--no-branding"]
    res = CliRunner().invoke(main, args)
    assert res.exit_code == 0, res.output
    html = (tmp_path / "audit_report.html").read_text()
    assert BRAND not in html and "vectoraccessgroup" not in html and 'class="brandbar"' not in html
    assert "Prepared by" not in html
    assert ATTRIBUTION in html, "the neutral open-source attribution stays"


def test_contact_url_env_and_fallback(monkeypatch):
    r = AuditResult.model_validate_json(_tiny_result())
    monkeypatch.setenv("RAIVANA_REPORT_CONTACT_URL", "https://example.com/contact?a=1&b=2")
    html = render_html(r)
    assert '<a href="https://example.com/contact?a=1&amp;b=2">Vector Access Group</a>' in html
    assert "(https://example.com/contact?a=1&b=2)" in render_markdown(r)
    monkeypatch.setenv("RAIVANA_REPORT_CONTACT_URL", "javascript:alert(1)")  # not a link we will render
    assert "javascript:" not in render_html(r) and f'<a href="{BRAND_URL}">' in render_html(r)
    assert BRAND not in render_html(r, branding=False) and BRAND not in render_markdown(r, branding=False)


def _tiny_result() -> str:
    return json.dumps({"generated_at": "2026-12-01T00:00:00Z", "generator": "test", "entities": [], "findings": []})
