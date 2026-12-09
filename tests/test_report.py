"""Audit report generator, XACML schema validation, client dictionaries and the committed sample report."""

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana import PolicyComposer, evaluate
from raivana.cli import main
from raivana.evals import load_cases
from raivana.generators import generate
from raivana.generators.xacml import validate_xacml_xsd
from raivana.report import build_report, render_html, report_from_text

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "sample-audit-report"

PLANTED = """Tellers can approve wire transfers.
Tellers cannot approve wire transfers over $10,000.
Auditors can read audit logs.
Audit logs may be viewed by auditors.
Night operators can restart payment servers after 10pm during business hours.
Anything involving cardholder data needs a second approver from the security team.
Nobody may delete audit logs. <script>alert(1)</script>"""


@pytest.fixture(scope="module")
def planted():
    return report_from_text(PLANTED, policy_id="planted", verify_requests=120)


def test_report_finds_planted_problems(planted):
    kinds = {f.kind for f in planted.findings}
    assert {"conflict", "redundant", "unsatisfiable", "possible-requirement", "silent"} <= kinds
    conflict = next(f for f in planted.findings if f.kind == "conflict")
    assert conflict.severity == "medium" and conflict.rules == ["r1", "r2"]
    # The triggering request is real: re-evaluating it gives the reported outcome.
    pol = PolicyComposer(engine="rules", learn=False).translate(PLANTED, policy_id="planted").policy
    assert evaluate(pol, conflict.request).decision == conflict.outcome == "Deny"
    silent = next(f for f in planted.findings if f.kind == "silent")
    assert silent.outcome == "NotApplicable"
    assert planted.findings[0].severity == "high"  # sorted most severe first
    done, total = planted.coverage
    assert total == 7 and done == 5  # impossible + possible requirement are not covered


def test_report_verification_rows(planted):
    by = {v.target: v for v in planted.verification}
    if pytest.importorskip("cedarpy"):
        assert by["Cedar (cedarpy engine)"].status == "pass"
        assert by["Cedar (cedarpy engine)"].checked == 120
    assert by["XACML 3.0 structure"].status == "pass"
    assert by["XACML 3.0 OASIS schema"].status in ("pass", "skipped")


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.scripts, self.ids = [], 0, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.refs += [v for k, v in a.items() if k in ("src", "href") and v]
        self.scripts += tag == "script"
        if "id" in a:
            self.ids.append(a["id"])


def test_report_html_is_self_contained_and_escaped(planted):
    page = render_html(planted)
    assert page.startswith("<!doctype html>") and page.rstrip().endswith("</html>")
    c = _Collector()
    c.feed(page)
    assert not [r for r in c.refs if r.startswith(("http:", "https:", "//"))], "no external assets"
    assert c.scripts == 1, "only the print helper script"
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert len(c.ids) == len(set(c.ids)), "duplicate element ids"
    for section in ("Executive summary", "Findings", "Statement-by-statement translation", "Verification"):
        assert section in page
    assert "<details open>" in render_html(planted, expanded=True)


def test_report_from_loaded_ir(tmp_path):
    pol = PolicyComposer(engine="rules", learn=False).translate(PLANTED, policy_id="ir").policy
    rep = build_report(pol, verify_requests=50)
    assert rep.engine == "loaded IR" and len(rep.rules) == len(pol.rules)
    assert all(s.status == "translated" for s in rep.sentences)
    assert {"conflict", "redundant"} <= {f.kind for f in rep.findings}


def test_report_cli_and_api(tmp_path):
    src = tmp_path / "bank-policy.txt"
    src.write_text(PLANTED, encoding="utf-8")
    out, data = tmp_path / "r.html", tmp_path / "r.json"
    r = CliRunner().invoke(main, ["report", str(src), "-o", str(out), "--json", str(data), "-n", "60",
                                  "--prepared-for", "Acme"])
    assert r.exit_code == 0, r.output
    assert "Prepared for <b>Acme</b>" in out.read_text(encoding="utf-8")
    d = json.loads(data.read_text(encoding="utf-8"))
    assert d["policy_id"] == "bank-policy" and d["counts"]["high"] >= 1

    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from raivana.server import app

    client = TestClient(app)
    res = client.post("/api/report", json={"text": "Only doctors can prescribe medication.", "n": 40})
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/html")
    assert "Written Policy Conflict" in res.text
    assert client.post("/api/report", json={}).status_code == 422


# --------------------------------------------------------------------------- XACML schema
def test_generated_xacml_validates_against_oasis_schema():
    pytest.importorskip("lxml")
    comp = PolicyComposer(engine="rules", learn=False)
    texts = [c["text"] for c in load_cases()] + [p.read_text(encoding="utf-8")
                                                  for p in (ROOT / "examples").glob("*/policy.txt")]
    for text in texts:
        pol = comp.translate(text, policy_id="xsd").policy
        ran, errors = validate_xacml_xsd(generate(pol, "xacml").content)
        assert ran and not errors, (text, errors[:3])
    for f in (ROOT / "examples").glob("*/*.xml"):
        assert validate_xacml_xsd(f.read_text(encoding="utf-8")) == (True, []), f


def test_xsd_rejects_invalid_xacml():
    pytest.importorskip("lxml")
    bad = ('<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0" '
           'RuleCombiningAlgId="x"><Rule RuleId="r" Effect="Maybe"/></Policy>')
    ran, errors = validate_xacml_xsd(bad)
    assert ran and errors and any("Target" in e or "Effect" in e for e in errors)


# --------------------------------------------------------------------------- client dictionary
def test_client_dictionary_overrides_bundled_synonyms(tmp_path):
    text = "Only compliance officers can view suspicious activity reports."
    base = PolicyComposer(engine="rules", learn=False).translate(text).policy
    assert base.rules[0].subject[0].values == ["auditor"]  # bundled: compliance officer -> auditor
    d = tmp_path / "client.yaml"
    d.write_text("domain: client\nattributes:\n  - id: role\n    category: subject\n    values:\n"
                 "      compliance_officer: [compliance officer]\n  - id: type\n    category: resource\n"
                 "    values:\n      sar: [suspicious activity report]\n", encoding="utf-8")
    pol = PolicyComposer(engine="rules", learn=False, extra_dictionaries=[str(d)]).translate(text).policy
    assert pol.rules[0].subject[0].values == ["compliance_officer"]
    assert pol.rules[0].resource[0].values == ["sar"]


# --------------------------------------------------------------------------- committed sample
def test_committed_sample_report_is_reproducible():
    """The public sample must be genuine Raivana output: regenerate it and compare."""
    committed = json.loads((SAMPLE / "sample-audit-report.json").read_text(encoding="utf-8"))
    rep = report_from_text((SAMPLE / "northwind-payments-policy.txt").read_text(encoding="utf-8"),
                           policy_id="northwind-payments-policy", learn=False,
                           extra_dictionaries=[str(SAMPLE / "northwind-dictionary.yaml")],
                           title=committed["title"], prepared_for=committed["prepared_for"],
                           verify_requests=committed["verify_requests"])
    fresh = rep.to_dict()
    for key in ("fingerprint", "source_sha256", "rules", "sentences", "counts", "coverage"):
        assert fresh[key] == committed[key], key
    strip = [{k: v for k, v in f.items()} for f in committed["findings"]]
    assert fresh["findings"] == strip
    html_text = (SAMPLE / "sample-audit-report.html").read_text(encoding="utf-8")
    assert committed["fingerprint"] in html_text
    # Verification rows depend on locally installed engines; when they ran, they must have passed.
    assert not [v for v in committed["verification"] if v["status"] == "fail"]
    assert re.search(r"Raivana <b>\d+\.\d+\.\d+</b>", html_text)
