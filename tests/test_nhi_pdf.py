"""End-to-end check of the demo audit PDF: `raivana demo-audit --pdf` must produce a report people can hand out.

The PDF is printed by headless Chrome/Chromium/Edge. Locally the PDF tests skip when no browser (or pypdf) is
available; CI sets RAIVANA_REQUIRE_PDF=1 so a missing browser fails the build instead of silently skipping.
"""

from __future__ import annotations

import json
import os
import re

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.nhi.models import AuditResult
from raivana.nhi.redact import MARKER_RE, find_secrets
from raivana.nhi.report import rank_entities, summary
from raivana.report import find_browser

REQUIRE_PDF = os.environ.get("RAIVANA_REQUIRE_PDF") == "1"
A4_PT = (595.0, 842.0)
SECTIONS = ("1. Executive summary", "2. Top 10 highest-risk", "3. Policy vs. reality",
            "4. 30-day remediation plan", "5. Remediation policy-as-code", "6. Policy-to-code",
            "Appendix")


def _unavailable(reason: str):
    if REQUIRE_PDF:
        pytest.fail(f"RAIVANA_REQUIRE_PDF=1 but {reason}")
    pytest.skip(reason)


def _squash(text: str) -> str:
    """PDF text extraction wraps long names across lines (sometimes at a hyphen); compare without whitespace."""
    return re.sub(r"\s+", "", text)


@pytest.fixture(scope="module")
def demo_pdf(tmp_path_factory):
    try:
        import pypdf
    except ImportError:
        _unavailable("pypdf is not installed (pip install -e '.[dev]')")
    if not find_browser():
        _unavailable("no Chrome, Chromium or Edge found (set RAIVANA_CHROME)")
    out = tmp_path_factory.mktemp("nhi-demo")
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(out), "--no-open", "--format", "html", "--pdf"])
    assert res.exit_code == 0, res.output
    path = out / "audit_report.pdf"
    reader = pypdf.PdfReader(path)
    pages = [p.extract_text() or "" for p in reader.pages]
    return {"path": path, "out": out, "reader": reader, "pages": pages, "text": "\n".join(pages),
            "result": AuditResult.load(str(out / "audit_findings.json"))}


def test_pdf_is_a_well_formed_document(demo_pdf):
    raw = demo_pdf["path"].read_bytes()
    assert raw.startswith(b"%PDF-") and raw.rstrip().endswith(b"%%EOF")
    reader = demo_pdf["reader"]
    assert not reader.is_encrypted
    assert 5 <= len(reader.pages) <= 40, f"unexpected page count {len(reader.pages)}"
    for i, page in enumerate(reader.pages, 1):
        size = (float(page.mediabox.width), float(page.mediabox.height))
        assert size == pytest.approx(A4_PT, abs=2), f"page {i} is {size}, expected A4 portrait"
    assert reader.metadata.title == "Quillfeather Financial - AI Agent & NHI Access Audit"


def test_pdf_has_no_blank_pages(demo_pdf):
    blank = [i for i, t in enumerate(demo_pdf["pages"], 1) if len(t.strip()) < 100]
    assert not blank, f"near-empty page(s) {blank}: check page breaks in the print CSS"


def test_pdf_contains_every_section_in_order(demo_pdf):
    text = demo_pdf["text"]
    positions = [text.find(s) for s in SECTIONS]
    assert all(p >= 0 for p in positions), dict(zip(SECTIONS, positions, strict=True))
    assert positions == sorted(positions), "report sections are out of order"
    assert "Prepared for Quillfeather Financial" in text and "Vector Access Group" in text


def test_pdf_numbers_match_the_findings(demo_pdf):
    """The printed executive summary must agree with audit_findings.json, not just look plausible."""
    text, s = demo_pdf["text"], summary(demo_pdf["result"])
    assert re.search(rf"BLAST RADIUS SCORE\s+{s['score']}\s", text)
    assert f"{s['findings']} findings across {s['affected']} of {s['entities']} identities" in text
    for sev, n in s["counts"].items():
        if n:
            assert re.search(rf"\b{n}\s+{sev.title()} findings", text), f"{sev} count {n} missing"


def test_pdf_lists_every_finding_and_top_identity(demo_pdf):
    """Nothing is cut off at a page break: every finding ID and every top-10 identity reaches the PDF."""
    text, result = demo_pdf["text"], demo_pdf["result"]
    printed = set(re.findall(r"\bF-\d{3}\b", text))
    missing = sorted({f.id for f in result.findings} - printed)
    assert not missing, f"findings missing from the PDF: {missing}"
    squashed = _squash(text)
    for risk in rank_entities(result)[:10]:
        assert _squash(risk.entity.name) in squashed, f"top-10 identity {risk.entity.name} missing"


def test_pdf_has_no_secrets_or_print_artifacts(demo_pdf):
    text = demo_pdf["text"]
    assert not find_secrets(MARKER_RE.sub("", text)), "PDF text looks like it contains an unredacted secret"
    # Chrome's default header/footer would print the file:// URL and the local path of the HTML report.
    assert "file://" not in text and str(demo_pdf["out"]) not in text
    assert "audit_report.html" not in text


def test_pdf_matches_the_html_report(demo_pdf):
    html = (demo_pdf["out"] / "audit_report.html").read_text(encoding="utf-8")
    assert set(re.findall(r"\bF-\d{3}\b", html)) == set(re.findall(r"\bF-\d{3}\b", demo_pdf["text"]))
    data = json.loads((demo_pdf["out"] / "audit_findings.json").read_text())
    assert len(data["findings"]) == len(demo_pdf["result"].findings)


# --- CLI behaviour that needs no browser -------------------------------------------------------------------

def test_demo_audit_pdf_needs_html(tmp_path):
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--format", "md", "--pdf"])
    assert res.exit_code == 2 and "--pdf" in res.output
    assert not (tmp_path / "audit_findings.json").exists(), "should fail before doing any work"


def test_demo_audit_pdf_without_browser_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr("raivana.report.find_browser", lambda: None)
    res = CliRunner().invoke(main, ["demo-audit", "--out", str(tmp_path), "--no-open", "--pdf"])
    assert res.exit_code == 1 and "No Chrome, Chromium or Edge found" in res.output
    assert (tmp_path / "audit_report.html").is_file(), "the HTML report is still written"
    assert not (tmp_path / "audit_report.pdf").exists()


# --- html_to_pdf without a browser: sandbox fallback and error text (runs on every OS) ---

def _fake_chrome(monkeypatch, *, writes_when):
    """Stand in for Chrome: write the PDF only when `writes_when(args)` holds; record every invocation."""
    import subprocess

    from raivana import report as rep

    calls = []

    def run(args, **kw):
        calls.append(args)
        if writes_when(args):
            out = next(a.split("=", 1)[1] for a in args if a.startswith("--print-to-pdf="))
            with open(out, "wb") as fh:
                fh.write(b"%PDF-1.4\n")
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 1, "", "[1:1:FATAL:zygote_host_impl_linux.cc(128)] No usable "
                                           "sandbox!\nReceived signal 6\n r8: 0000 r9: 0000\n" + "x: 00\n" * 200)

    monkeypatch.setattr(rep.subprocess, "run", run)
    return rep, calls


def test_pdf_export_retries_without_sandbox_on_linux(tmp_path, monkeypatch):
    rep, calls = _fake_chrome(monkeypatch, writes_when=lambda a: "--no-sandbox" in a)
    monkeypatch.setattr(rep.sys, "platform", "linux")
    (tmp_path / "r.html").write_text("<p>x</p>")
    out = rep.html_to_pdf(tmp_path / "r.html", tmp_path / "r.pdf", browser="chrome")
    assert out.read_bytes().startswith(b"%PDF")
    assert len(calls) == 2 and "--no-sandbox" not in calls[0] and "--no-sandbox" in calls[1]


def test_pdf_export_keeps_the_sandbox_elsewhere_and_reports_the_fatal_line(tmp_path, monkeypatch):
    rep, calls = _fake_chrome(monkeypatch, writes_when=lambda a: False)
    monkeypatch.setattr(rep.sys, "platform", "darwin")
    (tmp_path / "r.html").write_text("<p>x</p>")
    with pytest.raises(RuntimeError, match="No usable sandbox"):
        rep.html_to_pdf(tmp_path / "r.html", tmp_path / "r.pdf", browser="chrome")
    assert len(calls) == 1 and "--no-sandbox" not in calls[0]
