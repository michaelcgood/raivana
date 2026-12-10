"""The GitHub Pages site (scripts/build_site.py): built offline from Raivana itself, every link resolves."""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _build_site_module():
    spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    try:
        import cedarpy  # noqa: F401
    except ImportError:
        pytest.skip("the site's sample report shows Cedar and OPA verification: needs cedarpy")
    if shutil.which("opa") is None:
        pytest.skip("the site's sample report shows Cedar and OPA verification: needs opa")
    out = tmp_path_factory.mktemp("site")
    stats = _build_site_module().build(out, pdf=False, site_url="https://example.test/raivana/")
    return out, stats


def test_site_publishes_the_committed_sample_byte_for_byte(site):
    out, _ = site
    assert (out / "sample_audit_report.html").read_bytes() == \
        (ROOT / "examples" / "nhi_demo" / "sample_audit_report.html").read_bytes()
    assert (out / ".nojekyll").is_file()
    unbranded = (out / "sample_audit_report_unbranded.html").read_text(encoding="utf-8")
    assert "Vector Access Group" not in unbranded and "Generated locally by Raivana" in unbranded


def test_site_numbers_come_from_the_generated_files(site):
    out, stats = site
    assert stats["identities"] == 30 and stats["findings"] == 70
    assert stats["verified"] == stats["high_critical"] > 0 and stats["conflicts"] == 0
    assert stats["trifecta"] == {"exfiltrated_without": 3, "exfiltrated_with": 0}
    index = (out / "index.html").read_text(encoding="utf-8")
    assert f"<b>{stats['verified']} / {stats['high_critical']}</b>" in index
    assert 'content="https://example.test/raivana/sample_audit_report.png"' in index


def test_every_relative_link_on_the_landing_page_resolves(site):
    out, _ = site
    index = (out / "index.html").read_text(encoding="utf-8")
    links = re.findall(r'(?:href|src)="([^"#:]+)"', index)
    assert len(links) > 15
    assert all((out / link).is_file() for link in links)
    assert "sample_audit_report.pdf" not in links  # only linked when the PDF was built


def test_policy_files_have_viewable_text_copies(site):
    out, _ = site
    for p in [*out.rglob("*.cedar"), *out.rglob("*.rego"), *out.rglob("*.jsonl")]:
        assert p.with_name(p.name + ".txt").read_bytes() == p.read_bytes()
    assert "denied by r5" in (out / "trifecta" / "transcript.txt").read_text(encoding="utf-8")
