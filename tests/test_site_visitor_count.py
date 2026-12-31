"""The site's visitor counter: off by default, told to visitors, and never where people paste a config."""
from __future__ import annotations

import pytest
from test_site import ROOT, _build_site_module

TOKEN = "0123456789abcdef0123456789abcdef"
COUNTED = ["index.html", "policies.html", "review/index.html", "opa/index.html", "authzen/index.html", "servers/index.html",
           "servers/fetch.html", "access/index.html", "access/state-of-mcp-access-control.html"]
UNTOUCHED = ["check/index.html", "sample_audit_report.html", "sample_audit_report_unbranded.html",
             "opa/files/example/agent-access.rego.html", "trifecta/policy/agent-tool-guardrails.rego.html"]


@pytest.fixture
def out(tmp_path):
    for name in COUNTED + UNTOUCHED:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("<html><body>page</body></html>", encoding="utf-8")
    return tmp_path


def test_every_counted_page_says_so_and_the_others_do_not_change(out):
    assert _build_site_module().count_visits(out, TOKEN) == len(COUNTED)
    for name in COUNTED:
        page = (out / name).read_text(encoding="utf-8")
        assert page.count("static.cloudflareinsights.com/beacon.min.js") == 1 and f'"token": "{TOKEN}"' in page, name
        assert "We count visits" in page and "no cookies" in page and page.endswith("</body></html>"), name
    for name in UNTOUCHED:
        assert (out / name).read_text(encoding="utf-8") == "<html><body>page</body></html>", name


@pytest.mark.parametrize("token", ["", "short", "'><script>alert(1)</script>", TOKEN + "\n"])
def test_a_token_that_could_break_the_page_stops_the_build(out, token):
    with pytest.raises(SystemExit):
        _build_site_module().count_visits(out, token)
    assert "cloudflare" not in (out / "index.html").read_text(encoding="utf-8")


def test_only_the_repository_variable_turns_it_on():
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "VISITOR_COUNT_TOKEN: ${{ vars.CLOUDFLARE_WEB_ANALYTICS_TOKEN }}" in workflow
    assert '--visitor-count-token "$VISITOR_COUNT_TOKEN"' in workflow
    assert "cloudflareinsights" not in "".join(p.read_text(encoding="utf-8") for p in (ROOT / "docs" / "site").glob("*.html"))
