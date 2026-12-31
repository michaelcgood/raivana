"""The site's visitor counter: off by default, told to visitors, and never where people paste a config."""
from __future__ import annotations

import sys

import pytest
from test_site import ROOT, _build_site_module, site  # noqa: F401 - the built site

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
    assert '--visitor-count-token="$VISITOR_COUNT_TOKEN"' in workflow
    assert "cloudflareinsights" not in "".join(p.read_text(encoding="utf-8") for p in (ROOT / "docs" / "site").glob("*.html"))


@pytest.mark.parametrize(("args", "counted"), [([], []), (["--visitor-count-token="], []), ([f"--visitor-count-token={TOKEN}"], [TOKEN]),
                                               (["--visitor-count-token=-starts-with-a-dash"], ["-starts-with-a-dash"])])
def test_the_build_counts_visits_only_when_given_a_token(tmp_path, monkeypatch, args, counted):
    module, calls = _build_site_module(), []
    stats = dict.fromkeys(("identities", "findings", "verified", "high_critical"), 0)
    monkeypatch.setattr(module, "build", lambda *a: {**stats, "trifecta": {"exfiltrated_without": 3, "exfiltrated_with": 0}})
    monkeypatch.setattr(module, "count_visits", lambda out, token: calls.append(token) or 1)
    monkeypatch.setattr(sys, "argv", ["build_site.py", "--out", str(tmp_path), *args])
    module.main()
    assert calls == counted


def test_the_config_checker_does_not_say_where_a_visitor_came_from(site):  # noqa: F811
    out, _ = site
    head = (out / "check" / "index.html").read_text(encoding="utf-8").split("</head>")[0]
    assert head.count('<meta name="referrer" content="no-referrer">') == 1
    assert 'name="referrer"' not in (out / "index.html").read_text(encoding="utf-8")
