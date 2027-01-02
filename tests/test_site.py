"""The GitHub Pages site (scripts/build_site.py): built offline from Raivana itself, every link resolves."""

from __future__ import annotations

import html
import importlib.util
import json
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
    index = (out / "policies.html").read_text(encoding="utf-8")
    assert f"<b>{stats['verified']} / {stats['high_critical']}</b>" in index
    assert 'content="https://example.test/raivana/sample_audit_report.png"' in index


def test_every_relative_link_on_the_landing_page_resolves(site):
    out, _ = site
    index = (out / "policies.html").read_text(encoding="utf-8")
    assert "A non-human identity (NHI) is" in index and 'href="opa/index.html"' in index
    links = re.findall(r'(?:href|src)="([^"#:]+)"', index)
    assert len(links) > 15
    assert all((out / link).is_file() for link in links)
    assert "sample_audit_report.pdf" not in links  # only linked when the PDF was built


def test_hero_traces_one_request_from_input_to_opa_decision(site):
    out, _ = site
    index = (out / "policies.html").read_text(encoding="utf-8")
    hero = index[index.index("<header>"):index.index("</header>")]
    assert "uvx raivana scan" in hero and "servers/index.html" in hero
    assert "A non-human identity (NHI) is" in index and "--target rego" in index and "No Cedar" in index
    trace = hero[hero.index('<div class="trace"'):]
    # the input shown is the published file, and the rules shown are cut verbatim from the published module
    example = out / "opa" / "files" / "example"
    shown_input = re.search(r"<pre>(.*?)</pre>", trace, re.S)[1]
    assert html.unescape(shown_input) == (example / "input.json").read_text(encoding="utf-8").strip()
    rego = (example / "agent-access.rego").read_text(encoding="utf-8")
    shown_rego = html.unescape(re.sub(r"<[^>]+>", "", re.search(r'<div class="hl">(.*?)</div>', trace, re.S)[1]))
    blocks = shown_rego.strip().split("\n\n")
    assert len(blocks) == 2 and all(f"\n{b}\n" in rego for b in blocks)
    assert "matches: deny" in trace and "no match" in trace
    assert "<b>Deny</b>" in trace and "reasons: [&quot;r2&quot;]" in trace and "decision is Permit (r1)" in trace
    assert 'href="opa/index.html#input"' in trace
    assert re.search(r'id="input"', (out / "opa" / "index.html").read_text(encoding="utf-8"))


def test_policy_files_have_viewable_text_copies(site):
    out, _ = site
    for p in [*out.rglob("*.cedar"), *out.rglob("*.rego"), *out.rglob("*.jsonl")]:
        assert p.with_name(p.name + ".txt").read_bytes() == p.read_bytes()
    assert "denied by r8" in (out / "trifecta" / "transcript.txt").read_text(encoding="utf-8")


def test_every_rego_file_keeps_its_txt_url_and_has_a_highlighted_page(site):
    out, _ = site
    legacy = out / "demo" / "remediation_policy" / "nhi-remediation-guardrails.rego.txt"
    assert legacy.is_file(), "linked from outside the site"
    for p in out.rglob("*.rego"):
        assert 'class="hl"' in p.with_name(p.name + ".html").read_text(encoding="utf-8")


def test_opa_guide_shows_an_opa_only_run(site):
    out, _ = site
    page = (out / "opa" / "index.html").read_text(encoding="utf-8")
    assert "{{" not in page and "PASS: 14/14" in page and "<svg" in page
    assert "rego: 300/300 decisions agree" in page and "cedar: " not in page
    assert not list((out / "opa").rglob("*.cedar"))


def test_authzen_guide_shows_real_pdp_responses(site):
    out, _ = site
    page = (out / "authzen" / "index.html").read_text(encoding="utf-8")
    assert "{{" not in page and "PASS: 11/11" in page
    for anchor in ("discovery", "evaluation", "step-up", "session", "batch", "conformance"):
        assert f'id="{anchor}"' in page
    assert "&quot;access_request&quot;" in page and "&quot;access_evaluations_endpoint&quot;" in page
    assert page.count('<tr><td>') >= 11 + 3  # eleven vectors, three calls in the session table
    assert len(list((out / "authzen" / "files" / "vectors").glob("*.json"))) == 11
    assert (out / "authzen" / "files" / "mcp-authzen.rego.html").is_file()
    assert 'href="authzen/index.html"' in (out / "index.html").read_text(encoding="utf-8")
    assert 'href="../authzen/index.html"' in (out / "opa" / "index.html").read_text(encoding="utf-8")


def test_every_manifest_has_a_catalog_page(site):
    from raivana.manifests import builtin_manifests

    root = site[0] if isinstance(site, tuple) else site
    index = (root / "servers" / "index.html").read_text(encoding="utf-8")
    sitemap = (root / "sitemap.xml").read_text(encoding="utf-8")
    for m in builtin_manifests():
        page = (root / "servers" / f"{m.id}.html").read_text(encoding="utf-8")
        assert f'href="{m.id}.html"' in index and f"servers/{m.id}.html" in sitemap
        assert all(f"<code>{name}</code>" in page for name in m.tools)


def test_browser_checker_ships_the_wheel_it_loads(site):
    root = site[0]
    page = (root / "check" / "index.html").read_text(encoding="utf-8")
    wheel = re.search(r'const WHEEL = "([^"]+)"', page).group(1)
    assert re.fullmatch(r"raivana-[\w.]+-py3-none-any\.whl", wheel) and (root / "check" / wheel).is_file()
    assert 'href="check/index.html"' in (root / "index.html").read_text(encoding="utf-8")
    assert "check/index.html" in (root / "sitemap.xml").read_text(encoding="utf-8")


def test_homepage_shows_the_guards_own_decisions(site):
    out, _ = site
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "{{" not in page and "<title>Raivana: stop AI agents from leaking your data</title>" in page
    assert re.findall(r'<li class="(\w+)">', page) == ["allow", "allow", "deny"]
    assert page.count(">Blocked</td>") == 3 and page.count(">Not blocked</td>") == 1
    assert '<link rel="canonical" href="https://example.test/raivana/">' in page
    links = re.findall(r'(?:href|src)="([^"#:]+)"', page)
    assert "policies.html" in links and all((out / link).is_file() for link in links)
    # nothing is loaded from another site
    assert not re.findall(r'<(?:script|img|iframe)[^>]+src="https?:|<link rel="(?:stylesheet|preconnect)', page)


def test_access_database_shows_every_entry_with_its_source_and_owner_tag(site):
    import json

    out, _ = site
    data = json.loads((ROOT / "docs" / "site" / "access.json").read_text(encoding="utf-8"))
    index = (out / "access" / "index.html").read_text(encoding="utf-8")
    assert index.count("<tr data-name=") == len(data) and "{{" not in index
    for entry in data:
        slug = re.sub(r"[^a-z0-9]+", "-", entry["server"].lower()).strip("-")
        page = (out / "access" / f"{slug}.html").read_text(encoding="utf-8")
        assert f'href="{slug}.html"' in index and "{{" not in page
        assert ("Not yet checked by owner" in page) == (entry["owner_checked"] is None)
        if entry["owner_checked"]:
            assert entry["owner_checked"]["date"] and entry["owner_checked"]["link"].startswith("https://")
        for fact in entry["facts"].values():
            if "evidence" in fact:
                assert html.escape(fact["evidence"]) in page
            else:  # an answer without a source must say that nothing was found, or that the question doesn't apply
                assert fact["answer"] == "hosted" or fact["note"].startswith("None found"), entry["server"]
    assert "access/index.html" in (out / "sitemap.xml").read_text(encoding="utf-8")


def test_llms_txt_is_published_and_describes_the_access_data(site):
    import json

    out, _ = site
    text = (out / "llms.txt").read_text(encoding="utf-8")
    assert text == (ROOT / "llms.txt").read_text(encoding="utf-8")
    links = re.findall(r"https://raivana\.dev/([\w./-]*\w|access/)", text)
    assert "access/data.json" in links
    for link in links:
        assert (out / link).exists(), link
    # every field and answer in the data is explained
    for entry in json.loads((out / "access" / "data.json").read_text(encoding="utf-8")):
        assert all(f"`{key}`" in text for key in entry["facts"])
        assert all(f"`{fact['answer']}`" in text for fact in entry["facts"].values())


def test_access_report_lists_and_downloads_match_the_data(site):
    import csv
    import json

    out, _ = site
    folder = out / "access"
    data = json.loads((ROOT / "docs" / "site" / "access.json").read_text(encoding="utf-8"))
    rows = list(csv.DictReader((folder / "data.csv").open(encoding="utf-8", newline="")))
    assert [r["server"] for r in rows] == [x["server"] for x in data]
    sitemap = (out / "sitemap.xml").read_text(encoding="utf-8")
    report = (folder / "state-of-mcp-access-control.html").read_text(encoding="utf-8")
    assert "not a random sample" in report and "{{" not in report
    lists = {"readonly": "read-only-mode", "tools": "choose-tools", "network": "local-only-by-default", "login": "login-by-default", "confirm": "ask-first"}
    for key, name in lists.items():
        page = (folder / f"{name}.html").read_text(encoding="utf-8")
        answers = [x["facts"][key]["answer"] for x in data]
        assert page.count('<th scope="row">') == answers.count("yes") + answers.count("partly")
        assert [r[key] for r in rows] == answers and f"access/{name}.html" in sitemap
        assert f'<td data-l="Yes">{answers.count("yes")}</td><td data-l="Partly">{answers.count("partly")}</td>' in report
    about = re.search(r'<script type="application/ld\+json">(.*?)</script>', (folder / "index.html").read_text(encoding="utf-8"))
    assert json.loads(about[1])["@type"] == "Dataset"


def test_only_a_checked_entry_gets_a_badge(site):
    import json

    out, _ = site
    data = json.loads((ROOT / "docs" / "site" / "access.json").read_text(encoding="utf-8"))
    slugs = {re.sub(r"[^a-z0-9]+", "-", x["server"].lower()).strip("-"): x["owner_checked"] for x in data}
    assert {p.stem for p in (out / "access" / "badge").glob("*.svg")} == {s for s, check in slugs.items() if check}
    for slug, check in slugs.items():
        page = (out / "access" / f"{slug}.html").read_text(encoding="utf-8")
        assert (f"access/badge/{slug}.svg" in page) == bool(check)
        assert ("badge" in page) == bool(check)  # never offered as a reward for confirming
        assert ("Add this badge to your README" in page) == bool(check)
        assert ("Copy the Markdown snippet below" in page) == bool(check)
        assert ("not a security certification" in page) == bool(check)
        assert ("[![MCP access controls: checked by owner](" in page) == bool(check)
        if check:
            assert f"checked by owner {check['date']}" in (out / "access" / "badge" / f"{slug}.svg").read_text(encoding="utf-8")


def test_access_check_reports_a_changed_line_and_not_an_outage():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_access", ROOT / "scripts" / "check_access.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    commit = "a" * 40
    entry = {"facts": {"login": {"evidence": f"https://github.com/o/r/blob/{commit}/x.py#L2"}, "confirm": {"note": "None found"}}}
    files = {f"https://raw.githubusercontent.com/o/r/{commit}/x.py": "a\n  b = 1\n"}

    def get(url):
        return files.get(url)

    assert module.changed(entry, get) == ["login"]  # the file is gone
    files["https://raw.githubusercontent.com/o/r/HEAD/x.py"] = "new\nb = 1\n"
    assert module.changed(entry, get) == []  # moved, not changed
    files["https://raw.githubusercontent.com/o/r/HEAD/x.py"] = "b = 2\n"
    assert module.changed(entry, get) == ["login"]

    def down(url):
        raise OSError("no network")

    with pytest.raises(OSError):
        module.changed(entry, down)


def test_the_paid_review_is_public_and_never_touches_the_database(site):
    out, _ = site
    page = (out / "review" / "index.html").read_text(encoding="utf-8")
    assert "{{" not in page and "Nobody can pay to be listed" in page
    assert re.findall(r'href="(mailto:[^"?]+)', page) == ["mailto:hello@raivana.dev"]
    assert "vectoraccessgroup" not in page
    assert 'href="review/index.html"' in (out / "index.html").read_text(encoding="utf-8")
    assert "https://example.test/raivana/review/" in (out / "sitemap.xml").read_text(encoding="utf-8")
    pages = list((out / "access").glob("*.html"))
    assert len(pages) > 100 and all("Nobody can pay to be listed or to change an answer" in p.read_text(encoding="utf-8") for p in pages)


def test_an_entry_whose_code_changed_says_so_and_loses_the_plain_owner_tag(tmp_path):
    site = _build_site_module()
    data = {x["title"]: x for x in json.loads((ROOT / "docs" / "site" / "access.json").read_text(encoding="utf-8"))}
    owned = next(x for x in data.values() if x["owner_checked"])
    other = next(x for x in data.values() if not x["owner_checked"])
    site._access_pages(tmp_path, "https://example.test/", {owned["title"]: ["readonly"], other["title"]: ["login"]})
    page = (tmp_path / "access" / f"{site._access_slug(owned)}.html").read_text(encoding="utf-8")
    assert "The code has changed since we read it." in page and "different now for: Read-only" in page
    assert "; code changed since</a>" in page and 'class="tag done"' not in page
    badge = (tmp_path / "access" / "badge" / f"{site._access_slug(owned)}.svg").read_text(encoding="utf-8")
    assert "; code changed since" in badge and "#14693b" not in badge
    assert "Not yet checked by owner; code changed since we read it" in \
        (tmp_path / "access" / f"{site._access_slug(other)}.html").read_text(encoding="utf-8")
    assert sum("The code has changed" in p.read_text(encoding="utf-8") for p in (tmp_path / "access").glob("*.html")) == 2


def test_each_access_page_answers_in_its_title_and_first_lines(site):
    """Search engines and AI assistants read the title, description and first lines: each states the five answers."""
    import json

    out, _ = site
    data = json.loads((ROOT / "docs" / "site" / "access.json").read_text(encoding="utf-8"))
    mod = _build_site_module()
    for x in data:
        page = (out / "access" / f"{mod._access_slug(x)}.html").read_text(encoding="utf-8")
        title = re.search(r"<title>(.*?)</title>", page)[1]
        assert "MCP server security" in title
        summary = "; ".join(f"{label.lower()}: {mod.ACCESS_WORDS[x['facts'][k]['answer']].lower()}" for k, label, *_ in mod.ACCESS_FACTS)
        assert f"In short: {html.escape(summary)}." in page
        assert "badge" not in summary

