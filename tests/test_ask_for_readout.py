"""One way to ask for a readout: the review page on raivana.dev, linked from everywhere else."""
from __future__ import annotations

import re
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs" / "site"
VISITOR_TEXT = [ROOT / "README.md", ROOT / "docs" / "guide.md", ROOT / "pyproject.toml",
                ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml", ROOT / "scripts" / "build_site.py",
                *sorted(SITE.glob("*.html"))]


def test_visitors_are_never_sent_to_another_site_to_ask():
    # The guide may still name the reports' default contact address, which is not a link.
    link = re.compile(r'''(\]\(|<|href=["']|url: |= ")(https://vectoraccessgroup\.com|mailto:michael@)''')
    linked = [p.name for p in VISITOR_TEXT if link.search(p.read_text(encoding="utf-8"))]
    assert linked == []


def test_the_review_page_opens_an_email_with_the_questions():
    page = (SITE / "review.html").read_text(encoding="utf-8")
    [link] = re.findall(r'id="ask-link"[^>]*href="(mailto:[^"]+)"', page)
    url = urlsplit(unescape(link))
    fields = parse_qs(url.query, strict_parsing=True)
    assert url.path == "hello@raivana.dev" and "hello@raivana.dev</strong>" in page
    assert fields["subject"] == ["Raivana readout (review page)"]
    assert set(re.findall(r"mailto:([^?\"' >]+)", page)) == {"hello@raivana.dev"}
    questions = fields["body"][0].strip().split("\n\n")
    assert len(questions) == 4 and questions[-1] == "How did you find us? (optional)"
    assert re.search(r'^  link\.href = link\.href\.replace\("review%20page", from\);$', page, re.M) and "review%20page" in link


def test_links_in_the_readme_and_guide_all_name_where_they_came_from():
    for p in VISITOR_TEXT[:4]:
        assert re.findall(r"raivana\.dev/review/?(?!/?#from-)[)\"\s]", p.read_text(encoding="utf-8")) == [], p.name


def test_every_link_to_the_review_names_where_it_came_from():
    sources = {name for p in VISITOR_TEXT for name in re.findall(r"review/(?:index\.html)?#from-([a-z]+)", p.read_text(encoding="utf-8"))}
    assert sources == {"check", "guide", "home", "issues", "policies", "pypi", "readme"}
    [known] = re.findall(r"const from = \[([^]]+)\]", (SITE / "review.html").read_text(encoding="utf-8"))
    assert set(re.findall(r'"([a-z]+)"', known)) == sources  # the page only accepts these words
