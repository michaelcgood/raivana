"""`raivana guard log --summary`: counts people can share, and the installer's link to the form for users."""
from __future__ import annotations

import datetime
import json

import pytest
from click.testing import CliRunner
from test_guard_log import READ, SEND, hook  # noqa: F401 - the fixture

from raivana.cli import main
from raivana.guard_log import summary

NOW = datetime.datetime(2026, 12, 30, 12, tzinfo=datetime.timezone.utc)
FORM = "https://github.com/michaelcgood/raivana/issues/new?template=using-raivana.yml"


def run(*args, code=0):
    result = CliRunner().invoke(main, ["guard", *args])
    assert result.exit_code == code, result.output
    return result.output


def test_it_counts_what_the_guard_did_and_names_nothing(hook):  # noqa: F811
    assert hook(READ, SEND, SEND) == [0, 0, 2]
    entries = [json.loads(x) for x in run("log", "--all", "--json").splitlines()]
    text, counts = run("log", "--summary"), json.loads(run("log", "--summary", "--json"))
    assert (counts["sessions"], counts["calls"], counts["refused"], counts["refused_send"]) == (1, 3, 1, 1)
    assert counts["active_days"] in (1, 2)  # 2 if the test runs across midnight
    assert "calls counted       3" in text and "refused             1" in text
    for name in {"files", "read_file", "fetch", *(e["session"][:8] for e in entries)}:
        assert name not in text and name not in json.dumps(counts)


def entry(ts, session="s", decision="allow", rule="no-trifecta-yet"):
    return {"ts": ts, "session": session, "decision": decision, "rule": rule, "tool": "secret.name"}


def test_only_calls_in_the_period_count():
    got = summary([
        entry("2026-12-01T12:00:00+00:00", "old", "deny", "strict-unlabeled-server"),
        entry("2026-12-24T12:00:00+00:00", "a", "deny", "strict-unlabeled-server"),
        entry("2026-12-28T12:00:00", "b"),  # no time zone: read as UTC
        entry("2026-12-28T12:00:00+00:00", "b", "forked", "forked-session"),
        entry("2026-12-28T12:00:00+00:00", "b", "reset", "user-reset"),
        entry("not a date", "c", "deny", "secret rule"),
        entry("2026-12-29T12:00:00+00:00", "d", "deny", "secret rule"),
    ], 7, NOW)
    assert got == {"days": 7, "log_starts": None, "active_days": 3, "sessions": 3, "calls": 3, "refused": 2,
                   "refused_send": 0, "refused_strict": 1}


def test_it_says_when_the_log_is_shorter_than_the_period(tmp_path, monkeypatch):
    assert summary([entry("2026-12-28T12:00:00+00:00")], 7, NOW)["log_starts"] == "2026-12-28"
    monkeypatch.setenv("RAIVANA_HOOK_STATE_DIR", str(tmp_path / "none"))
    assert "calls counted       0" in run("log", "--summary") and not (tmp_path / "none").exists()


def test_a_damaged_log_is_still_reported(hook):  # noqa: F811
    hook(READ, SEND, SEND)
    path = hook.state / "decisions.jsonl"
    path.write_text(path.read_text().replace("read_file", "list_all"))
    assert "damaged or were changed" in run("log", "--summary", code=1)


@pytest.mark.parametrize("args", [["--summary", "--all"], ["--summary", "--session", "x"], ["--days", "3"]])
def test_options_that_would_be_ignored_are_errors(args):
    run("log", *args, code=2)


def test_only_a_finished_install_links_to_the_form(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    (tmp_path / ".cursor").mkdir()
    assert FORM in run("install", "--client", "cursor")
    (tmp_path / ".cursor" / "hooks.json").write_text("{broken")
    out = run("install", "--client", "cursor")
    assert "not installed" in out and FORM not in out
