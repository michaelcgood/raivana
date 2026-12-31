"""`raivana guard log --summary`: counts people can share, and the installer's link to the form for users."""
from __future__ import annotations

import datetime
import json
import time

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
    assert counts["active_days"] in (1, 2)  # 2 if the calls fall on both sides of midnight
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


@pytest.fixture
def new_york(monkeypatch):
    if not hasattr(time, "tzset"):
        pytest.skip("Windows cannot change the time zone of a running process")
    monkeypatch.setenv("TZ", "America/New_York")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_the_period_is_whole_local_days_and_ends_today(new_york):
    now = datetime.datetime(2026, 12, 31, 1, tzinfo=datetime.timezone.utc)  # still December 30 in New York, 20:00
    entries = [entry(ts) for ts in (
        "2026-12-24T04:59:00+00:00",  # December 23, 23:59
        "2026-12-24T05:00:00+00:00",  # December 24, 00:00
        "2026-12-30T04:59:00+00:00",  # December 29, 23:59
        "2026-12-30T05:00:00+00:00",  # December 30, 00:00
        "2026-12-31T04:59:00+00:00",  # December 30, 23:59
        "2026-12-31T05:00:00+00:00",  # December 31: a clock that was wrong
    )]
    counted = {days: (s["calls"], s["active_days"]) for days in (1, 2, 7, 8) for s in [summary(entries, days, now)]}
    assert counted == {1: (2, 1), 2: (3, 2), 7: (4, 3), 8: (5, 4)}


def test_daily_use_never_shows_more_days_than_the_period():
    hourly = [entry((NOW - datetime.timedelta(hours=h)).isoformat()) for h in range(24 * 12)]
    assert [summary(hourly, d, NOW)["active_days"] for d in (1, 3, 7)] == [1, 3, 7]


def test_the_days_option_and_the_strict_line(monkeypatch):
    now = datetime.datetime.now(datetime.timezone.utc)
    old = entry((now - datetime.timedelta(days=20)).isoformat(), "a", "deny", "strict-unlabeled-server")
    monkeypatch.setattr("raivana.guard_log.read_log", lambda folder: ([old], 0))
    assert "calls counted       0" in run("log", "--summary")
    out = run("log", "--summary", "--days", "30")
    assert "last 30 days" in out and "calls counted       1" in out
    assert "strict mode, nothing says what the server can do: 1" in out


def test_a_date_that_cannot_be_converted_is_skipped(monkeypatch):
    far = [entry("9999-12-31T23:59:59-23:00"), entry("0001-01-01T00:00:00+23:00")]
    assert summary(far, 7, NOW)["calls"] == 0
    monkeypatch.setattr("raivana.guard_log.read_log", lambda folder: (far, 0))
    assert "9999-12-31" in run("log", "--all")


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
