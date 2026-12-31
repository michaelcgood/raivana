"""A URL whose host programs read in different ways is refused: it could be inside for the policy and outside for the client."""

import datetime as dt

import pytest

from raivana._url import url_host
from raivana.authzen import AuthZenPDP, Catalog, compile_policy, default_policy_text
from raivana.guard import Guard, Session, ToolCall

UNCLEAR = ["https://evil.example\\@localhost/x", "https://evil.example\\.localhost/x", "HTTPS://evil.example\\@localhost",
           "https://evil.example:443\\@localhost/", "https://user:pw@evil.example\\@localhost/", "https://evil.example\t@localhost/",
           "https://evil.example\n.localhost/", "https://evil.example @localhost/", "https://evil.example%2f.localhost/",
           "https://evil.example%00.localhost/", "https://a@evil.example@localhost/", "//evil.example\\@localhost/",
           "ws://evil.example\\@localhost/", "https://evil.example\uff0f@localhost/", " https://evil.example\\@localhost/",
           "h\tttps:/\t/evil.example\\@localhost/", "\x01https:/\t/evil.example\\@localhost/", "ht\ntp:/\n/evil.example\\@localhost/",
           "ws:/\t/evil.example\\@localhost/", "https:/\t/evil.example\\@localhost/", "\x01https://localhost/", "https:/\r/localhost/",
           "https://localhost\u3000", "https://localhost\x85",
           "http://[v1.localhost]/", "http://[x.localhost]/", "http://[::1]x.localhost/"]
CLEAR = [("https://localhost/x", "localhost"), ("http://LOCALHOST:8080", "localhost"), ("https://user:p-w@localhost/", "localhost"),
         ("https://dana%40corp.example:p%25w@localhost/", "localhost"), ("postgres://app:p%40ss@localhost/x", "localhost"),
         ("http://127.0.0.1:9/a\\b?c=%5c#d@e", "127.0.0.1"), ("https://api.localhost/a b/%20", "api.localhost"),
         ("https://localhost/a\tb", "localhost"), ("https://localhost/x?note=a\nb//c\\d", "localhost"),
         ("https://evil.example/@localhost", "evil.example"), ("https://evil.example?@localhost/", "evil.example"),
         ("https://evil.example#\\@localhost/", "evil.example"), ("https://localhost@evil.example/", "evil.example"),
         ("http://[::1]:80/", "::1"), ("http://[fe80::1%25en0]/", "fe80::1"),
         ("http://[2001:db8::1%25x.localhost]/", "2001:db8::1"), ("http://[2001:DB8:0::1%x.localhost]:80/", "2001:db8:0::1"),
         ("//localhost/x", "localhost"),
         ("ftp://localhost/x", "localhost"), (" https://localhost/x\n", "localhost"),
         ("https://m\u00fcnchen.example/", "m\u00fcnchen.example"),
         # no host for Python, so external, whatever a client makes of it
         ("https:\\\\evil.example\\@localhost/", ""), ("https:/\\evil.example\\@localhost", ""), ("https:///evil.example/", ""),
         ("https:evil.example", ""), ("\\\\srv\\share\\f", ""), ("/\\evil.example", ""), ("file:///etc/hosts", ""),
         ("", ""), ("notes.txt", ""), ("C:\\Users\\dana\\notes.txt", ""), ("/etc/hosts", ""), ("dana@corp.example", ""),
         ("100% \\ done", ""), ("one\ttwo // three\\four", "")]


def ask(url, held):
    policy, dictionary = compile_policy(default_policy_text())
    point = AuthZenPDP(policy, catalog=Catalog.from_dict({"internal_domains": ["localhost"], "tools": {
        "post": {"action": "share", "resource_type": "message", "url_arg": "url"}}}), dictionary=dictionary,
        clock=lambda: dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc))
    return point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                             "resource": {"type": "tool", "id": "post"}, "context": {
                                 "mcp_server": "s", "delegation": {"aud": "s", "exp": 9999999999},
                                 "arguments": {"url": url}, "session": {"private_data": held, "untrusted_input": held}}})


@pytest.mark.parametrize("url", UNCLEAR)
def test_a_url_with_an_unclear_host_is_refused(url):
    with pytest.raises(ValueError):
        url_host(url)
    with pytest.raises(ValueError, match="unclear"):  # the server answers 400
        ask(url, held=True)
    guard = Guard(cross_check=False)
    decision = guard.check(ToolCall("http.post", {"url": url}), Session(private_data=True, untrusted_input=True))
    assert not decision.allowed
    assert "refused" in decision.reason


@pytest.mark.parametrize(("url", "host"), CLEAR)
def test_other_urls_are_read_as_before(url, host):
    assert url_host(url) == host


def test_an_internal_url_is_still_permitted():
    session = Session(private_data=True, untrusted_input=True)
    assert Guard(cross_check=False).check(ToolCall("http.post", {"url": "https://localhost/x"}), session).allowed
    assert ask("https://localhost/x", held=True)["decision"] is True


@pytest.mark.parametrize("zone", ["%25x.localhost", "%x.localhost", "%25.localhost", "%25localhost"])
def test_the_zone_of_an_address_does_not_make_it_internal(zone):
    url = f"http://[2001:db8::1{zone}]/"
    assert ask(url, held=True)["decision"] is False
    assert not Guard(cross_check=False).check(ToolCall("http.post", {"url": url}), Session(True, True)).allowed


def test_an_internal_ipv6_address_still_counts():
    guard = Guard(internal_domains=("::1",), cross_check=False)
    assert guard.check(ToolCall("http.post", {"url": "http://[::1]:8080/"}), Session(True, True)).allowed
    assert not guard.check(ToolCall("http.post", {"url": "http://[::2]:8080/"}), Session(True, True)).allowed


def test_a_control_character_does_not_hide_a_host_that_is_too_long():
    for between in ("", "\t", "\x01"):
        with pytest.raises(ValueError, match="too long"):
            ask(f"http:/{between}/" + "\u00e9" * 2000, held=True)
