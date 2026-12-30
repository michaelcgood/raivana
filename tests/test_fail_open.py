"""``fail_open`` is for a decision point that is down. One that answers, or that chokes on the request, must not let the
call through: the caller of the tool chooses the request."""

from __future__ import annotations

import errno
import json
import socket
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from raivana.authzen import MAX_BODY, AuthZenPDP, Catalog, RequestError, compile_policy, make_server
from raivana.pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable
from raivana.session_guard import SessionGuard

POLICY = "AI agents can read customer records.\nAI agents can read prompts.\nDeny by default.\n"
CATALOG = {"tools": {"post": {"action": "share", "resource_type": "message", "url_arg": "url"},
                     "read_customer": {"action": "read", "resource_type": "customer_record", "reads_private": True}},
           "resources": [{"uri_prefix": "crm://", "resource_type": "customer_record", "reads_private": True}]}
USER = {"type": "user", "id": "u"}


@contextmanager
def serving(httpd):
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def pdp_url():
    compiled, dictionary = compile_policy(POLICY)
    with serving(make_server(AuthZenPDP(compiled, "builtin", Catalog.from_dict(CATALOG), dictionary), port=0)) as url:
        yield url


def answering(status, body=b"{}"):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return serving(HTTPServer(("127.0.0.1", 0), Handler))


@contextmanager
def listening(handle):
    """A server that accepts connections and does `handle(connection)` with each."""
    with socket.create_server(("127.0.0.1", 0)) as s:
        def loop():
            while True:
                try:
                    handle(s.accept()[0])
                except OSError:
                    return
        threading.Thread(target=loop, daemon=True).start()
        yield f"http://127.0.0.1:{s.getsockname()[1]}"


def failure(url, arguments=None, timeout=5.0):
    with pytest.raises(PDPUnavailable) as e:
        PDPClient(endpoint=url, timeout=timeout).evaluate(USER, "read_customer", arguments or {}, CLEAN)
    return e.value


def nested(depth):
    value: list = []
    for _ in range(depth):
        value = [value]
    return {"x": value}


@pytest.mark.parametrize("status", [400, 401, 403, 404, 408, 413, 429, 500, 501])
def test_an_error_from_the_pdp_is_not_an_unreachable_pdp(status):
    with answering(status) as url:
        assert not isinstance(failure(url), PDPUnreachable)


@pytest.mark.parametrize("status", [502, 503, 504])
def test_a_proxy_without_its_pdp_is_an_unreachable_pdp(status):
    with answering(status) as url:
        assert isinstance(failure(url), PDPUnreachable)


@pytest.mark.parametrize("body", [b"", b"<html>", b"[]", b"{}", b'{"decision": true}', b"\xff"])
def test_an_unusable_answer_is_not_an_unreachable_pdp(body):
    with answering(200, body) as url:
        assert not isinstance(failure(url), PDPUnreachable)


@pytest.mark.parametrize("size", [10, MAX_BODY + 1, 20 * MAX_BODY])
def test_a_connection_that_the_pdp_cuts_off_is_not_an_unreachable_pdp(size):
    with listening(lambda conn: conn.close()) as url:
        assert not isinstance(failure(url, {"x": "a" * size}), PDPUnreachable)


def test_nothing_listening_and_no_answer_in_time_are_an_unreachable_pdp():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    assert isinstance(failure(f"http://127.0.0.1:{port}"), PDPUnreachable)
    assert isinstance(failure("http://pdp.invalid"), PDPUnreachable)
    held = []
    with listening(held.append) as url:
        assert isinstance(failure(url, timeout=0.2), PDPUnreachable)


@pytest.mark.parametrize("arguments", [
    {"x": "a" * MAX_BODY}, {"x": "a" * 20 * MAX_BODY}, {"x": object()}, nested(100_000),
], ids=["too-large", "far-too-large", "not-json", "too-deep"])
def test_fail_open_does_not_run_a_call_that_cannot_be_checked(pdp_url, arguments):
    guard = SessionGuard(endpoint=pdp_url, fail_open=True)
    assert guard.check("read_customer", {}) is None
    assert "read_customer was not run" in (guard.check("read_customer", arguments) or "")


def test_an_in_process_failure_is_not_an_unreachable_pdp(tmp_path, monkeypatch):
    (tmp_path / "p.txt").write_text(POLICY)
    guard = SessionGuard(policy=tmp_path / "p.txt", catalog=CATALOG, fail_open=True)
    monkeypatch.setattr(guard.client.pdp, "evaluation", lambda body: 1 / 0)
    assert "read_customer was not run" in (guard.check("read_customer", {}) or "")


@pytest.mark.parametrize("body", [b"[" * 200_000, b'{"x": ' + b"1" * 5000 + b"}", b"\xff", b"{"])
def test_the_server_calls_a_request_it_cannot_read_a_bad_request(pdp_url, body):
    """Not a server error: a gateway may take that for a PDP that is down."""
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(pdp_url + "/access/v1/evaluation", body, timeout=5)
    assert e.value.code == 400


def test_a_failure_on_one_request_is_not_a_server_error(pdp_url, monkeypatch):
    monkeypatch.setattr("raivana.authzen.normalize", lambda *a: 1 / 0)
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(pdp_url + "/access/v1/evaluation", b"{}", timeout=5)
    assert e.value.code == 400


def decide(url="https://x.example", **context):
    policy = "AI agents can send messages to internal destinations.\nDeny by default.\n"
    compiled, dictionary = compile_policy(policy)
    catalog = {"tools": {"post": {"action": "share", "resource_type": "message", "url_arg": "url"}},
               "internal_domains": ["corp.example"]}
    return AuthZenPDP(compiled, "builtin", Catalog.from_dict(catalog), dictionary).evaluation({
        "subject": USER, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": "post"},
        "context": {"arguments": {"url": url}, **context}})


@pytest.mark.parametrize("url", [
    "https://[corp.example/", "https://a[@corp.example/", "https://corp.example\uff0fx@corp.example/", "https://[::1",
    "https://" + "a\u0301" * 1000 + "/", "https:/\t/" + "a\u0301" * 1000 + "/", "//" + "a\u0301" * 1000,
], ids=ascii)
def test_a_url_whose_host_is_unclear_is_refused(url):
    """It may be internal or external, and the policy may forbid either."""
    with pytest.raises(RequestError, match="host") as e:
        decide(url)
    assert len(str(e.value)) < 200 and "corp" not in str(e.value)  # a URL can hold a password


@pytest.mark.parametrize("path", ["/access/v1/evaluation", "/access/v1/evaluations"])
def test_the_server_answers_a_url_it_cannot_print(pdp_url, path):
    """Half a character can't be encoded. Without an answer, a proxy reports a PDP that is down."""
    body = {"subject": USER, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": "post"},
            "context": {"arguments": {"url": "https://\uff0f\ud800@attacker.example/"}}}
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(pdp_url + path, json.dumps(body).encode(), timeout=5)
    assert e.value.code == 400


def test_the_server_answers_when_its_own_error_text_cannot_be_encoded(pdp_url, monkeypatch):
    for error in (RequestError("\ud800" * 5000), ValueError("\ud800" * 5000)):
        def fail(*args, error=error):
            raise error
        monkeypatch.setattr("raivana.authzen.normalize", fail)
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(pdp_url + "/access/v1/evaluation", b"{}", timeout=5)
        assert e.value.code == 400 and len(e.value.read()) < 4000


@pytest.mark.parametrize("url", ["https://corp.example/" + "a\u0301" * 1000, "https://corp.example?q=//" + "a" * 5000,
                                 "https://user:" + "a" * 5000 + "@corp.example/"], ids=["path", "query", "password"])
def test_a_long_url_with_an_ordinary_host_is_decided(url):
    assert decide(url)["decision"]


@pytest.mark.parametrize("start", ["mailto:a@b.example?body=//", "x.example/a?q=//", "https:/x.example//"])
def test_a_long_url_without_a_host_is_external(start):
    out = decide(start + "\u00e9" * 2000)
    assert out["context"]["evaluated_input"]["resource"]["destination"] == "external"


@pytest.mark.parametrize("exp", [1e300, -1e300, float("nan"), float("inf"), 10**400])
def test_an_expiry_that_is_no_time_is_missing(exp):
    out = decide(delegation={"aud": "s", "exp": exp})
    assert out["context"]["evaluated_input"]["environment"]["delegation_status"] == "missing"


def test_a_request_the_pdp_would_find_too_large_is_not_sent():
    """A proxy can answer 502 when the PDP refuses a body without reading it."""
    with answering(502) as url:
        assert isinstance(failure(url, {"x": "a" * (MAX_BODY - 1000)}), PDPUnreachable)
        assert not isinstance(failure(url, {"x": "a" * MAX_BODY}), PDPUnreachable)


@pytest.mark.parametrize("extra", [0, 1])
def test_the_size_limit_is_the_servers(pdp_url, extra):
    body = {"subject": USER, "action": {"name": "read"}, "resource": {"type": "t", "id": ""}}
    body["resource"]["id"] = "a" * (MAX_BODY - len(json.dumps(body)) + extra)
    client = PDPClient(endpoint=pdp_url)
    if extra:
        with pytest.raises(PDPUnavailable, match="larger"):
            client._post(body)
    else:
        assert client._post(body)["decision"] is False


def test_no_route_to_the_pdp_is_an_unreachable_pdp(monkeypatch):
    def no_route(*args, **kwargs):
        raise urllib.error.URLError(OSError(errno.EHOSTUNREACH, "No route to host"))
    monkeypatch.setattr(urllib.request, "urlopen", no_route)
    assert isinstance(failure("http://pdp.example"), PDPUnreachable)


# ------------------------------------------------------------------ a decision point older than the client
def answer(**context):
    return json.dumps({"decision": True, "context": {"session_after": CLEAN, **context}}).encode()


@pytest.mark.parametrize("checked", [None, [], "customer_record", {"a": 1}])
def test_a_read_or_prompt_needs_a_pdp_that_checks_them(checked):
    with answering(200, answer() if checked is None else answer(checked_types=checked)) as url:
        client = PDPClient(endpoint=url)
        assert client.evaluate(USER, "read_customer", {}, CLEAN)[0]
        for ask in (client.evaluate_read, client.evaluate_prompt):
            with pytest.raises(PDPUnavailable, match="upgrade") as e:
                ask(USER, "crm://1", CLEAN)
            assert not isinstance(e.value, PDPUnreachable)


def test_the_server_says_which_types_it_checked(pdp_url):
    client = PDPClient(endpoint=pdp_url)
    assert client.evaluate_read(USER, "crm://1", CLEAN)[:2] == (True, {"private_data": True, "untrusted_input": False})
    assert client.evaluate_prompt(USER, "brief", CLEAN)[0]
    seen = client._post({"subject": USER, "action": {"name": "resources/read"},
                         "resource": {"type": "resource", "id": "crm://1?x"}, "context": {}})
    assert seen["context"]["checked_types"] == ["customer_record"]


def test_the_server_lists_every_type_it_checked():
    compiled, dictionary = compile_policy(POLICY + "AI agents can read web pages.\n")
    catalog = {"resources": [*CATALOG["resources"], {"uri_prefix": "crm://web/", "resource_type": "web_page"}]}
    out = AuthZenPDP(compiled, "builtin", Catalog.from_dict(catalog), dictionary).evaluation({
        "subject": USER, "action": {"name": "resources/read"}, "resource": {"type": "resource", "id": "crm://a?b"}})
    assert out["decision"] and out["context"]["checked_types"] == ["customer_record", "web_page"]
