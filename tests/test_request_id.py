"""serve-authzen repeats X-Request-ID in its reply only when no proxy in between could trip over it."""

from __future__ import annotations

import http.client
import json
import threading

import pytest
from test_authzen import ENGINES, REGEN

from raivana.authzen import make_server


@pytest.fixture(scope="module")
def server():
    httpd = make_server(REGEN.make_pdp(ENGINES[0]), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def ask(port: int, rid: str, method: str = "POST", path: str = "/access/v1/evaluation") -> http.client.HTTPResponse:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, json.dumps({}) if method == "POST" else None, {"X-Request-ID": rid})
        r = conn.getresponse()
        r.read()
        return r
    finally:
        conn.close()


@pytest.mark.parametrize("rid", ["req-7", "9f1c2d3e-0000-4000-8000-1234567890ab", "Root=1-67891233-abcdef012345678912345678", "x" * 200])
def test_a_normal_request_id_is_repeated(server, rid):
    assert ask(server, rid).getheader("X-Request-ID") == rid


@pytest.mark.parametrize("rid", ["x" * 201, "x" * 6000, "a\tb", "a\x01b", "a\x7fb", "caf\xe9", "a\r\n b"])
@pytest.mark.parametrize("method,path", [("POST", "/access/v1/evaluation"), ("POST", "/nowhere"),
                                         ("GET", "/.well-known/authzen-configuration")])
def test_a_request_id_that_could_break_the_reply_is_left_out(server, rid, method, path):
    r = ask(server, rid, method, path)
    assert r.status in (200, 400, 404)
    assert r.getheader("X-Request-ID") is None
    assert len(str(r.headers)) < 1000
