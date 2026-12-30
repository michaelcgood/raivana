"""`raivana serve` on this machine answers only requests addressed to this machine (DNS rebinding)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from raivana._local_http import listens_locally  # noqa: E402
from raivana.server import only_from_this_machine  # noqa: E402


@pytest.mark.parametrize("host,status", [
    ("127.0.0.1:8000", 200), ("localhost:8000", 200), ("LOCALHOST", 200), ("[::1]:8000", 200),
    ("attacker.example", 400), ("attacker.example:8000", 400), ("127.0.0.1.attacker.example", 400),
    ("localhost.attacker.example:8000", 400), ("[::1].attacker.example", 400), ("", 400)])
def test_host(host, status):
    app = FastAPI()
    app.get("/")(lambda: "ok")
    only_from_this_machine(app)
    assert TestClient(app).get("/", headers={"host": host}).status_code == status


@pytest.mark.parametrize("host,local", [("127.0.0.1", True), ("LOCALHOST", True), ("127.0.0.2", True), ("::1", True),
                                        ("0:0:0:0:0:0:0:1", True), ("0.0.0.0", False), ("::", False), ("192.0.2.1", False)])
def test_every_spelling_of_this_machine_counts(host, local):
    assert listens_locally(host) is local


@pytest.mark.parametrize("host,own,status", [("127.0.0.1", "127.0.0.1", 400), ("LOCALHOST", "LOCALHOST", 400),
                                             ("127.0.0.2", "127.0.0.2:8000", 400), ("0.0.0.0", "192.0.2.1", 200)])
def test_serve_turns_the_check_on(monkeypatch, host, own, status):
    pytest.importorskip("uvicorn")
    from click.testing import CliRunner

    import raivana.server
    from raivana.cli import main

    ran = {}
    app = FastAPI()
    app.get("/")(lambda: "ok")
    monkeypatch.setattr(raivana.server, "app", app)
    monkeypatch.setattr("uvicorn.run", lambda served, **kw: ran.update(app=served))
    assert CliRunner().invoke(main, ["serve", "--host", host]).exit_code == 0
    client = TestClient(ran["app"])
    assert client.get("/", headers={"host": own}).status_code == 200
    assert client.get("/", headers={"host": "attacker.example"}).status_code == status


def test_the_decision_server_checks_too():
    import http.client
    import socket
    import threading

    from raivana.authzen import AuthZenPDP, Catalog, load_policy, make_server

    policy, dictionary = load_policy(None)
    pdp = AuthZenPDP(policy, "builtin", Catalog.load(None), dictionary)
    httpd = make_server(pdp, port=0)
    pdp.base_url = "https://pdp.example"
    assert httpd.local
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        def status(host, method="GET", path="/.well-known/authzen-configuration", body=None):
            c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
            c.request(method, path, body, {"Host": host})
            return c.getresponse().status
        assert [status(h) for h in ("127.0.0.1:1", "pdp.example", "attacker.example")] == [200, 200, 400]
        pdp.base_url = "pdp.example"
        assert status("pdp.example") == 200
        with socket.create_connection(httpd.server_address[:2], timeout=10) as s:  # no Host at all
            s.sendall(b"GET /.well-known/authzen-configuration HTTP/1.0\r\n\r\n")
            assert b" 200 " in s.recv(100)
        assert status("attacker.example", "POST", "/access/v1/evaluation", "{}") == 400
    finally:
        httpd.shutdown()
        httpd.server_close()
