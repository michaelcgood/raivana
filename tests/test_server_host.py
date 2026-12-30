"""`raivana serve` on this machine answers only requests addressed to this machine (DNS rebinding)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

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
