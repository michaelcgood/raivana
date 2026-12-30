"""The default key of raivana.fastmcp_middleware behind FastMCP's MultiAuth, which rewrites a token's client id."""

from __future__ import annotations

import pytest

pytest.importorskip("fastmcp", reason='pip install "raivana[fastmcp]" to run the FastMCP middleware tests')

import test_fastmcp_principal as principal  # noqa: E402
from fastmcp.server.auth import MultiAuth, RemoteAuthProvider  # noqa: E402

MODES = ["legacy", "2026-07-28"]


@pytest.fixture(autouse=True)
def behind_multiauth(monkeypatch):
    one = principal.Tokens
    monkeypatch.setattr(principal, "Tokens", lambda tokens: MultiAuth(verifiers=[one(tokens)]))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", principal.DIFFERENT)
def test_one_user_does_not_block_another(tmp_path, mode, who):
    assert principal.second_may_post(tmp_path, *principal.DIFFERENT[who], mode)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("who", principal.SAME)
def test_the_same_user_stays_refused(tmp_path, mode, who):
    assert not principal.second_may_post(tmp_path, *principal.SAME[who], mode)


@pytest.mark.parametrize("mode", MODES)
def test_an_empty_client_id_keeps_the_record(tmp_path, mode):
    first = {"client_id": "", "claims": {"sub": "alice", "iss": "https://a.example"}}
    second = {"client_id": "", "claims": {"sub": "alice", "iss": "https://b.example"}}
    assert not principal.second_may_post(tmp_path, first, second, mode)


@pytest.mark.parametrize("mode", MODES)
def test_one_multiauth_behind_another(tmp_path, mode, monkeypatch):
    inner = principal.Tokens
    monkeypatch.setattr(principal, "Tokens", lambda tokens: MultiAuth(server=RemoteAuthProvider(
        token_verifier=inner(tokens), authorization_servers=["https://a.example"], base_url="http://localhost")))
    first, second, other = ({"client_id": "app", "claims": {"sub": sub, "iss": iss}} for sub, iss in (
        ("alice", "https://a.example"), ("alice", "https://b.example"), ("bob", "https://a.example")))
    assert not principal.second_may_post(tmp_path, first, second, mode)
    assert principal.second_may_post(tmp_path, first, other, mode)
