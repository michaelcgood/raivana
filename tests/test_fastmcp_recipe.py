"""The middleware recipe in docs/fastmcp.md, run as written on the page, over HTTP."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

pytest.importorskip("fastmcp", reason='pip install "raivana[fastmcp]" to run the FastMCP middleware tests')

from fastmcp import Client  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier  # noqa: E402
from fastmcp.utilities.tests import run_server_async  # noqa: E402

PAGE = Path(__file__).parents[1] / "docs" / "fastmcp.md"
CUSTOMER = ("read_customer", {"id": "1"})
TICKET = ("read_ticket", {"id": "1"})
MAIL = ("send_email", {"to": "a", "body": "b"})


@pytest.fixture(params=["legacy", "2026-07-28"])
def mode(request) -> str:
    return request.param


@pytest.fixture
def mcp():
    blocks = re.findall(r"```python\n(.*?)```", PAGE.read_text(encoding="utf-8"), re.S)
    (code,) = [b for b in blocks if "class ExfiltrationGuard" in b]
    page: dict = {"__name__": "recipe"}
    exec(compile(code, str(PAGE), "exec"), page)
    mcp = page["mcp"]
    mcp.auth = StaticTokenVerifier({u: {"client_id": "app", "sub": u, "scopes": []} for u in ("alice", "bob")})

    @mcp.tool
    def unlabelled() -> str:
        return "x"

    @mcp.tool(tags={"private", "outbound"})
    def update_crm() -> str:
        return "ok"

    @mcp.tool(tags={"untrusted"})
    def broken_read() -> str:
        raise RuntimeError("late failure")

    return mcp


def play(mcp, mode: str, *steps) -> list[str]:
    """Run (user, (tool, args)) steps, each on its own connection. "ok", or the error text."""
    async def go() -> list[str]:
        out = []
        async with run_server_async(mcp) as url:
            for user, (name, args) in steps:
                async with Client(url, auth=user, mode=mode) as c:
                    try:
                        await c.call_tool(name, args)
                        out.append("ok")
                    except ToolError as e:
                        out.append(str(e))
        return out
    return asyncio.run(go())


def test_refuses_the_send_for_that_user_only(mcp, mode):
    *before, last, bob = play(mcp, mode, ("alice", CUSTOMER), ("alice", MAIL), ("alice", TICKET), ("alice", MAIL),
                              ("bob", MAIL))
    assert before == ["ok"] * 3
    assert "private and untrusted" in last
    assert bob == "ok"


def test_labels_of_the_called_tool_count(mcp, mode):
    ticket, crm = play(mcp, mode, ("alice", TICKET), ("alice", ("update_crm", {})))
    assert ticket == "ok" and "private and untrusted" in crm


def test_a_failed_read_counts(mcp, mode):
    _, broken, mail = play(mcp, mode, ("alice", CUSTOMER), ("alice", ("broken_read", {})), ("alice", MAIL))
    assert broken != "ok" and "private and untrusted" in mail


def test_unlabelled_tool_and_missing_user_are_refused(mcp, mode):
    assert "no data-flow label" in play(mcp, mode, ("alice", ("unlabelled", {})))[0]
    mcp.auth = None
    assert "no authenticated user" in play(mcp, mode, (None, MAIL))[0]
