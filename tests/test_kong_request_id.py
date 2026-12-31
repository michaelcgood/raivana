"""The Kong plugin with a proxy between it and the PDP: a client's X-Request-ID must not turn a refusal into a 502."""

from __future__ import annotations

from typing import Any

import pytest
from test_kong_authzen_plugin import CONSUMER, Lua, deny, tools_call

NGINX_BUFFER = 4096  # nginx answers 502 when a reply's header is larger than proxy_buffer_size


def run(rid: str | None, **conf: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """One refused call. The PDP repeats X-Request-ID as it came, as serve-authzen did up to 0.3.20."""
    lua = Lua()
    lua.mock.enable_dict("raivana_authzen")
    sent: dict[str, Any] = {}

    def new_client() -> Any:
        def request_uri(_self: Any, _url: str, opts: Any) -> Any:
            sent.update(lua.to_py(opts["headers"], None))
            if len(sent.get("X-Request-ID", "")) + 200 > NGINX_BUFFER:
                return lua.rt.table_from({"status": 502, "body": "<html>502 Bad Gateway</html>"})
            status, answer = deny({})
            return lua.rt.table_from({"status": status, "body": lua._encode(lua.to_lua(answer, None), None)})

        return lua.rt.table_from({"set_timeout": lambda _self, _ms: None, "request_uri": request_uri})

    lua.rt.eval('require("resty.http")').new = new_client
    headers = {"Mcp-Session-Id": "s1"} | ({"X-Request-ID": rid} if rid is not None else {})
    r = lua.access(lua.conf(mcp_server="web", **conf), consumer=CONSUMER, headers=headers,
                   json=tools_call("post", {"url": "https://example.net"}))
    return r, sent


@pytest.mark.parametrize("fail_open", [False, True])
def test_a_long_request_id_does_not_get_a_refused_call_through(fail_open):
    r, sent = run("x" * 6000, fail_open=fail_open)
    assert r["exit"] is not None and r["exit"]["status"] == 403
    assert "X-Request-ID" not in sent


@pytest.mark.parametrize("rid", ["", "x" * 201, "a b", "a\tb", "a\x01b", "a\x7fb", "caf\xe9"])
def test_an_unusual_request_id_is_not_forwarded(rid):
    r, sent = run(rid, fail_open=True)
    assert r["exit"]["status"] == 403
    assert set(sent) == {"Content-Type", "Accept"}


@pytest.mark.parametrize("rid", ["req-9", "9f1c2d3e-0000-4000-8000-1234567890ab", "x" * 200])
def test_a_normal_request_id_is_forwarded(rid):
    assert run(rid)[1]["X-Request-ID"] == rid
