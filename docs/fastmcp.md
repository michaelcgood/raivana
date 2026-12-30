# FastMCP middleware

`raivana.fastmcp_middleware.RaivanaMiddleware` checks each `tools/call` on a [FastMCP](https://github.com/PrefectHQ/fastmcp)
server against a raivana policy before the tool runs. It is most useful on a FastMCP proxy that mounts several MCP
servers, because that's where one session can reach a tool that reads private data, one that takes in untrusted
input, and one that sends data out.

```bash
pip install "raivana[fastmcp]"
```

FastMCP 4 needs Python 3.11 or later.

```python
from fastmcp.server import create_proxy
from raivana.fastmcp_middleware import RaivanaMiddleware

gateway = create_proxy({"mcpServers": {
    "crm": {"url": "http://127.0.0.1:9001/mcp"},
    "web": {"url": "http://127.0.0.1:9002/mcp"},
}})
gateway.add_middleware(RaivanaMiddleware(
    policy="policy.txt",
    catalog="catalog.json",
    tool_id=lambda name: name.replace("_", ".", 1),   # crm_query_customers -> crm.query_customers
))
```

`policy` is a plain-English policy and `catalog` maps tool ids onto it; see `raivana serve-authzen --help` and the
Kong demo's [policy](../integrations/kong-authzen/demo/policy.txt) and
[catalog](../integrations/kong-authzen/demo/catalog.json). To use a running decision point instead, pass
`endpoint="http://127.0.0.1:8080"` in place of `policy` and `catalog`.

A refused call raises `ToolError` with the policy's reason, and the tool doesn't run. If the decision point can't
be reached, the call is refused unless you pass `fail_open=True`.

## What counts as a session

The middleware remembers, per session, whether private data has been read and untrusted input taken in. It needs a
key that stays the same across the calls of one session.

FastMCP's `ctx.session_id` doesn't work for this. On MCP 2026-07-28 connections, which FastMCP's `Client` uses by
default, every request is its own connection and gets a new id. Taint keyed on it would never add up, and nothing
would ever be blocked.

The default `key` uses, in order:

1. the authenticated principal (the access token's client id and subject), when FastMCP auth is configured. All of
   that principal's sessions then share one record, which errs toward refusing. If your tokens carry no subject, all
   users of one OAuth client share a record too: have your token verifier set `subject`, or pass `key=`;
2. the negotiated session id of a handshake-era streamable-HTTP connection;
3. nothing, in which case the call is refused with a message saying to configure auth or pass `key=`.

For a stdio server, which serves one client per process, pass `key=process_key`. Otherwise pass a function of the
middleware context that returns something your application already knows, such as an agent run id:

```python
from raivana.fastmcp_middleware import RaivanaMiddleware, process_key

RaivanaMiddleware(policy="policy.txt", catalog="catalog.json", key=process_key)
```

Taint is recorded when a call is permitted, before the tool runs, so a call that fails or times out still counts.

## Keeping state outside the process

The default `MemorySessionStore` keeps state in memory for an hour after a session's last call, for at most 100,000
sessions; when full it refuses new sessions. To share state between processes, pass `store=` an object with two
methods:

```python
class SessionStore:
    def get(self, key: str) -> dict[str, bool]: ...                 # {"private_data": ..., "untrusted_input": ...}
    def add(self, key: str, after: dict[str, bool]) -> None: ...    # merge; never clear a flag
```

If `add` raises, the call is refused.
