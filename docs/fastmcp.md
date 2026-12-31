# FastMCP middleware

`raivana.fastmcp_middleware.RaivanaMiddleware` checks each `tools/call`, `resources/read` and `prompts/get` on a [FastMCP](https://github.com/PrefectHQ/fastmcp)
server against a raivana policy before it runs. It is most useful on a FastMCP proxy that mounts several MCP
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

## Resources and prompts

A resource or a prompt can hold private data or untrusted input too. List yours in the catalog, resources by the start
of their URI and prompts by name:

```json
"resources": [
  {"uri_prefix": "crm://customers/", "resource_type": "customer_record", "reads_private": true},
  {"uri_prefix": "news://", "resource_type": "web_page", "ingests_untrusted": true}
],
"prompts": {
  "account_brief": {"resource_type": "customer_record", "reads_private": true},
  "code_review": {}
}
```

Use the URIs and names that your gateway lists. On a server mounted with a namespace, `crm://customers/7` becomes
`crm://sales/customers/7`.

The policy has to permit reading that type, for example "AI agents can read customer records." A prompt without a
`resource_type` has the type `prompt` ("AI agents can read prompts."), and so does one that isn't listed. An unlisted
resource has the type `mcp_resource`. A policy that denies by default refuses both, so list MCP Apps screens (`ui://`),
Skills (`skill://`) and plain documentation as well.

The first matching prefix decides whether a resource may be read. What a read adds to the session is stricter, because
servers can read one URI in different ways and the middleware doesn't guess:

- An ordinary URI counts as its entry, and as every entry inside that one. With entries for `files://` and
  `files://hr/`, any `files://` read counts as a `files://hr/` read. List `files://docs/` and `files://hr/` instead to keep
  them apart.
- Any other URI counts as every entry with the same scheme, and the policy has to permit them all. That is a URI that isn't
  listed, or that has anything besides letters, digits, `.`, `_`, `~`, `-` and single slashes after `://`, or a segment of
  only dots. Percent-encoding (also of a space in a file name), a query and a port are examples.
- An entry that is written in one of those ways itself counts for every read of its scheme.

Write local files as `file:///srv/docs/` or `file:///C:/docs/`. An entry that starts with `file:/srv` or `file://localhost/`
counts for every `file:///` read.

A `create_proxy` with several servers rewrites these: `file:///srv/docs/a` on the server `files` becomes
`file://files//srv/docs/a`. The double slash makes that an unusual URI, so every such read counts as all `file:` entries, and
public and private folders can't be kept apart. Offer one of them under another scheme, or through a tool.

This keeps the session's record safe. It doesn't make the policy an access control for resources: to keep a user from
reading one, use FastMCP's `auth=` on it. A read is also not treated as sending data out, so if an agent can choose the
address a resource fetches, offer it as a tool with a `url_arg`. Completions are not checked.

## Order of middleware

Add Raivana's middleware before any that can answer without calling the next one, such as FastMCP's `ResponseCachingMiddleware`.
Behind a cache it doesn't see the reads and calls that the cache answers, so they aren't recorded.

## Mounted servers

What a tool of a mounted server asks for with `ctx.read_resource`, `ctx.get_prompt` or `ctx.fastmcp` runs on that
server, so the gateway's middleware doesn't see it. Do one of these:

- add the same middleware object to the mounted server too: `child.add_middleware(raivana)`. It then sees the
  server's own names, without the namespace;
- give the tool every flag that applies to what it can reach. A tool that can also send data out can't be described
  this way.

A server behind `create_proxy` runs elsewhere, so only the last applies to it.

## Refusals

A refused call raises `ToolError` with the policy's reason, and the tool doesn't run. A refused read raises
`ResourceError`, and a refused prompt `PromptError`. If the decision point can't
be reached, the call is refused unless you pass `fail_open=True`. That covers a decision point that is down: no connection, no
answer within `timeout`, or HTTP 502, 503 or 504. A request that it rejects, for example one over 1 MiB, is always refused. An
agent can still cause a timeout with a great many calls at once, so leave it off where the policy has to hold.

With `endpoint=`, reads and prompts need a `raivana serve-authzen` that is at least as new as the middleware. An older one
doesn't check them the same way, so they are refused. Upgrade it first.

## What counts as a session

The middleware remembers, per session, whether private data has been read and untrusted input taken in. It needs a
key that stays the same across the calls of one session.

FastMCP's `ctx.session_id` doesn't work for this. On MCP 2026-07-28 connections, which FastMCP's `Client` uses by
default, every request is its own connection and gets a new id. Taint keyed on it would never add up, and nothing
would ever be blocked.

The default `key` uses, in order:

1. the authenticated principal (the access token's client id and subject), when FastMCP auth is configured. All of
   that principal's sessions then share one record, which errs toward refusing. If your tokens carry no subject, all
   users of one OAuth client share a record too: have your token verifier set `subject`, or pass `key=`.
   The `sub` claim comes before the token's `subject` field, and the issuer is not used. A user whose client id changes,
   or whose tokens carry a subject only some of the time, gets more than one record, so keep both stable;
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
