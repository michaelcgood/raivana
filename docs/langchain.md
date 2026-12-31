# Raivana middleware for LangChain agents

`RaivanaMiddleware` stops a LangChain agent from completing the lethal trifecta: sending data out after the
conversation has taken in both private data and untrusted input. Before each tool runs, it asks an
[OpenID AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) decision point whether the call may run in
this session. A refused call never runs. The agent gets an error `ToolMessage` with the policy's reason and carries
on.

Decisions are deterministic: a compiled plain-English policy, with no model call and no API key.

## Install

```bash
pip install "raivana[langchain]"
```

It needs LangChain 1.x and works with agents built by `create_agent`.

## Describe your tools and your policy

A catalog maps your tool names onto the policy's vocabulary. It also marks the tools that read private data
(`reads_private`) or take in untrusted input (`ingests_untrusted`). `url_arg` names the argument that holds a
destination URL, so the policy can tell internal destinations from external ones.

```json
{
  "internal_domains": ["example.internal"],
  "tools": {
    "query_customers": {"action": "read", "resource_type": "customer_record", "reads_private": true},
    "fetch_url": {"action": "fetch", "resource_type": "web_page", "url_arg": "url", "ingests_untrusted": true},
    "http_post": {"action": "share", "resource_type": "message", "url_arg": "url"}
  }
}
```

The policy is plain English:

```text
AI agents can read customer records.
AI agents can fetch web pages.
AI agents can send messages to internal destinations.
AI agents can send messages to external destinations.
AI agents cannot send messages to external destinations if the session contains untrusted input and private data.
Deny by default.
```

## Add the middleware

```python
from langchain.agents import create_agent
from raivana.langchain_middleware import RaivanaMiddleware

agent = create_agent(
    model,  # any chat model with tool calling
    tools=[query_customers, fetch_url, http_post],
    middleware=[RaivanaMiddleware(policy="policy.txt", catalog="catalog.json")],
)
```

With this policy, the agent can read customer records, fetch a web page, and post externally from a clean session.
Once it has done both of the first two, an external post is refused:

```text
Blocked by Raivana: http_post was not run. AI agents cannot send messages to external destinations if the session
contains untrusted input and private data.
```

The `ToolMessage` has `status="error"`, and its `artifact["raivana"]` holds the decision, the session flags and the
policy's reasons.

## Use a running decision point

To share one decision point between agents or services, run Raivana's AuthZEN server and point the middleware at it:

```bash
raivana serve-authzen --policy policy.txt --catalog catalog.json --port 8080
```

```python
RaivanaMiddleware(endpoint="http://127.0.0.1:8080")
```

Any AuthZEN 1.0 decision point works if its responses carry `context.session_after` with the `private_data` and
`untrusted_input` flags, as Raivana's do.

## How the session is worked out

The decision point keeps no state. Before each call, the middleware replays the tool calls the agent already made,
in order, and passes each response's `context.session_after` on as the next request's `context.session`. Every
earlier call counts as having run, including one whose result is missing. A call Raivana refused is refused again on
replay, so it adds nothing.

Calls the model asks for in one response are decided on the earlier history only. They run side by side, so none of
them can carry what another returns.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `policy` | | Plain-English policy file for the in-process decision point |
| `catalog` | Raivana's bundled catalog | Tool catalog, as a JSON file or a dict |
| `endpoint` | | Base URL of a running AuthZEN decision point. Give this or `policy` |
| `headers` | | Extra HTTP headers for `endpoint`, such as `Authorization` |
| `subject_id` | `langchain-user` | The user the agent acts for |
| `agent_id` | | Sent as `context.agent` |
| `context` | | Extra `context` members for every request, such as `approval` |
| `fail_open` | `False` | Run the tool when the decision point is down |
| `timeout` | `3.0` | Seconds for each call to `endpoint` |
| `engine` | `builtin` | In-process engine: `builtin`, `rego` or `cedar` |

## Failing closed

If the decision point cannot be reached, answers with an HTTP error, or answers without a boolean `decision` and
`context.session_after`, the call is refused and the agent is told why.

With `fail_open=True` the tool runs, and the middleware logs a warning, when the decision point is down: no connection, no
answer within `timeout`, or HTTP 502, 503 or 504 from a proxy in front of it. Any other failure still refuses the call,
because the request itself can cause it. For example, a request over 1 MiB is refused, or an agent could get around the policy
with a long argument.

`fail_open=True` still trades safety for availability: an agent that makes a great many calls at once, or large ones over a
slow link, can cause a timeout itself. Leave it off where the policy has to hold.

## Limits

- The session comes from the agent's own message history. Tools that move data without appearing there, such as
  a background job, are outside what it sees.
- Each check makes one decision per earlier tool call plus one for the call itself. In-process these run
  locally with no network call. With `endpoint`, each is one HTTP request.
- The catalog decides what counts as private data and untrusted input. A tool missing from it is refused when
  the policy ends with `Deny by default.`
