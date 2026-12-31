# Raivana Agent Strategy

**Author:** michaelcgood · **Type:** agent strategy · **Source:** https://github.com/michaelcgood/raivana/tree/main/integrations/dify

An agent can read a customer's records, then fetch a web page an attacker wrote, then follow that page's instructions and post the records to the attacker's server. Each of those calls is fine by itself. Together they make the *lethal trifecta*: private data, untrusted input and a way to send data out.

This plugin adds one strategy, **FunctionCalling with Raivana**. It is Dify's official FunctionCalling strategy with one change: before each tool call runs, the plugin asks an [OpenID AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) decision point, normally [Raivana](https://github.com/michaelcgood/raivana), whether the call may run. The question includes what the run has done so far. A call the policy refuses is never run. The model gets the refusal as the tool's result and carries on.

The check happens in code, not in the prompt, so a model that has been talked into the call cannot get around it.

## Setup

### 1. Run a decision point

Install Raivana (Python 3.10 or later) and write a policy in plain English:

```bash
pip install raivana
```

`policy.txt`:

```text
AI agents can read customer records.
AI agents can fetch web pages.
AI agents can send messages to internal destinations.
AI agents can send messages to external destinations.
AI agents cannot send messages to external destinations if the session contains untrusted input and private data.
Deny by default.
```

Then write a catalog that maps your Dify tool names to what they do. Use the tool names as the Agent node shows them to the model.

`catalog.json`:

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

Start the server:

```bash
raivana serve-authzen --policy policy.txt --catalog catalog.json --host 0.0.0.0 --port 8080
```

The server must be reachable from the Dify plugin runtime. With Docker Compose, that is usually `http://host.docker.internal:8080` or the name of a service on the same network. The server has no authentication of its own. Keep it on a private network, or put it behind a proxy that checks a bearer token.

### 2. Use the strategy

1. Install this plugin.
2. In an Agent node, choose **Raivana › FunctionCalling with Raivana** as the agent strategy.
3. Add your tools and set the model, instruction and query as you would for FunctionCalling.
4. Set **Raivana decision point URL** to the server's base URL, for example `http://host.docker.internal:8080`.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| Raivana decision point URL | (required) | Base URL. Requests go to `/access/v1/evaluation` under it. |
| Bearer token | none | Sent as `Authorization: Bearer <token>`. |
| Subject ID | `dify-user` | The user the agent acts for, sent as `subject.id`. |
| Fail open | off | When off, a call is refused if the decision point is unreachable or gives an unusable answer. When on, calls run for the rest of the run, with a warning in the log, once the decision point is down: no connection, a timeout, or HTTP 502 to 504. A call that it rejects, for example one over 1 MiB, is refused either way, and so is every later call of that run. That also goes for a run whose conversation history has such a call. An agent can cause a timeout with a great many calls at once, so leave this off where the policy has to hold. |
| Decision timeout (seconds) | 3 | Timeout for each request to the decision point. |

The other settings (model, tools, instruction, query, context, files, maximum iterations, allowed tools) are the same as FunctionCalling.

## What the model sees when a call is refused

```text
Blocked by Raivana: http_post was not run. AI agents cannot send messages to external destinations if the session contains untrusted input and private data.
```

When the decision point cannot be reached and fail open is off:

```text
Raivana decision point unavailable, so http_post was not run: the decision point could not be reached: ...
```

## How the session is worked out

The decision point keeps no state. The plugin does:

- Every run starts with a clean session.
- Tool calls already in the conversation history are replayed first, in order. Each one counts as having run.
- Each permitted call's `context.session_after` becomes the next call's `context.session`.
- A refused call changes nothing.
- When the model asks for several calls in one turn, they are checked one at a time in the order given, so a later call sees the earlier ones.

## Limits

- Only tool calls made through this strategy are checked. Tool nodes elsewhere in a workflow are not.
- The plugin decides on the tool's name and arguments. What a tool does with them is up to the catalog you write.
- Requests carry the tool's arguments to the decision point. See [PRIVACY.md](PRIVACY.md).

## Development

```bash
pip install dify_plugin pytest raivana
python -m pytest tests
```

The end-to-end tests start a real `raivana serve-authzen` process; they are skipped when `raivana` is not on `PATH`. `strategies/function_calling.py`, `tool_allowlist.py` and `tool_response.py` are Dify's own files from `langgenius/dify-official-plugins` (Apache-2.0), vendored unchanged. A test pins their hashes.

The plugin is by Michael Carl Good, the author of Raivana.
