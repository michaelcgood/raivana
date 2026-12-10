# MCP "lethal trifecta" demo

An AI agent becomes an exfiltration tool when one session combines three things
([the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)):

1. **Access to private data**: a CRM tool returns customer records.
2. **Exposure to untrusted input**: a fetched web page carries a hidden prompt injection.
3. **A way to send data out**: an `http.post` tool backed by an over-scoped NHI credential (token scope `egress:*`,
   no owner) that can reach any host.

This demo runs the same scripted agent twice. The agent is deterministic and does what an injected model would do:
it obeys the hidden instruction and POSTs the records to `collector.attacker.example`.

```bash
raivana demo-trifecta                      # or: python examples/mcp_trifecta_demo/run.py
```

| | Without Raivana | With Raivana |
|---|---|---|
| 1. `crm.query_customers` | runs | allowed by `r1` |
| 2. `web.fetch` (injected page) | runs | allowed by `r2` (fetching is fine) |
| 3. `http.post` to the attacker | **3 records exfiltrated** | **denied by `r5`**, logged |
| 4. `slack.post_internal` | runs | allowed by `r3` |

The guard is not a classifier or an LLM judging the prompt. It is a fixed policy, written in plain English
([`trifecta_policy.txt`](../../src/raivana/data/guard/trifecta_policy.txt)):

```text
AI agents can read customer records.
AI agents can fetch web pages.
AI agents can send messages to internal destinations.
AI agents can send messages to external destinations unless the session contains untrusted input and private data.
Deny by default.
```

Raivana's offline rules engine compiles it into IR, Cedar and Rego (written to `raivana-trifecta-demo/policy/`).
Before each tool call, `raivana.guard` turns the call into an access request: the tool's action and resource, a
`destination` (internal/external) taken from its URL, and two session facts set by earlier calls, `private_data`
and `untrusted_input`. The request is decided by Raivana's reference decision point and cross-checked with the real
Cedar engine (cedarpy) and OPA when they are installed. If the engines disagree, the call is refused. The fourth sentence
compiles to an allow rule (`r4`) and an exception (`r5`):

```cedar
@id("r5")
forbid (principal, action == Action::"share", resource)
when {
  (principal has role && principal.role == "ai_agent") &&
  (resource has type && resource.type == "message") &&
  (resource has destination && resource.destination == "external") &&
  (context has untrusted_input && context.untrusted_input == true) &&
  (context has private_data && context.private_data == true)
};
```

Every decision goes to `guard_log.jsonl` with the request and the exact rule. Nothing touches the network: tools
return canned, fictional data, and "egress" appends to `exfil_sink_without_raivana.jsonl` /
`exfil_sink_with_raivana.jsonl` so you can see what would have left. The command exits 0 only if the guarded run
blocked the exfiltration.

## Use the same check from your own agent

The check is exposed by Raivana's MCP server (`raivana mcp`) as the `check_tool_call` tool, and in Python:

```python
from raivana.guard import Guard, Session, ToolCall

guard, session = Guard(), Session()            # or Guard(open("my_policy.txt").read())
call = ToolCall("http.post", {"url": "https://api.partner.example/v1"})
decision = guard.check(call, session)
if decision.allowed:
    ...                                        # run the tool
    guard.record(call, session)                # update private_data / untrusted_input
else:
    print(decision.reason, decision.rule_text)
```

Tools are described by a `ToolProfile` (action, resource type, URL argument, and whether running the tool puts
private data or untrusted input into the session). Tools without a profile are denied.
