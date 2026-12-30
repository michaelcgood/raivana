# CrewAI hooks

`raivana.crewai_hooks.RaivanaCrewGuard` uses CrewAI's
tool-call hooks ([docs](https://docs.crewai.com)). Before a tool runs, it checks the call against a
raivana policy. Once a crew has read private data and taken in untrusted input, it refuses calls that would send data
out.

```bash
pip install raivana "crewai>=1.15.30"
```

```python
from raivana.crewai_hooks import RaivanaCrewGuard

guard = RaivanaCrewGuard(policy="policy.txt", catalog="catalog.json").install()
crew.kickoff()
```

CrewAI's hooks are global. An installed guard checks the tool calls of every crew and agent in the process, including
tools from `Agent(mcps=[...])`. CrewAI runs no hooks for its LangGraph and OpenAI Agents adapters, or for `available_functions`
passed to an `LLM` call, so the guard doesn't see those. `guard.uninstall()` removes it, and `with RaivanaCrewGuard(...):` installs it for one
block.

`policy` is a plain-English policy and `catalog` maps tool names onto it, marking the tools that read private data
(`reads_private`) or take in untrusted input (`ingests_untrusted`). See `raivana serve-authzen --help` and the Kong
demo's [policy](../integrations/kong-authzen/demo/policy.txt) and
[catalog](../integrations/kong-authzen/demo/catalog.json). To use a running decision point instead, pass
`endpoint="http://127.0.0.1:8080"` in place of `policy` and `catalog`.

A refused call doesn't run. CrewAI tells the agent the call was blocked, and the guard replaces that text with the
policy's reason. If the decision point can't be reached, the call is refused unless you pass `fail_open=True`.
An error in the guard itself, such as a `tool_id` function that raises, always refuses the call.

## How the session is tracked

Taint is kept per crew, or per agent for an agent run without a crew, for as long as that object lives. A crew that
read private data in one `kickoff()` is still tainted in the next, because what it read may be in its memory or
outputs. `guard.reset(crew)` clears it and `guard.session_for(crew)` shows it.

A call is counted when it is permitted, before it runs.

## Tool names

CrewAI prefixes the names of MCP tools with their server. The guard checks an MCP tool under the name the server gives
it, so the catalog uses the plain names (`query_customers`, not `<server>_query_customers`). `tool_id` maps names
further if your catalog uses different ones.

## Other options

`subject_id` sets the AuthZEN subject (default `crewai-user`). `context.agent` is the calling agent's role unless
you pass `agent_id`. `context` adds members such as `delegation` or `approval` to every request, and `headers` are
sent to `endpoint`.

CrewAI requires `mcp<2`, so install it in an environment of its own if you also use packages that need `mcp>=2`.
