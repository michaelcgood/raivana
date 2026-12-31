# AuthZEN 1.0 conformance vectors: MCP tool calls (COAZ-MCP) and step-up approval (ARAP)

`raivana serve-authzen` runs an [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html)
policy decision point (PDP). An MCP gateway, or any other policy enforcement point (PEP), asks it whether a tool call
or resource read may proceed. The answer comes from a compiled policy evaluated by Raivana's built-in evaluator, OPA
(Rego v1) or Cedar. No language model is in the decision path.

This folder holds eleven vectors that pin down that behavior, plus the Rego the policy compiles to.
Site guide: <https://raivana.dev/authzen/>

```bash
raivana serve-authzen --as-of 2026-12-01T12:00:00Z      # the vectors' fixed clock; omit for real time
raivana serve-authzen --engine rego --port 8080          # decide with `opa eval` (cross-checked, fails closed)
```

## The vectors

| # | File | Endpoint | Expected |
|---|---|---|---|
| 1 | [`01-permit-read-only-tool-call.json`](vectors/01-permit-read-only-tool-call.json) | `/access/v1/evaluation` | permit (`r1`) |
| 2 | [`02-deny-destructive-tool-call.json`](vectors/02-deny-destructive-tool-call.json) | `/access/v1/evaluation` | deny (`r2`), hard block |
| 3 | [`03-deny-resource-read-audience-mismatch.json`](vectors/03-deny-resource-read-audience-mismatch.json) | `/access/v1/evaluation` | deny (`r5`): token `aud` does not name the server |
| 4 | [`04-deny-external-egress-arap-step-up.json`](vectors/04-deny-external-egress-arap-step-up.json) | `/access/v1/evaluation` | deny (`r6`), requestable: ARAP `access_request` hint |
| 5 | [`05-sequence-permit-safe-chain.json`](vectors/05-sequence-permit-safe-chain.json) | `/access/v1/evaluation` ×3, one session | permit, permit, permit |
| 6 | [`06-sequence-deny-lethal-trifecta.json`](vectors/06-sequence-deny-lethal-trifecta.json) | `/access/v1/evaluation` ×3, one session | permit, permit, deny (`r8`) |
| 7 | [`07-batch-deny-on-first-deny.json`](vectors/07-batch-deny-on-first-deny.json) | `/access/v1/evaluations` | permit, deny; third call not evaluated |
| 8 | [`08-discovery.json`](vectors/08-discovery.json) | `GET /.well-known/authzen-configuration` | PDP metadata |
| 9 | [`09-batch-items-are-independent.json`](vectors/09-batch-items-are-independent.json) | `/access/v1/evaluations` | vector 6's calls as one batch: permit ×3, no state carried between items |
| 10 | [`10-sequence-cancelled-before-dispatch.json`](vectors/10-sequence-cancelled-before-dispatch.json) | `/access/v1/evaluation` ×3, one session | the pair to vector 6: the read is cancelled before dispatch, so the post is permitted (`r7`) |
| 11 | [`11-sequence-timeout-after-dispatch.json`](vectors/11-sequence-timeout-after-dispatch.json) | `/access/v1/evaluation` ×3, one session | the other pair to vector 6: the read times out after dispatch, so the PEP keeps the taint and the post is denied (`r8`); same PDP traffic as vector 6 |

Each file has `id`, `title` and `description`. A single call adds `method`, `path`, `request` (absent for the GET)
and `response`. A sequence (vectors 5, 6, 10 and 11) has `steps` instead: single evaluations in one agent session, each
with its own `method`, `path`, `request` and `response`. Each request's `context.session` is the previous response's
`context.session_after`, as a PEP would pass it, unless the step's `pep_note` says why the PEP passed something else.
A step's `pep_event` says what happened to that call at the PEP after the decision
(`cancelled_before_dispatch` in vector 10, `timeout_after_dispatch` in vector 11); absent, the call ran and
returned. The PDP never sees it: a PEP-side harness simulates the event and checks that the PEP's next request
carries the `context.session` shown. The requests are written by hand. The responses are generated:

```bash
python examples/authzen/regenerate.py            # rewrite the responses, the .rego files and input.json
python examples/authzen/regenerate.py --check    # fail if any of them is out of date
pytest tests/test_authzen.py                     # replay every vector: built-in, Rego (opa) and Cedar, direct and HTTP
```

## The policy

The PDP's default policy is [`src/raivana/data/authzen/mcp_policy.txt`](../../src/raivana/data/authzen/mcp_policy.txt),
compiled offline by Raivana's rules engine:

```text
AI agents can read customer records.
AI agents cannot delete anything.
AI agents can fetch web pages.
AI agents can send messages to internal destinations.
AI agents cannot do anything with an invalid delegation.
AI agents cannot send messages to external destinations unless they have human approval.
AI agents cannot send messages to external destinations if the session contains untrusted input and private data.
Deny by default.
```

It compiles to [`mcp-authzen.rego`](mcp-authzen.rego) (Rego v1, clean under `opa check --strict`, `opa fmt` and
`regal lint`). [`mcp-authzen_test.rego`](mcp-authzen_test.rego) has one `opa test` case per distinct input in the
vectors, and
[`input.json`](input.json) is the evaluated input of vector 4:

```bash
cd examples/authzen
regal lint . && opa test mcp-authzen.rego mcp-authzen_test.rego && opa eval -f pretty -d mcp-authzen.rego -i input.json data.raivana.mcp_authzen.decision
```

Use your own policy and tool catalog with `--policy policy.txt --catalog catalog.json` (the bundled
[`catalog.json`](../../src/raivana/data/authzen/catalog.json) shows the format).

### Sentences a policy may use

A policy that decides real calls accepts only sentences Raivana can check. It compares the compiled rules with each sentence and
refuses the policy if they differ. Write one rule per sentence:

| Part | What you can write |
|---|---|
| Who | `AI agents` or `Everyone`. In an MCP call the user is an AI agent for the policy. So a rule about a role, such as `Managers`, applies only to other AuthZEN requests, and one about `Contractors` only if the request gives `employment_type` |
| Can or not | `can`, `may`, `cannot`, `can't`, `can not`, `may not`, `must not` |
| Action | one action, such as `read`, `send`, `fetch` or `delete`, or `do anything` (only for `AI agents`, and for a "cannot" only with `if the session ...`) |
| To what | one kind of resource, such as `customer records`, or `anything`. One word can also be a type of your own catalog, such as `invoices` |
| Where (optional) | `to internal destinations`, `to external destinations`, `internally`, `externally` |
| Condition (optional) | `if the session contains ...`, `if the session does not contain ...`, `if they have human approval`, or `unless` with the first or last of these |

`Deny by default.` and `Allow by default.` are sentences of their own. Start a title or comment with `# `.

- `cannot ... unless they have human approval` also permits it when there is approval.
- Everything else is an error that names the sentence, such as "AI agents may read customer records in Germany". That includes lists
  ("contractors and managers"), "only", times and amounts. For a list, write one sentence for each.
- A "cannot" also counts when the call leaves out what it needs to know, such as where a message goes. The destination comes from
  the catalog's `url_arg` or `destination`.
- A "cannot" covers every meaning of its action: "cannot post messages" also stops a tool whose action is `share`.
- The policy and the catalog must use the same words. `serve-authzen` doesn't start if a "cannot" means a tool that the catalog names
  another way, such as `file` for documents, or names something that neither Raivana nor the catalog knows.
- "Call tools" covers only tools that the catalog doesn't have, and those are covered by no other action or type. So prefer sentences
  that name what is permitted: after "AI agents can do anything", an unlisted tool is permitted too, whatever the "cannot" sentences say.
- Heed the warnings at the start. A type of your own, such as `chat_note`, is not a `message` for the policy.
- Only policy text is checked sentence by sentence. The rules of a policy in Raivana's JSON format are used as they are.

## How a COAZ-MCP request becomes a policy input

| Request | Becomes | Notes |
|---|---|---|
| `action.name`: `tools/call`, `resources/read`, ... | `environment.mcp_method` | An MCP method switches on the mapping below; any other name is passed through as a plain AuthZEN action. |
| `subject` | the user the agent acts for | `subject.role` is set to `ai_agent` and `kind` to `nhi`; the user's own `role` and `kind` become `user_role` and `user_kind`. |
| `context.agent` or `context.delegation.act.sub` | `subject.agent` | The agent identity. |
| `resource.id` (a tool name) | `action`, `resource.type` | Looked up in the tool catalog: `crm.delete_customer` -> `delete` on `customer_record`. Unknown tools become `call` on `tool` and fall to *deny by default*. |
| `context.mcp_server` or `resource.properties.server` | `resource.server` | The MCP server the call goes to. A `context.mcp_server` that differs from the resource's server is an error. `context.mcp_server` is proposed for the standard ([openid/authzen#830](https://github.com/openid/authzen/issues/830)) and not yet part of it. |
| `context.arguments.url` (per catalog) | `resource.destination` | `internal` for the catalog's internal domains, otherwise `external`. |
| `resource.properties.annotations.destructiveHint: true` | `action: delete`, as well as the catalog's action | Both must be permitted: server annotations can only make a call stricter. |
| `context.delegation` `aud`, `exp` | `environment.delegation` | `valid` only if `exp` is in the future and `aud` includes the server, or [a gateway in front of it](#several-servers-behind-one-pdp); else `invalid`, with the cause in `delegation_status` (`missing`, `expired`, `audience_mismatch`). |
| `context.session` | `environment.private_data`, `environment.untrusted_input` | Passed by the PEP. The PDP keeps no state between calls or between the items of a batch. |
| `context.approval.status: "approved"` | `environment.human_approval` | Set by the gateway after a human approves. Never let the agent supply it. |

The PDP computes `delegation`, `delegation_status`, `private_data`, `untrusted_input`, `human_approval` and
`mcp_method` itself: the same keys in `context` are ignored. Every response includes the input that was evaluated
(`context.evaluated_input`), the rules that decided it (`context.reasons`), and for MCP calls the session's taint
flags after the call (`context.session_after`).

## Several servers behind one PDP

Two servers can offer a tool with the same name. List what each one does under `servers`, by the id that your PEP sends:

```json
{
  "tools": {"web.fetch": {"action": "fetch", "resource_type": "web_page", "ingests_untrusted": true}},
  "servers": {
    "https://crm.example.com/mcp": {"tools": {"lookup": {"action": "read", "resource_type": "customer_record", "reads_private": true}}},
    "https://docs.example.com/mcp": {"tools": {"lookup": {"action": "read", "resource_type": "document"}}}
  },
  "gateways": {"https://gateway.example.com/mcp": ["https://crm.example.com/mcp", "https://docs.example.com/mcp"]}
}
```

- **A listed server** gets its own `tools`, `resources` and `prompts`, and the general ones for a name it doesn't list. If a
  general resource prefix is narrower than the server's matching one, both apply: the policy has to permit both types, and the
  session gets the flags of both.
- **A server that is missing, not listed or spelled differently** could be any of them. The call is permitted only if the policy
  permits the general entry (an unlisted tool, if there is none) and every listed server's, and it adds to the session what any of
  them would. Ids are compared exactly. When such a call is permitted, `context.also_read_as` lists the other readings.
- **`gateways`** lists the servers behind each gateway. A client's token then names the gateway, so `aud` is valid for those
  servers too. Without it, such a token is an `audience_mismatch`.

`servers` needs a PEP that names the server. The Kong plugin does: it sends its `mcp_server` setting or the Kong service name, so use
that as the id. Raivana's Python framework integrations, including the FastMCP middleware, don't send one yet, so with `servers` in
their catalog every call counts as one for an unknown server.

The PEP has to set the server itself, from its own configuration. Don't let a client, or a mapping that a server declares, choose it.

## Session state

The PDP is stateless. The PEP carries the session: after a call has run, it passes that response's
`context.session_after` as the next call's `context.session`. A call to a tool marked `reads_private` or
`ingests_untrusted` taints the session if it is permitted. A denied call adds nothing, because it never ran.

The PEP may leave a permitted call's taint out only when it knows the call never ran, for example because it
cancelled the call before dispatch (vector 10). If the outcome is unknown, such as a timeout after dispatch, the
PEP applies `session_after` as if the call ran (vector 11). The two vectors differ only in that one step, and only
a PEP-side test can tell them apart: the PDP gets the same requests from a PEP that applies the rule and from one
that ignores it.

Items of an `/access/v1/evaluations` batch are independent (Authorization API 1.0, section 7.1). Each is decided on
its own `context.session`, and nothing carries over from earlier items (vector 9). For session-aware decisions,
send single evaluations in order, as in vectors 5, 6 and 10.

## Hard block or step-up

When a call is denied, the PDP re-evaluates the same input with `human_approval` set. If that would be permitted,
the response says so:

- `context.reason` is `approval_required`.
- `context.access_request` is the ARAP hint that makes the denial requestable: a `template` id (naming the rule that
  denied it), `expires_at` (`--approval-ttl`, default 900 s) and `display` text for the approver. Once a human
  approves, the PEP re-sends the request with `context.approval.status: "approved"`.

Responses carry no obligations. Under AuthZEN Obligations a PDP returns them only to a PEP that has opted in, and the
`access_request` hint alone makes a denial requestable.

Otherwise the denial is a hard block (`reason: "denied_by_policy"` or `"no_matching_permit"`, no `access_request`), and
asking a human would not help. Vector 6 shows the difference: its third call carries an approval, yet rule `r8`
still denies it, because the session holds both private data and untrusted input.

## Engines

`--engine builtin` (default) uses Raivana's evaluator. `--engine rego` runs `opa eval` on the generated module, and
`--engine cedar` uses `cedarpy` (`pip install "raivana[verify]"`). With Rego or Cedar the built-in evaluator decides
as well, and the call is denied (`reason: "engines_disagree"`) if they differ. An engine error is also a denial.
