# Changelog

## Unreleased

- The Claude plugin's hook command passes `claude plugin validate --strict` again. The hook does the same as before.

## 0.3.24 - 2026-12-31

- **Security: a live policy accepts only sentences that Raivana can check.** Your own policy text could permit more than it said, with no
  warning: "AI agents can’t read messages" with a curly apostrophe permitted it, "AI agents may read customer records in Germany"
  permitted reading all of them, "Do not share messages externally" was skipped, and "AI agents cannot send anything if the session
  contains private data" never blocked anything. This affects policy text in `serve-authzen`, in
  the framework integrations' `policy=` and in `Guard`, not the bundled policies. A sentence must now have one of the forms in
  `examples/authzen/README.md`, and Raivana checks that the compiled rules decide exactly what it says. Any other sentence is an
  error that names it and lists the forms. **Many policies need rewording before they load again:** write one rule per sentence, and
  start a title or comment with `# `. Lists of people or things, times, amounts, "only" and "in production" are no longer accepted.
  `raivana translate` still accepts them, and warns when it left out a word that could matter.
- **Security: "internally" and "externally" are now read as the destination.** "AI agents may share messages internally" permitted
  sharing anywhere. This also changes denials: "must not share messages externally" refused all sharing, and now permits internal
  destinations if another sentence does.
- **Security: `serve-authzen` and `Guard` count a denial when the call leaves out a fact it needs**, or gives one that can't be read, about
  the resource or the environment. Raivana skipped "cannot send messages to external destinations" if the URL was missing or not
  text. If another sentence permitted the call, it ran. An MCP call can no longer name its own `destination` in the resource's
  properties. The policy tester and exported Rego and Cedar don't have this check.
- **Security: a "cannot" covers every meaning of its action.** "AI agents cannot post messages" didn't stop a tool whose catalog action is
  `share`, if another sentence permitted the call.
- **Security: `serve-authzen` and `Guard` don't start if a "cannot" means an item in the catalog but would miss it**, and another
  sentence permits that item. Such a denial never applied: "cannot delete documents" with the catalog type `file`, "cannot send
  messages" with the action `Send` or the type `notification`, or "cannot call tools", which covers only tools the catalog doesn't
  have. The same goes for an action the policy language doesn't have, such as `read_write`. The error says what to use.
  `serve-authzen` also refuses a "cannot" about a word that neither Raivana nor the catalog knows; `Guard` warns.
- **Both warn about a "cannot" that may cover less than you expect:** next to a type of your own, if it stops nothing the
  catalog has, for a kind of user that an MCP call doesn't give (`Guard` refuses it), and in a policy that also permits tools that
  are not in the catalog.
- **Security: a tool that its MCP server marks as destructive must be permitted as "delete" and as what the catalog says.** The mark
  replaced the catalog's action, so "cannot send anything" didn't stop such a tool if the policy permits deleting.
- **Security: "cannot read" also stops tools whose action is `fetch`**, and "cannot write" those whose action is `create`.
- **Security: a session flag that is not true or false is an error.** `serve-authzen` read `"private_data": "true"` as no private data. It
  now answers HTTP 400.
- **Security: a project's own `python3` no longer runs in place of the guard** in the Claude Code plugin and the Gemini CLI extension. Both
  start `python3` from `PATH`. With a project's virtual environment first on it, for example an active one, the project's file ran
  instead, and it could let every call through. They now start the system's own Python 3.9 or later, from
  folders such as `/usr/bin` and `/opt/homebrew/bin`, whatever `PATH` says. Without one they use `PATH`, but leave out the folders of
  the project, its repository and its worktrees. If no `python3` can run the guard, the call is blocked with a message. On Windows without Git
  Bash, and in Gemini CLI on Windows, the hook still takes the first one on `PATH`.
- **Security: Python starts the guard in isolated mode** (`-I -S`) in the plugin, the extension, `raivana guard install` and
  `raivana hook export`. With `PYTHONPATH=src`, for example, Python ran a `sitecustomize.py` from the project's `src` folder before the
  guard, and that file could end it. **Run `raivana guard install` again**, and `raivana hook export ... --install` if you use it;
  `raivana guard status` shows an older entry as out of date. The hook of `--scope project` is unchanged: its script is in the project,
  so whoever can change the project can change the guard.
- **Security: `raivana guard install` and `guard status` warn about it for `--scope project`.** Those hooks start plain `python3` too. They
  reported no problem if a good one came later on `PATH`, although the shell starts the first.
- **The Claude plugin's `/raivana:scan` and `/raivana:sync` need `raivana` installed.** They no longer download it with `uvx`. The
  hook still needs only `python3`. The plugin's README has the install and upgrade commands.
- **Linux packages.** Each GitHub release now has a `.deb` and an `.rpm` for x86-64 and arm64, with their own Python.

## 0.3.23 - 2026-12-31

- **Security: a URL whose host is unclear is refused.** `https://evil.example\@localhost/` counted as internal, because Python reads the
  host as `localhost`, while browsers and urllib3 connect to `evil.example`. An IPv6 address with a zone that ends in an
  internal name, such as `http://[2001:db8::1%25x.localhost]/`, counted as internal too. So an agent that held private data and had
  read untrusted input could send the data out under the bundled policies. This affects `serve-authzen`, the framework
  integrations and `Guard` when the policy or catalog has internal domains; `Guard` has some by default. The hooks that
  `raivana guard install` sets up and the Claude Code plugin don't read destinations and are not affected. `serve-authzen` answers such a
  request with HTTP 400, as it does for other unclear hosts. A few malformed external URLs, such as one with two `@` or a
  space in the host, are now refused as well.

## 0.3.22 - 2026-12-31

- **`serve-authzen` can tell servers apart.** Two servers that offered a tool with the same name got the same decision and the same
  session flags. A catalog can now list each server's `tools`, `resources` and `prompts` under `servers`. A request that names no
  listed server is permitted only if the policy permits what each of them does with that name.
- **`serve-authzen` accepts a gateway's token.** It refused a call whose token named the gateway instead of the server behind it, as
  an `audience_mismatch`. List the servers behind each gateway in the catalog's `gateways`.
- **`serve-authzen` reads the server from `context.mcp_server` too**, as proposed in openid/authzen#830. An empty one, or one that
  differs from the resource's server, is an error (HTTP 400).
- **`serve-authzen` returns an `X-Request-ID` that contains spaces**, as AuthZEN 1.0 asks. It still leaves out one that is over 200
  characters or has anything but printable ASCII.
- **`raivana guard log --summary`** counts the last 7 days (or `--days N`): sessions, calls and refusals, with no tool, file or
  session names. Nothing is sent. `raivana guard install` now ends with a link to the form for telling us you use Raivana.
- **`raivana guard install` and `guard status` say when a hook needs `python3` and there is none**, or only one in a virtual
  environment. A hook installed with `--scope project` starts plain `python3`. Without one it doesn't run, and some clients then
  run the tool. This doesn't check that the `python3` it finds works or is recent enough.

## 0.3.21 - 2026-12-30

- **Security: the FastMCP middleware checks resources and prompts.** It checked only tool calls, so private data or untrusted
  input that came in as an MCP resource or prompt was not recorded, and a later call could send it out. List yours in the
  catalog's `resources` and the new `prompts`. Under a policy that denies by default, an unlisted one is now refused, including
  `ui://` and `skill://`, and so is every read when there is no user or session to track. A catalog resource or prompt with an
  `action`, `destination` or `url_arg` is an error with `policy=`, because it has no effect. With `endpoint=`, upgrade
  `serve-authzen` first: the middleware refuses reads and prompts that an older one permits.
- **Security: `fail_open` no longer runs a call that the decision point rejected.** This affects every framework integration, and
  the Kong and Dify plugins. `serve-authzen` rejects a request over 1 MiB, and that counted as unavailable, so with
  `fail_open` on, an agent could get any call past the policy with a long argument. A URL with a host that can't be parsed or is
  extremely long could do the same. Such calls are now refused. `fail_open` covers only a decision point that is down: no
  connection, a timeout, or HTTP 502 to 504. In the Kong plugin it still covers any 5xx or malformed answer, so upgrade
  `serve-authzen` with it: it no longer answers 5xx because of what a request contains. A client could also cause a 502 with a
  long `X-Request-ID` when a proxy such as nginx sits between Kong and `serve-authzen`. Both now ignore an
  `X-Request-ID` that is over 200 characters or has anything but visible ASCII.
  Without `fail_open`, the default, these calls were already refused, except one with a very long host.
  **Upgrading `raivana` does not update the plugins:** copy the Kong plugin (0.1.1) again, and update the Dify plugin to 0.1.1.
- **Security: an error in the CrewAI guard refuses the call.** CrewAI ignores an exception from a hook and runs the tool, so a
  `tool_id` function that raised, for example for a tool it doesn't know, let the call through, also without `fail_open`.
- **Security: `serve-authzen` and the Kong plugin no longer miss a private resource under another spelling of its URI.** A
  read now also counts as the narrower catalog entries inside the one it matches. An unlisted URI, or one with escapes, a query
  or dot segments, counts as every entry of its scheme, and the policy has to permit them all. More reads are
  recorded or refused than before; none that was refused is now permitted.
- **`serve-authzen`: prompts can be listed in the catalog** under `prompts`, with a type, `reads_private` and `ingests_untrusted`.
- **Security: the FastMCP middleware recognizes a user behind `MultiAuth` when their token's issuer changes.** The user got a clean
  record, so a call that was refused could then run. Users of two providers with the same client id and subject now share one.
- **FastMCP middleware: one user no longer blocks another** when a provider sets only the token's `subject` field and no `sub` claim.
  Tokens with neither still share a record per client.
- If you pass your own `store=`, upgrade when no session is in progress if you use `MultiAuth`, tokens without a `sub` claim, or
  client ids that contain a slash. Their records are saved under a new key, so those sessions start clean.

## 0.3.20 - 2026-12-30

- **Security: a hook installed with `uvx` keeps working after uv's cache is cleared.** `uvx raivana guard install` and
  `uvx raivana hook export --install` wrote the path of a Python inside uv's cache into the client's settings. After
  `uv cache prune` or `uv cache clean` the hook could not start. Claude Code 2.1.295 or later then refuses the call;
  Codex and Gemini CLI let it run.
- **Security: a repository can no longer choose the guard's Python.** With pyenv first on `PATH`, the installers wrote pyenv's
  `python3`, which picks a version from the folder it runs in. A `.python-version` file could make the guard run on a
  Python too old to read Codex's `config.toml`, or not start. The installers now write the path of the Python itself. asdf
  and mise are treated the same way.
- **Security: the Claude Code plugin and the Gemini CLI extension start Python from their own folder.** They start `python3` from
  `PATH`. With mise first on `PATH`, a repository's `.tool-versions` could make that a program of its own, which then ran in
  place of the guard. **Update the plugin or the extension.**
- The installers pick a Python that runs and will last: not one in a virtual or conda environment, in the Nix store, or
  under a Homebrew version number. They prefer 3.11 or later, which the guard needs to read Codex's `config.toml`.
- `raivana guard status` and `raivana doctor --claude-code` show a hook whose Python is gone, does not work, can be deleted or
  can be chosen by a project, and for Codex one that is older than 3.11.
- **Run `raivana guard install` again** (or `raivana hook export ... --install`) if you used `uvx`, a virtual environment or a
  version manager. `--scope project` still starts `python3` from `PATH` in the project's folder: the repository holds that
  configuration and the guard script anyway.

## 0.3.19 - 2026-12-30

- **Security: the guard counts MCP resources.** Claude Code, Codex and Gemini CLI read a server's resources with a tool of their
  own, whose name does not contain the server's. The guard let those reads through without recording them, so private data
  or outside content read that way did not count when a later call could send data out. A resource now counts as what
  the server's reading tools bring in. Rerun `raivana guard install`, or update the plugin: Codex also needs the new hook
  entry, and asks you to trust it. `raivana guard status` shows an entry that is out of date.
- **Security: the guard knows Codex servers with a hyphen in their name.** Codex writes `corp-store` as `corp_store` in tool names,
  so the guard took it for an unknown server. (On Python older than 3.11 the guard still cannot read Codex's config:
  servers under names of your own need a label there.)

## 0.3.18 - 2026-12-30

- **Security: a repository's MCP config can no longer hide what the guard knows about a server.** A project's config file could
  replace the user's own server of the same name (Claude Code) or the user's label, and take over a tool's name with a
  longer server name (`crm__prod` for `crm`). One in a nested folder hid the project's. The guard then took a known
  server for an unknown or a read-only one, and could allow a call that sends private data out. Now every definition
  the guard can see counts, and a project's only adds to what the user set up.
- **Security: the guard keeps the project's servers when an agent changes folder**, where the client says which project is
  open: Claude Code, Gemini CLI, Devin, and Cursor's workspace folders. It also reads `.claude.json` where
  `CLAUDE_CONFIG_DIR` puts it.
- The guard can refuse more than before: a project's `--read-only` or `--isolated` does not relax a server the user also set up
  without it; two servers of a project whose names begin alike (`github` and `github_docs` in Copilot) count together;
  what `raivana hook sync` once found under a name counts for a project's server of that name; and a broken MCP config
  in any folder above the current one refuses MCP calls.
- Rerun `raivana guard install`, or update the plugin, to get the guard's fixes: the installed guard is a copy.
- **`raivana scan` copes better with hostile configs.** A long command or hundreds of servers made it run for minutes; deep
  nesting, a number for `args` or half a character stopped it with a traceback; and control characters in a server
  name reached the terminal and the CI log.

## 0.3.17 - 2026-12-29

- **Security: a forked Claude Code session keeps what it already holds.** A fork (`/branch`, `--fork-session`) gets a new
  session id, so the guard started a clean record although the conversation still contained the private data and the
  untrusted input, and allowed a call that could send them out. A fork now starts with its parent's record. It needs
  the session transcript that Claude Code keeps on this machine; a fork without one still starts clean.
  `raivana guard log --all` shows what a fork brought along.
- **Guard: works on Python 3.9 again**, the `python3` that comes with macOS. There it refused calls to the MCP
  servers it knows, with a TypeError.
- **Security: `raivana serve` and `raivana serve-authzen` on this machine answer only requests addressed to this machine.**
  A web page open in your browser could point its own domain at them (DNS rebinding) while they ran, and read saved
  policies, start model calls, or ask for decisions. A proxy in front of either must now send a local Host header;
  `serve-authzen` also accepts the host in `--public-url`. With `--host 0.0.0.0` nothing is checked, as before:
  set `RAIVANA_SERVER_TOKEN` for `raivana serve`.
- Rerun `raivana guard install`, or update the plugin, to get the guard's fixes: the installed guard is a copy.
- **Distribution:** multi-arch Docker image on GHCR, published on release, and an `npx` wrapper.

## 0.3.16 - 2026-12-26

- **`raivana guard log`** shows what the guard refused, on every client of this machine, and which earlier calls had brought in
  the private data and the untrusted input. `--all` adds the allowed calls, `--json` prints one object per line.
- **Security: more ways to write a folder or an address no longer count as a known server**, for example a folder in a package
  specification, or a known address in a header. What `raivana hook sync` found, and your label, then count too, so the
  guard can refuse more for these servers. A few rare forms remain. Rerun `raivana guard install`, or update the plugin.

## 0.3.15 - 2026-12-26

- **Security: every definition of a server counts.** When a client can use a name from two config files, or two names look
  the same in a tool name, a definition raivana knows could hide what `raivana hook sync` had found about the other. A read
  of private data then went unnoticed. The same could happen when a server's folder was named after a known server. In
  Claude Code, only the definition it uses counts: local, then project, then user.
  `uv run NAME` and `bun run NAME` still count as the known server NAME, although NAME can also be a folder.
  Some rare ways to write a folder or an address can still be taken for a known server.
- **Guard: strict mode refuses more servers it can't be sure about**: one of two definitions of the same name, a longer name
  that contains a labeled one, and a server that only a folder or an unclear command line connects to a known one.
- **Guard: labels** now count for names with a space, and add to what a manifest says when only the name matches it.
- **Guard: settings in `~/.raivana` that exist but can't be read** now refuse the call instead of being ignored.
- **Claude Code plugin:** an unknown server `crm__prod` no longer counts as a known server `crm`.
- **Rerun `raivana guard install`, or update the plugin**, to get these fixes: the installed guard is a copy.

## 0.3.14 - 2026-12-25

- **Security: the guard checks servers whose name has a space, a dot or another special character.** Clients write `my files` as
  `my_files` in a tool name. The guard looked for the name as configured, did not find it, and allowed every call.
- **Security: the guard no longer guesses which server an unclear command starts.** Behind a shell line, another program or an
  option it does not know (`uvx --cache-dir DIR mcp-server-fetch`, `timeout 60 node /opt/server-filesystem/...`), it could
  miss the server, or take a folder's name for it, and allow a call that sends private data out. It now counts every known
  server the command mentions, so it can also refuse more in such setups. Starting the server directly with `npx` or
  `uvx` and their usual options avoids that. A private script or program that starts a server without naming it is still not recognized.
- **Guard: strict mode.** By default the guard allows an MCP server it knows nothing about. `raivana guard strict on`
  refuses it until you say what it can do, for example `raivana guard label crm --private --sends`. Off by default.
  Labels also work without strict mode. Rerun `raivana guard install`, or update the plugin.
- **`scripts/attack_guard.py`** replays random sessions, with servers started in many valid ways, and compares each
  decision with an independent copy of the rule. It runs in the tests, and every night with a new seed.
- **Rerun `raivana guard install`, or update the plugin**, to get these fixes: the installed guard is a copy.
- **Website: <https://raivana.dev/>**, with a new homepage. What it says about each replayed attack comes from running
  the guard when the page is built. The old homepage is now `policies.html`. Old addresses redirect.
- **Guard: list folders that hold other people's files.** `raivana guard untrusted add ~/Downloads` makes the guard
  count what the filesystem and git servers read there as untrusted input as well as private data, so instructions
  hidden in a cloned repository or a download can't send your files out. Nothing changes until you add a folder. In
  Claude Code, with the plugin or `raivana guard install`, the list also covers its own `Read`, `Grep` and `Glob`, and
  `WebFetch` is then refused too. Its shell is not covered. Rerun `raivana guard install`, or update the plugin.
- **Scenario report 1: filesystem + fetch.** A real leak through the two official servers, with and without raivana.
- **MegaLinter plugin** installs raivana 0.3.13. Native lock regenerated.

## 0.3.13 - 2026-12-24

- **Guard: ordinary local edits are allowed.** Looking up documentation, then editing a file or committing, was
  refused, because every write counted as sending data out. File writes through the official filesystem server, and
  `git_add` and `git_commit` through the official git server (2026.11.11 or later), are now allowed on ordinary local
  paths. Hidden, system, synced and remote paths, deletes, checkouts and merges are still refused. The scan and the generated
  policies are unchanged.
- **Guard: a signed-out browser can browse.** Playwright started with `--isolated`, and Chrome DevTools started with
  `--isolated`, `--fileNavigations=false` and config file discovery off, begin with no login, so their pages no longer
  count as private data. Until now the second visit or first click was refused. Other setups are treated as before, and
  the refusal now names the setting. See "Browsers" in the README for what this does not cover.
- **MegaLinter plugin** installs raivana 0.3.12. Native lock regenerated.

## 0.3.12 - 2026-12-24

- **LiteLLM guardrail: hidden history is no longer read as empty.** With the Responses API, a request can point to
  earlier turns (`previous_response_id`, `conversation`, `item_reference`) instead of repeating them. Their tool calls
  were invisible, so a call that completed the trifecta was allowed. Such a session now counts as holding private data
  and untrusted input, and tools that can send data out are refused. Send the full history to have it checked.
- **LiteLLM guardrail: a tool that matches no setting is logged once**, because its calls are not checked.
- **MegaLinter plugin** installs raivana 0.3.11. Native lock regenerated.

## 0.3.11 - 2026-12-23

- **Guard: a second web fetch is no longer refused on its own.** 0.3.10 counted `fetch` as a private read, because a
  URL can point to an internal service. That gave the one server all three legs, so any session was blocked at its
  second fetch. It is untrusted input and egress again, and is still refused once the session holds private data.
- **MegaLinter plugin** installs raivana 0.3.10. Native lock regenerated.

## 0.3.10 - 2026-12-23

- **Security: a policy id can no longer be a path.** A crafted id (`../x`, `/x`) in a policy file or API request made
  `raivana generate --out`, `--archive` and `POST /api/archive` write outside the chosen folder. Such ids are now
  refused (422 from the API).
- **Security: policy text can no longer become policy code.** A line break or quote in a rule's id, source text or
  action name could add a policy to the generated Cedar, or a line to the generated NGAC script. Rego and XACML were
  not affected.
- **Security: long runs of spaces no longer stall translation.** 19,000 of them took about 6 seconds.
- **Cedar: accented and other non-ASCII values work.** They were escaped in a form Cedar cannot parse.
- **Guard: read-only settings must reach the server.** For `docker run`/`podman run`, only arguments after the image
  and variables passed in with `-e` count, so the container's own `--read-only` no longer selects a server's
  read-only tool set. Headers count only for remote servers, environment variables only for local ones.
- **Guard: the reset hint names the installed script** (`python3 /path/to/raivana_guard.py --reset`). It said
  `raivana_guard.py`, which fails from the repository root, where Copilot runs hooks.
- **Telegram manifest:** `send_file`, `send_voice` and `upload_file` read a local file before sending it, so they
  count as private reads too, as WhatsApp's `send_file` already did.
- **Manifests brought up to date with their servers.** GitHub gains 126 tools, so its read-only ones (discussions,
  Actions logs, gists, alerts, projects) are no longer guarded as writes. Also new: `append_file`, `copy_file`,
  `delete_file` and `delete_directory` (filesystem), and tools in the Azure DevOps, GitLab, Supabase and Telegram
  manifests.
- **MegaLinter plugin** installs raivana 0.3.9, so `RVN007` now reaches plugin users. Native lock regenerated.
- **`raivana generate` has that name with every supported Click.** With Click before 8.2 it was `generate-cmd`. A new
  test checks that every `raivana` command and option shown in the docs exists.

## 0.3.9 - 2026-12-22

- **A config that can't be parsed is now a finding, `RVN007` (medium).** Before, a broken `.mcp.json` gave a warning,
  "0 servers" and exit code 0, so it looked clean. It now counts for `--fail-on`, appears in SARIF with the file and
  line, and the text output no longer says "Nothing to check". Comments and trailing commas are still accepted.
- **MegaLinter plugin:** every config file activates the linter on its name alone. The `file:key` form made
  MegaLinter parse files such as `.gemini/settings.json` as strict JSON, so a comment there could stop the whole run.
  The catalog text no longer lists every file; the plugin README does.

- **In-browser checker** at https://michaelcgood.github.io/raivana/check/: paste an MCP config from any of the
  supported clients and see the same findings as `raivana scan`. It runs in the browser with Pyodide, using a wheel
  built from the published commit, and nothing pasted is uploaded.

## 0.3.8 - 2026-12-21

- **Runtime guard: twelve fixes from the second GitHub Copilot review. Upgrade and rerun `raivana guard install`.**
  - Read-only switches must match a whole setting: `--disable-write=false`, or an environment value that only
    contains a switch, no longer counts as read-only. This also applies to `raivana scan`.
  - Only the client's own MCP configs are read. Another client's server names and settings can no longer change
    how a call is split or classified. A server defined in several of the client's own configs gets every leg any
    of them gives it.
  - Copilot: `.github/mcp-config.json` is read, the longest server name wins when splitting a tool name, and
    tools of Copilot's own GitHub server that the manifest does not list fall to its conservative default.
  - `python -m mcp_server_fetch` (and other module names) and mixed-case aliases such as `azureDevOps` are
    recognized.
  - If the state folder cannot be written, MCP calls are refused instead of starting over in a temporary folder.
    Session records are no longer dropped for age. A client that sends no session id keeps one record per folder
    until `python3 raivana_guard.py --reset` is run there.
  - Manifests: Figma `get_figma_data` and Playwright `browser_evaluate` count as untrusted input; GitHub commit,
    branch, tag, release, team, user and Copilot Spaces reads are listed, so they are no longer treated as writes.
- **Security: negated conditions no longer compile to the opposite rule.** The offline translator ignored "not" and
  "no" inside a condition, so "users who are not managers cannot approve invoices" denied managers, and "if the session
  does not contain private data" permitted the call when it did. A negation is now applied to the one condition it
  covers. Where that is unclear, the sentence is reported as not translated. The same goes for "if" clauses it does not
  understand, and a verb inside a condition ("if the device is managed") is no longer granted as an action. **Check
  policies you generated from sentences with "not", "no" or "if": translate them again and read the result.**
- **Runtime guard policy: a page fetch counts as sending data out.** The policy behind `demo-trifecta`,
  `raivana.guard` and `check_tool_call` allowed `web.fetch` to any URL after the session held private data and
  untrusted input, though a URL can carry data. It is now refused, and so is the same call in the AuthZEN policy. The
  exported Cedar and Rego also refuse a request that leaves the session facts out. Rule ids change: the external-send
  denial is now `r8`. The client guard (`raivana guard install`) already refused such fetches.
- **Cedar schema.** Every generated `.cedar` file now comes with a `.cedarschema`, also available as
  `translate -F cedarschema`. It declares the actions and attributes the policy uses. `raivana verify` runs Cedar's
  strict validator with it before comparing decisions, so a policy Cedar would reject now fails verification.

## 0.3.7 - 2026-12-21

- **`raivana scan --check-packages`** asks npm and PyPI whether each package an MCP config launches exists, and
  reports the ones that don't as `RVN006`. Opt-in: it is the scan's only network call and sends only package names.
  Entries that use another registry, a git or file source, or a locally installed command are skipped.
- **GitHub's `X-MCP-Readonly` header counts as read-only,** in the scan and in the guard. Rerun
  `raivana guard install` to get it. `X-MCP-Lockdown` is not treated as removing a leg.

## 0.3.6 - 2026-12-21

- **Security: three ways past the runtime guard are closed. Upgrade and rerun `raivana guard install`.**
  - *Parallel tool calls.* Clients run hooks for parallel calls at the same time, and one call could overwrite what
    another had recorded, so a later call that sends data out was allowed. State and log are now updated under a lock.
  - *Folder names.* A server was matched against all its arguments, so a filesystem server allowed to read
    `/work/context7` was taken for Context7 and its private reads were not recorded. A server is now identified by
    the package, image, program or URL that is launched. `raivana scan` uses the same code.
  - *`GITHUB_READ_ONLY=false`* counted as read-only and dropped the write tools' egress label.
- **Guard state moves from the shared temp folder to `~/.raivana/state`,** private to your user. A folder owned by
  someone else and symlinked files are refused. The decision log rotates at 5 MB and is no longer read in full on
  each call. Sessions in progress during the upgrade start clean.
- **Guard for GitHub Copilot:** servers the host provides are recognized without a local config; another client's
  broken config no longer refuses calls, and its read-only setting is not borrowed; payloads without a session id
  are kept per folder and expire after 8 idle hours.
- **Exploit gallery (`examples/exploit_gallery/`).** Replays three published MCP attacks (GitHub MCP issue to
  public PR, Supabase MCP support ticket, the mcp-server-git CVE chain) through the shipped guard script and records
  each decision, including the variant raivana does not block. CI fails if a decision changes.
- **Supabase manifest.** `execute_sql` and `run_notebook` count as private data, untrusted input and egress;
  `--read-only` and the hosted `read_only=true` URL are recognized.
- **Read-only switches keep a tool's reads.** With a server's read-only switch on, a write tool now loses only its
  egress leg. Before, it lost every leg, and the AuthZEN catalog dropped it, so the PDP refused it as unknown. This
  matters for tools that stay available in read-only mode and still read, such as Supabase `execute_sql`. The
  switch is now also looked for in the server URL.
- **Sixteen more capability manifests: GitLab, Azure DevOps, Atlassian (Jira and Confluence), Notion, Google
  Workspace, WhatsApp, Telegram, Chrome DevTools, Exa, MySQL, DBHub, Kubernetes, Grafana, memory, Obsidian and Figma
  (Framelink).** Each tool list was read from the server's source at the commit the MCP top-100 benchmark pins, and
  where the server annotates its tools, write tools are classed from its own `readOnlyHint`. Read-only switches are
  matched only when they are on (`GITLAB_PERMISSION_MODE=readonly`, `--read-only` for Atlassian, Kubernetes and Google
  Workspace, `TELEGRAM_EXPOSED_TOOLS=read-only`, Grafana's `--disable-write`). The runtime guard and the Claude Code
  plugin hook are regenerated, so they classify these servers with no `hook sync` step.

## 0.3.5 - 2026-12-20

- **Five more capability manifests: git, Brave Search, Firecrawl, Tavily and Desktop Commander.** Each one was checked
  against the server's source at a pinned commit. The runtime guard, the Claude Code plugin and the scan now classify
  these servers exactly instead of guessing, so the guard protects them with no `hook sync` step.
- **`raivana guard`: the runtime check for every coding client.** `raivana guard install` adds one hook entry to
  Claude Code, OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot and Devin Desktop (Windsurf), for every client found
  in the home folder or one picked with `--client`; `--scope project` writes config files meant to be committed.
  The guard is one standard-library script (`integrations/guard/raivana_guard.py`, also `raivana guard print`) that
  reads each client's hook payload, recognizes servers by the bundled manifests or the `raivana hook sync` table,
  and answers in the client's deny format. It fails closed on its own errors. `raivana guard status` and
  `raivana guard uninstall` complete it; configs are backed up and other hooks are left alone.
- **14 more MCP clients.** `raivana scan` reads the configs of opencode, Goose, Cline, Kilo Code, Continue, Zed,
  Kiro, Amazon Q Developer, JetBrains Junie, Qwen Code, Crush, Amp, LM Studio and LibreChat, user-level and per
  repository, each in its own shape (opencode's command list, Goose extensions, Continue's server list and block
  files, Zed `context_servers`). The pre-commit hook runs when any of their project files change.
- **Findings point to the guard.** For Cursor, Codex, Gemini CLI, Copilot (CLI and VS Code) and Windsurf, a
  finding's `fix:` is now the `raivana guard install` command for that client and scope.
- **Gemini CLI extension.** `gemini extensions install https://github.com/michaelcgood/raivana` adds the guard as a
  `BeforeTool` hook and a `/raivana:scan` command.
- **Ignore file (`.raivana-ignore.yml`).** Accept a reviewed finding by rule, servers and optionally client, with a
  required reason and an optional `expires` date. Accepted findings stop counting for `--fail-on`, leave the text
  output, and stay in SARIF with a `suppressions` entry (external, accepted, the reason as justification). Expired
  entries and entries that match nothing are reported as warnings; a malformed file is a usage error. `--ignore-file`
  picks another file, `raivana scan --help-ignore` prints the format. The GitHub Action's `findings-count` leaves
  accepted findings out, the pre-commit hook runs when the file changes, and the MegaLinter plugin reads it.
- **Strands Agents intervention handler (`raivana.strands_intervention.RaivanaIntervention`).** For
  `Agent(interventions=[...])`: `before_tool_call` decides every tool call, MCP tools included, and returns `Deny` with
  the policy's reasons. One session per agent, kept across invocations, or one for a whole swarm or graph with
  `shared_session=True`. The tools of one response, which Strands runs concurrently, are decided one at a time in the
  model's order. Fails closed, including when the handler itself errors. `subject_id` can be read from the invocation
  state. Install with `pip install "raivana[strands]"`; tested with strands-agents 1.70.0.
- **Vercel AI SDK policy (`raivana hook ai-sdk`).** Writes a Rego module, with tests, for `@ai-sdk/policy-opa`.
  It rebuilds the session from the tool calls in `input.messages` and denies a tool that sends data out once earlier
  calls read private data and took in untrusted input. Calls with an `execution-denied` result don't count. Tool legs
  come from the bundled manifests of the MCP servers in your configs; other tools are `not-applicable`. Tested through
  `generateText` with `ai` 7.1.15 and `@ai-sdk/policy-opa` 2.0.15, the policy compiled to Wasm. See
  `docs/vercel-ai-sdk.md`.
- **SARIF `helpUri` points at a README section that exists** (`#running-in-ci`).
- **Claude Code plugin manifest drops the `network` field**, which the plugin directory's submission check flagged.
- **Agno tool hook (`raivana.agno_hook.raivana_tool_hook`).** For `Agent(tool_hooks=[...])` or `Team(tool_hooks=[...])`;
  it covers every tool, toolkit functions such as `MCPTools` included, in `run` and `arun`. The session comes from
  the tool calls earlier in the run's messages (Raivana's own refusals skipped) and from calls the hook permitted,
  remembered per Agno `session_id`. `pip install "raivana[agno]"`; tested with agno 3.3.5.
- **smolagents guard (`raivana.smolagents_tools.RaivanaGuard`).** smolagents has no pre-tool hook, so
  `guard.wrap(tools)` returns wrapped tools with the same name, description and inputs, for `ToolCallingAgent` and
  `CodeAgent` (positional arguments in generated code included) and MCP tools from `ToolCollection.from_mcp`.
  `pip install "raivana[smolagents]"`; tested with smolagents 1.26.1.
- **LlamaIndex guard (`raivana.llama_index_tools.RaivanaGuard`).** `guard.wrap(tools)` for `FunctionAgent` and the
  other workflow agents; plain functions become `FunctionTool`s, and tools that take the workflow `Context` still get
  it. `pip install "raivana[llama-index]"` (Python 3.11+); tested with llama-index-core 0.14.26.
- **`raivana.session_guard.SessionGuard`** holds the shared logic of the wrapped-tool guards. It decides one call at a
  time, so tool calls a framework runs in parallel each see the legs of every call permitted before them.
- **`uv sync` works again.** uv resolves every extra together, for every supported Python. The `fastmcp` and
  `pydantic-ai` extras now apply only on Python 3.11+, and there is no `crewai` extra (it needs `mcp<2`). Before
  this, `uv sync --extra mcp`, which Glama uses to build the MCP server, failed. CI now checks it.
- **MegaLinter plugin.** `integrations/megalinter/mega-linter-plugin-raivana/raivana.megalinter-descriptor.yml` adds
  the `REPOSITORY_RAIVANA` linter to MegaLinter 9 and 10, Docker and native mode. It runs `raivana scan . --fail-on low`
  only when the repository has `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` or a `.gemini/settings.json` with
  `mcpServers`, and writes SARIF for MegaLinter's SARIF reporter. `REPOSITORY_RAIVANA_ARGUMENTS: "--fail-on high"`
  raises the threshold. A native lock, generated with MegaLinter's own lock code by `scripts/megalinter_plugin.py`,
  pins the hashes of raivana and its dependencies. CI runs MegaLinter's plugin catalog audit on it, then loads the
  plugin into the MegaLinter image and runs it on a clean and a trifecta fixture.
- **CrewAI hooks (`raivana.crewai_hooks.RaivanaCrewGuard`).** `install()` registers a before-tool-call hook that
  checks every tool call of every crew in the process, MCP tools included, and an after-tool-call hook that
  replaces CrewAI's generic "blocked by hook" text with the policy's reason. Taint is kept per crew, across kickoffs,
  until `reset()`. MCP tools are checked under the server's own tool name, not CrewAI's prefixed one. Install with
  `pip install raivana "crewai>=1.15.30"` (there is no extra: crewai needs
  `mcp<2`, which conflicts with raivana's `mcp` extra); tested with crewai 1.15.30 and 1.15.54.
- **pre-commit hook.** `id: raivana-scan` runs `raivana scan . --fail-on high` when a commit changes an MCP config
  (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`).
- **Google ADK plugin (`raivana.adk_plugin.RaivanaPlugin`).** Add it with `App(..., plugins=[...])` to check every
  tool of every agent, MCP toolsets included, or use it as one agent's `before_tool_callback`. A refused call doesn't
  run, and the model gets `{"error": ...}` with the reason. The session's taint is kept in the ADK session state, so
  it lasts across turns. The AuthZEN subject defaults to the session's user id. Install with
  `pip install "raivana[adk]"`; tested with google-adk 1.20 through 2.17.
- **OpenAI Agents SDK guardrail (`raivana.openai_agents_guardrail.raivana_guardrail`).** A tool input guardrail for
  `function_tool(tool_input_guardrails=[...])` and for MCP servers' `tool_input_guardrails`, which covers every tool
  on the server. A refused call doesn't run, and the model gets the reason instead of the tool's output. The session
  is rebuilt from the function calls in the run's input, plus the calls permitted earlier in the same run, which the
  guardrail remembers because the SDK doesn't show a guardrail the items a run has generated. Install with
  `pip install "raivana[openai-agents]"`; tested with openai-agents 0.22.3, 0.23.1, 0.24.0 and 0.28.0.
- **Pydantic AI capability (`raivana.pydantic_ai_capability.RaivanaCapability`).** Add it with
  `Agent(..., capabilities=[...])`. Before each tool runs it asks the AuthZEN decision point, with the session
  rebuilt from the calls already in the message history, so a conversation continued with `message_history` keeps
  its taint. A refused call doesn't run, and the model gets the reason as the tool's result. Calls the model provider
  runs itself are counted but can't be refused. Install with `pip install "raivana[pydantic-ai]"` (Python 3.11+);
  tested with pydantic-ai 2.0, 2.35, 2.60 and 2.83.

## 0.3.4 - 2026-12-19

- **`raivana scan` reads Gemini CLI and Codex configs.** Gemini CLI: `~/.gemini/settings.json` and a project's
  `.gemini/settings.json` (`mcpServers`). Codex: `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`),
  `[mcp_servers.*]`, where `enabled = false` counts as disabled. TOML needs Python 3.11+; on 3.10 the file is
  reported as unreadable. Findings in these clients suggest `--export-evidence`, since the Claude Code hook does not
  apply to them.
- **agentgateway recipe (`integrations/agentgateway/`).** agentgateway's `extAuthz` sends each MCP `tools/call` to
  `session_keeper.py`, which adds the session's taint flags and forwards the request to `raivana serve-authzen`. It
  denies when the PDP fails, the session key is missing or the store is full. `run-demo.sh` checks the whole chain
  against the agentgateway 1.8.1 binary.
- **Claude Code plugin.** `/plugin install raivana --marketplace michaelcgood/raivana` installs a fail-closed
  `PreToolUse` hook for every MCP tool call. You don't need to run a scan first. On each call it reads the MCP
  servers Claude Code loads for the working directory and matches them against the bundled capability manifests
  by command, package or URL. It then applies the same lethal-trifecta rule as `raivana hook export`, using only
  the standard library. Read-only switches (for example GitHub's `--read-only`) remove write tools' egress.
  Organizations can force-enable it through `enabledPlugins` in managed settings, which keeps it running under
  `allowManagedHooksOnly`. Its `/raivana:scan` command explains findings, and `/raivana:sync` runs `raivana hook sync`
  after the user agrees.
- **`raivana hook sync`** writes `~/.raivana/claude-code-hook-table.json`: what the scan concludes about every
  Claude Code server, heuristics included. The plugin uses it for servers that have no manifest.
- **FastMCP middleware (`raivana.fastmcp_middleware.RaivanaMiddleware`).** For a FastMCP server or proxy: each
  `tools/call` goes to the AuthZEN decision point first, and a refused call raises `ToolError`. Session taint is
  kept under a key from the authenticated principal, a negotiated session id, or a `key=` function, never from
  FastMCP's per-request `session_id`, which changes on every call over MCP 2026-07-28. With none of these, the call is
  refused. Install with `pip install "raivana[fastmcp]"` (Python 3.11+).
- The Kong demo's echo server answers a JSON-RPC notification with `202` and no body.

## 0.3.3 - 2026-12-18

- **LangChain agent middleware (`raivana.langchain_middleware.RaivanaMiddleware`).** Wraps every tool call in a
  LangChain 1.x agent (`create_agent(..., middleware=[...])`) and asks an AuthZEN 1.0 decision point whether it may
  run: Raivana's PDP in-process (`policy=` and `catalog=`) or a running `raivana serve-authzen` (`endpoint=`). The
  session is rebuilt each time by replaying the calls the agent already made and passing each `session_after` on.
  A refused call never runs; the agent gets a `ToolMessage` with `status="error"` and the policy's reason, and the
  refusal details in its `artifact`. If the PDP is unreachable or answers without a decision and `session_after`,
  the call is refused unless `fail_open=True`. Sync and async agents. Install with
  `pip install "raivana[langchain]"`; the rest of the package does not need LangChain.

## 0.3.2 - 2026-12-18

- **LiteLLM proxy guardrail (`raivana.litellm_guardrail.RaivanaGuardrail`).** A post-call guardrail that blocks a
  model response whose tool call would send data out once the conversation already holds private data and untrusted
  input. Tool legs come from Raivana's capability manifests (mapped by MCP server prefix) or `tool_legs` globs;
  `enforcement: log` records without blocking. On streamed responses the check runs when the stream ends and tool
  calls are held until it passes, so a blocked call never reaches the client; text before it still streams. Checked
  live through a LiteLLM 1.114 proxy on `/v1/chat/completions`, `/v1/messages` and `/v1/responses`, streaming and
  not. Local and deterministic, no API key. Install with `pip install "raivana[litellm]"`.
- **Fixed: the Kong plugin's pass-through methods skipped the subject check.** `initialize`,
  `notifications/initialized` and `ping` (the default `passthrough_methods`) returned before the plugin resolved the
  subject, so a caller it would refuse with `401` on `tools/call` could still reach the MCP server with them, for
  example behind an auth plugin that admits anonymous consumers, or with `subject_source` set to `header` or
  `jwt_claim`. They now need a subject like every other request; they still skip the PDP.

## 0.3.1 - 2026-12-18

- **Official MCP Registry.** `server.json` describes the MCP server (`raivana mcp`, stdio) as
  `io.github.michaelcgood/raivana`, and the release workflow publishes it to registry.modelcontextprotocol.io with
  GitHub OIDC once the matching version is on PyPI. The README carries the `mcp-name` line the registry uses to
  confirm ownership of the PyPI package.
- The README shows a terminal demo GIF; `docs/assets/` media stay out of the sdist.

## 0.3.0 - 2026-12-18

- **GitHub Action with SARIF output.** `uses: michaelcgood/raivana@<tag>` scans a repository's MCP configs in CI,
  uploads the findings to GitHub code scanning and fails the check at a chosen severity (`fail-on`, default `high`).
  Outputs `findings-count`, `sarif-file` and `trifecta-found`. Composite action (`action.yml`); it is not part of
  the Python package.
- **`raivana scan PATHS`, `--format sarif`, `--sarif FILE`, `--fail-on SEVERITY`.** Paths (repository folders or
  MCP config files with any name) scan only those, without user-level configs. SARIF 2.1.0 output has five stable
  rules: lethal trifecta (`RVN001`, manifest-confirmed, critical; `RVN002`, heuristic, high), plaintext secret
  (`RVN003`, high), unencrypted remote server (`RVN004`, medium) and unpinned package (`RVN005`, low), each with a
  `security-severity` and the line of the server entry in its config file. `--fail-on` (default `none`) exits 1 at
  that severity or higher.
- **Changed: `serve-authzen` returns no obligations.** A denial that human approval would lift now carries only the
  ARAP `access_request` hint (plus `reason: "approval_required"`). The `arap_step_up` obligation and the empty
  `obligations` array on every response are gone: under AuthZEN Obligations a PDP returns obligations only to a PEP
  that has opted in, and ARAP's `access_request` alone makes a denial requestable.
- **Changed: `serve-authzen` batch items are independent.** `/access/v1/evaluations` no longer treats a batch as one
  agent session: each item is decided on its own `context.session`, as in the Authorization API 1.0 (section 7.1).
  For session-aware decisions, send single evaluations in order and pass each response's `context.session_after` as
  the next request's `context.session`. Conformance vectors 5 and 6 are now sequences of single evaluations. New
  vector 9 shows that a batch carries no state between items, and vector 10 pairs vector 6 with a read cancelled
  before dispatch.
- **Kong Gateway plugin** (`integrations/kong-authzen/`, not part of the Python package): `raivana-authzen`
  authorizes MCP tool calls and API requests at Kong through an OpenID AuthZEN 1.0 PDP such as
  `raivana serve-authzen`. It fails closed (403 on deny, 503 when the PDP is unavailable) and keeps session taint
  in the gateway. Includes a DB-less docker compose demo (allow, allow, deny) and tests that run the Lua handler
  against a real PDP.

## 0.2.0 - 2026-12-17

- **`raivana scan` with no flags** reads the local MCP client configs (Claude Code user-level and per-project,
  Claude Desktop, Cursor, VS Code, Copilot CLI, Windsurf, and the current directory's `.mcp.json`). It reports which
  enabled servers, loaded into one session, give an agent private data + untrusted input + egress (the lethal
  trifecta), with a plain-English reason and one fix command per finding. Read-only and offline. Secrets are
  redacted and never printed. Missing or malformed configs are warnings. Previously, `scan` without a collector
  flag was a usage error. With collector flags it behaves as before, except that `--out` now defaults to
  `nhi_inventory.json` only when a collector flag is given. New flags: `--json`, `--export-evidence DIR`,
  `--no-branding`, `--fail-on-trifecta`.
- **Capability manifests** (`raivana/data/manifests/`, schema `raivana.capability-manifest/v1`) for filesystem,
  fetch, GitHub, Playwright, Context7, PostgreSQL (reference and Postgres MCP Pro) and Slack. The AuthZEN catalog,
  the hook table, and the Cedar and Rego used to enforce them are generated from the manifests, never hand-written.
- **`raivana hook export`** writes a fail-closed Claude Code `PreToolUse` hook. It is a standalone Python script
  that denies an egress call once the session holds private data and untrusted input (exit 2, or
  `permissionDecision: "deny"` with `--decision-format json`). Any internal error also exits 2. The settings entry
  sets `"onFailure": "block"`. The hook keeps a hash-chained decision log without tool arguments. `--install`
  merges into `.claude/settings.local.json` (or `--scope user`) after a backup. `raivana hook uninstall` reverses it.
- **`raivana doctor --claude-code`** prints PASS / WARN / FAIL for: the Claude Code version (`onFailure` needs
  2.1.295+); `disableAllHooks`; installed raivana hooks and their `onFailure`; and an offline canary run of the
  generated hook. `--live` adds three isolated `claude -p` canary runs.
- **`--export-evidence`** writes a local bundle: the hook, Cedar and Rego, an AuthZEN tool catalog, a redacted
  summary (Markdown + JSON) mapped to OWASP ASI02:2026, ASI03:2026, NHI1:2025 and NHI2:2025 with checked / not
  checked lists, and a SHA-256 manifest. The bundle is re-scanned for secrets and refused if any remain.
- **Release workflow** (`release.yml`): PyPI Trusted Publishing with attestations, on version tags or manual
  dispatch only. Setup: `docs/releasing.md`.
- **Fix: sdist contents.** Unanchored include patterns (`tests`, `docs`) also matched directories inside the
  benchmark's cached third-party clones. Patterns are now anchored at the root, and `benchmarks/`, `outreach/` and
  `contributions/` are excluded.
- **MCP top-100 benchmark:** evidence packets, the measured-precision script, the false-positive regression
  fixture and the scanner 1.3.0 candidate. See `benchmarks/mcp-top-100/README.md`.

- **AuthZEN 1.0 decision point.** `raivana serve-authzen` serves the OpenID AuthZEN Authorization API 1.0
  (`/.well-known/authzen-configuration`, `/access/v1/evaluation`, `/access/v1/evaluations`) for MCP tool calls and
  resource reads in the COAZ-MCP shape. Flags: `--policy`, `--engine builtin|rego|cedar`, `--host`, `--port`,
  `--catalog`, `--public-url`, `--approval-ttl`, `--as-of`, `--verbose`. Batches carry session taint across calls,
  so a multi-step lethal trifecta is denied. Delegated tokens are checked for `exp` and `aud`. A denial that human
  approval would lift returns an `arap_step_up` obligation and an ARAP `access_request` hint. With Rego or Cedar,
  the built-in evaluator cross-checks every decision, and any disagreement or engine error is a denial. Standard
  library HTTP server; no new dependencies.
- **AuthZEN conformance vectors** in `examples/authzen/`: eight request/response pairs, replayed by the test suite
  against the built-in evaluator, OPA and Cedar, directly and over HTTP, with the generated Rego, its `opa test`
  module and a regeneration script.
- **AuthZEN guide** at https://michaelcgood.github.io/raivana/authzen/, built from the server's real responses, and
  linked from the homepage and the OPA guide.

- **Rego generator rewritten.** Generated modules now use `deny` and `permit` partial sets instead of one boolean per
  rule plus helper functions, and pass `opa fmt`, `opa check --strict` and `regal lint` with Regal's default
  configuration. Each file has one inline ignore, for `directory-package-mismatch`. `decision`, `allow` and `reasons`
  keep their names and meaning. **Breaking:** the per-rule booleans (`r1`, `g1`), `deny_rules` and `permit_rules` are
  gone, so read `deny` and `permit` instead. Policies that can never permit no longer define `allow`.
- **Fix: Rego default for contradictory policies.** With `deny-unless-permit` or `permit-unless-deny`, the Rego output
  let a conflicting `default_effect` override the combining algorithm, unlike the reference evaluator. A
  `deny-unless-permit` policy with `default_effect: Permit` permitted unmatched requests.
- **Fix: Rego numeric conditions compare numbers only.** Rego orders strings above numbers, so `"low" >= 3` was true.
- **Fix: the `*` action** now means any action in Rego, as it does in the reference evaluator.
- **OPA-only workflow.** `raivana audit --target rego` and `raivana verify --target rego` use only Rego and OPA.
  `--target cedar` does the same for Cedar. The default is still both.
- `raivana audit`, `demo-audit` and `demo-trifecta` also write a sample `input.json` and an `opa test` module.
- **OPA guide** at https://michaelcgood.github.io/raivana/opa/ with the input schema, a diagram and tested commands. The
  homepage explains NHI and engine choice, and shows highlighted Rego. CI lints all generated Rego with Regal.
- **Homepage evaluation trace.** The first screen of the site now traces one request: a five-line `input.json`, the
  two compiled Rego rules it meets, each condition marked as met or not, and the decision from `opa eval`. The build
  fails if OPA and Raivana's evaluator disagree. The homepage example is now always compiled with the offline engine.
- **Vendor-neutral demo data.** The Quillfeather demo inventory, the sample audit report and the published site no
  longer name specific MCP clients: the demo's MCP servers live in generic configs (`mcp-config.json`, `.mcp.json`)
  with neutral client labels, and the GitHub token formerly named after an IDE is now `agent-ide-token`. Finding IDs,
  severities and counts are unchanged. The demo no longer embeds its build machine's temporary directory, so
  regenerating it is reproducible. `raivana scan --mcp` still reads every real client config location.

- **Fix: an unreadable "unless"/"except" clause no longer yields a broader rule.** The offline rules engine
  could match the main clause of a sentence such as *"AI agents can send messages to external destinations unless
  the session contains untrusted input and private data"* while recognising nothing after "unless", and emit the
  bare permission (*AI agents can share any message*) as translated. It now leaves such a sentence unresolved with
  a warning, as it already did when the sentence stood alone; `hybrid` mode sends it to Claude. Add the missing
  vocabulary (`--dictionary`) to translate it offline. Eval and messy-benchmark results are unchanged.

- **OWASP taxonomy mapping.** Every NHI audit finding now carries `check`, `check_params` and `frameworks`, its
  OWASP Non-Human Identities Top 10 (2025) IDs and, for AI agents and MCP servers, its OWASP Top 10 for Agentic
  Applications (2026) IDs. The findings schema is now `1.1`; 1.0 files still load and are backfilled. All IDs and
  titles live in `nhi/frameworks.py`. Reports show badges and a framework coverage summary that marks risks no
  check covers as *not checked automatically*.
- **Policy-to-code remediation per finding.** `raivana audit`, `demo-audit` and `report --findings` compile a
  plain-English guardrail for each high/critical finding with the offline rules engine into Cedar and Rego, analyze
  the set (redundant guardrails are folded into the rule that covers them), and evaluate a request from the
  affected identity with the reference PDP, Cedar and OPA. Each finding is marked *verified* only if every
  available engine denies it by that guardrail. Files go to `remediation_policy/`. The report shows this as new
  section 5, and the synthetic demo becomes section 6. `raivana audit --no-guardrails` skips the step. Exit codes
  are unchanged.
- **`raivana guard` and the MCP lethal-trifecta demo.** `raivana.guard.Guard` checks each agent tool call against a
  compiled plain-English policy, using session facts `private_data` and `untrusted_input` and the destination
  taken from the URL. It cross-checks with Cedar and OPA, fails closed when they disagree, and logs every decision
  with its rule. It is exposed as the `check_tool_call` MCP tool. `raivana demo-trifecta` (or
  `python examples/mcp_trifecta_demo/run.py`) runs one agent twice: without Raivana it exfiltrates 3 records;
  with Raivana the egress is denied by rule `r5`. Offline; exits 0 only if the block happened.
- **Report branding.** The HTML/Markdown NHI report footer reads "Generated locally by Raivana (Apache-2.0,
  read-only)" plus a contact line for Vector Access Group (`RAIVANA_REPORT_CONTACT_URL`, default
  https://vectoraccessgroup.com). `--no-branding` on `report` and `demo-audit` removes all vendor branding.
- README rewritten around the audit, the guardrails and the trifecta demo. The previous long-form README content
  moved to `docs/guide.md`. Added `docs/assets/sample_audit_report.png` and `scripts/capture_report_png.py`
  (headless Chrome screenshot, no new dependencies).
- **Hosted sample report** at https://michaelcgood.github.io/raivana/: the sample audit report (HTML, PDF, unbranded), the findings JSON, the
  compiled Cedar/Rego guardrails with their proof, and the trifecta transcript and logs, rebuilt from source by
  `scripts/build_site.py` on every push to `main` (`.github/workflows/pages.yml`). The build fails if the committed
  sample no longer matches `raivana demo-audit` or a landing-page link is broken; CI builds it on every PR.
- PDF export retries once without Chrome's sandbox on Linux hosts that disallow it (Ubuntu 24.04+ runners), and its
  error shows Chrome's fatal line instead of a crash dump.

- **AI agent & non-human identity access audit** (`raivana.nhi`):
  - `raivana scan` runs read-only collectors for local MCP client configs, AWS IAM, GitHub, Okta and
    Entra ID, and writes a sanitized `nhi_inventory.json`. Secrets are redacted to keyed fingerprints and
    the output is re-scanned before it is written.
  - `raivana audit` checks the inventory against a written AI/NHI policy, using hygiene clause mapping
    plus access rules translated by the existing engine, and against a 9-rule offline baseline.
  - `raivana report --findings` renders an executive HTML/Markdown report (blast radius score, top 10,
    violations by clause, 30-day plan). `raivana report <policy>` is unchanged.
  - `raivana demo-audit [--no-open] [--pdf]` runs the bundled fictional fintech demo; `--pdf` also prints
    `audit_report.pdf`. `tests/test_nhi_pdf.py` validates that PDF (A4 pages, no blank pages, every
    section and finding present, figures matching `audit_findings.json`, no secrets or browser
    header/footer). CI requires those tests to run (`RAIVANA_REQUIRE_PDF=1`) and publishes the demo report
    as the `nhi-demo-audit-report` build artifact. The PDF is now printed by default whenever Chrome,
    Chromium or Edge is found (`--no-pdf` to skip; `--pdf` makes a missing browser an error).
  - The demo report gains **5. Policy-to-code & conflict verification**, labeled synthetic: a short
    bundled access standard (`data/nhi/demo/agent_access_standard.txt`) is compiled by the deterministic
    rules engine to IR, Cedar and Rego, analyzed like `raivana check` (a planted conflict with its
    triggering request, and a redundant rule) and verified like `raivana verify` against Cedar and OPA.
    The compiled files and `policy_proof.json` are written to `policy_code/` in the demo folder.
  - New `aws` extra (boto3).

- `raivana report` and `POST /api/report`: a self-contained HTML audit report (executive summary,
  severity-grouped findings with triggering requests and current outcome, statement-by-statement
  mapping, verification results, provenance), with optional PDF export through a local Chrome, Chromium
  or Edge. Public sample in `examples/sample-audit-report/`, regenerated and checked by the test suite.
- New report findings: untranslated statements, possible requirements the offline engine filed as non-rules,
  impossible conditions found during translation, low-confidence translations and requests on which the
  policy is silent.
- XACML output is validated against the bundled official OASIS XACML 3.0 schema (`lxml`, now part of the
  `verify` extra). CI gates on `raivana verify`, `opa check --strict` and the schema.
- Bedrock and Vertex AI: `bedrock` / `vertex` extras, provider-specific model ids (`anthropic.` prefix on
  Bedrock), credential checks in `raivana doctor`, provider-specific error messages, and tests that exercise
  the real SDK clients against a mocked transport.
- Dockerfile for offline evaluation: CLI and web UI, Cedar engine and a pinned, checksum-verified OPA.
- Client dictionaries (`--dictionary`) now override synonyms from the bundled vocabulary.
- Translation notes record why a candidate reading was rejected (for example, contradictory conditions).
- Messy-policy stress test (`benchmarks/messy/`) with an empty-policy baseline and a hybrid routing dry run.
- Fixed: `raivana doctor` hid the extra name in `pip install "raivana[...]"` hints.

## 0.1.0 - 2026-11-18

First public release.

- Policy composer pipeline implementing US 10,606,957 B1: language and policy-type detection, attribute
  dictionary with learning, natural-language policy sets, signature matching, rule population,
  well-formedness checks, human review loop and policy archive.
- Engines: offline rules engine, Claude engine (structured outputs, multi-model routing with escalation,
  prompt caching, server-side refusal fallback) and hybrid mode.
- Generators: XACML 3.0, NGAC (PML and graph), Cedar, Rego, JSON IR.
- Reference PDP with five combining algorithms and decision traces. Static analysis for conflicts,
  overlaps, redundancy, unreachable and unsatisfiable rules, with example requests.
- Differential verification against the Cedar engine and OPA.
- Interfaces: CLI, Python API, REST API, web UI, MCP server.
- Domain packs: core, healthcare, finance, cloud. 35-case behavioural evaluation suite.
