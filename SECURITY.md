# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue, pull request or discussion.

1. **Preferred:** use GitHub's private reporting form:
   [Report a vulnerability](https://github.com/michaelcgood/raivana/security/advisories/new).
2. **Or email** michael@vectoraccessgroup.com with "Raivana security" in the subject line.

Include the affected version or commit, steps to reproduce, and the impact you observed.

## What to expect

- Acknowledgement within 3 business days.
- An initial assessment, and a fix plan if confirmed, within 10 business days.
- Coordinated disclosure: we aim to release a fix and publish a GitHub security advisory within 90 days of your
  report, and will credit you unless you prefer otherwise.

## Supported versions

| Version | Supported |
|---|---|
| `main` | yes |
| latest release (0.3.x) | yes |
| older releases | no: upgrade to the latest |

## Verifying a release

Every release is built by GitHub Actions from a version tag, with no human handling the files:

- **PyPI** stores a Sigstore-signed attestation for each file (Trusted Publishing, PEP 740), shown on
  [pypi.org/project/raivana](https://pypi.org/project/raivana/#files).
- **Build provenance (SLSA)** and an **SBOM** (CycloneDX) are attested for the same files. Check a downloaded file
  with the [GitHub CLI](https://cli.github.com):

  ```bash
  pip download raivana --no-deps -d .
  gh attestation verify raivana-*.whl --repo michaelcgood/raivana
  ```

- **The container image** `ghcr.io/michaelcgood/raivana` is signed with [cosign](https://docs.sigstore.dev/) (keyless) and
  has the same kind of build provenance, in releases after 0.3.19:

  ```bash
  cosign verify ghcr.io/michaelcgood/raivana:latest \
    --certificate-identity-regexp '^https://github\.com/michaelcgood/raivana/\.github/workflows/publish-distribution\.yml@refs/(tags/v[0-9.]+(rc[0-9]+)?|heads/main)$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  gh attestation verify oci://ghcr.io/michaelcgood/raivana:latest --repo michaelcgood/raivana
  ```

- The wheel, sdist and SBOM are also attached to each [GitHub release](https://github.com/michaelcgood/raivana/releases).

## In scope

Raivana is a security tool, so these are treated as vulnerabilities:

- A secret value surviving redaction into any output file (inventory, findings, reports, logs, policy files).
- A network or LLM call made by a command documented as offline (`demo-audit`, `audit`, `report`, `check`,
  `verify`, `demo-trifecta`, the guard), or a collector making anything other than read-only calls.
- Compiled Cedar, Rego, XACML or NGAC that permits a request its source sentence denies (or the reverse) without a
  verification failure being reported.
- The guard (`check_tool_call`) allowing a call that the policy denies, or failing open when engines disagree.
- Code execution or file writes outside the chosen output directory, triggered by crafted inventory, policy or
  MCP config input.
- Vulnerabilities in the REST API, web UI or MCP server.

## Out of scope

- Findings that require an attacker who already controls the machine running Raivana.
- Policies that are deployed without review. Always review generated policy, and test it with `raivana test` /
  `raivana verify`, before deploying it to a production enforcement point.
- Vulnerabilities in third-party engines or dependencies (Cedar, OPA, Chrome), unless Raivana's use of them makes
  the issue exploitable. Please report those upstream as well.
