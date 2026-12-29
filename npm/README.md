# raivana

Finds MCP server combinations that give an AI agent the lethal trifecta
(private data, untrusted input, egress) and blocks the last step.

```bash
npx raivana --help
npx raivana scan .
```

This package is a thin launcher. Raivana itself is the Python package on
PyPI; the launcher runs the exact same version through
[uvx](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/), so
`npx raivana@0.3.16` always runs Raivana 0.3.16. One of uv or pipx must be
on your PATH.

Other ways to run it:

```bash
uv tool install raivana
brew install michaelcgood/tap/raivana
docker run --rm -v "$PWD:/work" ghcr.io/michaelcgood/raivana scan /work
```

Full documentation: https://github.com/michaelcgood/raivana

Apache-2.0. See the LICENSE file in the repository.
