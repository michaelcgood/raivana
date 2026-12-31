# Releasing raivana to PyPI

Releases are published by `.github/workflows/release.yml` through **PyPI Trusted Publishing** (OIDC). No PyPI API
token exists anywhere: PyPI trusts a short-lived token that GitHub mints for that one workflow run. Each file is
uploaded with a signed **digital attestation** (PEP 740), shown on PyPI next to the file.

## One-time setup (3 steps, maintainer)

1. **Create a pending publisher on PyPI.** Sign in at https://pypi.org, open *Your account > Publishing*
   (https://pypi.org/manage/account/publishing/), and under *Add a new pending publisher > GitHub* enter:
   - PyPI Project Name: `raivana`
   - Owner: `michaelcgood`
   - Repository name: `raivana`
   - Workflow name: `release.yml`
   - Environment name: `pypi`

   (Once the project exists on PyPI, the same form is under *Manage project > Publishing*.)
2. **Create the GitHub environments.** In the repository, open *Settings > Environments*. Create `pypi`, and under
   *Deployment protection rules* add yourself as a required reviewer, so each release waits for a click. Optionally,
   create `testpypi` and repeat step 1 on https://test.pypi.org with environment `testpypi`.
3. **Release by tag.** Set the same version in `pyproject.toml` and `src/raivana/__init__.py`, commit, then
   `git tag vX.Y.Z && git push origin vX.Y.Z`. The workflow checks that the tag equals the package version, builds
   the sdist and wheel, runs `twine check --strict`, fails if any non-first-party file would ship, smoke-tests the
   wheel offline with no API key, then waits for your approval in the `pypi` environment before uploading.

A manual run (*Actions > Release to PyPI > Run workflow*) publishes to TestPyPI by default. That is a dry run of the
whole path.

## Version bump checklist

Every file that names the version, checked by the tests or by the release workflow:

- `pyproject.toml`, `src/raivana/__init__.py`, `server.json` (twice)
- `integrations/claude-code/.claude-plugin/plugin.json`
- `gemini-extension.json` and the pin in `commands/raivana/scan.toml`
- `uv.lock`: run `uv lock` after changing the version (CI runs `uv lock --check`)
- the guard script: `raivana guard print > integrations/guard/raivana_guard.py`

After the release is on PyPI: bump the MegaLinter plugin's pin and regenerate its lock
(`integrations/megalinter/README.md`, "Maintaining"), and add the project files listed under that version in
`UNRELEASED` (`tests/test_megalinter_plugin.py`) to the plugin's `active_only_if_file_found`.

`gemini extensions install <repo>` installs the latest GitHub release, so publish the GitHub release
(`gh release create vX.Y.Z --notes-file <changelog section>`) right after the tag.

## Linux packages

`.github/workflows/linux-packages.yml` runs when a GitHub release is published. It builds the packages from the wheel on PyPI and
attaches them. A release candidate gets none. For any other release, check that all four are there, two `.deb` and two `.rpm`:

```bash
gh release view vX.Y.Z --json assets --jq '.assets[].name' | grep -E '\.(deb|rpm)$'
```

If some are missing, open that workflow's run for the release and re-run the failed jobs.

## After the first release

`uvx raivana scan` works for anyone with uv installed: uv downloads the wheel into a cached environment and runs it.
Only the four core dependencies (pydantic, pyyaml, click, rich) are installed. No API key and no setup are needed.

## npm and Docker (GHCR)

`.github/workflows/publish-distribution.yml` runs when a GitHub release is
published. It waits for the version to appear on PyPI, then:

- builds native `linux/amd64` and `linux/arm64` images, smoke tests each
  offline (`doctor` plus the bank example `verify`), pushes per-arch tags,
  and publishes the multi-arch `ghcr.io/michaelcgood/raivana:<version>`
  and `:latest` manifest;
- signs that manifest and each architecture's image with cosign (keyless), attests
  its build provenance, and verifies the signature (`SECURITY.md` has the commands);
- publishes the `npm/` wrapper (`npx raivana`), which runs the exact same
  PyPI version through `uvx` or `pipx`. Bump `npm/package.json` with every
  release, alongside the version files above; the workflow fails if it does
  not match the release version.

A manual run (*Actions > Publish distribution > Run workflow*) backfills an
existing PyPI version, e.g. 0.3.16, without a new tag. It builds the image from
that version's tag, and also moves `:latest` to it.

### One-time setup (maintainer)

1. **npm first publish is manual** (done on 2026-12-29, together with the steps
   below). Trusted publishing only works for a
   package that already exists on npm, and the `raivana` name starts
   unregistered. From a checkout: `cd npm && npm publish --access public`
   (npm account with 2FA). After that, on npmjs.com open the package's
   *Settings > Trusted Publisher* and add GitHub Actions with owner
   `michaelcgood`, repository `raivana`, workflow
   `publish-distribution.yml`, no environment. Then set the repository
   variable `NPM_PUBLISH_ENABLED` to `true` (*Settings > Secrets and
   variables > Actions > Variables*). Until then the npm job is skipped and
   releases stay green; a manual run can also opt in with `publish_npm`.
2. **GHCR visibility.** After the first run, open the `raivana` package
   under the account's *Packages*, confirm it is public and linked to this
   repository, and check `docker pull ghcr.io/michaelcgood/raivana` works
   logged out.
3. **Homebrew** needs nothing here: `michaelcgood/homebrew-tap` polls PyPI
   daily, bumps the formula, and dispatches its formula test after each
   bump.
