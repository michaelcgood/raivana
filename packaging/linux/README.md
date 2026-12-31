# Linux packages

A `.deb` and an `.rpm` for x86-64 and arm64. They install `raivana` with its own Python in `/opt/raivana`, so the system's
Python and its packages don't matter. They hold the core only: no `[mcp]`, `[server]` or framework extras.

```bash
sudo apt install ./raivana_VERSION_amd64.deb      # Debian, Ubuntu
sudo dnf install ./raivana-VERSION-1.x86_64.rpm   # Fedora, RHEL and compatible
```

- **Updates:** they are files, not a repository, so `apt upgrade` and `dnf upgrade` don't update them. Install the new file.
- **Security fixes:** the bundled Python and its OpenSSL don't get your system's security updates. They are fixed only when you
  install a newer raivana package. The Python version follows `UV_VERSION` in the workflow, so raise that (and its checksums) to
  pick up a new Python.
- **Release candidates** get no packages: `dpkg` and `rpm` would treat `1.0.0rc1` as newer than `1.0.0`.
- **`raivana guard install`** writes a hook that starts the packaged Python. Run `raivana guard uninstall` before you remove
  the package, or the hook points at a Python that is gone.
- **`raivana guard install --scope project`** writes a shared hook that starts plain `python3`, so every machine needs one.

On a release, `fetch-wheel.sh` takes the wheel from PyPI and stops unless `release.yml` signed that exact file for that tag.
`build.sh` makes both for the machine it runs on. `test.sh` installs one on a clean system, then as an ordinary user scans, installs the guard and
checks that it refuses a call. The "Linux packages" workflow runs both for every release.

## The apt and dnf repository (not live yet)

[Cloudsmith](https://cloudsmith.com) hosts repositories for open-source projects free of charge, and asks for credit in return.
The workflow uploads every release there once this is set up:

1. In Cloudsmith, create a repository named `raivana`: a Broadcast with the Open Source visibility type.
2. Create a service account and give it write access to that repository only.
3. Under OpenID Connect, add a provider with the URL `https://token.actions.githubusercontent.com`, that service account, and
   the required claims `repository` = `michaelcgood/raivana` and `event_name` = `release`. Without them, another repository on
   GitHub could log in.
4. In this repository's Actions variables, set `CLOUDSMITH_WORKSPACE` and `CLOUDSMITH_SERVICE` to the two short names.
