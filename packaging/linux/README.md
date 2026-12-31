# Linux packages

A `.deb` and an `.rpm` for x86-64 and arm64. They install `raivana` with its own Python in `/opt/raivana`, so the system's
Python and its packages don't matter. They hold the core only: no `[mcp]`, `[server]` or framework extras.

```bash
sudo apt install ./raivana_VERSION_amd64.deb      # Debian, Ubuntu
sudo dnf install ./raivana-VERSION-1.x86_64.rpm   # Fedora, RHEL and compatible
```

- **Updates:** they are files, not a repository, so `apt upgrade` and `dnf upgrade` don't update them. Install the new file.
- **`raivana guard install`** writes a hook that starts the packaged Python. Run `raivana guard uninstall` before you remove
  the package, or the hook points at a Python that is gone.
- **`raivana guard install --scope project`** writes a shared hook that starts plain `python3`, so every machine needs one.

`build.sh` makes both for the machine it runs on. `test.sh` installs one on a clean system, scans, installs the guard and
checks that it refuses a call. The "Linux packages" workflow runs both for every release.
