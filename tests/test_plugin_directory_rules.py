"""Rules of the Claude plugin directory that block a submission: https://claude.com/docs/plugins/pre-submission-checklist"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[1] / "integrations" / "claude-code"
if not PLUGIN.is_dir():  # the PyPI sdist ships tests/ but not integrations/
    pytest.skip("integrations/claude-code is not in this checkout", allow_module_level=True)

DOWNLOAD = re.compile(r"\b(uvx|uv (run|tool|pip|add)|npx|bunx|pipx|pip3? install|npm (i|install|exec)|pnpm|yarn|brew install|"
                      r"curl|wget)\b")


def test_nothing_the_plugin_runs_downloads_a_package():
    files = [*PLUGIN.glob("commands/*.md"), PLUGIN / "hooks" / "hooks.json"]
    assert len(files) == 3
    assert [f.name for f in files if DOWNLOAD.search(f.read_text(encoding="utf-8"))] == []


def test_files_stay_under_the_size_that_needs_a_reviewer():
    assert [f.name for f in PLUGIN.rglob("*") if f.is_file() and f.suffix != ".png" and f.stat().st_size >= 256 * 1024] == []


def test_the_manifest_names_a_license_and_a_version():
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["license"] and manifest["version"] and manifest["author"]["name"]


def test_only_the_scan_runs_without_asking():
    front = {f.stem: f.read_text(encoding="utf-8").split("---")[1] for f in PLUGIN.glob("commands/*.md")}
    allowed = {name: re.findall(r"^allowed-tools: *(.*)$", text, re.M) for name, text in front.items()}
    assert allowed == {"scan": ["Bash(raivana scan:*)"], "sync": []}
    assert "Run it only after the user agrees." in (PLUGIN / "commands" / "sync.md").read_text(encoding="utf-8")


def test_sync_says_what_to_do_when_the_installed_version_is_too_old():
    assert "`No such command`" in (PLUGIN / "commands" / "sync.md").read_text(encoding="utf-8")
