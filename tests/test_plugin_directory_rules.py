"""Rules of the Claude plugin directory that block a submission: https://claude.com/docs/plugins/pre-submission-checklist"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[1] / "integrations" / "claude-code"
if not PLUGIN.is_dir():  # the PyPI sdist ships tests/ but not integrations/
    pytest.skip("integrations/claude-code is not in this checkout", allow_module_level=True)

LAUNCHER = re.compile(r"\b(uvx|uv run|npx|bunx|pipx run|pnpm dlx|yarn dlx)\b")


def test_nothing_the_plugin_runs_downloads_a_package():
    files = [*PLUGIN.glob("commands/*.md"), PLUGIN / "hooks" / "hooks.json"]
    assert len(files) == 3
    assert [f.name for f in files if LAUNCHER.search(f.read_text(encoding="utf-8"))] == []


def test_files_stay_under_the_size_that_needs_a_reviewer():
    assert [f.name for f in PLUGIN.rglob("*.*") if f.is_file() and f.suffix != ".png" and f.stat().st_size >= 256 * 1024] == []


def test_the_manifest_names_a_license_and_a_version():
    manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["license"] and manifest["version"] and manifest["author"]["name"]
