"""Run the selected collectors and assemble one sanitized inventory."""

from __future__ import annotations

import datetime as _dt
import fnmatch
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from .. import __version__
from .collectors.base import CollectorResult
from .models import Inventory, NHIEntity


def load_owners(path: str | None) -> dict[str, str]:
    """owners.yaml: `{"<name or id glob>": "owner@example.com", ...}` (optionally under an `owners:` key)."""
    if not path:
        return {}
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    data = data.get("owners", data) if isinstance(data, dict) else {}
    return {str(k): str(v) for k, v in data.items() if v}


def apply_owners(entities: list[NHIEntity], owners: dict[str, str]) -> int:
    n = 0
    for e in entities:
        if e.owner:
            continue
        for pat, owner in owners.items():
            if fnmatch.fnmatch(e.name, pat) or fnmatch.fnmatch(e.id, pat):
                e.owner = owner
                e.metadata["owner_source"] = "owners map"
                n += 1
                break
    return n


def run_scan(selected: list[str], options: dict[str, Any], organization: str | None = None,
             owners_file: str | None = None, host_label: str | None = None,
             progress: Callable[[str], None] | None = None) -> tuple[Inventory, list[CollectorResult]]:
    results: list[CollectorResult] = []
    for name in selected:
        if progress:
            progress(name)
        if name == "mcp":
            from .collectors import mcp

            res = mcp.collect(project_dirs=tuple(options.get("project_dirs") or ()),
                              include_home=not options.get("no_home", False))
        elif name == "aws":
            from .collectors import aws

            res = aws.collect(profile=options.get("aws_profile"))
        elif name == "github":
            from .collectors import github

            res = github.collect(org=options.get("github_org"))
        elif name == "okta":
            from .collectors import okta

            res = okta.collect()
        elif name == "entra":
            from .collectors import entra

            res = entra.collect()
        else:  # pragma: no cover - guarded by the CLI
            raise ValueError(name)
        results.append(res)
    entities = [e for r in results for e in r.entities]
    apply_owners(entities, load_owners(owners_file))
    inv = Inventory(generated_at=_dt.datetime.now(_dt.timezone.utc).replace(microsecond=0),
                    generator=f"raivana {__version__}", organization=organization, host_label=host_label,
                    collectors=[r.status() for r in results], entities=entities)
    return inv, results
