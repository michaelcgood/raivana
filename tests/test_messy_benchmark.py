"""Messy-policy benchmark: offline results must match the committed RESULTS, and the harness must be honest."""

import importlib.util
import json
from pathlib import Path

import pytest

from raivana import PolicyComposer, analyze

BENCH = Path(__file__).resolve().parents[1] / "benchmarks" / "messy"


@pytest.fixture(scope="module")
def bench():
    spec = importlib.util.spec_from_file_location("messy_run", BENCH / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def fresh(bench):
    return bench.run(live=False)


def test_offline_results_match_committed_snapshot(fresh):
    """If the engine changes, regenerate with `python benchmarks/messy/run.py --write` and review the diff."""
    committed = json.loads((BENCH / "results.json").read_text(encoding="utf-8"))
    for key in ("offline", "empty_policy_baseline", "offline_sentences"):
        assert fresh["summary"][key] == committed["summary"][key], key
    assert fresh["summary"]["hybrid_dry_run"]["sentences_sent"] == \
        committed["summary"]["hybrid_dry_run"]["sentences_sent"]


def test_empty_baseline_exposes_deny_inflation(fresh):
    base = fresh["summary"]["empty_policy_baseline"]
    assert base["permit_passed"] == 0 and base["deny_passed"] == base["deny_total"]


def test_cases_are_well_formed(bench):
    cases = bench.load_cases()
    assert len(cases) == 5
    for c in cases:
        assert c["checks"] and any(k["allow"] for k in c["checks"]) and any(not k["allow"] for k in c["checks"])


def test_hybrid_dry_run_routes_hard_sentences_without_network(bench):
    dry = bench.hybrid_dry_run("Look, nobody outside of IT should be messing with the system settings. "
                               "Only security officers may change the system configuration.")
    assert dry["requests"] == 1
    assert any("messing" in s for s in dry["sentences_sent"])
    assert not any("security officers" in s for s in dry["sentences_sent"])  # handled offline
    assert dry["est_cost_warm_usd"] < dry["est_cost_cold_usd"]


def test_blanket_permit_from_messy_text_is_flagged():
    """Known offline failure mode: an exception clause becomes a blanket permit. Analysis must flag it."""
    text = "Except in a documented emergency, no workforce member may access the record of a VIP patient."
    pol = PolicyComposer(engine="rules", learn=False).translate(text).policy
    blanket = [r for r in pol.rules if not r.all_conditions() and not r.actions and r.effect.value == "Permit"]
    if blanket:
        assert any(f.kind == "broad" and blanket[0].id in f.rules for f in analyze(pol))
