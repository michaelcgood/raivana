"""Raivana command-line interface."""

from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any, Literal

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from . import __version__
from .analysis import analyze, evaluate
from .archive import PolicyArchive
from .composer import ENGINES, PolicyComposer, TranslationResult, slugify
from .explain import describe_rule
from .generators import FORMATS, generate
from .ir import Policy
from .validate import check_policy

console = Console()
LEXERS = {"xacml": "xml", "cedar": "rust", "cedarschema": "rust", "rego": "rego", "ngac": "javascript", "json": "json"}
GENERIC_STEMS = {"policy", "policies", "input", "text", "rules", "access", "access-policy", "access_policy"}
EFFECT_STYLE = {"Permit": "bold green", "Deny": "bold red", "NotApplicable": "yellow"}


def _formats(value: str) -> list[str]:
    if value in ("all", "*"):
        return FORMATS
    fmts = [f.strip().lower() for f in value.split(",") if f.strip()]
    bad = [f for f in fmts if f not in FORMATS]
    if bad:
        raise click.BadParameter(f"unknown format(s) {bad}; choose from {', '.join(FORMATS)} or 'all'")
    return fmts


def _load_policy(ref: str) -> Policy:
    p = Path(ref)
    if p.exists():
        try:
            return Policy.load(str(p))
        except ValueError as e:  # not a policy, or one with an id that is a path
            raise click.ClickException(f"{ref} is not a valid policy file: {e}") from e
    arch = PolicyArchive()
    try:
        archived = arch.versions(ref)
    except ValueError:  # a mistyped path, not an archive id
        archived = []
    if archived:
        return arch.load(ref)
    raise click.ClickException(f"No policy file or archived policy named '{ref}'.")


def _parse_kv(items: tuple[str, ...]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in items:
        if "=" not in item:
            raise click.BadParameter(f"expected key=value, got '{item}'")
        k, v = item.split("=", 1)
        val: Any = v
        if v.lower() in ("true", "false"):
            val = v.lower() == "true"
        else:
            try:
                val = int(v)
            except ValueError:
                try:
                    val = float(v)
                except ValueError:
                    val = [x for x in v.split("|")] if "|" in v else v
        out[k] = val
    return out


# =========================================================================== rendering
def render_result(result: TranslationResult, show_code: list[str], verbose: bool = False) -> None:
    pol = result.policy
    head = Text.assemble(
        ("Policy ", "bold"), (pol.id, "bold cyan"), "   ",
        ("language ", "dim"), (f"{result.language}", "white"), "   ",
        ("type ", "dim"), (result.policy_type, "white"), "   ",
        ("engine ", "dim"), (result.engine, "white"), "   ",
        ("combining ", "dim"), (pol.combining.value + (f" / default {pol.default_effect.value}"
                                                       if pol.default_effect else ""), "white"))
    console.print(Panel(head, title="[bold]Raivana[/] translation", border_style="cyan"))

    t = Table(show_header=True, header_style="bold", expand=True, box=None, padding=(0, 1))
    t.add_column("#", style="dim", width=3)
    t.add_column("Policy text", ratio=3)
    t.add_column("Status", width=11)
    t.add_column("Via", width=22)
    t.add_column("Conf", width=5, justify="right")
    t.add_column("Rules", width=10)
    for s in result.sentences:
        style = {"translated": "green", "unresolved": "red", "meta": "blue"}.get(s.status, "dim")
        via = s.engine or "-"
        if s.template:
            via = f"{via}:{s.template}"
        t.add_row(str(s.index), s.text, f"[{style}]{s.status}[/]", via,
                  f"{s.confidence:.2f}" if s.confidence else "", ", ".join(s.rule_ids))
    console.print(t)

    console.print()
    for r in pol.rules:
        mark = "[green]PERMIT[/]" if r.effect.value == "Permit" else "[red]DENY  [/]"
        console.print(f"  {mark} [bold]{r.id:>4}[/]  {describe_rule(r)}", highlight=False)
    if verbose:
        for s in result.sentences:
            if s.analysis and s.analysis.entities:
                ents = ", ".join(f"{e.text}->{e.attribute.id if e.attribute else e.kind}"
                                 f"{'=' + str(e.value) if e.value else ''}" for e in s.analysis.entities)
                console.print(f"  [dim]#{s.index} signature={s.analysis.signature} entities: {ents}[/]")

    if result.findings:
        console.print()
        for f in result.findings:
            color = {"info": "blue", "warning": "yellow", "error": "red"}[f.severity]
            console.print(f"  [{color}]{f.kind:>11}[/] {f.message}")
    errors = [i for i in result.issues if i.severity == "error"]
    warns = [i for i in result.issues if i.severity == "warning"]
    if errors or warns:
        console.print()
    for i in errors:
        console.print(f"  [red]error[/] {i.rule or ''} {i.message}")
    for i in warns:
        console.print(f"  [yellow]warn [/] {i.rule or ''} {i.message}")
    for a in result.ambiguities:
        console.print(f"  [magenta]ambiguity[/] {a}")
    if result.learned:
        console.print()
        for item in result.learned:
            console.print(f"  [cyan]learned[/] {item.get('attribute') or 'action'} = {item['value']} "
                          f"[dim](from '{item.get('surface', '')}', {item.get('source', 'nlp')})[/]")
    if result.usage:
        tok_in = sum(u.input_tokens + u.cache_read_tokens + u.cache_write_tokens for u in result.usage)
        tok_out = sum(u.output_tokens for u in result.usage)
        models = ", ".join(sorted({u.model for u in result.usage}))
        console.print(f"\n  [dim]Claude: {models} | {tok_in} in / {tok_out} out tokens | "
                      f"est. cost ${result.cost_usd:.4f}[/]")
    for fmt in show_code:
        art = result.artifacts.get(fmt)
        if not art:
            continue
        console.print()
        console.print(Panel(Syntax(art.content, LEXERS.get(fmt, "text"), word_wrap=True, theme="monokai"),
                            title=f"{fmt} - {art.filename}", border_style="dim"))
        for w in art.warnings:
            console.print(f"  [yellow]{fmt} warning[/] {w}")


def write_artifacts(result: TranslationResult, outdir: Path) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    written = []
    for art in result.artifacts.values():
        p = outdir / art.filename
        p.write_text(art.content, encoding="utf-8")
        written.append(p)
    return written


# =========================================================================== commands
@click.group(context_settings={"help_option_names": ["-h", "--help"]},
             epilog="Enterprise connectors & implementation: https://vectoraccessgroup.com")
@click.version_option(__version__, prog_name="raivana")
def main() -> None:
    """Raivana - translate natural-language access policy into XACML, NGAC, Cedar and Rego.

    Reference implementation of US Patent 10,606,957 B1.
    """
    from .config import load_env

    load_env()



@main.command()
@click.argument("text", required=False)
@click.option("-f", "--file", "file_", type=click.Path(exists=True, dir_okay=False), help="Read policy text from a file.")
@click.option("-o", "--out", type=click.Path(file_okay=False), help="Write generated files to this directory.")
@click.option("-F", "--format", "fmt", default="json,xacml,ngac,cedar,cedarschema,rego", show_default=True,
              help=f"Comma-separated output formats ({', '.join(FORMATS)}) or 'all'.")
@click.option("-e", "--engine", type=click.Choice(ENGINES), default="auto", show_default=True,
              help="rules = offline; claude = LLM only; hybrid = offline first, Claude for the rest.")
@click.option("-m", "--model", default=None, help="Claude model id or alias (haiku|sonnet|opus|fable). Default: sonnet.")
@click.option("--route", type=click.Choice(["fixed", "auto"]), default="fixed", show_default=True,
              help="auto = pick Haiku/Sonnet/Opus by policy complexity.")
@click.option("--effort", type=click.Choice(["low", "medium", "high", "xhigh", "max"]), default="medium", show_default=True)
@click.option("--provider", type=click.Choice(["anthropic", "bedrock", "vertex", "foundry"]), default=None,
              help="Claude endpoint (default: anthropic or $RAIVANA_PROVIDER).")
@click.option("--policy-id", default=None, help="Policy identifier (default: derived from the text).")
@click.option("--threshold", type=float, default=0.6, show_default=True, help="Minimum confidence for offline matches.")
@click.option("--dictionary", "dictionaries", multiple=True, type=click.Path(exists=True),
              help="Extra attribute dictionary YAML (repeatable).")
@click.option("--policy-set", "policy_sets", multiple=True, type=click.Path(exists=True),
              help="Extra natural-language policy set YAML file or directory (repeatable).")
@click.option("-i", "--interactive", is_flag=True, help="Review each translation (accept / reject / drop).")
@click.option("--archive", "do_archive", is_flag=True, help="Store the result in the policy archive.")
@click.option("--save-learned", is_flag=True, help="Persist newly learned vocabulary to ~/.raivana/dictionary.yaml.")
@click.option("--show", "show", default=None, help="Formats to print (default: cedar unless -o is given).")
@click.option("--json", "as_json", is_flag=True, help="Print the full result as JSON.")
@click.option("-v", "--verbose", is_flag=True, help="Show NLP signatures and entities.")
def translate(text: str | None, file_: str | None, out: str | None, fmt: str, engine: str, model: str | None,
              route: str, effort: str, provider: str | None, policy_id: str | None, threshold: float,
              dictionaries: tuple[str, ...], policy_sets: tuple[str, ...], interactive: bool, do_archive: bool,
              save_learned: bool, show: str | None, as_json: bool, verbose: bool) -> None:
    """Translate natural-language policy TEXT (or --file, or stdin) into access control policy code."""
    if file_:
        text = Path(file_).read_text(encoding="utf-8")
        if not policy_id:
            # Name the policy after the file; generic names (policy.txt) use the folder name.
            fp = Path(file_).resolve()
            name = fp.stem if fp.stem.lower() not in GENERIC_STEMS else fp.parent.name
            policy_id = slugify(name)
    elif not text and not sys.stdin.isatty():
        text = sys.stdin.read()
    if not text:
        raise click.UsageError("Provide policy TEXT, --file, or pipe text on stdin.")
    formats = _formats(fmt)
    if out and "cedar" in formats and "cedarschema" not in formats:
        formats.append("cedarschema")  # Cedar's validator needs it
    composer = PolicyComposer(engine=engine, model=model, route=route, effort=effort, provider=provider,
                              threshold=threshold, extra_dictionaries=dictionaries, extra_policy_sets=policy_sets)
    if console.is_terminal and not as_json:
        # ASCII spinner: braille spinners crash legacy Windows consoles (cp1252).
        with console.status("Translating...", spinner="line"):
            result = composer.translate(text, policy_id=policy_id, formats=formats)
    else:
        result = composer.translate(text, policy_id=policy_id, formats=formats)

    if interactive:
        result = review_loop(composer, result, formats)

    if as_json:
        click.echo(json.dumps(result.to_dict(detail=verbose), indent=2, default=str))
    else:
        shown = _formats(show) if show else ([] if out else [f for f in ("cedar",) if f in formats])
        render_result(result, shown, verbose)
    if out:
        paths = write_artifacts(result, Path(out))
        if not as_json:
            console.print("\n  [green]wrote[/] " + ", ".join(str(p) for p in paths))
    if do_archive:
        m = PolicyArchive().save(result.policy, result.artifacts,
                                 {"engine": result.engine, "models": [u.model for u in result.usage]})
        if not as_json:
            console.print(f"  [green]archived[/] {m['policy_id']} {m['version']}"
                          + (" (unchanged)" if m.get("unchanged") else ""))
    if save_learned and result.learned:
        p = composer.save_learned()
        if not as_json:
            console.print(f"  [green]saved learned vocabulary[/] to {p}")
    if any(i.severity == "error" for i in result.issues):
        sys.exit(2)


def review_loop(composer: PolicyComposer, result: TranslationResult, formats: list[str]) -> TranslationResult:
    """Human-in-the-loop confirmation (patent FIG. 3 step 312 and FIG. 7 steps 710-718)."""
    console.print(Panel("Review each translated sentence: [bold]a[/]ccept, [bold]r[/]eject (try the next "
                        "matching sample rule), [bold]d[/]rop, accept [bold]A[/]ll remaining.", border_style="cyan"))
    idx = 0
    accept_all = False
    while idx < len(result.sentences):
        s = result.sentences[idx]
        if s.status != "translated" or accept_all:
            idx += 1
            continue
        console.print(f"\n[bold]#{s.index}[/] {s.text}")
        by_id = {r.id: r for r in result.policy.rules}
        for rid in s.rule_ids:
            r = by_id[rid]
            console.print(f"   [{EFFECT_STYLE[r.effect.value]}]{r.effect.value:6}[/] {describe_rule(r)}")
        choice = click.prompt("   accept/reject/drop/All", default="a",
                              type=click.Choice(["a", "r", "d", "A"]), show_choices=False)
        if choice == "A":
            accept_all = True
        elif choice == "r":
            result = composer.reject(result, s.index, formats)
            continue  # re-review the same sentence with its next candidate
        elif choice == "d":
            for rid in list(s.rule_ids):
                result = composer.remove_rule(result, rid, formats)
            s.status = "unresolved"
            s.notes.append("Dropped by reviewer.")
        idx += 1
    return composer.finalize(result, formats)


@main.command()
@click.argument("policy")
@click.option("-r", "--request", "request_json", help="Request as JSON.")
@click.option("-t", "--tests", "tests_file", type=click.Path(exists=True), help="YAML/JSON file of test cases.")
@click.option("-s", "--subject", multiple=True, help="Subject attribute key=value (repeatable).")
@click.option("-a", "--action", default=None, help="Action name.")
@click.option("-R", "--resource", multiple=True, help="Resource attribute key=value (repeatable).")
@click.option("-E", "--env", multiple=True, help="Environment attribute key=value (repeatable).")
@click.option("--json", "as_json", is_flag=True)
def test(policy: str, request_json: str | None, tests_file: str | None, subject: tuple[str, ...],
         action: str | None, resource: tuple[str, ...], env: tuple[str, ...], as_json: bool) -> None:
    """Evaluate access requests against POLICY (a .raivana.json file or archived policy id).

    \b
    raivana test hospital.raivana.json -s role=nurse -a read -R type=medical_record -E hour=10
    raivana test hospital.raivana.json --tests cases.yaml
    """
    pol = _load_policy(policy)
    if tests_file:
        import yaml

        cases = yaml.safe_load(Path(tests_file).read_text(encoding="utf-8"))
        cases = cases.get("tests", cases) if isinstance(cases, dict) else cases
        failures = 0
        t = Table(box=None, header_style="bold")
        for col in ("", "Test", "Expected", "Got", "Rules"):
            t.add_column(col)
        for i, case in enumerate(cases):
            d = evaluate(pol, case["request"])
            ok = d.decision == case["expect"]
            failures += not ok
            t.add_row("[green]PASS[/]" if ok else "[red]FAIL[/]", case.get("name", f"case {i}"), case["expect"],
                      f"[{EFFECT_STYLE[d.decision]}]{d.decision}[/]", ", ".join(d.determining_rules))
        if as_json:
            click.echo(json.dumps({"total": len(cases), "failures": failures}))
        else:
            console.print(t)
            console.print(f"\n{len(cases) - failures}/{len(cases)} passed")
        sys.exit(1 if failures else 0)
    if request_json:
        req = json.loads(request_json)
    else:
        if not action:
            raise click.UsageError("Provide --request JSON, --tests FILE, or at least --action.")
        req = {"subject": _parse_kv(subject), "action": action, "resource": _parse_kv(resource),
               "environment": _parse_kv(env)}
    d = evaluate(pol, req)
    if as_json:
        click.echo(json.dumps(d.to_dict(), indent=2, default=str))
        return
    console.print(Panel(Text(d.decision, style=EFFECT_STYLE[d.decision], justify="center"),
                        title="Decision", subtitle=d.reason, border_style=EFFECT_STYLE[d.decision].split()[-1]))
    t = Table(box=None, header_style="bold")
    for col in ("Rule", "Effect", "Applies", "Conditions"):
        t.add_column(col)
    for tr in d.trace:
        conds = "; ".join(f"{'[green]Y[/]' if c.result else '[red]N[/]'} {c.condition} (got {c.actual!r})"
                          for c in tr.conditions)
        act = "" if tr.action_match else "[red]N[/] action  "
        t.add_row(tr.rule_id, tr.effect, "[green]yes[/]" if tr.applicable else "[dim]no[/]", act + conds)
    console.print(t)


@main.command()
@click.argument("policy")
@click.option("--json", "as_json", is_flag=True)
def check(policy: str, as_json: bool) -> None:
    """Validate POLICY and detect conflicts, redundancies and impossible rules."""
    pol = _load_policy(policy)
    comp = PolicyComposer(engine="rules")
    issues = check_policy(pol, comp.dictionary)
    findings = analyze(pol)
    if as_json:
        click.echo(json.dumps({"issues": [i.to_dict() for i in issues],
                               "findings": [f.to_dict() for f in findings]}, indent=2, default=str))
    else:
        for i in issues:
            console.print(f"[{'red' if i.severity == 'error' else 'yellow'}]{i.severity}[/] {i.rule or ''} {i.message}")
        for f in findings:
            console.print(f"[{'blue' if f.severity == 'info' else 'yellow'}]{f.kind}[/] {f.message}")
            if f.witness and f.kind == "conflict":
                console.print(f"    [dim]example request: {json.dumps(f.witness)}[/]")
        if not issues and not findings:
            console.print("[green]No issues found.[/]")
    sys.exit(2 if any(i.severity == "error" for i in issues) else 0)


@main.command("generate")
@click.argument("policy")
@click.option("-F", "--format", "fmt", default="all", show_default=True)
@click.option("-o", "--out", type=click.Path(file_okay=False))
def generate_cmd(policy: str, fmt: str, out: str | None) -> None:
    """Generate policy code from a POLICY IR file (e.g. after hand-editing it)."""
    pol = _load_policy(policy)
    comp = PolicyComposer(engine="rules")
    for f in _formats(fmt):
        art = generate(pol, f, comp.dictionary)
        if out:
            Path(out).mkdir(parents=True, exist_ok=True)
            (Path(out) / art.filename).write_text(art.content, encoding="utf-8")
            console.print(f"[green]wrote[/] {Path(out) / art.filename}")
        else:
            console.print(Syntax(art.content, LEXERS.get(f, "text"), theme="monokai"))


generate_cmd.name = "generate"


@main.command()
@click.argument("policy")
def explain(policy: str) -> None:
    """Print a plain-English summary of POLICY."""
    pol = _load_policy(policy)
    console.print(f"[bold]{pol.id}[/] ({pol.combining.value}"
                  + (f", default {pol.default_effect.value}" if pol.default_effect else "") + ")")
    for r in pol.rules:
        console.print(f"  [{EFFECT_STYLE[r.effect.value]}]{r.id:>4}[/] {describe_rule(r)}")


@main.command()
@click.argument("policy")
@click.option("-n", "--requests", "n", default=300, show_default=True, help="Number of random requests.")
@click.option("--seed", default=7, show_default=True)
@click.option("--target", type=click.Choice(["all", "rego", "cedar"]), default="all", show_default=True,
              help="Engine to check against: rego = OPA only, cedar = Cedar only.")
def verify(policy: str, n: int, seed: int, target: str) -> None:
    """Differentially verify generated Cedar/Rego against the reference PDP on random requests."""
    from .verify import verify as run_verify

    pol = _load_policy(policy)
    bad = False
    for rep in run_verify(pol, n, seed, _targets(target)):
        if not rep.available or rep.skipped_reason:
            console.print(f"[dim]{rep.engine}: skipped - {rep.skipped_reason}[/]")
        elif rep.error:
            bad = True
            console.print(f"[red]{rep.engine}: error[/] {rep.error}")
        elif rep.mismatches:
            bad = True
            console.print(f"[red]{rep.engine}: {len(rep.mismatches)} mismatches[/] of {rep.checked}")
            console.print(json.dumps(rep.mismatches[0], indent=2, default=str))
        else:
            console.print(f"[green]{rep.engine}: {rep.checked}/{rep.checked} decisions agree[/]"
                          + ("; valid against the generated schema" if rep.engine == "cedar" else ""))
    sys.exit(1 if bad else 0)


@main.command()
@click.argument("source", required=False, type=click.Path(exists=True, dir_okay=False))
@click.option("--findings", "findings_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="Render the AI agent & NHI access audit report from this audit_findings.json instead.")
@click.option("--format", "out_format", type=click.Choice(["html", "md"]), default="html", show_default=True,
              help="Output format for --findings reports.")
@click.option("-o", "--out", default=None, type=click.Path(dir_okay=False),
              help="HTML file to write (default: <policy-id>.audit.html, or audit_report.html with --findings).")
@click.option("--pdf", "pdf", default=None, type=click.Path(dir_okay=False),
              help="Also print the report to this PDF (needs a local Chrome, Chromium or Edge).")
@click.option("--json", "json_out", default=None, type=click.Path(dir_okay=False),
              help="Also write the report data as JSON.")
@click.option("--title", default=None, help="Report title.")
@click.option("--prepared-for", default=None, help="Client or audience shown on the cover.")
@click.option("-e", "--engine", type=click.Choice(ENGINES), default="rules", show_default=True,
              help="Translation engine for policy text (ignored for .raivana.json input).")
@click.option("-m", "--model", default=None, help="Claude model id or alias for hybrid/claude engines.")
@click.option("--provider", type=click.Choice(["anthropic", "bedrock", "vertex", "foundry"]), default=None)
@click.option("--policy-id", default=None)
@click.option("--dictionary", "dictionaries", multiple=True, type=click.Path(exists=True),
              help="Client attribute dictionary YAML (repeatable); its synonyms override the bundled ones.")
@click.option("-n", "--requests", "n", default=300, show_default=True, help="Randomized verification requests.")
@click.option("--seed", default=7, show_default=True)
@click.option("--no-branding", is_flag=True,
              help="With --findings: remove Vector Access Group branding and the contact footer.")
def report(source: str | None, findings_file: str | None, out_format: str, out: str | None, pdf: str | None,
           json_out: str | None, title: str | None, prepared_for: str | None, engine: str, model: str | None,
           provider: str | None, policy_id: str | None, dictionaries: tuple[str, ...], n: int, seed: int,
           no_branding: bool) -> None:
    """Run translate + check + verify on SOURCE and export a client-ready HTML (and PDF) audit report.

    SOURCE is policy text (.txt/.md) or a reviewed policy file (.raivana.json). With --findings, render the
    AI agent & NHI access audit report from `raivana audit` output instead (SOURCE is not used).

    \b
    raivana report policy.txt -o audit.html --prepared-for "Acme Health"
    raivana report policy.txt -o audit.html --pdf audit.pdf
    raivana report --findings audit_findings.json --out audit_report.html
    raivana report --findings audit_findings.json --format md --out audit_report.md
    raivana report --findings audit_findings.json --no-branding   # neutral open-source attribution only

    The footer's contact link is $RAIVANA_REPORT_CONTACT_URL (default https://vectoraccessgroup.com).
    """
    if findings_file:
        if source:
            raise click.UsageError("pass either SOURCE (policy audit) or --findings (NHI audit), not both")
        target = _nhi_report(findings_file, out, out_format, prepared_for, branding=not no_branding)
        if pdf:
            from .report import html_to_pdf

            if out_format != "html":
                raise click.UsageError("--pdf needs --format html")
            try:
                console.print(f"[green]wrote[/] {html_to_pdf(target, pdf)}")
            except RuntimeError as e:
                raise click.ClickException(str(e)) from e
        return
    if not source:
        raise click.UsageError("missing SOURCE (a policy file), or pass --findings audit_findings.json")
    from .report import build_report, html_to_pdf, render_html

    path = Path(source)
    if path.name.endswith(".json"):
        pol = _load_policy(source)
        with console.status("Analysing and verifying...", spinner="line"):
            rep = build_report(pol, composer=PolicyComposer(engine="rules", extra_dictionaries=dictionaries),
                               title=title, prepared_for=prepared_for, verify_requests=n, seed=seed)
    else:
        if not policy_id:
            fp = path.resolve()
            policy_id = slugify(fp.stem if fp.stem.lower() not in GENERIC_STEMS else fp.parent.name)
        composer = PolicyComposer(engine=engine, model=model, provider=provider, learn=False,
                                  extra_dictionaries=dictionaries)
        with console.status("Translating, analysing and verifying...", spinner="line"):
            result = composer.translate(path.read_text(encoding="utf-8"), policy_id=policy_id, formats=["json"])
            rep = build_report(result.policy, result, composer, title=title, prepared_for=prepared_for,
                               verify_requests=n, seed=seed)
    target = Path(out or f"{rep.policy_id}.audit.html")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(rep), encoding="utf-8")
    c = rep.counts
    done, total = rep.coverage
    console.print(f"[green]wrote[/] {target}  ({done}/{total} statements translated, {len(rep.rules)} rules; "
                  f"findings: {c['high']} high, {c['medium']} medium, {c['low']} low, {c['info']} info)")
    for v in rep.verification:
        style = {"pass": "green", "fail": "red"}.get(v.status, "dim")
        console.print(f"  [{style}]{v.status:<7}[/] {v.target}: {v.detail}", highlight=False)
    if json_out:
        Path(json_out).write_text(json.dumps(rep.to_dict(), indent=2, default=str), encoding="utf-8")
        console.print(f"[green]wrote[/] {json_out}")
    if pdf:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "report.html"
            tmp.write_text(render_html(rep, expanded=True), encoding="utf-8")
            try:
                p = html_to_pdf(tmp, pdf)
            except RuntimeError as e:
                raise click.ClickException(str(e)) from e
        console.print(f"[green]wrote[/] {p}")
    sys.exit(1 if any(v.status == "fail" for v in rep.verification) else 0)


# --------------------------------------------------------------------------- dictionary
@main.group("dict")
def dict_group() -> None:
    """Inspect and extend the attribute dictionary."""


@dict_group.command("list")
@click.option("-a", "--attribute", default=None, help="Show only this attribute.")
def dict_list(attribute: str | None) -> None:
    comp = PolicyComposer(engine="rules")
    d = comp.dictionary
    t = Table(header_style="bold", box=None)
    for col in ("Attribute", "Category", "Type", "Values (synonyms)"):
        t.add_column(col)
    for a in sorted(d.attributes.values(), key=lambda a: a.id):
        if attribute and a.id != attribute:
            continue
        vals = "; ".join(f"[cyan]{v}[/] ({', '.join(s[:3])})" for v, s in sorted(a.values.items()))
        t.add_row(a.id, "|".join(a.categories), a.datatype, vals or "[dim]free-form[/]")
    console.print(t)
    if not attribute:
        console.print("\n[bold]Actions[/]: " + ", ".join(f"[cyan]{k}[/]" for k in sorted(d.actions)))


@dict_group.command("add")
@click.argument("attribute")
@click.argument("value")
@click.argument("synonyms", required=False, default="")
@click.option("-c", "--category", type=click.Choice(["subject", "resource", "environment", "action"]), default="subject")
@click.option("--path", type=click.Path(dir_okay=False), default=None, help="Dictionary file (default ~/.raivana/dictionary.yaml).")
def dict_add(attribute: str, value: str, synonyms: str, category: str, path: str | None) -> None:
    """Add VALUE (with comma-separated SYNONYMS) to ATTRIBUTE. Use attribute 'action' to add an action."""
    comp = PolicyComposer(engine="rules")
    syns = [s.strip() for s in synonyms.split(",") if s.strip()]
    if attribute == "action" or category == "action":
        comp.dictionary.add_action(value, syns or [value.replace("_", " ")], source="user")
    else:
        comp.dictionary.add_value(attribute, value, syns or [value.replace("_", " ")], category=category,  # type: ignore[arg-type]
                                  source="user")
    p = comp.save_learned(path)
    console.print(f"[green]added[/] {attribute}={value} -> {p}")


# --------------------------------------------------------------------------- archive
@main.group("archive")
def archive_group() -> None:
    """Browse the policy archive."""


@archive_group.command("list")
def archive_list() -> None:
    rows = PolicyArchive().list()
    if not rows:
        console.print("[dim]Archive is empty. Use `raivana translate --archive`.[/]")
        return
    t = Table(header_style="bold", box=None)
    for col in ("Policy", "Versions", "Latest", "Rules", "Created"):
        t.add_column(col)
    for r in rows:
        t.add_row(r["policy_id"], str(r["versions"]), r["latest"], str(r["rules"]), r["created"])
    console.print(t)


@archive_group.command("show")
@click.argument("policy_id")
@click.option("--version", default=None)
def archive_show(policy_id: str, version: str | None) -> None:
    arch = PolicyArchive()
    console.print_json(json.dumps(arch.load_manifest(policy_id, version)))


@main.command()
@click.option("--claude-code", "claude_code", is_flag=True,
              help="Check that Claude Code hard-blocks a raivana hook deny (version, settings, canary self-test).")
@click.option("--live", is_flag=True, help="With --claude-code: also run 3 short `claude -p` canary calls in a temp "
                                           "project (uses your Claude Code login; nothing else is touched).")
@click.option("--project-dir", default=None, type=click.Path(exists=True, file_okay=False),
              help="With --claude-code: project whose .claude/ settings to inspect (default: cwd).")
def doctor(claude_code: bool, live: bool, project_dir: str | None) -> None:
    """Check your installation and configuration (Python, extras, API key, verifiers).

    \b
    raivana doctor
    raivana doctor --claude-code          # PASS / WARN / FAIL with remediation steps
    raivana doctor --claude-code --live
    """
    if live and not claude_code:
        raise click.UsageError("--live needs --claude-code")
    if claude_code:
        _doctor_claude_code(live, project_dir)
        return
    import os
    import platform
    import shutil

    from rich.markup import escape

    from .config import env_paths, mask
    from .engines.llm import provider_model_id, provider_status, resolve_model

    def row(ok: bool | None, label: str, detail: str) -> None:
        mark = {True: "[green]OK  [/]", False: "[red]MISS[/]", None: "[yellow]opt [/]"}[ok]
        console.print(f"  {mark} {label:<26} {escape(detail)}")

    console.print(f"[bold]raivana {__version__}[/] on Python {platform.python_version()} ({platform.system()})")
    row(sys.version_info >= (3, 10), "Python >= 3.10", platform.python_version())
    for mod, extra, label in (("anthropic", "llm", "Claude SDK"), ("fastapi", "server", "Web server"),
                              ("mcp", "mcp", "MCP server"), ("cedarpy", "verify", "Cedar verifier")):
        try:
            __import__(mod)
            row(True, label, f"installed ({mod})")
        except ImportError:
            row(None, label, f'not installed - pip install "raivana[{extra}]"')
    found = [str(p) for p in env_paths() if p.is_file()]
    row(None if not found else True, ".env file", ", ".join(found) or "none (optional - see .env.example)")
    key = os.environ.get("ANTHROPIC_API_KEY")
    provider = os.environ.get("RAIVANA_PROVIDER", "anthropic")
    ready, detail = provider_status()
    if ready:
        cred = f", key {mask(key)}" if provider == "anthropic" else ""
        model = provider_model_id(resolve_model(None), provider.lower())
        row(True, "Claude engine", f"enabled - {detail}{cred}, model {model}")
        if provider != "anthropic":
            row(None, "Data boundary", f"requests go to your {provider} account; retention follows its settings")
    else:
        row(None, "Claude engine", f"off - {detail}")
    opa = shutil.which("opa")
    row(None if not opa else True, "OPA (Rego verifier)", opa or "not on PATH (optional)")
    console.print("\nTry: [bold]raivana demo[/]   then   [bold]raivana serve[/]")


def _doctor_claude_code(live: bool, project_dir: str | None) -> None:
    from .doctor_claude import run_doctor

    style = {"PASS": "bold green", "WARN": "bold yellow", "FAIL": "bold red"}
    with console.status("Checking Claude Code hook enforcement...", spinner="line"):
        checks = run_doctor(Path(project_dir) if project_dir else None, live=live)
    console.print("[bold]raivana doctor --claude-code[/]")
    for c in checks:
        console.print(f"  [{style[c.status]}]{c.status}[/] {c.name:<34} {escape(c.detail)}", highlight=False)
        if c.fix and c.status != "PASS":
            console.print(f"       [dim]fix: {escape(c.fix)}[/]", highlight=False)
    worst = "FAIL" if any(c.status == "FAIL" for c in checks) else (
        "WARN" if any(c.status == "WARN" for c in checks) else "PASS")
    console.print(f"\noverall: [{style[worst]}]{worst}[/]")
    sys.exit(1 if worst == "FAIL" else 0)


# --------------------------------------------------------------------------- servers & demos
@main.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, show_default=True)
def serve(host: str, port: int) -> None:
    """Start the REST API and web UI."""
    try:
        import uvicorn
    except ImportError as e:
        raise click.ClickException("Install server extras: pip install 'raivana[server]'") from e
    from ._local_http import listens_locally
    from .server import app, only_from_this_machine
    if listens_locally(host):
        only_from_this_machine(app, host)
    console.print(f"Raivana web UI on [bold cyan]http://{host}:{port}[/]  (API docs at /docs)")
    uvicorn.run(app, host=host, port=port, log_level="warning")


@main.command()
@click.option("--transport", type=click.Choice(["stdio", "streamable-http"]), default="stdio", show_default=True)
def mcp(transport: Literal["stdio", "streamable-http"]) -> None:
    """Run the Model Context Protocol server (lets AI agents translate and test policies)."""
    try:
        from .mcp_server import server
    except ImportError as e:
        raise click.ClickException("Install MCP extras: pip install 'raivana[mcp]'") from e
    server.run(transport)


@main.command("serve-authzen")
@click.option("--policy", "policy_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="Plain-English policy (any extension) or Raivana IR (.json). Default: the bundled MCP policy.")
@click.option("--engine", type=click.Choice(["builtin", "rego", "cedar"]), default="builtin", show_default=True,
              help="Decision engine. rego runs `opa eval`, cedar runs cedarpy; both are cross-checked against "
                   "builtin and fail closed on any disagreement.")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8080, show_default=True, help="0 picks a free port.")
@click.option("--catalog", "catalog_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="JSON tool/resource catalog that maps MCP tools onto the policy vocabulary "
                   "(default: the bundled catalog).")
@click.option("--public-url", default=None,
              help="Base URL advertised in /.well-known/authzen-configuration (default: http://HOST:PORT).")
@click.option("--approval-ttl", default=900, show_default=True, type=click.IntRange(min=1),
              help="Seconds an ARAP step-up access_request hint stays valid.")
@click.option("--as-of", "as_of", default=None,
              help="Evaluate token expiry at this RFC 3339 instant instead of now (reproducible runs).")
@click.option("-v", "--verbose", is_flag=True, help="Log every HTTP request.")
def serve_authzen(policy_file: str | None, engine: str, host: str, port: int, catalog_file: str | None,
                  public_url: str | None, approval_ttl: int, as_of: str | None, verbose: bool) -> None:
    """Run an OpenID AuthZEN 1.0 policy decision point for MCP tool calls (COAZ-MCP, ARAP step-up).

    \b
    raivana serve-authzen
    raivana serve-authzen --policy policy.txt --engine rego --port 8080
    curl -s http://127.0.0.1:8080/.well-known/authzen-configuration
    """
    import datetime as dt

    from .authzen import AuthZenPDP, Catalog, EngineUnavailable, load_policy, make_server

    clock = None
    if as_of:
        try:
            fixed = dt.datetime.fromisoformat(as_of.replace("Z", "+00:00"))
        except ValueError as e:
            raise click.BadParameter(f"not an RFC 3339 timestamp: {as_of}", param_hint="--as-of") from e
        fixed = fixed if fixed.tzinfo else fixed.replace(tzinfo=dt.timezone.utc)

        def clock() -> dt.datetime:
            return fixed
    try:
        policy, dictionary = load_policy(policy_file)
        catalog = Catalog.load(catalog_file)
        pdp = AuthZenPDP(policy, engine, catalog, dictionary, clock=clock, approval_ttl=approval_ttl)
        httpd = make_server(pdp, host, port, verbose)
    except (EngineUnavailable, ValueError, OSError) as e:
        raise click.ClickException(str(e)) from e
    bound = httpd.server_address[1]
    shown = f"[{host}]" if ":" in host else host
    pdp.base_url = (public_url or f"http://{shown}:{bound}").rstrip("/")
    console.print(f"AuthZEN PDP on [bold cyan]{pdp.base_url}[/]  policy [bold]{policy.id}[/] "
                  f"({len(policy.rules)} rules, fingerprint {policy.fingerprint()}), engine [bold]{engine}[/]")
    console.print(f"  GET  {pdp.base_url}/.well-known/authzen-configuration\n"
                  f"  POST {pdp.base_url}/access/v1/evaluation\n  POST {pdp.base_url}/access/v1/evaluations")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


@main.command("eval")
@click.option("-e", "--engine", type=click.Choice(ENGINES), default="rules", show_default=True)
@click.option("-m", "--model", default=None)
@click.option("--cases", type=click.Path(exists=True), default=None, help="Eval cases YAML.")
@click.option("--json", "as_json", is_flag=True)
def eval_cmd(engine: str, model: str | None, cases: str | None, as_json: bool) -> None:
    """Run the behavioural evaluation suite (policy text -> expected access decisions)."""
    from .evals import run_eval

    report = run_eval(engine=engine, model=model, cases_path=cases, progress=not as_json)
    if as_json:
        click.echo(json.dumps(report, indent=2, default=str))
    else:
        for c in report["cases"]:
            if not c["passed"]:
                console.print(f"[red]FAIL[/] {c['id']}: {c['text']}")
                for f in c["failures"][:3]:
                    console.print(f"     [dim]{f}[/]")
        console.print(f"\n[bold]{report['passed']}/{report['total']}[/] policies fully correct, "
                      f"[bold]{report['checks_passed']}/{report['checks']}[/] decisions correct "
                      f"({report['accuracy']:.1%}) with engine={engine}"
                      + (f", cost ${report['cost_usd']:.4f}" if report["cost_usd"] else ""))


@main.command()
@click.option("--example", type=click.Choice(["hospital", "bank", "cloud"]), default="hospital", show_default=True)
@click.option("-e", "--engine", type=click.Choice(ENGINES), default="rules", show_default=True)
def demo(example: str, engine: str) -> None:
    """Run an end-to-end showcase on a bundled example policy (offline by default)."""
    from importlib import resources

    text = (resources.files("raivana") / "data" / "examples" / f"{example}.txt").read_text(encoding="utf-8")
    console.print(Panel(text.strip(), title=f"Input policy: {example}", border_style="dim"))
    composer = PolicyComposer(engine=engine)
    result = composer.translate(text, policy_id=f"{example}-demo", formats=FORMATS)
    render_result(result, ["cedar"])
    probes = json.loads((resources.files("raivana") / "data" / "examples" / f"{example}.probes.json")
                        .read_text(encoding="utf-8"))
    console.print("\n[bold]Policy tester[/]")
    for p in probes:
        d = evaluate(result.policy, p["request"])
        ok = "[green]as expected[/]" if d.decision == p["expect"] else f"[red]expected {p['expect']}[/]"
        console.print(f"  {p['name']:<58} [{EFFECT_STYLE[d.decision]}]{d.decision:<13}[/] {ok}")
    try:
        from .verify import verify as run_verify

        reps = run_verify(result.policy, 300)
        console.print("\n[bold]Differential verification[/]")
        for rep in reps:
            if rep.ok:
                console.print(f"  [green]{rep.engine}: {rep.checked}/{rep.checked} decisions agree with the "
                              f"reference PDP[/]")
            else:
                console.print(f"  [dim]{rep.engine}: {rep.skipped_reason or rep.error or 'mismatch'}[/]")
    except Exception as e:  # noqa: BLE001
        console.print(f"[dim]verification skipped: {e}[/]")
    console.print("\n[dim]Deploying this to SailPoint, Entra ID, Okta or AWS IAM? "
                  "Vector Access Group - https://vectoraccessgroup.com[/]")


# =========================================================================== AI agent & NHI access audit
SEV_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "cyan"}
COLLECTOR_FLAGS = ("mcp", "aws", "github", "okta", "entra")


def _nhi_report(findings_file: str, out: str | None, fmt: str, prepared_for: str | None,
                proof: dict[str, Any] | None = None, remediation: dict[str, Any] | None = None,
                branding: bool = True, guardrails: bool = True) -> Path:
    from .nhi.models import AuditResult
    from .nhi.proof import build_remediation
    from .nhi.redact import MARKER_RE, find_secrets
    from .nhi.report import render_html, render_markdown

    result = AuditResult.load(findings_file)
    if remediation is None and guardrails:
        remediation = build_remediation(result)
    render = render_html if fmt == "html" else render_markdown
    text = render(result, prepared_for, proof, remediation, branding)
    if find_secrets(MARKER_RE.sub("", text)):
        raise click.ClickException("Refusing to write the report: it appears to contain an unredacted secret. "
                                   "Nothing was written. Please report this as a Raivana bug.")
    target = Path(out or f"audit_report.{fmt}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    console.print(f"[green]wrote[/] {target}  ({len(result.findings)} findings, {len(result.entities)} identities)")
    return target


def _targets(target: str) -> tuple[str, ...]:
    return ("cedar", "rego") if target == "all" else (target,)


def _print_guardrails(rem: dict[str, Any] | None, where: Path | None) -> None:
    """One panel showing the policy-to-code step: plain English -> Cedar/Rego -> verified block per finding."""
    if not rem:
        console.print("[dim]no high/critical findings: no remediation guardrails to compile[/]")
        return
    c, total = rem["counts"], len(rem["findings"])
    engines = ", ".join(["Raivana PDP"] + [name for key, name in (("cedar", "Cedar"), ("rego", "OPA"))
                                           if rem["engines"][key] == "ok"])
    langs = " + ".join(t.capitalize() for t in rem["targets"])
    conflicts = sum(a["kind"] == "conflict" for a in rem["analysis"])
    style = "green" if c["verified"] == total else "red"
    lines = [f"[bold]{len(rem['rules'])}[/] plain-English guardrails compiled offline to {langs}  |  "
             f"[{style}]{c['verified']}/{total}[/] high/critical findings verified blocked ({engines})  |  "
             f"{conflicts} conflicts"]
    for g in rem["rules"][:4]:
        mark = "[green]verified[/]" if g["status"] == "verified" else f"[red]{g['status']}[/]"
        lines.append(f"  {g['id']:<4} {mark}  \"{escape(g['statement'])}\"  ({len(g['findings'])} finding{'s' * (len(g['findings']) != 1)})")
    if len(rem["rules"]) > 4:
        lines.append(f"  ... and {len(rem['rules']) - 4} more" + (f" in {where}" if where else ""))
    console.print(Panel(Text.from_markup("\n".join(lines)), title="Policy-to-code remediation (deterministic)",
                        border_style="green" if c["verified"] == total else "red"))


def _print_audit_summary(result: Any) -> None:
    from collections import Counter

    from .nhi.evaluator import blast_band, blast_radius
    from .nhi.report import rank_entities

    counts = Counter(f.severity.value for f in result.findings)
    score = blast_radius(result)
    sev = "  ".join(f"[{SEV_STYLE[s]}] {s} [/] {counts.get(s, 0)}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    console.print(Panel(Text.from_markup(
        f"[bold]{len(result.entities)}[/] identities  |  [bold]{len(result.findings)}[/] findings  |  "
        f"blast radius [bold]{score}[/] ({blast_band(score)})\n{sev}"), title="NHI access audit", border_style="cyan"))
    if result.clauses:
        cc = Counter(c.status for c in result.clauses)
        console.print(f"  written policy: {cc.get('checked', 0)} hygiene checks, {cc.get('access_rule', 0)} access "
                      f"rules, {cc.get('not_checkable', 0)} not checkable (see report appendix)")
    t = Table(box=None, padding=(0, 1), header_style="bold")
    for col in ("Risk", "Source", "Identity", "Top finding"):
        t.add_column(col)
    for er in rank_entities(result)[:5]:
        f = er.findings[0]
        t.add_row(f"[{SEV_STYLE[er.worst.value]}]{er.score:>3}[/]", er.entity.source, er.entity.name,
                  f"{f.rule_id} {f.rule_title}")
    if result.findings:
        console.print(t)


def _command_prefix() -> str:
    """How the user can run raivana again: plain `raivana` when it is on PATH, else through uvx."""
    import shutil

    return "raivana" if shutil.which("raivana") else "uvx raivana"


def _local_mcp(project_dirs: tuple[str, ...], no_home: bool,
               config_files: tuple[str, ...] = ()) -> tuple[list[Any], Any, dict[str, Any]]:
    """Read local MCP client configs (user-level + the given projects and files, or the current directory) and
    analyze them."""
    from .mcp_risk import analyze
    from .nhi.collectors import mcp

    dirs = project_dirs or (() if config_files else (str(Path.cwd()),))
    res = mcp.collect(project_dirs=dirs, include_home=not no_home, config_files=config_files)
    return res.entities, res, analyze(res.entities, _command_prefix())


def _print_trifectas(entities: list[Any], res: Any, analysis: dict[str, Any], offline: bool = True) -> None:
    from .mcp_risk import CLIENT_LABEL

    servers = analysis["servers"]
    clients = sorted({CLIENT_LABEL.get(s.client, s.client) for s in servers})
    files = sorted({s.config_path for s in servers})
    console.print("[bold]raivana scan[/] [dim]local MCP configs, read-only"
                  + (", offline" if offline else "") + "[/]\n"
                  f"  {len(servers)} MCP server(s) in {len(files)} config file(s)"
                  + (f" ({', '.join(clients)})" if clients else ""), highlight=False)
    broken = getattr(res, "unreadable", [])
    shown = {f"could not parse {u['path']}: {u['error']}" for u in broken}
    for w in res.warnings:
        if w not in shown:  # unreadable configs are reported as RVN007 findings instead
            console.print(f"  [dim]{escape(w)}[/]")
    if broken:
        console.print(f"  [bold red]{len(broken)}[/] config file(s) cannot be parsed, so their servers were not "
                      "checked: see RVN007 below.", highlight=False)
    n_secret = sum(e.has_plaintext_secret for e in entities)
    if n_secret:
        console.print(f"  [bold red]{n_secret}[/] config entr(ies) hold a plaintext secret: redacted here, never "
                      "stored or printed.")
    findings = analysis["findings"]
    if not servers and broken:
        console.print("")
        return
    if not servers:
        console.print("\n  Nothing to check. Point at a repository with [bold]--project-dir PATH[/], or add MCP "
                      "servers to Claude Code, Cursor or VS Code.")
        return
    if not findings:
        console.print("\n  [green]No lethal trifecta:[/] no set of servers loaded together covers private data + "
                      "untrusted input + egress.")
    for f in findings:
        where = "user-level, every project" if f.session == "user" else f.session.split(":", 1)[-1]
        kind = "single-server" if f.kind == "single_server" else "cross-server"
        conf = "" if f.confidence == "manifest" else " [yellow](heuristic: no capability manifest for a server)[/]"
        console.print(f"\n  [bold red]{f.id}[/]  {kind} lethal trifecta  [dim]{CLIENT_LABEL.get(f.client, f.client)} "
                      f"({escape(where)})[/]{conf}", highlight=False)
        console.print(f"    servers: [bold]{escape(' + '.join(f.servers))}[/]", highlight=False)
        for leg, label in (("P", "private data"), ("U", "untrusted input"), ("E", "egress")):
            console.print(f"    {leg} {label:<15} {escape('; '.join(f.legs[leg]))[:150]}", highlight=False)
        console.print(f"    why: {escape(f.reason)}", highlight=False)
        console.print(f"    fix: [bold cyan]{escape(f.fix_command)}[/]", highlight=False)
    console.print("")


STAR_LINE = ("If this found something real, a star helps other developers find raivana: "
             "https://github.com/michaelcgood/raivana")


def _print_star_line(analysis: dict[str, Any]) -> bool:
    """One line asking for a GitHub star, printed after a text scan that found a trifecta.

    Shown only to a person at a terminal: never with --json or SARIF, never when output is piped, never when CI is
    set, and never with RAIVANA_NO_STAR set. Nothing is written to disk, so the scan stays read-only."""
    if not analysis["findings"] or not sys.stdout.isatty() or os.environ.get("CI") \
            or os.environ.get("RAIVANA_NO_STAR"):
        return False
    console.print(f"  [dim]{STAR_LINE}[/]", highlight=False)
    return True


@main.command()
@click.option("--mcp", "c_mcp", is_flag=True,
              help="Local MCP client configs (Claude Desktop/Code, Cursor, VS Code, Copilot CLI, Windsurf, Gemini CLI, Codex).")
@click.option("--aws", "c_aws", is_flag=True, help="AWS IAM users with access keys and automation/agent roles.")
@click.option("--github", "c_github", is_flag=True, help="GitHub Apps, tokens, OAuth apps and deploy keys of an org.")
@click.option("--okta", "c_okta", is_flag=True, help="Okta API tokens and OAuth service apps.")
@click.option("--entra", "c_entra", is_flag=True, help="Entra ID app registrations and service principals.")
@click.option("--all", "c_all", is_flag=True, help="Run every collector (those without credentials are skipped).")
@click.option("--project-dir", "project_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Repository to check for project-scoped MCP configs (repeatable). With no collector flag: "
                   "default is the current directory.")
@click.option("--no-home", is_flag=True, help="Skip user-level MCP configs, scan only project configs.")
@click.option("--github-org", default=None, help="GitHub organization (default: $RAIVANA_GITHUB_ORG).")
@click.option("--aws-profile", default=None, help="AWS named profile (default: the standard credential chain).")
@click.option("--owners", "owners_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML map of identity name/id glob -> owner, for owners not recorded in the source system.")
@click.option("--org", "organization", default=None, help="Organization name recorded in the inventory.")
@click.option("--host-label", default=None, help="Label for this machine in the inventory (hostname is never recorded).")
@click.option("-o", "--out", default=None, type=click.Path(dir_okay=False),
              help="Inventory file. Default with a collector flag: nhi_inventory.json. With no collector flag "
                   "nothing is written unless this is given.")
@click.option("--json", "as_json", is_flag=True, help="With no collector flag: print the trifecta analysis as JSON.")
@click.option("--export-evidence", "evidence_dir", default=None, type=click.Path(file_okay=False),
              help="Write a local evidence bundle (fail-closed hook, Cedar/Rego, redacted OWASP-mapped summary).")
@click.option("--no-branding", is_flag=True, help="With --export-evidence: neutral open-source attribution only.")
@click.option("--fail-on-trifecta", is_flag=True, help="Exit 1 when a lethal trifecta is found (for CI).")
@click.option("--format", "output_format", type=click.Choice(["text", "json", "sarif"]), default="text",
              show_default=True, help="With no collector flag: how to print the result (sarif: SARIF 2.1.0 for code "
                                      "scanning; --json is the same as --format json).")
@click.option("--sarif", "sarif_out", default=None, type=click.Path(dir_okay=False),
              help="With no collector flag: also write a SARIF 2.1.0 report to this file.")
@click.option("--fail-on", type=click.Choice(["none", "low", "medium", "high", "critical"]), default="none",
              show_default=True, help="With no collector flag: exit 1 if any finding has this severity or higher.")
@click.option("--ignore-file", default=None, type=click.Path(dir_okay=False),
              help="With no collector flag: accepted findings (default: .raivana-ignore.yml in the current "
                   "directory, when it exists). See `raivana scan --help-ignore`.")
@click.option("--check-packages", is_flag=True,
              help="With no collector flag: ask npm and PyPI whether each launched package exists (RVN006). Sends "
                   "only package names; without this flag the scan makes no network call.")
@click.option("--help-ignore", is_flag=True, help="Show the format of the ignore file and exit.")
@click.argument("paths", nargs=-1, type=click.Path(exists=True))
def scan(c_mcp: bool, c_aws: bool, c_github: bool, c_okta: bool, c_entra: bool, c_all: bool,
         project_dirs: tuple[str, ...], no_home: bool, github_org: str | None, aws_profile: str | None,
         owners_file: str | None, organization: str | None, host_label: str | None, out: str | None,
         as_json: bool, evidence_dir: str | None, no_branding: bool, fail_on_trifecta: bool, output_format: str,
         sarif_out: str | None, fail_on: str, ignore_file: str | None, check_packages: bool,
         help_ignore: bool,
         paths: tuple[str, ...]) -> None:
    """Find MCP servers that combine into a lethal trifecta; or discover non-human identities (read-only).

    With no collector flag: read the local MCP client configs (Claude Code, Cursor, VS Code, Claude Desktop,
    Copilot CLI, Windsurf, Gemini CLI, Codex; user-level and the current directory) and report which servers, loaded
    together, give an agent private data + untrusted input + egress, with one command per finding to block it.
    Offline unless --check-packages is given; no API key; secrets are redacted and never printed or stored.

    PATHS (repository folders or MCP config files) scan only those, without user-level configs: the form for CI.
    --format sarif or --sarif FILE gives SARIF 2.1.0 for GitHub code scanning, and --fail-on SEVERITY sets the exit
    code.

    With collector flags: write a sanitized NHI inventory for `raivana audit` (the original behavior).

    \b
    raivana scan                                   # local MCP trifecta check, zero setup
    raivana scan . --sarif raivana.sarif --fail-on high   # a repository, in CI
    raivana scan --export-evidence raivana-evidence
    raivana scan --mcp --project-dir ~/src/payments-api
    raivana scan --aws --github --github-org acme --okta --entra
    raivana scan --all --owners owners.yaml --org "Acme Corp" --out nhi_inventory.json
    """
    from .nhi.evaluator import write_json
    from .nhi.redact import SecretLeakError
    from .nhi.scan import run_scan

    if help_ignore:
        from . import ignore
        click.echo(ignore.__doc__.strip())
        return
    flags = {"mcp": c_mcp, "aws": c_aws, "github": c_github, "okta": c_okta, "entra": c_entra}
    selected = list(COLLECTOR_FLAGS) if c_all else [k for k in COLLECTOR_FLAGS if flags[k]]
    fmt = "json" if as_json else output_format
    if not selected:  # zero-flag mode: local MCP trifecta check
        from . import sarif

        dirs = tuple(p for p in paths if Path(p).is_dir())
        files = tuple(p for p in paths if not Path(p).is_dir())
        entities, res, analysis = _local_mcp(project_dirs + dirs, no_home or bool(paths), files)
        if check_packages:
            from . import package_check
            res.warnings.extend(package_check.check(entities))
        entries, ignore_path = _load_ignore(ignore_file)
        log = sarif.report(entities, analysis, Path.cwd(), res.warnings, res.unreadable) \
            if fmt == "sarif" or sarif_out or fail_on != "none" or entries or check_packages or res.unreadable \
            else None
        outcome = None
        if entries:
            from . import ignore
            analysis, outcome = ignore.apply(entries, analysis, log)
            notes = outcome.warnings(ignore_path)
            res.warnings.extend(notes)
            if log is not None and notes:
                log["runs"][0]["invocations"][0].setdefault("toolExecutionNotifications", []).extend(
                    {"level": "warning", "message": {"text": n}} for n in notes)
        if fmt == "json":
            click.echo(json.dumps({"servers": [s.__dict__ for s in analysis["servers"]],
                                   "findings": [f.to_dict() for f in analysis["findings"]],
                                   "suppressed": [{"entry": e.index, "rule": e.rule, "matched": what,
                                                   "reason": e.reason} for e, what in
                                                  (outcome.suppressed if outcome else [])],
                                   "missing_packages": [{"server": e.name, "package": e.metadata["missing_package"]}
                                                        for e in entities if "missing_package" in e.metadata],
                                   "unreadable_configs": res.unreadable,
                                   "warnings": res.warnings}, indent=2))
        elif fmt == "sarif":
            click.echo(json.dumps(log, indent=2))
        else:
            _print_trifectas(entities, res, analysis, offline=not check_packages)
            _print_star_line(analysis)
            if log:
                _print_other_results(log)
            if outcome:
                _print_suppressed(outcome, ignore_path)
        if sarif_out:
            assert log is not None  # built above whenever sarif_out is set
            Path(sarif_out).parent.mkdir(parents=True, exist_ok=True)
            Path(sarif_out).write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
            if fmt == "text":
                console.print(f"[green]wrote[/] {sarif_out}  (SARIF 2.1.0, {len(log['runs'][0]['results'])} "
                              "result(s))", highlight=False)
        if out:
            inv, _ = run_scan(["mcp"], {"project_dirs": project_dirs + dirs or (str(Path.cwd()),),
                                        "no_home": no_home or bool(paths)},
                         organization=organization, owners_file=owners_file, host_label=host_label)
            try:
                path = write_json(inv, out, "inventory")
            except SecretLeakError as e:
                raise click.ClickException(str(e)) from e
            if fmt == "text":
                console.print(f"[green]wrote[/] {path}")
        if evidence_dir:
            _write_evidence(evidence_dir, entities, analysis, not no_branding, quiet=fmt != "text")
        failed = bool(fail_on_trifecta and analysis["findings"])
        if log and sarif.meets(sarif.highest(log), fail_on):
            failed = True
            if fmt == "text":
                console.print(f"[bold red]failing:[/] a finding is {sarif.highest(log)} severity, at or above "
                              f"--fail-on {fail_on}", highlight=False)
        sys.exit(1 if failed else 0)
    if paths or fmt == "sarif" or sarif_out or fail_on != "none" or check_packages:
        raise click.UsageError("PATHS, --format sarif, --sarif, --fail-on and --check-packages apply to the MCP config scan: run "
                               "raivana scan without collector flags")
    with console.status("Scanning (read-only)...", spinner="line") as status:
        inv, results = run_scan(selected, {"project_dirs": project_dirs, "no_home": no_home, "github_org": github_org,
                                           "aws_profile": aws_profile},
                                organization=organization, owners_file=owners_file, host_label=host_label,
                                progress=lambda name: status.update(f"Scanning {name} (read-only)..."))
    for r in results:
        st = r.status()
        style = {"ok": "green", "partial": "yellow", "skipped": "dim", "error": "red"}[st.status]
        console.print(f"  [{style}]{st.status:<8}[/] {st.collector:<7} {st.entities:>4} identities"
                      + (f"  [dim]{st.detail}[/]" if st.detail else ""), highlight=False)
    secrets = sum(len(e.secrets) for e in inv.entities)
    if secrets:
        console.print(f"  [bold red]{secrets}[/] plaintext secret(s) found and redacted in "
                      f"{sum(e.has_plaintext_secret for e in inv.entities)} config entr(ies); values were not stored.")
    try:
        path = write_json(inv, out or "nhi_inventory.json", "inventory")
    except SecretLeakError as e:
        raise click.ClickException(str(e)) from e
    console.print(f"[green]wrote[/] {path}  ({len(inv.entities)} identities). Contains no secret values; safe to "
                  "share for the audit.")
    findings: list[Any] = []
    if "mcp" in selected and (evidence_dir or fail_on_trifecta):
        from .mcp_risk import analyze

        mcp_entities = [e for e in inv.entities if e.source == "mcp"]
        analysis = analyze(mcp_entities, _command_prefix())
        findings = analysis["findings"]
        if evidence_dir:
            _write_evidence(evidence_dir, mcp_entities, analysis, not no_branding)
    elif evidence_dir:
        raise click.UsageError("--export-evidence covers MCP configs: add --mcp (or run raivana scan with no flags)")
    sys.exit(1 if (results and all(r.error for r in results)) or (fail_on_trifecta and findings) else 0)


def _load_ignore(path: str | None) -> tuple[list[Any], str]:
    from . import ignore

    target = path or ignore.DEFAULT_FILE
    if not path and not Path(target).is_file():
        return [], target
    try:
        return ignore.load(target), target
    except (OSError, ignore.IgnoreFileError) as e:
        raise click.UsageError(str(e)) from e


def _print_suppressed(outcome: Any, path: str) -> None:
    """Suppressed findings, one line each. The lines start with `suppressed`, never with a rule id, so tools that
    count findings in the text (MegaLinter's error regex) don't count them."""
    if not outcome.suppressed:
        return
    console.print(f"  [bold]Accepted in {escape(path)}[/] (not counted for --fail-on)")
    for entry, what in outcome.suppressed:
        console.print(f"    suppressed by entry {entry.index}: {escape(what)}  [dim]{escape(entry.reason)}[/]",
                      highlight=False)
    console.print("")


def _print_other_results(log: dict[str, Any]) -> None:
    """The SARIF results that are not trifectas (those are printed above): secrets, transport, pinning, configs."""
    other = [r for r in log["runs"][0]["results"] if r["ruleId"] not in ("RVN001", "RVN002")
             and not r.get("suppressions")]
    if not other:
        return
    console.print("  [bold]Other findings[/]")
    for r in other:
        loc = r["locations"][0]["physicalLocation"]
        where = loc["artifactLocation"]["uri"] + (f":{loc['region']['startLine']}" if "region" in loc else "")
        console.print(f"    {r['ruleId']} {r['properties']['severity']:<8} {escape(r['message']['text'])}  "
                      f"[dim]{escape(where)}[/]", highlight=False)
    console.print("")


def _write_evidence(outdir: str, entities: list[Any], analysis: dict[str, Any], branding: bool,
                    quiet: bool = False) -> None:
    from .evidence import export_evidence
    from .nhi.redact import SecretLeakError

    try:
        res = export_evidence(outdir, entities, analysis, branding=branding)
    except SecretLeakError as e:
        raise click.ClickException(str(e)) from e
    if not quiet:
        rel = [Path(f).relative_to(res["dir"]).parts for f in res["files"]]
        parts = sorted({p[0] + ("/" if len(p) > 1 else "") for p in rel})
        console.print(f"[green]wrote[/] evidence bundle {res['dir']}/  ({len(res['files'])} files: "
                      f"{', '.join(parts)})")


# =========================================================================== hooks
@main.group("guard")
def guard_group() -> None:
    """Runtime guard for AI coding clients: refuse the MCP call that completes a lethal trifecta.

    \b
    raivana guard install                      # every client found in your home folder
    raivana guard install --client cursor      # one client
    raivana guard install --scope project      # this repository, for the whole team (commit the files)
    raivana guard status
    raivana guard log                          # what it refused, and why
    raivana guard uninstall

    Clients: Claude Code, OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot (CLI, VS Code, cloud agent), Devin Desktop
    (Windsurf). The guard is one standard-library Python script run by each client's pre-tool hook. It needs no
    network and keeps no data beyond a local decision log. Servers with a bundled capability manifest are covered out
    of the box; run `raivana hook sync` or `raivana guard label` to cover the rest. A server nothing covers is
    allowed, unless you turn on `raivana guard strict`.
    """


def _guard_clients(client: str, scope: str) -> list[str]:
    from .client_guard import CLIENTS, detect

    if client != "all":
        return [client]
    found = detect() if scope == "user" else list(CLIENTS)
    if not found:
        raise click.ClickException("no supported client found in your home folder: pass --client")
    return found


_GUARD_CLIENT = click.option("--client", default="all", show_default=True,
                             type=click.Choice(["all", "claude", "codex", "cursor", "gemini", "copilot", "devin"]),
                             help="Client to set up. all: every client with a config folder in your home folder "
                                  "(user scope), or every client (project scope).")
_GUARD_SCOPE = click.option("--scope", type=click.Choice(["user", "project"]), default="user", show_default=True,
                            help="user: every project on this machine. project: config files in --project-dir, "
                                 "meant to be committed.")
_GUARD_PROJECT = click.option("--project-dir", default=None, type=click.Path(exists=True, file_okay=False),
                              help="Repository for --scope project (default: cwd).")


@guard_group.command("install")
@_GUARD_CLIENT
@_GUARD_SCOPE
@_GUARD_PROJECT
def guard_install(client: str, scope: str, project_dir: str | None) -> None:
    """Install the guard into each client's pre-tool hook (configs are backed up first)."""
    from .client_guard import CLIENT_LABEL, NOTES, entry_problem, install, script_path

    done = False
    for c in _guard_clients(client, scope):
        try:
            r = install(c, scope, project_dir)
        except (OSError, ValueError) as e:
            console.print(f"[red]{CLIENT_LABEL[c]}: not installed[/] ({escape(str(e))})", highlight=False)
            continue
        done = True
        console.print(f"[green]{CLIENT_LABEL[c]}[/]: {escape(str(r['config']))}"
                      + (" (replaced the earlier raivana entry)" if r["replaced"] else ""), highlight=False)
        console.print(f"  [dim]{escape(NOTES[c])}[/]", highlight=False)
        problem = entry_problem(c, scope, project_dir)
        if problem:
            console.print(f"  [yellow]Warning: {escape(problem)}. Install Python 3.11 or later outside a virtual "
                          "environment, then run this again.[/]", highlight=False)
    console.print(f"guard script: {escape(str(script_path(scope, project_dir)))}", highlight=False)
    console.print("Covered out of the box: servers with a bundled manifest (filesystem, fetch, GitHub, Playwright, "
                  "Context7, PostgreSQL, Slack). Run [bold]raivana hook sync[/] to cover the rest.")
    if done:
        console.print("Raivana collects no usage data. If you use it, please tell us: "
                      "https://github.com/michaelcgood/raivana/issues/new?template=using-raivana.yml",
                      highlight=False, soft_wrap=True)


@guard_group.command("uninstall")
@_GUARD_CLIENT
@_GUARD_SCOPE
@_GUARD_PROJECT
def guard_uninstall(client: str, scope: str, project_dir: str | None) -> None:
    """Remove the guard's hook entries (other hooks are left alone)."""
    from .client_guard import CLIENT_LABEL, uninstall

    for c in _guard_clients(client, scope):
        r = uninstall(c, scope, project_dir)
        state = "removed" if r["removed"] else "not installed"
        console.print(f"{CLIENT_LABEL[c]}: {state} ({escape(str(r['config']))})", highlight=False)


@guard_group.command("status")
@_GUARD_SCOPE
@_GUARD_PROJECT
def guard_status(scope: str, project_dir: str | None) -> None:
    """Show which clients have the guard installed."""
    from .client_guard import CLIENT_LABEL, CLIENTS, config_path, detect, entry_problem, installed, outdated_entry

    found = set(detect())
    for c in CLIENTS:
        mark = "[green]installed[/]" if installed(c, scope, project_dir) else "not installed"
        if outdated_entry(c, scope, project_dir):
            mark = "[yellow]installed, but out of date: run raivana guard install again[/]"
        problem = entry_problem(c, scope, project_dir)
        if problem:
            fix = "install Python 3.11 or later outside a virtual environment" if scope == "project" and problem.startswith("python3 ") else \
                "run raivana guard install again"
            mark = f"[red]installed, but {escape(problem)}: {fix}[/]"
        seen = "" if scope == "project" or c in found else " [dim](client not found)[/]"
        console.print(f"  {CLIENT_LABEL[c]:<26} {mark}{seen}  [dim]{escape(str(config_path(c, scope, project_dir)))}[/]",
                      highlight=False)


@guard_group.group("untrusted")
def guard_untrusted() -> None:
    """Folders that hold other people's files: cloned code, downloads, attachments.

    \b
    raivana guard untrusted add ~/Downloads ~/src/forks
    raivana guard untrusted list
    raivana guard untrusted remove ~/Downloads

    The guard counts files as private data only. For a folder on this list it also counts what the filesystem and
    git servers read there as untrusted input. After one such read, the session can no longer send data out. In
    Claude Code this includes its own Read, Grep, Glob and WebFetch. Shell commands are not covered in any client.
    The list is ~/.raivana/untrusted-folders.json. It takes effect at the next call and covers every client.
    """


@guard_untrusted.command("add")
@click.argument("folders", nargs=-1, required=True, type=click.Path(exists=True, file_okay=False))
def guard_untrusted_add(folders: tuple[str, ...]) -> None:
    """Add folders to the list."""
    from .client_guard import absolute_folder, untrusted_list, write_untrusted

    listed = untrusted_list()
    listed += [f for f in dict.fromkeys(absolute_folder(f) for f in folders) if f not in listed]
    write_untrusted(listed)
    for f in listed:
        console.print(f"  {escape(f)}", highlight=False)


@guard_untrusted.command("remove")
@click.argument("folders", nargs=-1, required=True, type=click.Path())
def guard_untrusted_remove(folders: tuple[str, ...]) -> None:
    """Remove folders from the list."""
    from .client_guard import absolute_folder, untrusted_list, write_untrusted

    listed = untrusted_list()
    gone = {absolute_folder(f) for f in folders}
    missing = sorted(gone - set(listed))
    if missing:
        raise click.ClickException("not on the list: " + ", ".join(missing))
    write_untrusted([f for f in listed if f not in gone])


@guard_untrusted.command("list")
def guard_untrusted_list() -> None:
    """Show the list."""
    from .client_guard import untrusted_list

    for f in untrusted_list():
        click.echo(f)


def _settings() -> dict[str, Any]:
    from ._hook_runtime import server_settings

    try:
        settings: dict[str, Any] = server_settings()
    except (OSError, ValueError) as e:
        raise click.ClickException(str(e)) from e
    return settings


@guard_group.command("strict")
@click.argument("state", required=False, type=click.Choice(["on", "off"]))
def guard_strict(state: str | None) -> None:
    """Refuse MCP servers that nothing classifies (off by default).

    Without strict mode the guard allows a server it knows nothing about. With it, every call to such a server is
    refused until you label it with `raivana guard label`. Servers with a bundled manifest, a label of yours, or an
    entry from `raivana hook sync` (which may be a guess) work as before.

    \b
    raivana guard strict          # is it on, and which of your servers would be refused here
    raivana guard strict on
    raivana guard strict off
    """
    from ._hook_runtime import tool_prefix
    from .client_guard import outdated_scripts, script_path, write_server_settings
    from .hooks import SYNCED_TABLE

    settings = _settings()
    synced = SYNCED_TABLE.expanduser()
    try:
        table = json.loads(synced.read_text(encoding="utf-8")) if synced.is_file() else {}
        if not isinstance(table, dict):
            raise ValueError
    except (OSError, ValueError) as e:
        raise click.ClickException(f"{synced} is not readable: run raivana hook sync, or delete it") from e
    if state:
        settings["strict"] = state == "on"
        write_server_settings(settings)
    console.print(f"strict mode: {'on' if settings['strict'] else 'off'}")
    if state == "off":
        return
    for path in outdated_scripts():
        console.print(f"[yellow]{escape(str(path))} is from before strict mode and ignores it: "
                      + ("run raivana guard install" if path == script_path("user") else
                         "run raivana guard install --scope project" if path == script_path("project") else
                         "update the raivana plugin in Claude Code") + "[/]", highlight=False)
    synced_as = {tool_prefix(name): e["finding"] for name, e in table.items() if isinstance(e, dict)}
    _, _, analysis = _local_mcp((), False)
    names = sorted({tool_prefix(s.name) for s in analysis["servers"]
                    if not s.disabled and (s.guessed or not s.basis.startswith("manifest:"))
                    and synced_as.get(tool_prefix(s.name), s.basis if s.guessed else None) in (
                        (s.basis,) if s.guessed else (None,))} - set(settings["labels"]))
    if names:
        console.print("Refused in strict mode until you label them:" if settings["strict"] else
                      "Strict mode would refuse these until you label them:")
        for name in names:
            console.print(f"  {escape(name)}", highlight=False)


@guard_group.command("label")
@click.argument("server", required=False)
@click.option("--private", is_flag=True, help="It can read private data.")
@click.option("--untrusted", is_flag=True, help="It returns text an outsider could have written.")
@click.option("--sends", is_flag=True, help="It can send data out, or change something.")
@click.option("--none", "nothing", is_flag=True, help="None of these.")
@click.option("--remove", is_flag=True, help="Remove your label.")
def guard_label(server: str | None, private: bool, untrusted: bool, sends: bool, nothing: bool, remove: bool) -> None:
    """Say what an MCP server can do, for servers without a bundled manifest. With no server: show your labels.

    The label covers all the server's tools, in every client and with or without strict mode. It goes by the name the
    server is configured under, so another project's server with the same name gets it too. A bundled manifest wins
    over a label; a label wins over `raivana hook sync`.

    \b
    raivana guard label crm --private --sends
    raivana guard label calculator --none
    raivana guard label crm --remove
    """
    from ._hook_runtime import tool_prefix
    from .client_guard import write_server_settings

    settings = _settings()
    labels = settings["labels"]
    server = tool_prefix(server) if server else server
    legs = [leg for leg, on in (("P", private), ("U", untrusted), ("E", sends)) if on]
    if not server:
        if legs or nothing or remove:
            raise click.UsageError("name the server")
        for name, has in sorted(labels.items()):
            click.echo(f"{name}  {'/'.join(has) or 'none'}")
        return
    if bool(legs) + nothing + remove != 1:
        raise click.UsageError("give --private, --untrusted or --sends (any that apply), or only --none, or only "
                               "--remove")
    if remove:
        if server not in labels:
            raise click.ClickException(f"no label for {server}")
        del labels[server]
    else:
        labels[server] = legs
    write_server_settings(settings)


@guard_group.command("log")
@click.option("--all", "everything", is_flag=True, help="Allowed calls too, not only refused ones.")
@click.option("--session", default=None, help="Only the session whose id starts with this.")
@click.option("--limit", default=20, show_default=True, type=click.IntRange(min=1), help="How many calls, newest last.")
@click.option("--json", "as_json", is_flag=True, help="One JSON object per line.")
@click.option("--summary", "as_summary", is_flag=True, help="Only counts, with no tool, file or session names. Safe to share.")
@click.option("--days", default=None, type=click.IntRange(1, 3650), help="How many days --summary covers.  [default: 7]")
def guard_log(everything: bool, session: str | None, limit: int, as_json: bool, as_summary: bool,
              days: int | None) -> None:
    """Show what the guard refused, and what the session had read by then.

    Covers every client on this machine. It lists only calls the guard counted: MCP servers it knows or you labeled.
    Exits with 1 if a line was changed or is damaged. Someone who can write the file can also rebuild all of it, so
    that check finds accidents and careless edits, not every forgery.
    """
    from .guard_log import lines_for, log_folder, read_log, summary, summary_lines, when

    if as_summary and (everything or session):
        raise click.UsageError("--summary counts every call and session: leave out --all and --session.")
    if days and not as_summary:
        raise click.UsageError("--days needs --summary.")
    try:
        entries, bad = read_log(log_folder())
    except OSError as e:
        raise click.ClickException(f"cannot read the log: {e}") from e
    if session:
        entries = [x for x in entries if x.get("session", "").startswith(session)]
    shown = [x for x in entries if everything or x.get("decision") == "deny"][-limit:]
    if as_summary:
        counts = summary(entries, days or 7, datetime.datetime.now(datetime.timezone.utc))
        click.echo(json.dumps(counts) if as_json else "\n".join(summary_lines(counts)))
    elif as_json:
        for entry in shown:
            click.echo(json.dumps(entry, sort_keys=True))
    elif not entries:
        click.echo("The guard has recorded nothing" + (" for that session." if session else " yet. `raivana guard status` "
                                                       "shows where it is installed."))
    else:
        calls = [x for x in entries if x.get("decision") not in ("reset", "forked")]
        refused = sum(x.get("decision") == "deny" for x in calls)
        click.echo(f"{len(calls)} calls in {len({x.get('session') for x in calls})} sessions since "
                   f"{when(entries[0].get('ts', ''))}, {refused} refused.")
        for entry in shown:
            click.echo("\n".join(["", *lines_for(entry)] if entry.get("decision") == "deny" else lines_for(entry)))
    if bad:
        click.echo(f"warning: {bad} line(s) of the log are damaged or were changed.", err=True)
        raise SystemExit(1)


@guard_group.command("print")
def guard_print() -> None:
    """Print the guard script, for review or to install it by hand (`--client <name>` selects the client)."""
    from .client_guard import render_guard

    click.echo(render_guard(), nl=False)


@main.group("hook")
def hook_group() -> None:
    """Export a fail-closed Claude Code PreToolUse hook for findings from `raivana scan`."""


@hook_group.command("export")
@click.option("--finding", "finding_ids", multiple=True, help="Finding id from `raivana scan` (repeatable).")
@click.option("--all", "all_findings", is_flag=True, help="Every Claude Code finding.")
@click.option("-o", "--out", "outdir", default="raivana-hooks", show_default=True, type=click.Path(file_okay=False),
              help="Folder for the hook script, settings snippet and README (when not --install).")
@click.option("--install", is_flag=True, help="Install the hook and merge it into Claude Code settings (backed up).")
@click.option("--scope", type=click.Choice(["project", "user"]), default="project", show_default=True,
              help="--install target: project = <project>/.claude/settings.local.json, user = ~/.claude/settings.json.")
@click.option("--project-dir", "project_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Project scanned for configs, and the --install target with --scope project (default: cwd).")
@click.option("--no-home", is_flag=True, help="Skip user-level MCP configs when resolving findings.")
@click.option("--decision-format", type=click.Choice(["exit2", "json"]), default="exit2", show_default=True,
              help="How the hook denies: exit code 2 + stderr, or a JSON permissionDecision deny.")
@click.option("--include-builtins", is_flag=True,
              help="Also feed Read/Grep/Glob (private data) and WebFetch/WebSearch (untrusted input) into the taint.")
def hook_export(finding_ids: tuple[str, ...], all_findings: bool, outdir: str, install: bool, scope: str,
                project_dirs: tuple[str, ...], no_home: bool, decision_format: str, include_builtins: bool) -> None:
    """Write (or --install) a deterministic local PreToolUse hook: no proxy, no Docker, no cloud account.

    \b
    raivana hook export --finding RVN-1A2B3C4D --install --scope user
    raivana hook export --all -o raivana-hooks          # review first, then merge settings.snippet.json yourself
    """
    from .hooks import CAVEATS, export, python_problem, settings_entry
    from .hooks import install as do_install

    _, _, analysis = _local_mcp(project_dirs, no_home)
    hookable = [f for f in analysis["findings"] if f.client == "claude_code"]
    if all_findings:
        chosen = hookable
    else:
        if not finding_ids:
            raise click.UsageError("give --finding ID (from `raivana scan`) or --all")
        known = {f.id: f for f in analysis["findings"]}
        missing = [i for i in finding_ids if i.upper() not in known]
        if missing:
            raise click.ClickException(f"no current finding {', '.join(missing)}: run `raivana scan` again with the "
                                       "same --project-dir / --no-home (ids follow your configs)")
        chosen = [known[i.upper()] for i in finding_ids]
        other = [f.id for f in chosen if f.client != "claude_code"]
        if other:
            raise click.ClickException(f"{', '.join(other)} are not Claude Code sessions: use "
                                       "`raivana scan --export-evidence DIR` for Cedar/Rego/AuthZEN instead")
    if not chosen:
        console.print("No Claude Code trifecta findings: nothing to export.")
        return
    if install:
        target = project_dirs[0] if project_dirs else None
        r = do_install(chosen, analysis["servers"], scope, target, decision_format, include_builtins)
        console.print(f"[green]installed[/] {r['script']}\n[green]updated[/] {r['settings']}"
                      + (f"  (backup {r['backup'].name})" if r["backup"] else "")
                      + (f", replaced {r['replaced']} earlier raivana entr(ies)" if r["replaced"] else ""))
        console.print("Restart Claude Code (or open /hooks) to load it. Verify: [bold]raivana doctor --claude-code"
                      "[/]   Undo: [bold]raivana hook uninstall" + (" --scope user" if scope == "user" else "")
                      + "[/]")
        console.print(f"[dim]Trust-domain caveats and limits: {r['readme']}[/]")
        problem = python_problem(settings_entry(r["script"], {})["hooks"][0]["command"])
        if problem:
            console.print(f"[yellow]Warning: {escape(problem)}. Install Python 3.9 or later outside a virtual "
                          "environment, then run this again.[/]", highlight=False)
    else:
        files = export(chosen, analysis["servers"], outdir, decision_format, include_builtins)
        console.print(f"[green]wrote[/] {files['script']}, {files['snippet']}, {files['readme']}")
        console.print(f"[dim]{escape(CAVEATS)}[/]")


@hook_group.command("simulate")
@click.argument("tools", nargs=-1, required=True)
@click.option("--scope", type=click.Choice(["project", "user"]), default="project", show_default=True)
@click.option("--project-dir", default=None, type=click.Path(exists=True, file_okay=False))
def hook_simulate(tools: tuple[str, ...], scope: str, project_dir: str | None) -> None:
    """Feed tool calls, in order, to the installed hook as one fresh session and show each decision.

    Uses a throwaway state directory: your real sessions are not touched.

    \b
    raivana hook simulate --scope user mcp__filesystem__read_text_file mcp__fetch__fetch mcp__fetch__fetch
    """
    import os
    import subprocess
    import tempfile

    from .hooks import HOOK_FILE, python_command, settings_path

    script = settings_path(scope, project_dir).parent / "hooks" / HOOK_FILE
    if not script.exists():
        raise click.ClickException(f"no installed hook at {script}: run `raivana hook export ... --install` first")
    with tempfile.TemporaryDirectory(prefix="raivana-sim-") as td:
        env = {**os.environ, "RAIVANA_HOOK_STATE_DIR": td}
        for n, tool in enumerate(tools, 1):
            payload = json.dumps({"session_id": "simulate", "hook_event_name": "PreToolUse", "tool_name": tool,
                                  "tool_input": {}})
            p = subprocess.run([python_command(), str(script)], input=payload, capture_output=True, text=True,
                               env=env, timeout=30)
            if p.returncode == 0 and '"deny"' not in p.stdout:
                console.print(f"  {n}. [green]allowed[/]  {escape(tool)}", highlight=False)
            else:
                console.print(f"  {n}. [bold red]denied[/]   {escape(tool)}  [dim](exit {p.returncode})[/]",
                              highlight=False)
                why = (p.stderr or p.stdout).strip()
                if why:
                    console.print(f"     [dim]{escape(why[:300])}[/]", highlight=False)


@hook_group.command("uninstall")
@click.option("--scope", type=click.Choice(["project", "user"]), default="project", show_default=True)
@click.option("--project-dir", default=None, type=click.Path(exists=True, file_okay=False))
def hook_uninstall(scope: str, project_dir: str | None) -> None:
    """Remove raivana's PreToolUse entry (other hooks are kept; the settings file is backed up first)."""
    from .hooks import uninstall

    r = uninstall(scope, project_dir)
    console.print(f"removed {r['removed']} raivana entr(ies) from {r['settings']}"
                  + (f" (backup {r['backup'].name})" if r["backup"] else ""))


@hook_group.command("sync")
@click.option("--project-dir", "project_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Project whose .mcp.json servers to include (repeatable; default: cwd).")
@click.option("--no-home", is_flag=True, help="Skip user-level MCP configs.")
@click.option("-o", "--out", "out_path", default=None, type=click.Path(dir_okay=False),
              help="Table file (default: ~/.raivana/claude-code-hook-table.json, which the plugin reads).")
def hook_sync(project_dirs: tuple[str, ...], no_home: bool, out_path: str | None) -> None:
    """Classify your Claude Code MCP servers for the raivana Claude Code plugin.

    The plugin recognizes servers that have a bundled capability manifest on its own. Run this to also cover the
    rest: it writes what `raivana scan` concludes about every server, heuristics included, to a table the plugin
    reads. Run it again after adding or renaming a server.

    \b
    raivana hook sync
    raivana hook sync --project-dir ~/code/app
    """
    from .hooks import write_synced_table

    _, _, analysis = _local_mcp(project_dirs, no_home)
    path, table = write_synced_table(analysis["servers"], out_path)
    console.print(f"[green]wrote[/] {path}: {len(table)} Claude Code server(s) classified")
    for name, entry in sorted(table.items()):
        legs = sorted({leg for v in entry["tools"].values() for leg in v} | set(entry["default"]))
        console.print(f"  {escape(name)}  [dim]{'/'.join(legs) or '-'}  ({escape(entry['finding'])})[/]",
                      highlight=False)


@hook_group.command("ai-sdk")
@click.option("--project-dir", "project_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Project scanned for MCP configs (repeatable; default: cwd).")
@click.option("--no-home", is_flag=True, help="Skip user-level MCP configs.")
@click.option("-o", "--out", "out_path", default="raivana-ai-sdk.rego", show_default=True,
              type=click.Path(dir_okay=False), help="Rego module to write; a _test.rego is written next to it.")
@click.option("--package", default="agent.call", show_default=True,
              help="Rego package. The opaPolicy path is this with dots as slashes, plus /decision.")
@click.option("--name-format", default="{tool}", show_default=True,
              help="AI SDK tool name for an MCP tool, from {server} and {tool}, e.g. '{server}_{tool}' if you "
                   "prefix tools when merging several MCP clients.")
def hook_ai_sdk(project_dirs: tuple[str, ...], no_home: bool, out_path: str, package: str, name_format: str) -> None:
    """Write a Rego policy for the Vercel AI SDK's @ai-sdk/policy-opa.

    The policy denies a tool call that sends data out once earlier tool calls in the conversation have read private
    data and taken in untrusted input. Tool legs come from the MCP servers `raivana scan` recognizes by a bundled
    manifest; other tools fall through as "not-applicable".

    \b
    raivana hook ai-sdk -o policy/raivana.rego
    opa test policy/
    opa build -t wasm -e agent/call/decision -o bundle.tar.gz policy/raivana.rego
    """
    from .ai_sdk_policy import render_policy, render_tests, tool_legs

    if "{tool}" not in name_format:
        raise click.UsageError("--name-format must contain {tool}")
    _, _, analysis = _local_mcp(project_dirs, no_home)
    try:
        tools, covered, uncovered = tool_legs(analysis["servers"], name_format)
        policy = render_policy(tools, package, covered)
        tests = render_tests(tools, package)
    except (KeyError, IndexError, ValueError) as e:
        raise click.UsageError(str(e)) from e
    if not tools:
        console.print("No MCP server with a bundled manifest found: nothing to write.")
        if uncovered:
            console.print(f"[dim]Recognized only by heuristic (tool names unknown): {escape(', '.join(uncovered))}[/]")
        return
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(policy, encoding="utf-8", newline="\n")  # LF: `opa fmt` flags CRLF
    console.print(f"[green]wrote[/] {out}: {len(tools)} tool(s) from {escape(', '.join(covered))}")
    if tests:
        test_path = out.with_name(out.stem + "_test.rego")
        test_path.write_text(tests, encoding="utf-8", newline="\n")
        console.print(f"[green]wrote[/] {test_path}")
    if uncovered:
        console.print(f"[yellow]not covered[/] (no manifest, so their tool names are unknown): "
                      f"{escape(', '.join(uncovered))}. Add their tools to the `tools` table by hand.")
    console.print(f"[dim]opaPolicy({{ client, path: '{package.replace('.', '/')}/decision' }})[/]")


@main.command()
@click.option("--policy", "policy_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="Written AI-use / NHI access policy (.md or .txt). Omit for baseline rules only.")
@click.option("--inventory", "inventory_file", required=True, type=click.Path(exists=True, dir_okay=False),
              help="nhi_inventory.json from `raivana scan`.")
@click.option("-o", "--out", default="audit_findings.json", show_default=True, type=click.Path(dir_okay=False))
@click.option("-e", "--engine", type=click.Choice(ENGINES), default="rules", show_default=True,
              help="Translation engine for access clauses; rules = offline, no LLM calls.")
@click.option("-m", "--model", default=None, help="Claude model for hybrid/claude engines.")
@click.option("--provider", type=click.Choice(["anthropic", "bedrock", "vertex", "foundry"]), default=None)
@click.option("--dictionary", "dictionaries", multiple=True, type=click.Path(exists=True),
              help="Client attribute dictionary YAML for policy vocabulary (repeatable).")
@click.option("--no-baseline", is_flag=True, help="Check only the written policy, not the default baseline rules.")
@click.option("--as-of", default=None, help="Evaluate ages against this date (YYYY-MM-DD) instead of today.")
@click.option("--fail-on", type=click.Choice(["none", "critical", "high", "medium"]), default="none",
              show_default=True, help="Exit 1 if any finding is at or above this severity (for CI).")
@click.option("--no-guardrails", is_flag=True,
              help="Skip compiling remediation guardrails (Cedar/Rego) for high/critical findings.")
@click.option("--target", type=click.Choice(["all", "rego", "cedar"]), default="all", show_default=True,
              help="Guardrail language: rego = OPA only (no Cedar files or engine), cedar = Cedar only.")
def audit(policy_file: str | None, inventory_file: str, out: str, engine: str, model: str | None,
          provider: str | None, dictionaries: tuple[str, ...], no_baseline: bool, as_of: str | None,
          fail_on: str, no_guardrails: bool, target: str) -> None:
    """Check an NHI inventory against a written AI/NHI policy plus the baseline ruleset.

    \b
    raivana audit --policy ai_access_policy.md --inventory nhi_inventory.json --out audit_findings.json
    """
    import datetime as _dt

    from .nhi.evaluator import audit as run_audit
    from .nhi.evaluator import write_json
    from .nhi.models import Inventory
    from .nhi.policy import nhi_dictionary_path, parse_policy

    if no_baseline and not policy_file:
        raise click.UsageError("--no-baseline needs --policy (otherwise there is nothing to check)")
    inv = Inventory.load(inventory_file)
    parsed = None
    if policy_file:
        composer = PolicyComposer(engine=engine, model=model, provider=provider, learn=False,
                                  extra_dictionaries=(nhi_dictionary_path(), *dictionaries))
        with console.status("Reading the written policy...", spinner="line"):
            parsed = parse_policy(Path(policy_file).read_text(encoding="utf-8"), composer=composer)
    when = None
    if as_of:
        try:
            when = _dt.datetime.fromisoformat(as_of).replace(tzinfo=_dt.timezone.utc)
        except ValueError as e:
            raise click.BadParameter("use YYYY-MM-DD", param_hint="--as-of") from e
    result = run_audit(inv, parsed, baseline=not no_baseline, as_of=when, policy_file=policy_file)
    _print_audit_summary(result)
    path = write_json(result, out, "audit findings")
    if not no_guardrails:
        from .nhi.proof import build_remediation

        code_dir = Path(path).parent / "remediation_policy"
        rem = build_remediation(result, code_dir, targets=_targets(target))
        if rem:
            (code_dir / "remediation_proof.json").write_text(json.dumps(rem, indent=2), encoding="utf-8")
        _print_guardrails(rem, code_dir if rem else None)
    console.print(f"[green]wrote[/] {path}. Next: raivana report --findings {path} --out audit_report.html")
    rank = {"critical": 4, "high": 3, "medium": 2}.get(fail_on)
    sys.exit(1 if rank and any(f.severity.rank >= rank for f in result.findings) else 0)


@main.command("demo-audit")
@click.option("-o", "--out", "outdir", default="raivana-nhi-demo", show_default=True, type=click.Path(file_okay=False),
              help="Directory for the demo inventory, findings and reports.")
@click.option("--format", "out_format", type=click.Choice(["html", "md", "both"]), default="both", show_default=True)
@click.option("--no-open", is_flag=True, help="Do not open the report in a browser (CI / headless).")
@click.option("--prepared-for", default=None, help="Override the client name on the report.")
@click.option("--pdf/--no-pdf", "pdf", default=None,
              help="Print audit_report.pdf. Default: yes when a local Chrome, Chromium or Edge is found "
                   "(set RAIVANA_CHROME to pick one); --pdf makes a missing browser an error.")
@click.option("--no-branding", is_flag=True, help="Remove Vector Access Group branding and the contact footer.")
def demo_audit(outdir: str, out_format: str, no_open: bool, prepared_for: str | None, pdf: bool | None,
               no_branding: bool) -> None:
    """Run the full NHI audit on the bundled fictional fintech and open the report (offline, seconds).

    \b
    raivana demo-audit                 # writes ./raivana-nhi-demo/ and opens audit_report.html
    raivana demo-audit --no-open       # CI / headless
    raivana demo-audit --no-pdf        # skip audit_report.pdf (written by default when Chrome/Edge is found)
    raivana demo-audit --no-branding   # neutral open-source attribution only
    """
    import os
    import webbrowser
    from importlib import resources

    from .nhi.evaluator import audit as run_audit
    from .nhi.evaluator import write_json
    from .nhi.models import Inventory
    from .nhi.policy import parse_policy
    from .nhi.proof import build_proof, build_remediation

    if pdf is None:  # auto: print the PDF whenever we can, never fail the demo over it
        from .report import find_browser

        pdf = out_format != "md" and find_browser() is not None
        if not pdf and out_format != "md":
            console.print("[dim]no Chrome, Chromium or Edge found: skipping audit_report.pdf[/]")
    if pdf and out_format == "md":
        raise click.UsageError("--pdf is printed from the HTML report: use --format html or both")
    demo = resources.files("raivana") / "data" / "nhi" / "demo"
    policy_text = (demo / "ai_access_policy.md").read_text(encoding="utf-8")
    inv = Inventory.model_validate_json((demo / "sample_nhi_inventory.json").read_text(encoding="utf-8"))
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "ai_access_policy.md").write_text(policy_text, encoding="utf-8")
    write_json(inv, out / "nhi_inventory.json", "demo inventory")
    parsed = parse_policy(policy_text, engine="rules")
    result = run_audit(inv, parsed, as_of=inv.generated_at, policy_file="ai_access_policy.md")
    _print_audit_summary(result)
    findings = write_json(result, out / "audit_findings.json", "audit findings")
    rem = build_remediation(result, out / "remediation_policy")
    if rem:
        (out / "remediation_policy" / "remediation_proof.json").write_text(json.dumps(rem, indent=2), encoding="utf-8")
    _print_guardrails(rem, out / "remediation_policy")
    proof = build_proof((demo / "agent_access_standard.txt").read_text(encoding="utf-8"), "qf-agent-access",
                        out / "policy_code")
    (out / "policy_code" / "policy_proof.json").write_text(json.dumps(proof, indent=2), encoding="utf-8")
    console.print(f"[green]wrote[/] {out / 'policy_code'}  (synthetic policy-to-code & conflict verification: "
                  f"{len(proof['rules'])} rules, {len(proof['findings'])} findings)")
    targets = [_nhi_report(str(findings), str(out / f"audit_report.{fmt}"), fmt, prepared_for, proof, rem,
                           branding=not no_branding)
               for fmt in (["html", "md"] if out_format == "both" else [out_format])]
    html_report = next((t for t in targets if t.suffix == ".html"), None)
    if pdf and html_report:
        from .report import html_to_pdf

        try:
            console.print(f"[green]wrote[/] {html_to_pdf(html_report, out / 'audit_report.pdf')}")
        except RuntimeError as e:
            raise click.ClickException(str(e)) from e
    headless = no_open or bool(os.environ.get("CI")) or not sys.stdout.isatty()
    if html_report and not headless:
        webbrowser.open(html_report.resolve().as_uri())
    elif html_report:
        hint = "" if pdf else " (Print > Save as PDF for a PDF)"
        console.print(f"[dim]open {html_report.resolve()} in a browser{hint}[/]")


@main.command("demo-trifecta")
@click.option("-o", "--out", "outdir", default="raivana-trifecta-demo", show_default=True,
              type=click.Path(file_okay=False), help="Folder for the policy code, guard log and egress sink files.")
@click.option("--policy", "policy_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="Plain-English guard policy (default: the bundled trifecta policy).")
@click.option("--json", "as_json", is_flag=True, help="Print the full result as JSON instead of the terminal view.")
def demo_trifecta(outdir: str, policy_file: str | None, as_json: bool) -> None:
    """Run the MCP "lethal trifecta" demo: one agent, twice, without and with Raivana's tool-call guard.

    Offline and deterministic. Exit 0 when the guarded run blocked the exfiltration, 1 otherwise.

    \b
    raivana demo-trifecta
    raivana demo-trifecta --policy my_guard_policy.txt
    """
    from .trifecta import render, run

    res = run(outdir, Path(policy_file).read_text(encoding="utf-8") if policy_file else None)
    if as_json:
        click.echo(json.dumps(res, indent=2))
    else:
        render(res, console)
    sys.exit(0 if res["exfiltrated_with"] == 0 and res["exfiltrated_without"] > 0 else 1)


if __name__ == "__main__":  # pragma: no cover
    main()
