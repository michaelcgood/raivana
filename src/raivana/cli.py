"""Raivana command-line interface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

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
LEXERS = {"xacml": "xml", "cedar": "rust", "rego": "ruby", "ngac": "javascript", "json": "json"}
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
        return Policy.load(str(p))
    arch = PolicyArchive()
    if arch.versions(ref):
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
@click.option("-F", "--format", "fmt", default="json,xacml,ngac,cedar,rego", show_default=True,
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


@main.command()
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
def verify(policy: str, n: int, seed: int) -> None:
    """Differentially verify generated Cedar/Rego against the reference PDP on random requests."""
    from .verify import verify as run_verify

    pol = _load_policy(policy)
    bad = False
    for rep in run_verify(pol, n, seed):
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
            console.print(f"[green]{rep.engine}: {rep.checked}/{rep.checked} decisions agree[/]")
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
def doctor() -> None:
    """Check your installation and configuration (Python, extras, API key, verifiers)."""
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
    console.print(f"Raivana web UI on [bold cyan]http://{host}:{port}[/]  (API docs at /docs)")
    uvicorn.run("raivana.server:app", host=host, port=port, log_level="warning")


@main.command()
@click.option("--transport", type=click.Choice(["stdio", "streamable-http"]), default="stdio", show_default=True)
def mcp(transport: str) -> None:
    """Run the Model Context Protocol server (lets AI agents translate and test policies)."""
    try:
        from .mcp_server import server
    except ImportError as e:
        raise click.ClickException("Install MCP extras: pip install 'raivana[mcp]'") from e
    server.run(transport)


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


def _print_guardrails(rem: dict[str, Any] | None, where: Path | None) -> None:
    """One panel showing the policy-to-code step: plain English -> Cedar/Rego -> verified block per finding."""
    if not rem:
        console.print("[dim]no high/critical findings: no remediation guardrails to compile[/]")
        return
    c, total = rem["counts"], len(rem["findings"])
    engines = ", ".join(["Raivana PDP"] + [name for key, name in (("cedar", "Cedar"), ("rego", "OPA"))
                                           if rem["engines"][key] == "ok"])
    conflicts = sum(a["kind"] == "conflict" for a in rem["analysis"])
    style = "green" if c["verified"] == total else "red"
    lines = [f"[bold]{len(rem['rules'])}[/] plain-English guardrails compiled offline to Cedar + Rego  |  "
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


@main.command()
@click.option("--mcp", "c_mcp", is_flag=True, help="Local MCP client configs (Claude Desktop/Code, Cursor, VS Code).")
@click.option("--aws", "c_aws", is_flag=True, help="AWS IAM users with access keys and automation/agent roles.")
@click.option("--github", "c_github", is_flag=True, help="GitHub Apps, tokens, OAuth apps and deploy keys of an org.")
@click.option("--okta", "c_okta", is_flag=True, help="Okta API tokens and OAuth service apps.")
@click.option("--entra", "c_entra", is_flag=True, help="Entra ID app registrations and service principals.")
@click.option("--all", "c_all", is_flag=True, help="Run every collector (those without credentials are skipped).")
@click.option("--project-dir", "project_dirs", multiple=True, type=click.Path(exists=True, file_okay=False),
              help="Repository to check for project-scoped MCP configs (repeatable).")
@click.option("--no-home", is_flag=True, help="With --mcp: skip user-level configs, scan only --project-dir.")
@click.option("--github-org", default=None, help="GitHub organization (default: $RAIVANA_GITHUB_ORG).")
@click.option("--aws-profile", default=None, help="AWS named profile (default: the standard credential chain).")
@click.option("--owners", "owners_file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML map of identity name/id glob -> owner, for owners not recorded in the source system.")
@click.option("--org", "organization", default=None, help="Organization name recorded in the inventory.")
@click.option("--host-label", default=None, help="Label for this machine in the inventory (hostname is never recorded).")
@click.option("-o", "--out", default="nhi_inventory.json", show_default=True, type=click.Path(dir_okay=False))
def scan(c_mcp: bool, c_aws: bool, c_github: bool, c_okta: bool, c_entra: bool, c_all: bool,
         project_dirs: tuple[str, ...], no_home: bool, github_org: str | None, aws_profile: str | None,
         owners_file: str | None, organization: str | None, host_label: str | None, out: str) -> None:
    """Discover non-human identities, read-only, and write a sanitized inventory you can share.

    Collectors only call List/Get APIs and read local config files. Secret values are detected and
    redacted before anything is written or printed; the output is re-scanned and refused if anything
    still looks like a credential.

    \b
    raivana scan --mcp --project-dir ~/src/payments-api
    raivana scan --aws --github --github-org acme --okta --entra
    raivana scan --all --owners owners.yaml --org "Acme Corp" --out nhi_inventory.json
    """
    from .nhi.evaluator import write_json
    from .nhi.redact import SecretLeakError
    from .nhi.scan import run_scan

    flags = {"mcp": c_mcp, "aws": c_aws, "github": c_github, "okta": c_okta, "entra": c_entra}
    selected = list(COLLECTOR_FLAGS) if c_all else [k for k in COLLECTOR_FLAGS if flags[k]]
    if not selected:
        raise click.UsageError("choose at least one collector: --mcp, --aws, --github, --okta, --entra or --all")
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
        path = write_json(inv, out, "inventory")
    except SecretLeakError as e:
        raise click.ClickException(str(e)) from e
    console.print(f"[green]wrote[/] {path}  ({len(inv.entities)} identities). Contains no secret values; safe to "
                  "share for the audit.")
    sys.exit(1 if results and all(r.error for r in results) else 0)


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
def audit(policy_file: str | None, inventory_file: str, out: str, engine: str, model: str | None,
          provider: str | None, dictionaries: tuple[str, ...], no_baseline: bool, as_of: str | None,
          fail_on: str, no_guardrails: bool) -> None:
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
        rem = build_remediation(result, code_dir)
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
