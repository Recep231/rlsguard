"""Reporters: rich table, JSON, SARIF 2.1.0."""
from __future__ import annotations

import json
from dataclasses import asdict

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from rlsguard import __version__
from rlsguard.models import AuditResult
from rlsguard.rules import RULES

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_table(console: Console, res: AuditResult, show_fixes: bool = True) -> None:
    console.print(Panel.fit(
        f"[bold]RLSGuard[/bold] {res.mode} · {res.source}\n"
        f"Risk score: [bold]{res.risk_score}/100 ({res.risk_label})[/bold]   "
        f"tables={res.stats['tables']} policies={res.stats['policies']} views={res.stats['views']}   "
        f"findings={res.stats['findings']} proven={res.stats['proven']}",
        border_style="red" if res.risk_score >= 70 else "yellow" if res.risk_score else "green"))
    for n in res.notes:
        console.print(f"[dim]note: {n}[/dim]")
    if not res.findings:
        console.print("[green]No findings.[/green]")
        return
    t = Table(box=box.ROUNDED, show_lines=True)
    for c in ("Rule", "Severity", "Score", "Target", "Location", "Detail"):
        t.add_column(c)
    for f in res.findings:
        loc = f"{f.file}:{f.line}" if f.file else "live"
        detail = escape(f.message)
        if f.proven:
            detail += "\n[bold red]PROVEN:[/bold red] " + escape("; ".join(f.evidence))
        t.add_row(f.rule_id, f"[{SEV_STYLE[f.severity]}]{f.severity.upper()}[/]",
                  str(f.score), escape(f.target), escape(loc), detail)
    console.print(t)
    if show_fixes:
        console.print("\n[bold]Suggested fixes (copy & paste):[/bold]")
        for f in res.findings:
            if f.fix:
                console.print(f"[dim]-- {f.rule_id} {f.target}[/dim]")
                console.print(Syntax(f.fix, "sql", theme="ansi_dark", word_wrap=True))


def to_json(res: AuditResult) -> str:
    d = asdict(res)
    d["tool"] = {"name": "rlsguard", "version": __version__}
    return json.dumps(d, indent=2, ensure_ascii=False)


def to_sarif(res: AuditResult) -> str:
    rules = [{
        "id": rid, "name": rid, "shortDescription": {"text": title},
        "helpUri": "https://supabase.com/docs/guides/database/postgres/row-level-security",
    } for rid, title in RULES.items()]
    results = []
    for f in res.findings:
        r = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message + (" Evidence: " + "; ".join(f.evidence) if f.evidence else "")},
            "properties": {"severity": f.severity, "riskScore": f.score, "proven": f.proven,
                           "suggestedFix": f.fix},
        }
        if f.file:
            uri = f.file.replace("\\", "/")
            r["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": f.line or 1}}}]
        else:
            r["locations"] = [{"logicalLocations": [{
                "name": f.object_name, "fullyQualifiedName": f.target, "kind": f.object_type}]}]
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RLSGuard", "version": __version__,
                                "informationUri": "https://github.com/", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
