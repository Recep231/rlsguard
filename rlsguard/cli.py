"""RLSGuard command line interface."""
from __future__ import annotations

import sys
from enum import Enum
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console

from rlsguard import __version__, report
from rlsguard.fixer import attach_fixes
from rlsguard.models import SEVERITY_ORDER
from rlsguard.rules import build_result, evaluate

app = typer.Typer(help="RLSGuard - Row Level Security auditor for PostgreSQL/Supabase.",
                  no_args_is_help=True, add_completion=False)


class Fmt(str, Enum):
    table = "table"
    json = "json"
    sarif = "sarif"


class Sev(str, Enum):
    none = "none"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


def _emit(res, fmt: Fmt, output: Optional[Path], fixes: bool, fail_on: Sev) -> None:
    if fmt == Fmt.table:
        out_console = Console(file=open(output, "w", encoding="utf-8"), width=140) if output else Console()
        report.render_table(out_console, res, show_fixes=fixes)
    else:
        text = report.to_json(res) if fmt == Fmt.json else report.to_sarif(res)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text + "\n")
    if fail_on != Sev.none:
        thr = SEVERITY_ORDER[fail_on.value]
        if any(SEVERITY_ORDER[f.severity] >= thr for f in res.findings):
            raise typer.Exit(1)


@app.callback()
def _main(version: bool = typer.Option(False, "--version", is_eager=True)):
    if version:
        typer.echo(f"rlsguard {__version__}")
        raise typer.Exit()


@app.command()
def audit(
    database_url: str = typer.Argument(..., envvar="RLSGUARD_DATABASE_URL", help="PostgreSQL connection URL"),
    schema: List[str] = typer.Option(["public"], "--schema", "-s", help="Exposed schema(s) to audit"),
    fmt: Fmt = typer.Option(Fmt.table, "--format", "-f"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    simulate: bool = typer.Option(True, "--simulate/--no-simulate",
                                  help="Impersonate anon/authenticated (always ROLLBACK) to prove exposure"),
    probe_writes: bool = typer.Option(False, "--probe-writes",
                                      help="Also try a no-op UPDATE as anon (rolled back; triggers may fire)"),
    fixes: bool = typer.Option(True, "--fixes/--no-fixes"),
    fail_on: Sev = typer.Option(Sev.high, "--fail-on", help="Exit 1 if a finding >= this severity"),
):
    """Audit a live database (read-only) and prove exposure via role simulation."""
    from rlsguard.scanner.live import attach_evidence, live_snapshot
    import psycopg
    try:
        snap, evidence = live_snapshot(database_url, schema, simulate, probe_writes)
    except psycopg.Error as e:
        typer.secho(f"Connection/query failed: {e}", fg="red", err=True)
        raise typer.Exit(2)
    findings = evaluate(snap, schema)
    attach_evidence(findings, evidence)
    attach_fixes(findings)
    res = build_result("audit", "live database", snap, findings)
    _emit(res, fmt, output, fixes, fail_on)


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, help=".sql file or directory of migrations"),
    schema: List[str] = typer.Option(["public"], "--schema", "-s"),
    fmt: Fmt = typer.Option(Fmt.table, "--format", "-f"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    fixes: bool = typer.Option(True, "--fixes/--no-fixes"),
    fail_on: Sev = typer.Option(Sev.high, "--fail-on"),
):
    """Statically scan SQL migrations (AST based, no database needed)."""
    from rlsguard.scanner.static import scan_path
    snap = scan_path(path)
    findings = evaluate(snap, schema)
    attach_fixes(findings)
    res = build_result("scan", str(path), snap, findings)
    _emit(res, fmt, output, fixes, fail_on)


if __name__ == "__main__":
    app()
