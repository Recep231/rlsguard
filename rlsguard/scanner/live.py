"""Live scanner: read-only metadata queries + ROLLBACK-protected role simulation."""
from __future__ import annotations

import json
import uuid
from typing import Iterable

import psycopg
from psycopg import sql

from rlsguard.models import Finding, Policy, Snapshot, Table, View

SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")

Q_TABLES = """
SELECT t.schemaname, t.tablename, t.rowsecurity, c.relforcerowsecurity
FROM pg_tables t
JOIN pg_namespace n ON n.nspname = t.schemaname
JOIN pg_class c ON c.relname = t.tablename AND c.relnamespace = n.oid
WHERE t.schemaname = ANY(%s)
"""
Q_POLICIES = """
SELECT schemaname, tablename, policyname, permissive, roles::text[], cmd, qual, with_check
FROM pg_policies WHERE schemaname = ANY(%s)
"""
Q_VIEWS = """
SELECT v.table_schema, v.table_name, v.view_definition
FROM information_schema.views v WHERE v.table_schema = ANY(%s)
"""
Q_RELOPTS = """
SELECT n.nspname, c.relname, c.reloptions
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('v','m') AND n.nspname = ANY(%s)
"""
Q_COLUMNS = """
SELECT table_schema, table_name, column_name
FROM information_schema.columns WHERE table_schema = ANY(%s)
ORDER BY ordinal_position
"""


def _opt_invoker(opts: list[str] | None) -> bool:
    for o in opts or []:
        k, _, v = o.partition("=")
        if k.strip().lower() == "security_invoker" and v.strip().lower() in ("true", "on", "1"):
            return True
    return False


def collect_snapshot(conn: psycopg.Connection, schemas: Iterable[str]) -> Snapshot:
    schemas = list(schemas)
    snap = Snapshot(source="live database")
    with conn.cursor() as cur:
        cur.execute(Q_TABLES, (schemas,))
        for s, t, rls, force in cur.fetchall():
            snap.tables[f"{s}.{t}"] = Table(s, t, bool(rls), bool(force))
        cur.execute(Q_COLUMNS, (schemas,))
        for s, t, c in cur.fetchall():
            tb = snap.tables.get(f"{s}.{t}")
            if tb:
                tb.columns.append(c)
        cur.execute(Q_POLICIES, (schemas,))
        for s, t, name, perm, roles, cmd, qual, chk in cur.fetchall():
            snap.policies.append(Policy(
                s, t, name, (cmd or "ALL").lower(), (perm or "PERMISSIVE").upper() == "PERMISSIVE",
                [r.lower() for r in (roles or ["public"])], qual, chk))
        cur.execute(Q_VIEWS, (schemas,))
        for s, v, d in cur.fetchall():
            snap.views[f"{s}.{v}"] = View(s, v, False, d)
        cur.execute(Q_RELOPTS, (schemas,))
        for s, v, opts in cur.fetchall():
            key = f"{s}.{v}"
            if key in snap.views:
                snap.views[key].security_invoker = _opt_invoker(opts)
            elif opts is not None or True:  # materialized views are not in information_schema.views
                snap.views[key] = View(s, v, _opt_invoker(opts))
    return snap


def _claims(role: str) -> str:
    c = {"role": role}
    if role == "authenticated":
        c["sub"] = str(uuid.uuid4())  # random user: owns nothing
    return json.dumps(c)


def simulate_roles(conn: psycopg.Connection, snap: Snapshot, schemas: Iterable[str],
                   probe_writes: bool = False) -> dict[str, list[str]]:
    """Impersonate anon/authenticated and try to touch each table/view.

    Everything happens inside a transaction that is ALWAYS rolled back.
    Returns {"schema.object": [evidence, ...]}.
    """
    evidence: dict[str, list[str]] = {}
    targets = [k for k in list(snap.tables) + list(snap.views)
               if k.split(".")[0] in set(schemas)]
    conn.rollback()
    try:
        for role in ("anon", "authenticated"):
            for key in targets:
                schema, name = key.split(".", 1)
                ident = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier(name))
                try:
                    with conn.transaction():  # savepoint
                        cur = conn.cursor()
                        cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
                        cur.execute("SELECT set_config('request.jwt.claims', %s, true)", (_claims(role),))
                        cur.execute(sql.SQL("SELECT count(*) FROM (SELECT 1 FROM {} LIMIT 100) x").format(ident))
                        n = cur.fetchone()[0]
                        if n > 0:
                            evidence.setdefault(key, []).append(
                                f"SET ROLE {role}: SELECT returned {n}{'+' if n >= 100 else ''} row(s)")
                except psycopg.errors.InvalidParameterValue:
                    snap.notes.append(f"Role '{role}' does not exist; simulation skipped for it.")
                    break
                except psycopg.errors.InsufficientPrivilege as e:
                    if "set role" in str(e).lower() or "permission denied to set role" in str(e).lower():
                        snap.notes.append(f"Cannot SET ROLE {role}: connecting user lacks membership.")
                        break
                except psycopg.Error:
                    pass
    finally:
        conn.rollback()

    if probe_writes:
        # Opt-in: no-op UPDATE as anon on tables; counts affected rows; rolled back.
        try:
            for key in snap.tables:
                schema, name = key.split(".", 1)
                if schema not in set(schemas) or not snap.tables[key].columns:
                    continue
                col = sql.Identifier(snap.tables[key].columns[0])
                ident = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier(name))
                try:
                    with conn.transaction():
                        cur = conn.cursor()
                        cur.execute("SET LOCAL ROLE anon")
                        cur.execute(sql.SQL("UPDATE {t} SET {c} = {c}").format(t=ident, c=col))
                        if cur.rowcount > 0:
                            evidence.setdefault(key, []).append(
                                f"SET ROLE anon: UPDATE would modify {cur.rowcount} row(s) (rolled back)")
                except psycopg.Error:
                    pass
        finally:
            conn.rollback()
    return evidence


def connect_readonly(database_url: str) -> psycopg.Connection:
    conn = psycopg.connect(database_url, connect_timeout=10)
    conn.read_only = True  # default_transaction_read_only for every transaction
    return conn


def attach_evidence(findings: list[Finding], evidence: dict[str, list[str]]) -> None:
    for f in findings:
        ev = evidence.get(f"{f.schema}.{f.object_name}")
        if ev:
            f.proven = True
            f.evidence = list(ev)


def live_snapshot(database_url: str, schemas: list[str], simulate: bool = True,
                  probe_writes: bool = False) -> tuple[Snapshot, dict[str, list[str]]]:
    conn = connect_readonly(database_url)
    try:
        snap = collect_snapshot(conn, schemas)
        conn.rollback()
        evidence: dict[str, list[str]] = {}
        if simulate:
            if probe_writes:
                conn.read_only = False  # needed for UPDATE probe; always rolled back
            evidence = simulate_roles(conn, snap, schemas, probe_writes)
        return snap, evidence
    finally:
        conn.rollback()
        conn.close()
