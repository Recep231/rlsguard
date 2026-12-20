"""Rule engine: RLS001-RLS005 plus risk scoring."""
from __future__ import annotations

import re
from typing import Iterable

from rlsguard.models import AuditResult, Finding, Policy, Snapshot

RULES = {
    "RLS001": "Row Level Security disabled",
    "RLS002": "Policy grants unconditional access to anon/public",
    "RLS003": "UPDATE/ALL policy without WITH CHECK",
    "RLS004": "Owner column not bound to auth.uid()/current_setting()",
    "RLS005": "View without security_invoker=true",
}

BASE_SCORE = {"low": 20, "medium": 45, "high": 70, "critical": 90}
PUBLIC_ROLES = {"public", "anon"}
_UID_RE = re.compile(r"auth\s*\.\s*uid\s*\(|current_setting\s*\(", re.I)
_TRUE_RE = re.compile(r"^[\s(]*(true|1\s*=\s*1|'t'::boolean)[\s)]*$", re.I)


def is_true_expr(expr: str | None) -> bool:
    return expr is not None and bool(_TRUE_RE.match(expr.strip()))


def references_identity(expr: str | None) -> bool:
    return expr is not None and bool(_UID_RE.search(expr))


def _applies_to_public(p: Policy) -> bool:
    roles = {r.lower() for r in p.roles} or {"public"}
    return bool(roles & PUBLIC_ROLES)


def _policy_ctx(p: Policy, owner: str | None) -> dict:
    return {
        "table": p.table, "schema": p.schema, "cmd": p.cmd, "roles": p.roles,
        "permissive": p.permissive, "using": p.using, "check": p.check,
        "owner_column": owner,
    }


def _mk(rule_id, severity, otype, schema, name, msg, policy=None, file=None, line=None, ctx=None):
    return Finding(
        rule_id=rule_id, title=RULES[rule_id], severity=severity, object_type=otype,
        schema=schema, object_name=name, message=msg, policy=policy, file=file,
        line=line, score=BASE_SCORE[severity], context=ctx or {},
    )


def evaluate(snap: Snapshot, exposed_schemas: Iterable[str] = ("public",)) -> list[Finding]:
    exposed = {s.lower() for s in exposed_schemas}
    out: list[Finding] = []

    # RLS001
    for t in snap.tables.values():
        if t.schema.lower() not in exposed:
            continue
        if not t.rls_enabled:
            out.append(_mk(
                "RLS001", "high", "table", t.schema, t.name,
                f"Table {t.fqn} has Row Level Security disabled; any role with table "
                "privileges (e.g. anon via the Supabase API) can read/write all rows.",
                file=t.file, line=t.line, ctx={"table": t.name, "schema": t.schema},
            ))

    for p in snap.policies:
        if p.schema.lower() not in exposed:
            continue
        t = snap.tables.get(p.table_fqn)
        owner = t.owner_column if t else None
        flagged_002 = False

        # RLS002
        if _applies_to_public(p) and (is_true_expr(p.using) or is_true_expr(p.check)):
            flagged_002 = True
            writes = p.cmd in ("all", "insert", "update", "delete")
            sev = "critical" if writes else "high"
            roles = ",".join(p.roles) or "public"
            out.append(_mk(
                "RLS002", sev, "policy", p.schema, p.table,
                f"Policy '{p.name}' ({p.cmd.upper()}) for role(s) [{roles}] uses an "
                "always-true condition, exposing every row to unauthenticated users.",
                policy=p.name, file=p.file, line=p.line, ctx=_policy_ctx(p, owner),
            ))

        # RLS003
        if p.cmd in ("update", "all") and p.check is None:
            out.append(_mk(
                "RLS003", "medium", "policy", p.schema, p.table,
                f"Policy '{p.name}' ({p.cmd.upper()}) has no WITH CHECK clause; updated "
                "rows are not validated, so ownership can be reassigned.",
                policy=p.name, file=p.file, line=p.line, ctx=_policy_ctx(p, owner),
            ))

        # RLS004
        roles = {r.lower() for r in p.roles}
        service_only = roles == {"service_role"}
        if owner and not flagged_002 and not service_only:
            if not (references_identity(p.using) or references_identity(p.check)):
                out.append(_mk(
                    "RLS004", "high", "policy", p.schema, p.table,
                    f"Table has owner column '{owner}' but policy '{p.name}' never "
                    "compares it to auth.uid() or current_setting().",
                    policy=p.name, file=p.file, line=p.line, ctx=_policy_ctx(p, owner),
                ))

    # RLS005
    for v in snap.views.values():
        if v.schema.lower() not in exposed:
            continue
        if not v.security_invoker:
            out.append(_mk(
                "RLS005", "high", "view", v.schema, v.name,
                f"View {v.fqn} runs with its owner's privileges and bypasses RLS of "
                "underlying tables (security_invoker is not true).",
                file=v.file, line=v.line, ctx={"view": v.name, "schema": v.schema},
            ))
    return out


def risk_label(score: int) -> str:
    if score >= 90: return "CRITICAL"
    if score >= 70: return "HIGH"
    if score >= 40: return "MEDIUM"
    if score > 0: return "LOW"
    return "NONE"


def build_result(mode: str, source: str, snap: Snapshot, findings: list[Finding]) -> AuditResult:
    for f in findings:
        if f.proven:
            f.score = min(100, f.score + 10)
    findings.sort(key=lambda f: (-f.score, f.rule_id, f.target))
    if findings:
        score = min(100, findings[0].score + min(10, len(findings) - 1))
    else:
        score = 0
    stats = {
        "tables": len(snap.tables), "policies": len(snap.policies), "views": len(snap.views),
        "findings": len(findings), "proven": sum(f.proven for f in findings),
    }
    return AuditResult(mode, source, findings, score, risk_label(score), stats, list(snap.notes))
