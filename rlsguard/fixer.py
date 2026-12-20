"""Copy-pasteable SQL remediation for every finding."""
from __future__ import annotations

from rlsguard.models import Finding


def q(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def _tbl(schema: str, name: str) -> str:
    return f"{q(schema)}.{q(name)}"


def _owner_pred(col: str) -> str:
    return f"{q(col)} = (select auth.uid())"


def _recreate_policy(f: Finding, using: str | None, check: str | None, roles: list[str]) -> str:
    c = f.context
    cmd = c["cmd"]
    tbl = _tbl(c["schema"], c["table"])
    perm = "PERMISSIVE" if c.get("permissive", True) else "RESTRICTIVE"
    role_sql = ", ".join(roles)
    lines = [
        f"DROP POLICY IF EXISTS {q(f.policy)} ON {tbl};",
        f"CREATE POLICY {q(f.policy)} ON {tbl}",
        f"  AS {perm} FOR {cmd.upper()} TO {role_sql}",
    ]
    if cmd != "insert" and using:
        lines.append(f"  USING ({using})")
    if cmd in ("insert", "update", "all") and check:
        lines.append(f"  WITH CHECK ({check})")
    lines[-1] += ";"
    return "\n".join(lines)


def _concrete_roles(roles: list[str]) -> list[str]:
    r = [x for x in roles if x.lower() not in ("public", "anon")]
    return r or ["authenticated"]


def fix_for(f: Finding) -> str:
    c = f.context
    if f.rule_id == "RLS001":
        t = _tbl(c["schema"], c["table"])
        return (
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;\n"
            f"-- Optional (also apply RLS to the table owner):\n"
            f"-- ALTER TABLE {t} FORCE ROW LEVEL SECURITY;\n"
            f"-- Then add explicit policies; with none, all non-bypass access is denied."
        )
    if f.rule_id == "RLS005":
        return f"ALTER VIEW {_tbl(c['schema'], c['view'])} SET (security_invoker = true);"

    owner = c.get("owner_column")
    roles = _concrete_roles(c.get("roles", []))
    cmd = c["cmd"]
    if owner:
        pred = _owner_pred(owner)
        using, check = pred, pred
        note = ""
    else:
        using = check = "false"
        note = ("-- No user_id/owner_id column found: defaulting to deny-all. Replace 'false'\n"
                "-- with your real ownership/tenant predicate.\n")

    if f.rule_id == "RLS002":
        return note + _recreate_policy(f, using, check, roles)
    if f.rule_id == "RLS003":
        # Keep existing USING, add WITH CHECK mirroring it (or owner predicate)
        cur_using = c.get("using") or using
        return note + _recreate_policy(f, cur_using, c.get("using") or check, c.get("roles") or roles)
    if f.rule_id == "RLS004":
        return note + _recreate_policy(f, using, check, c.get("roles") or roles)
    return "-- no automatic fix available"


def attach_fixes(findings: list[Finding]) -> None:
    for f in findings:
        f.fix = fix_for(f)
