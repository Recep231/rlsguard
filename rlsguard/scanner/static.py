"""Offline scanner: parses .sql migrations with pglast and builds a Snapshot."""
from __future__ import annotations

from pathlib import Path

import pglast
from pglast import ast
from pglast.stream import RawStream

from rlsguard.models import Policy, Snapshot, Table, View


def _name(e) -> str:
    return getattr(e, "name", str(e))


def _expr_sql(node) -> str | None:
    if node is None:
        return None
    try:
        return RawStream()(node).strip()
    except Exception:  # pragma: no cover - defensive
        return str(node)


def _line(sql_bytes: bytes, loc: int) -> int:
    return sql_bytes.count(b"\n", 0, max(loc, 0)) + 1


def _rv(rv) -> tuple[str, str]:
    return (rv.schemaname or "public"), rv.relname


def _opt_true(opts) -> bool:
    for o in opts or ():
        if (o.defname or "").lower() == "security_invoker":
            a = o.arg
            if a is None:
                return True
            val = getattr(a, "sval", None)
            if val is None:
                val = getattr(a, "boolval", None)
            if val is None:
                val = getattr(a, "val", None)
            return str(val).lower() in ("true", "on", "1", "yes", "t")
    return False


def _is_temp(rv) -> bool:
    return getattr(rv, "relpersistence", "p") == "t"


class _Collector:
    def __init__(self, snap: Snapshot):
        self.snap = snap

    def stmt(self, node, file: str, line: int):
        s = self.snap
        if isinstance(node, ast.CreateStmt):
            if _is_temp(node.relation):
                return
            sch, name = _rv(node.relation)
            cols = [e.colname for e in (node.tableElts or ()) if isinstance(e, ast.ColumnDef)]
            s.tables[f"{sch}.{name}"] = Table(sch, name, False, False, cols, file, line)

        elif isinstance(node, ast.AlterTableStmt):
            sch, name = _rv(node.relation)
            key = f"{sch}.{name}"
            otype = _name(node.objtype)
            for cmd in node.cmds or ():
                st = _name(cmd.subtype)
                if otype == "OBJECT_TABLE" and key in s.tables:
                    t = s.tables[key]
                    if st == "AT_EnableRowSecurity":
                        t.rls_enabled = True
                    elif st == "AT_DisableRowSecurity":
                        t.rls_enabled = False
                    elif st == "AT_ForceRowSecurity":
                        t.rls_forced = True
                    elif st == "AT_NoForceRowSecurity":
                        t.rls_forced = False
                    elif st == "AT_AddColumn" and isinstance(cmd.def_, ast.ColumnDef):
                        t.columns.append(cmd.def_.colname)
                    elif st == "AT_DropColumn" and cmd.name in t.columns:
                        t.columns.remove(cmd.name)
                elif otype == "OBJECT_VIEW" and key in s.views:
                    if st == "AT_SetRelOptions":
                        if _opt_true(cmd.def_):
                            s.views[key].security_invoker = True
                    elif st == "AT_ResetRelOptions":
                        for o in cmd.def_ or ():
                            if (o.defname or "").lower() == "security_invoker":
                                s.views[key].security_invoker = False

        elif isinstance(node, ast.CreatePolicyStmt):
            sch, tbl = _rv(node.table)
            roles = []
            for r in node.roles or ():
                if _name(r.roletype) == "ROLESPEC_PUBLIC":
                    roles.append("public")
                elif r.rolename:
                    roles.append(r.rolename)
            s.policies = [p for p in s.policies
                          if not (p.schema == sch and p.table == tbl and p.name == node.policy_name)]
            s.policies.append(Policy(
                sch, tbl, node.policy_name, (node.cmd_name or "all").lower(),
                bool(node.permissive), roles or ["public"],
                _expr_sql(node.qual), _expr_sql(node.with_check), file, line,
            ))

        elif isinstance(node, ast.AlterPolicyStmt):
            sch, tbl = _rv(node.table)
            for p in s.policies:
                if p.schema == sch and p.table == tbl and p.name == node.policy_name:
                    if node.qual is not None:
                        p.using = _expr_sql(node.qual)
                    if node.with_check is not None:
                        p.check = _expr_sql(node.with_check)
                    if node.roles:
                        p.roles = [("public" if _name(r.roletype) == "ROLESPEC_PUBLIC" else r.rolename)
                                   for r in node.roles]

        elif isinstance(node, ast.ViewStmt):
            if _is_temp(node.view):
                return
            sch, name = _rv(node.view)
            s.views[f"{sch}.{name}"] = View(sch, name, _opt_true(node.options), None, file, line)

        elif isinstance(node, ast.DropStmt):
            otype = _name(node.removeType)
            for obj in node.objects or ():
                parts = [getattr(x, "sval", None) for x in (obj if isinstance(obj, tuple) else getattr(obj, "items", ()))]
                parts = [p for p in parts if p]
                if otype == "OBJECT_POLICY" and len(parts) >= 2:
                    pol, tbl = parts[-1], parts[-2]
                    sch = parts[-3] if len(parts) >= 3 else "public"
                    s.policies = [p for p in s.policies
                                  if not (p.schema == sch and p.table == tbl and p.name == pol)]
                elif otype in ("OBJECT_TABLE", "OBJECT_VIEW") and parts:
                    sch = parts[-2] if len(parts) >= 2 else "public"
                    key = f"{sch}.{parts[-1]}"
                    (s.tables if otype == "OBJECT_TABLE" else s.views).pop(key, None)
                    if otype == "OBJECT_TABLE":
                        s.policies = [p for p in s.policies if p.table_fqn != key]


def scan_sql(sql: str, file: str = "<string>", snap: Snapshot | None = None) -> Snapshot:
    snap = snap or Snapshot(source=file)
    raw = sql.encode("utf-8")
    try:
        stmts = pglast.parse_sql(sql)
    except pglast.parser.ParseError as e:
        snap.notes.append(f"{file}: parse error: {e}")
        return snap
    col = _Collector(snap)
    for rs in stmts:
        col.stmt(rs.stmt, file, _line(raw, rs.stmt_location or 0) + _leading_newlines(raw, rs.stmt_location or 0))
    return snap


def _leading_newlines(raw: bytes, loc: int) -> int:
    """stmt_location points at the end of the previous ';' - skip whitespace/comments up to the real start."""
    n = len(raw)
    i = loc
    extra = 0
    while i < n:
        ch = raw[i:i + 1]
        if ch in (b" ", b"\t", b"\r"):
            i += 1
        elif ch == b"\n":
            extra += 1
            i += 1
        elif raw[i:i + 2] == b"--":
            while i < n and raw[i:i + 1] != b"\n":
                i += 1
        elif raw[i:i + 2] == b"/*":
            end = raw.find(b"*/", i + 2)
            end = n if end == -1 else end + 2
            extra += raw.count(b"\n", i, end)
            i = end
        else:
            break
    return extra


def scan_path(path: str | Path) -> Snapshot:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(str(p))
    files = [p] if p.is_file() else sorted(p.rglob("*.sql"))
    snap = Snapshot(source=str(p))
    if not files:
        snap.notes.append(f"No .sql files found under {p}")
    for f in files:
        scan_sql(f.read_text(encoding="utf-8-sig", errors="replace"), str(f), snap)
    return snap
