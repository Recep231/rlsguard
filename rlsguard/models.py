"""Shared data model used by both scanners, the rules and the reporters."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
OWNER_COLUMNS = ("user_id", "owner_id")


@dataclass
class Table:
    schema: str
    name: str
    rls_enabled: bool = False
    rls_forced: bool = False
    columns: list[str] = field(default_factory=list)
    file: Optional[str] = None
    line: Optional[int] = None

    @property
    def fqn(self) -> str:
        return f"{self.schema}.{self.name}"

    @property
    def owner_column(self) -> Optional[str]:
        for c in OWNER_COLUMNS:
            if c in self.columns:
                return c
        return None


@dataclass
class Policy:
    schema: str
    table: str
    name: str
    cmd: str = "all"  # all|select|insert|update|delete
    permissive: bool = True
    roles: list[str] = field(default_factory=lambda: ["public"])
    using: Optional[str] = None
    check: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None

    @property
    def table_fqn(self) -> str:
        return f"{self.schema}.{self.table}"


@dataclass
class View:
    schema: str
    name: str
    security_invoker: bool = False
    definition: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None

    @property
    def fqn(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class Snapshot:
    """Normalised view of a schema, from a live DB or from SQL files."""

    source: str
    tables: dict[str, Table] = field(default_factory=dict)
    policies: list[Policy] = field(default_factory=list)
    views: dict[str, View] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    object_type: str  # table | policy | view
    schema: str
    object_name: str
    message: str
    policy: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    score: int = 0
    proven: bool = False
    evidence: list[str] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)
    fix: Optional[str] = None

    @property
    def target(self) -> str:
        base = f"{self.schema}.{self.object_name}"
        return f"{base} [{self.policy}]" if self.policy else base


@dataclass
class AuditResult:
    mode: str  # audit | scan
    source: str
    findings: list[Finding]
    risk_score: int
    risk_label: str
    stats: dict[str, int]
    notes: list[str] = field(default_factory=list)
