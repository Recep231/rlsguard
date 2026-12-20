import json
from pathlib import Path

from rlsguard.fixer import attach_fixes
from rlsguard.report import to_json, to_sarif
from rlsguard.rules import build_result, evaluate
from rlsguard.scanner.static import scan_path

DEMO = Path(__file__).parent / "demo_schema.sql"


def _run():
    snap = scan_path(DEMO)
    f = evaluate(snap)
    attach_fixes(f)
    return snap, f, build_result("scan", str(DEMO), snap, f)


def test_rule_counts():
    _, f, _ = _run()
    ids = [x.rule_id for x in f]
    assert ids.count("RLS001") == 2
    assert ids.count("RLS002") == 2
    assert ids.count("RLS003") == 1  # posts (UPDATE without WITH CHECK)
    assert ids.count("RLS004") == 1
    assert ids.count("RLS005") == 1


def test_safe_objects_clean():
    _, f, _ = _run()
    assert not [x for x in f if x.object_name in ("notes", "my_notes")]


def test_fixes_and_reports():
    _, f, res = _run()
    assert all(x.fix for x in f)
    assert any("security_invoker = true" in x.fix for x in f)
    assert res.risk_score >= 90
    assert json.loads(to_json(res))["stats"]["findings"] == len(f)
    sarif = json.loads(to_sarif(res))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
