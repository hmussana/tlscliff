from __future__ import annotations

import json
from pathlib import Path

from tlscliff.cli import main
from tlscliff.evaluate import evaluate_inventory
from tlscliff.models import Inventory
from tlscliff.reports import findings_to_json, findings_to_markdown, findings_to_xml
from tlscliff.rules import load_rules
from tlscliff.summary import build_summary


def _demo_inventory() -> Inventory:
    data = json.loads(Path("docs/demo-inventory.json").read_text(encoding="utf-8"))
    return Inventory.from_dict(data)


def test_summary_readiness_at_risk() -> None:
    inv = _demo_inventory()
    findings = evaluate_inventory(inv, rules=load_rules())
    summary = build_summary(findings, inv)
    assert summary.readiness == "AT_RISK"
    assert any(m.key == "certificates" and m.attention >= 1 for m in summary.metrics)
    assert any("ELB" in m.label or m.key == "elb-pq-security-policy" for m in summary.metrics)


def test_exports_include_summary() -> None:
    inv = _demo_inventory()
    findings = evaluate_inventory(inv, rules=load_rules())
    md = findings_to_markdown(findings, inv)
    assert "Readiness:" in md
    assert "AT_RISK" in md
    js = json.loads(findings_to_json(findings, inv))
    assert js["summary"]["readiness"] == "AT_RISK"
    assert "metrics" in js["summary"]
    xml = findings_to_xml(findings, inv)
    assert "<summary" in xml
    assert 'readiness="AT_RISK"' in xml
    assert "<fix>" in xml


def test_cli_xml_export(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "report.xml"
    code = main(
        [
            "aws",
            "eval",
            "--inventory",
            "docs/demo-inventory.json",
            "--format",
            "xml",
            "-o",
            str(out),
        ]
    )
    assert code == 1
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<?xml")
    assert "chrome-p256-ca-distrust" in text
