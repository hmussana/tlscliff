"""Report writers: markdown, JSON, XML, CSV, optional CycloneDX."""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from xml.dom import minidom

from tlscliff import __version__
from tlscliff.models import Finding, Inventory, Outcome
from tlscliff.paths import CYCLONEDX_SCHEMA_PATH
from tlscliff.summary import EvalSummary, build_summary


def findings_to_json(findings: list[Finding], inventory: Inventory) -> str:
    summary = build_summary(findings, inventory)
    payload = {
        "summary": summary.to_dict(),
        "inventory_scanned_at": inventory.scanned_at,
        "provider": inventory.provider,
        "regions": inventory.regions,
        "coverage_gaps": [g.__dict__ for g in inventory.coverage_gaps],
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def findings_to_xml(findings: list[Finding], inventory: Inventory) -> str:
    summary = build_summary(findings, inventory)
    root = ET.Element("tlscliffReport", version=__version__)
    _xml_summary(root, summary)

    meta = ET.SubElement(root, "inventory")
    ET.SubElement(meta, "provider").text = inventory.provider
    ET.SubElement(meta, "scannedAt").text = inventory.scanned_at or ""
    ET.SubElement(meta, "regions").text = ",".join(inventory.regions)

    gaps = ET.SubElement(root, "coverageGaps")
    for g in inventory.coverage_gaps:
        el = ET.SubElement(gaps, "gap", service=g.service, region=g.region)
        el.text = g.error

    findings_el = ET.SubElement(root, "findings")
    for f in _sorted_findings(
        [x for x in findings if x.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}]
    ) + _sorted_findings([x for x in findings if x.outcome == Outcome.NO_MATCH]):
        fel = ET.SubElement(
            findings_el,
            "finding",
            ruleId=f.rule_id,
            outcome=f.outcome.value,
            lifecycle=f.lifecycle_reported.value,
            resourceKind=f.resource_kind,
        )
        ET.SubElement(fel, "resourceId").text = f.resource_id
        ET.SubElement(fel, "name").text = _resource_name(f)
        if f.effective_at:
            ET.SubElement(fel, "effectiveAt").text = f.effective_at
        if f.priority:
            ET.SubElement(fel, "priority").text = f.priority
        why = ET.SubElement(fel, "why")
        for bullet in _evidence_bullets(f.evidence):
            ET.SubElement(why, "fact").text = bullet.replace("`", "")
        if f.remediation and f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}:
            ET.SubElement(fel, "fix").text = f.remediation.strip().splitlines()[0]
        sources = ET.SubElement(fel, "sources")
        for s in f.sources:
            ET.SubElement(sources, "source", url=s["url"])

    rough = ET.tostring(root, encoding="utf-8")
    pretty = minidom.parseString(rough).toprettyxml(indent="  ", encoding="utf-8")
    return pretty.decode("utf-8")


def _xml_summary(parent: ET.Element, summary: EvalSummary) -> None:
    el = ET.SubElement(
        parent,
        "summary",
        readiness=summary.readiness,
        actionCount=str(summary.action_count),
        coverageGaps=str(summary.coverage_gaps),
    )
    ET.SubElement(el, "label").text = summary.readiness_label
    ET.SubElement(el, "headline").text = summary.headline
    outcomes = ET.SubElement(el, "outcomes")
    for key, value in summary.outcomes.items():
        outcomes.set(key, str(value))
    metrics = ET.SubElement(el, "metrics")
    for m in summary.metrics:
        ET.SubElement(
            metrics,
            "metric",
            key=m.key,
            attention=str(m.attention),
            total=str(m.total),
            label=m.label,
        )


def findings_to_markdown(findings: list[Finding], inventory: Inventory) -> str:
    lines: list[str] = []
    summary = build_summary(findings, inventory)
    action = [f for f in findings if f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}]
    clear = [f for f in findings if f.outcome == Outcome.NO_MATCH]

    lines.append(f"# tlscliff {inventory.provider} — evaluation")
    lines.append("")
    lines.append(f"## Summary")
    lines.append("")
    lines.append(f"**Readiness: `{summary.readiness}`** — {summary.readiness_label}")
    lines.append("")
    lines.append(summary.headline)
    lines.append("")
    if summary.metrics:
        lines.append("| Metric | Attention | Total |")
        lines.append("|---|---:|---:|")
        for m in summary.metrics:
            lines.append(f"| {m.label} | {m.attention} | {m.total} |")
        lines.append("")
    lines.append(
        f"Outcomes: **{summary.outcomes.get('match', 0)} match** · "
        f"**{summary.outcomes.get('undeterminable', 0)} undeterminable** · "
        f"{summary.outcomes.get('no_match', 0)} clear · "
        f"{summary.outcomes.get('not_applicable', 0)} n/a"
    )
    lines.append("")
    lines.append(f"- **Provider:** `{inventory.provider}`")
    lines.append(f"- **Scanned at:** `{inventory.scanned_at or 'unknown'}`")
    lines.append(f"- **Scope:** {', '.join(inventory.regions) or '—'}")
    if inventory.provider == "aws":
        lines.append(
            f"- **CloudFront API region:** `{inventory.cloudfront_api_region}`"
        )
    lines.append("")

    lines.append("## Coverage gaps")
    lines.append("")
    if inventory.coverage_gaps:
        for g in inventory.coverage_gaps:
            lines.append(f"- **{g.service}** / `{g.region}`: {g.error}")
    else:
        lines.append("None recorded.")
    lines.append("")

    lines.append("## Needs attention")
    lines.append("")
    if not action:
        lines.append("Nothing needs attention against the loaded rule pack.")
        lines.append("")
    else:
        for f in _sorted_findings(action):
            lines.extend(_finding_md(f))

    if clear:
        lines.append("## Clear")
        lines.append("")
        for f in _sorted_findings(clear):
            name = _resource_name(f)
            lines.append(
                f"- `{name}` — `{f.rule_id}` (`{f.resource_kind}`)"
            )
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        "Chain evidence is the certificate chain at scan time. "
        "CSV export is a certificate register; it is not labelled a DORA Art. 7(4) register."
    )
    lines.append("")
    return "\n".join(lines)


def _finding_md(f: Finding) -> list[str]:
    lines = [
        f"### {f.outcome.value.upper()} — `{f.rule_id}`",
        "",
        f"- **Resource:** `{_resource_name(f)}` (`{f.resource_kind}`)",
        f"- **Lifecycle:** `{f.lifecycle_reported.value}`",
    ]
    if f.effective_at:
        lines.append(f"- **Effective at:** `{f.effective_at}`")
    if f.priority:
        lines.append(f"- **Priority:** `{f.priority}`")
    evidence = _evidence_bullets(f.evidence)
    if evidence:
        lines.append("- **Why:**")
        lines.extend(f"  - {item}" for item in evidence)
    if f.remediation and f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}:
        lines.append(f"- **Fix:** {f.remediation.strip().splitlines()[0]}")
    if f.sources:
        lines.append("- **Sources:**")
        for s in f.sources:
            lines.append(f"  - {s['url']}")
    lines.append("")
    return lines


def _resource_name(f: Finding) -> str:
    evidence = f.evidence or {}
    return str(
        evidence.get("name")
        or evidence.get("domain_name")
        or f.resource_id
    )


def _evidence_bullets(evidence: dict[str, Any]) -> list[str]:
    if not evidence:
        return []
    skip = {
        "notes",
        "collection_status",
        "chain_note",
        "is_public_trust",
        "matches_vendored_p256_root_issuer",
        "matches_chrome_root_store",
        "root_present",
        "load_balancer_arn",
        "name",
        "domain_name",
    }
    preferred = [
        "reason",
        "has_p256_ca",
        "ca_key_types",
        "leaf_key_type",
        "ssl_policy",
        "policy_name",
        "post_quantum_key_exchange",
        "not_after",
        "valid_on_2027_03_15",
        "protocol",
        "port",
        "last_issuer",
    ]
    items: list[str] = []
    seen: set[str] = set()
    for key in preferred:
        if key not in evidence or key in skip:
            continue
        seen.add(key)
        items.append(f"`{key}`: {_fmt(evidence[key])}")
    for key, value in sorted(evidence.items()):
        if key in seen or key in skip or value in (None, "", [], {}):
            continue
        if len(items) >= 8:
            break
        items.append(f"`{key}`: {_fmt(value)}")
    return items


def _fmt(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) if value else "—"
    return str(value)


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    order = {
        (Outcome.MATCH, "high"): 0,
        (Outcome.MATCH, None): 1,
        (Outcome.MATCH, "lower_expires_before_deadline"): 2,
        (Outcome.UNDETERMINABLE, "high"): 3,
        (Outcome.UNDETERMINABLE, None): 4,
        (Outcome.NO_MATCH, None): 5,
        (Outcome.NOT_APPLICABLE, None): 6,
    }

    def sort_key(f: Finding) -> tuple:
        return (
            order.get((f.outcome, f.priority), 50),
            f.rule_id,
            f.resource_id,
        )

    return sorted(findings, key=sort_key)


def certificate_register_csv(inventory: Inventory) -> str:
    """CSV certificate register (not a DORA Art. 7(4) register)."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=[
            "provider",
            "resource_id",
            "resource_kind",
            "name",
            "sans",
            "issuer",
            "not_before",
            "not_after",
            "leaf_key_type",
            "ca_key_types",
            "collection_status",
        ],
    )
    writer.writeheader()
    rows: list[dict[str, str]] = []
    if inventory.certificates:
        for cert in inventory.certificates:
            chain = cert.chain
            rows.append(
                {
                    "provider": inventory.provider,
                    "resource_id": cert.resource_id,
                    "resource_kind": cert.resource_kind,
                    "name": cert.name or "",
                    "sans": ";".join(cert.subject_alternative_names),
                    "issuer": (chain.last_issuer if chain else "") or "",
                    "not_before": cert.not_before
                    or (chain.leaf.not_before if chain and chain.leaf else "")
                    or "",
                    "not_after": cert.not_after
                    or (chain.leaf.not_after if chain and chain.leaf else "")
                    or "",
                    "leaf_key_type": (
                        chain.leaf.key_type if chain and chain.leaf else ""
                    ),
                    "ca_key_types": ";".join(chain.ca_key_types) if chain else "",
                    "collection_status": cert.collection_status,
                }
            )
    else:
        for cert in inventory.acm_certificates:
            chain = cert.chain
            rows.append(
                {
                    "provider": inventory.provider,
                    "resource_id": cert.arn,
                    "resource_kind": "acm_certificate",
                    "name": cert.domain_name or "",
                    "sans": ";".join(cert.subject_alternative_names),
                    "issuer": (chain.last_issuer if chain else "") or "",
                    "not_before": cert.not_before
                    or (chain.leaf.not_before if chain and chain.leaf else "")
                    or "",
                    "not_after": cert.not_after
                    or (chain.leaf.not_after if chain and chain.leaf else "")
                    or "",
                    "leaf_key_type": (
                        chain.leaf.key_type
                        if chain and chain.leaf
                        else cert.key_algorithm or ""
                    ),
                    "ca_key_types": ";".join(chain.ca_key_types) if chain else "",
                    "collection_status": cert.collection_status,
                }
            )
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def try_cyclonedx(inventory: Inventory, findings: list[Finding]) -> tuple[str | None, str | None]:
    """Return (json_text, error). Emits only when schema file validates."""
    schema_path = CYCLONEDX_SCHEMA_PATH
    if not schema_path.is_file():
        return None, f"CycloneDX schema not present at {schema_path}"

    try:
        import jsonschema
    except ImportError:
        return None, "jsonschema is not installed (pip install tlscliff[dev])"

    components = []
    for cert in inventory.acm_certificates:
        components.append(
            {
                "type": "cryptographic-asset",
                "name": cert.domain_name or cert.arn,
                "bom-ref": cert.arn,
                "description": f"ACM certificate in {cert.region}",
                "properties": [
                    {"name": "tlscliff:leaf_key", "value": str(
                        cert.chain.leaf.key_type if cert.chain and cert.chain.leaf else cert.key_algorithm or ""
                    )},
                    {
                        "name": "tlscliff:ca_key_types",
                        "value": ",".join(cert.chain.ca_key_types) if cert.chain else "",
                    },
                ],
            }
        )
    for key in inventory.kms_keys:
        components.append(
            {
                "type": "cryptographic-asset",
                "name": key.aliases[0] if key.aliases else key.key_id,
                "bom-ref": key.arn,
                "description": f"KMS key {key.key_spec}",
                "properties": [
                    {"name": "tlscliff:key_spec", "value": key.key_spec or ""},
                    {"name": "tlscliff:key_usage", "value": key.key_usage or ""},
                ],
            }
        )

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"name": "tlscliff", "version": __version__}],
            "component": {
                "type": "application",
                "name": "aws-account-crypto-inventory",
            },
        },
        "components": components,
    }

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(bom, schema)
    except jsonschema.ValidationError as exc:
        return None, f"CycloneDX validation failed: {exc.message}"

    return json.dumps(bom, indent=2) + "\n", None


def write_output(path: Path | None, text: str) -> None:
    if path is None:
        print(text, end="" if text.endswith("\n") else "\n")
    else:
        path.write_text(text, encoding="utf-8")
