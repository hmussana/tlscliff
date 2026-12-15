from __future__ import annotations

from tlscliff.models import AcmCertificate, Finding, Inventory, Lifecycle, Outcome
from tlscliff.reports import (
    certificate_register_csv,
    findings_to_markdown,
    try_cyclonedx,
)


def test_markdown_mentions_coverage_and_scan_time_chain() -> None:
    inv = Inventory(
        scanned_at="2026-12-09T00:00:00Z",
        regions=["eu-central-1"],
        acm_certificates=[
            AcmCertificate(
                arn="arn:aws:acm:eu-central-1:acct_1:certificate/abc",
                region="eu-central-1",
                domain_name="app.example.com",
            )
        ],
    )
    findings = [
        Finding(
            rule_id="chrome-p256-ca-distrust",
            resource_kind="acm_certificate",
            resource_id=inv.acm_certificates[0].arn,
            outcome=Outcome.UNDETERMINABLE,
            lifecycle_reported=Lifecycle.ANNOUNCED,
            effective_at="2027-03-15T00:00:00Z",
            evidence={"reason": "chain not collected"},
        )
    ]
    md = findings_to_markdown(findings, inv)
    assert "ACM chain at scan time" in md or "chain at scan time" in md.lower()
    assert "not labelled a DORA" in md


def test_csv_register_header() -> None:
    inv = Inventory(
        acm_certificates=[
            AcmCertificate(
                arn="arn:aws:acm:eu-central-1:acct_1:certificate/abc",
                region="eu-central-1",
                domain_name="app.example.com",
                subject_alternative_names=["app.example.com"],
            )
        ]
    )
    csv_text = certificate_register_csv(inv)
    assert "resource_id" in csv_text.splitlines()[0]
    assert "app.example.com" in csv_text


def test_cyclonedx_refused_without_schema() -> None:
    inv = Inventory()
    text, err = try_cyclonedx(inv, [])
    assert text is None
    assert err is not None
    assert "schema" in err.lower()
