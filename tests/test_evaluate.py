from __future__ import annotations

import datetime as dt

from tlscliff.cert_parse import analyze_chain
from tlscliff.evaluate import evaluate_inventory, exit_code
from tlscliff.models import (
    AcmCertificate,
    ElbListener,
    Inventory,
    Lifecycle,
    Outcome,
    PrivateCA,
)
from tlscliff.rules import load_rules


def _inv_with_cert(cert: AcmCertificate) -> Inventory:
    return Inventory(regions=["eu-central-1"], acm_certificates=[cert])


def test_chrome_match_on_p256_ca(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", leaf_curve="P-384", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
        region="eu-central-1",
        domain_name="app.example.com",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
    )
    findings = evaluate_inventory(
        _inv_with_cert(cert),
        rules=load_rules(),
        clock=dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc),
    )
    chrome = [f for f in findings if f.rule_id == "chrome-p256-ca-distrust"]
    assert len(chrome) == 1
    assert chrome[0].outcome == Outcome.MATCH
    assert chrome[0].lifecycle_reported == Lifecycle.ANNOUNCED
    assert chrome[0].priority == "high"


def test_chrome_enforced_after_deadline(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
        region="eu-central-1",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
    )
    findings = evaluate_inventory(
        _inv_with_cert(cert),
        rules=load_rules(),
        clock=dt.datetime(2027, 3, 15, tzinfo=dt.timezone.utc),
    )
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.lifecycle_reported == Lifecycle.ENFORCED


def test_chrome_still_announced_day_before(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
        region="eu-central-1",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
    )
    findings = evaluate_inventory(
        _inv_with_cert(cert),
        rules=load_rules(),
        clock=dt.datetime(2027, 3, 14, 23, 59, tzinfo=dt.timezone.utc),
    )
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.lifecycle_reported == Lifecycle.ANNOUNCED


def test_leaf_p256_with_p384_cas_is_no_match(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", leaf_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
        region="eu-central-1",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
    )
    findings = evaluate_inventory(_inv_with_cert(cert), rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.NO_MATCH


def test_missing_root_unknown_issuer_undeterminable(cert_factory) -> None:
    pems = cert_factory(
        ca_curve="P-384",
        include_root=False,
        issuer_cn="Some Other Root",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
        region="eu-central-1",
        collection_status="collected",
        chain=chain,
    )
    findings = evaluate_inventory(_inv_with_cert(cert), rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.UNDETERMINABLE


def test_private_ca_not_reaching_public_root_not_applicable(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True, self_signed_root_cn="Corp Root")
    chain = analyze_chain(pems["leaf"], pems["chain"])
    ca = PrivateCA(
        arn="arn:aws:acm-pca:eu-central-1:111122223333:certificate-authority/abc",
        region="eu-central-1",
        collection_status="collected",
        chain=chain,
        reaches_public_root=False,
    )
    inv = Inventory(regions=["eu-central-1"], private_cas=[ca])
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.NOT_APPLICABLE


def test_elb_signal_match_and_exit_codes() -> None:
    inv = Inventory(
        regions=["eu-central-1"],
        elb_listeners=[
            ElbListener(
                listener_arn="arn:aws:elasticloadbalancing:eu-central-1:111122223333:listener/app/x/y/z",
                load_balancer_arn="arn:aws:elasticloadbalancing:eu-central-1:111122223333:loadbalancer/app/x/y",
                region="eu-central-1",
                protocol="HTTPS",
                port=443,
                ssl_policy="ELBSecurityPolicy-2016-08",
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    elb = next(f for f in findings if f.rule_id == "elb-pq-security-policy")
    assert elb.outcome == Outcome.MATCH
    assert elb.lifecycle_reported == Lifecycle.SIGNAL
    assert exit_code(findings) == 0
    assert exit_code(findings, strict_signals=True) == 1


def test_acm_private_type_is_not_applicable(cert_factory) -> None:
    """AWS ACM Type=PRIVATE must stay NOT_APPLICABLE even with a P-256 CA."""
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/private",
        region="eu-central-1",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
        type="PRIVATE",
    )
    findings = evaluate_inventory(_inv_with_cert(cert), rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.NOT_APPLICABLE
    assert exit_code(findings) == 0


def test_acm_imported_public_p256_is_match(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    cert = AcmCertificate(
        arn="arn:aws:acm:eu-central-1:111122223333:certificate/imported",
        region="eu-central-1",
        not_after="2028-01-01T00:00:00Z",
        collection_status="collected",
        chain=chain,
        type="IMPORTED",
    )
    findings = evaluate_inventory(
        _inv_with_cert(cert),
        rules=load_rules(),
        clock=dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc),
    )
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.MATCH
    assert exit_code(findings) == 1


def test_elb_pq_policy_is_no_match() -> None:
    inv = Inventory(
        regions=["eu-central-1"],
        elb_listeners=[
            ElbListener(
                listener_arn="arn:aws:elasticloadbalancing:eu-central-1:111122223333:listener/app/x/y/z",
                load_balancer_arn="arn:aws:elasticloadbalancing:eu-central-1:111122223333:loadbalancer/app/x/y",
                region="eu-central-1",
                protocol="HTTPS",
                port=443,
                ssl_policy="ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    elb = next(f for f in findings if f.rule_id == "elb-pq-security-policy")
    assert elb.outcome == Outcome.NO_MATCH
