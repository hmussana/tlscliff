"""Exit-code contract called out in public posts: dated vs signal rules."""

from __future__ import annotations

import datetime as dt

from tlscliff.cert_parse import analyze_chain
from tlscliff.evaluate import evaluate_inventory, exit_code
from tlscliff.models import (
    AcmCertificate,
    ElbListener,
    Inventory,
    Outcome,
    ProviderCertificate,
    TlsPolicyBinding,
)
from tlscliff.rules import load_rules


def _chrome_p256_inv(cert_factory) -> Inventory:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    return Inventory(
        regions=["eu-central-1"],
        acm_certificates=[
            AcmCertificate(
                arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
                region="eu-central-1",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                type="AMAZON_ISSUED",
            )
        ],
    )


def _elb_classical_inv() -> Inventory:
    return Inventory(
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


def test_chrome_match_exits_1(cert_factory) -> None:
    findings = evaluate_inventory(
        _chrome_p256_inv(cert_factory),
        rules=load_rules(),
        clock=dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc),
    )
    assert any(
        f.rule_id == "chrome-p256-ca-distrust" and f.outcome == Outcome.MATCH for f in findings
    )
    assert exit_code(findings) == 1
    assert exit_code(findings, strict_signals=True) == 1


def test_chrome_undeterminable_exits_2(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", include_root=False, issuer_cn="Unknown Root")
    chain = analyze_chain(pems["leaf"], pems["chain"])
    inv = Inventory(
        regions=["eu-central-1"],
        acm_certificates=[
            AcmCertificate(
                arn="arn:aws:acm:eu-central-1:111122223333:certificate/abc",
                region="eu-central-1",
                collection_status="collected",
                chain=chain,
                type="AMAZON_ISSUED",
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    assert any(
        f.rule_id == "chrome-p256-ca-distrust" and f.outcome == Outcome.UNDETERMINABLE
        for f in findings
    )
    assert exit_code(findings) == 2


def test_elb_pq_signal_exits_0_unless_strict() -> None:
    findings = evaluate_inventory(_elb_classical_inv(), rules=load_rules())
    assert any(
        f.rule_id == "elb-pq-security-policy" and f.outcome == Outcome.MATCH for f in findings
    )
    assert exit_code(findings) == 0
    assert exit_code(findings, strict_signals=True) == 1


def test_azure_fd_signal_exits_0_unless_strict() -> None:
    inv = Inventory(
        provider="az",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="/subscriptions/acct_1/.../customDomains/www",
                resource_kind="azure_frontdoor_custom_domain",
                name="www",
                policy_name="Custom",
                policy_details={
                    "keyExchangePolicy": "Custom",
                    "supportedGroups": ["X25519", "prime256v1"],
                },
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    assert exit_code(findings) == 0
    assert exit_code(findings, strict_signals=True) == 1


def test_dated_match_dominates_signal_match(cert_factory) -> None:
    """ALB classical + Chrome MATCH still exits 1 without --strict-signals."""
    chrome = _chrome_p256_inv(cert_factory)
    elb = _elb_classical_inv()
    inv = Inventory(
        regions=["eu-central-1"],
        acm_certificates=chrome.acm_certificates,
        elb_listeners=elb.elb_listeners,
    )
    findings = evaluate_inventory(
        inv,
        rules=load_rules(),
        clock=dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc),
    )
    assert exit_code(findings) == 1
    assert exit_code(findings, strict_signals=True) == 1


def test_gcp_deferred_announced_exits_1() -> None:
    inv = Inventory(
        provider="gcp",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="projects/acct_1/global/sslPolicies/defer-me",
                resource_kind="gcp_ssl_policy",
                name="defer-me",
                policy_details={
                    "postQuantumKeyExchange": "DEFERRED",
                    "attachment_known": True,
                    "attached_proxy_count": 1,
                    "attached_proxies": ["edge-https"],
                },
            )
        ],
    )
    findings = evaluate_inventory(
        inv,
        rules=load_rules(),
        clock=dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc),
    )
    assert exit_code(findings) == 1


def test_gcp_deferred_attachment_unknown_exits_2() -> None:
    inv = Inventory(
        provider="gcp",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="projects/acct_1/global/sslPolicies/defer-me",
                resource_kind="gcp_ssl_policy",
                name="defer-me",
                policy_details={
                    "postQuantumKeyExchange": "DEFERRED",
                    "attachment_known": False,
                },
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    assert any(f.outcome == Outcome.UNDETERMINABLE for f in findings)
    assert exit_code(findings) == 2


def test_provider_cert_undeterminable_trust_exits_2(cert_factory) -> None:
    pems = cert_factory(
        ca_curve="P-256",
        root_curve="P-384",
        include_root=True,
        self_signed_root_cn="GTS Root R4",
        ca_cn="WE1",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    inv = Inventory(
        provider="gcp",
        certificates=[
            ProviderCertificate(
                resource_id="projects/p/locations/global/sslCertificates/we1",
                resource_kind="gcp_ssl_certificate",
                name="we1",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=None,
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.UNDETERMINABLE
    assert exit_code(findings) == 2
