from __future__ import annotations

import datetime as dt

from tlscliff.cert_parse import analyze_chain
from tlscliff.evaluate import evaluate_inventory, exit_code
from tlscliff.models import (
    Inventory,
    Lifecycle,
    Outcome,
    ProviderCertificate,
    TlsPolicyBinding,
)
from tlscliff.rules import load_rules


def test_chrome_on_azure_keyvault_cert(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="/subscriptions/acct_1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v/certificates/c",
                resource_kind="azure_keyvault_certificate",
                name="c",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=True,
            )
        ],
    )
    findings = evaluate_inventory(
        inv, rules=load_rules(), clock=dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)
    )
    chrome = [f for f in findings if f.rule_id == "chrome-p256-ca-distrust"]
    assert len(chrome) == 1
    assert chrome[0].outcome == Outcome.MATCH
    # AWS-only ELB rule must not fire
    assert not any(f.rule_id == "elb-pq-security-policy" for f in findings)


def test_azure_frontdoor_signal_without_pq_groups() -> None:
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
    fd = next(f for f in findings if f.rule_id == "azure-frontdoor-pq-kx")
    assert fd.outcome == Outcome.MATCH
    assert fd.lifecycle_reported == Lifecycle.SIGNAL
    assert exit_code(findings) == 0
    assert exit_code(findings, strict_signals=True) == 1


def test_azure_frontdoor_standard_is_no_match() -> None:
    inv = Inventory(
        provider="az",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="/subscriptions/acct_1/.../customDomains/www",
                resource_kind="azure_frontdoor_custom_domain",
                name="www",
                policy_name="Standard",
                policy_details={"keyExchangePolicy": "Standard"},
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    fd = next(f for f in findings if f.rule_id == "azure-frontdoor-pq-kx")
    assert fd.outcome == Outcome.NO_MATCH


def test_gcp_ssl_deferred_match() -> None:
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
    gcp = next(f for f in findings if f.rule_id == "gcp-ssl-pq-deferred")
    assert gcp.outcome == Outcome.MATCH
    assert gcp.lifecycle_reported == Lifecycle.ANNOUNCED
    assert exit_code(findings) == 1


def test_gcp_ssl_deferred_unattached_not_applicable() -> None:
    inv = Inventory(
        provider="gcp",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="projects/acct_1/global/sslPolicies/orphan",
                resource_kind="gcp_ssl_policy",
                name="orphan",
                policy_details={
                    "postQuantumKeyExchange": "DEFERRED",
                    "attachment_known": True,
                    "attached_proxy_count": 0,
                    "attached_proxies": [],
                },
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    gcp = next(f for f in findings if f.rule_id == "gcp-ssl-pq-deferred")
    assert gcp.outcome == Outcome.NOT_APPLICABLE
    assert exit_code(findings) == 0


def test_chrome_public_trust_unknown_is_undeterminable(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=False)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="kv/certs/unknown-trust",
                resource_kind="azure_keyvault_certificate",
                name="unknown-trust",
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
    assert "public-trust unknown" in chrome.evidence["reason"]


def test_gcp_ssl_enabled_no_match() -> None:
    inv = Inventory(
        provider="gcp",
        tls_policies=[
            TlsPolicyBinding(
                resource_id="projects/acct_1/global/sslPolicies/ok",
                resource_kind="gcp_ssl_policy",
                name="ok",
                policy_details={"postQuantumKeyExchange": "ENABLED"},
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    gcp = next(f for f in findings if f.rule_id == "gcp-ssl-pq-deferred")
    assert gcp.outcome == Outcome.NO_MATCH
