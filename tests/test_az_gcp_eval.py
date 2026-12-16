from __future__ import annotations

import datetime as dt

from tlscliff.cert_parse import analyze_chain
from tlscliff.evaluate import _chrome_outcome_from_chain, evaluate_inventory, exit_code
from tlscliff.models import (
    Inventory,
    Lifecycle,
    Outcome,
    ProviderCertificate,
    TlsPolicyBinding,
)
from tlscliff.rules import load_rules
from tlscliff.trust import infer_public_trust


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


def _we1_like_chain(cert_factory):
    pems = cert_factory(
        ca_curve="P-256",
        root_curve="P-384",
        leaf_curve="P-256",
        include_root=True,
        self_signed_root_cn="GTS Root R4",
        ca_cn="WE1",
    )
    return analyze_chain(pems["leaf"], pems["chain"])


def test_p256_ca_under_unrecognised_public_root_is_not_silent_pass(cert_factory) -> None:
    """WE1-shaped chain: P-256 intermediate under a non-vendored P-384 root.

    Google's WE1 under GTS Root R4 is the public case: has_p256_ca is true, the
    root is public but not one of the three vendored P-256 roots. Inference must
    not class that root as private (which yielded NOT_APPLICABLE / silent pass).
    """
    chain = _we1_like_chain(cert_factory)
    assert chain.has_p256_ca is True
    assert chain.chain_complete_to_root is True
    assert chain.matches_vendored_p256_root_issuer is False
    assert infer_public_trust(chain) is None

    chain_only, _ = _chrome_outcome_from_chain(chain)
    assert chain_only == Outcome.MATCH

    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="kv/certs/we1-like",
                resource_kind="azure_keyvault_certificate",
                name="we1-like",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=infer_public_trust(chain),
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.UNDETERMINABLE
    assert chrome.outcome != Outcome.NOT_APPLICABLE
    assert "public-trust unknown" in chrome.evidence["reason"]


def test_we1_like_on_gcp_is_not_silent_pass(cert_factory) -> None:
    chain = _we1_like_chain(cert_factory)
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
                is_public_trust=infer_public_trust(chain),
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.UNDETERMINABLE
    assert chrome.outcome != Outcome.NOT_APPLICABLE


def test_we1_like_explicit_public_trust_is_match(cert_factory) -> None:
    chain = _we1_like_chain(cert_factory)
    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="kv/certs/we1-like",
                resource_kind="azure_keyvault_certificate",
                name="we1-like",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=True,
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.MATCH


def test_real_gts_root_r4_chain_is_match(cert_factory) -> None:
    """P-256 CA under the real Chrome Root Store GTS Root R4 → MATCH."""
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from tlscliff.paths import CHROME_ROOT_STORE_DIR

    roots_pem = (Path(CHROME_ROOT_STORE_DIR) / "roots.pem").read_bytes()
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    gts = None
    start = 0
    while True:
        i = roots_pem.find(begin, start)
        if i < 0:
            break
        j = roots_pem.find(end, i)
        block = roots_pem[i : j + len(end)]
        cert = x509.load_pem_x509_certificate(block)
        if "GTS Root R4" in cert.subject.rfc4514_string():
            gts = cert
            break
        start = j + len(end)
    assert gts is not None

    pems = cert_factory(
        ca_curve="P-256",
        include_root=False,
        issuer_cn="GTS Root R4",
        ca_cn="WE1",
    )
    chain_pem = pems["chain"] + gts.public_bytes(serialization.Encoding.PEM).decode()
    chain = analyze_chain(pems["leaf"], chain_pem)
    assert chain.matches_chrome_root_store is True
    assert chain.has_p256_ca is True
    assert infer_public_trust(chain) is True

    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="kv/certs/we1-gts",
                resource_kind="azure_keyvault_certificate",
                name="we1-gts",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=infer_public_trust(chain),
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.MATCH


def test_explicit_private_trust_stays_not_applicable(cert_factory) -> None:
    chain = _we1_like_chain(cert_factory)
    inv = Inventory(
        provider="az",
        certificates=[
            ProviderCertificate(
                resource_id="kv/certs/private",
                resource_kind="azure_keyvault_certificate",
                name="private",
                not_after="2028-01-01T00:00:00Z",
                collection_status="collected",
                chain=chain,
                is_public_trust=False,
            )
        ],
    )
    findings = evaluate_inventory(inv, rules=load_rules())
    chrome = next(f for f in findings if f.rule_id == "chrome-p256-ca-distrust")
    assert chrome.outcome == Outcome.NOT_APPLICABLE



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
