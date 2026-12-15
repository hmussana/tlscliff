from __future__ import annotations

from typing import Any

import pytest

from tlscliff.allowed_ops import ALLOWED_OPERATIONS, IAM_ACTION_TO_OP, iam_policy_actions
from tlscliff.cert_parse import analyze_chain
from tlscliff.models import Inventory
from tlscliff.scan import GuardedClient, dry_run_plan, scan_account


class FakePaginator:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self._pages = pages

    def paginate(self, **kwargs):  # noqa: ANN003
        yield from self._pages


class FakeACM:
    def __init__(self, leaf: str, chain: str) -> None:
        self.leaf = leaf
        self.chain = chain
        self.calls: list[str] = []

    def get_paginator(self, name: str) -> FakePaginator:
        assert name == "list_certificates"
        return FakePaginator(
            [
                {
                    "CertificateSummaryList": [
                        {
                            "CertificateArn": "arn:aws:acm:eu-central-1:111122223333:certificate/abc",
                            "DomainName": "app.example.com",
                        }
                    ]
                }
            ]
        )

    def describe_certificate(self, CertificateArn: str) -> dict:
        self.calls.append("DescribeCertificate")
        return {
            "Certificate": {
                "CertificateArn": CertificateArn,
                "DomainName": "app.example.com",
                "SubjectAlternativeNames": ["app.example.com"],
                "Status": "ISSUED",
                "Type": "AMAZON_ISSUED",
                "KeyAlgorithm": "EC_prime256v1",
                "InUseBy": [],
                "NotBefore": "2026-01-01T00:00:00Z",
                "NotAfter": "2028-01-01T00:00:00Z",
            }
        }

    def get_certificate(self, CertificateArn: str) -> dict:
        self.calls.append("GetCertificate")
        return {"Certificate": self.leaf, "CertificateChain": self.chain}


class FakeEmpty:
    """Client that returns empty lists for all paginated list ops."""

    def __init__(self, service: str) -> None:
        self.service = service

    def get_paginator(self, name: str) -> FakePaginator:
        empty_pages = {
            "list_certificates": [{"CertificateSummaryList": []}],
            "describe_load_balancers": [{"LoadBalancers": []}],
            "list_keys": [{"Keys": []}],
            "list_aliases": [{"Aliases": []}],
            "list_certificate_authorities": [{"CertificateAuthorities": []}],
            "list_distributions": [{"DistributionList": {"Items": []}}],
        }
        return FakePaginator(empty_pages[name])

    def describe_ssl_policies(self) -> dict:
        return {"SslPolicies": []}


class FakeSTS:
    def get_caller_identity(self) -> dict:
        return {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/x"}


def test_dry_run_never_builds_client(monkeypatch) -> None:
    def boom(*args, **kwargs):  # noqa: ANN001
        raise AssertionError("boto3 client must not be created in dry-run")

    monkeypatch.setattr("tlscliff.scan.default_boto3_factory", boom)
    # Also guard import path
    import tlscliff.scan as scan_mod

    monkeypatch.setattr(scan_mod, "default_boto3_factory", boom)
    result = scan_account(["eu-central-1"], execute=False)
    from tlscliff.ui import DryRunPlan

    assert isinstance(result, DryRunPlan)
    plain = result.plain()
    assert "--execute" in plain
    assert "acm.ListCertificates" in plain or "ListCertificates" in plain


def test_dry_run_plan_lists_regions() -> None:
    plan = dry_run_plan(["eu-central-1", "us-east-1"])
    plain = plan.plain()
    assert "eu-central-1" in plain
    assert "us-east-1" in plain


def test_guarded_client_rejects_unknown_op() -> None:
    class Raw:
        def delete_key(self, **kwargs):  # noqa: ANN003
            return {}

    guarded = GuardedClient("kms", Raw())
    with pytest.raises(RuntimeError, match="allow-list"):
        guarded.delete_key(KeyId="x")


def test_scan_execute_with_fake_clients(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", include_root=True)
    acm = FakeACM(pems["leaf"], pems["chain"])

    def factory(service: str, *, region_name: str, profile: str | None):
        if service == "sts":
            return FakeSTS()
        if service == "acm":
            return acm
        return FakeEmpty(service)

    inv = scan_account(
        ["eu-central-1"],
        execute=True,
        include_account_ids=False,
        client_factory=factory,
    )
    assert isinstance(inv, Inventory)
    assert len(inv.acm_certificates) == 1
    assert "111122223333" not in inv.acm_certificates[0].arn
    assert "acct_1" in inv.acm_certificates[0].arn
    assert inv.acm_certificates[0].chain is not None
    assert inv.acm_certificates[0].chain.has_p256_ca is True


def test_iam_policy_matches_allow_list() -> None:
    actions = iam_policy_actions()
    mapped = {IAM_ACTION_TO_OP[a] for a in actions}
    assert mapped == set(ALLOWED_OPERATIONS)


def test_analyze_chain_fixture_sanity(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", leaf_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.has_p256_ca is False
