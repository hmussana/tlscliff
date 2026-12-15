"""Canonical allow-list of AWS API operations tlscliff may call."""

from __future__ import annotations

import json
from functools import lru_cache

from tlscliff.paths import IAM_POLICY_PATH

# sts:GetCallerIdentity is documented in IAM policy for aliasing only.
ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    {
        "acm.ListCertificates",
        "acm.DescribeCertificate",
        "acm.GetCertificate",
        "elbv2.DescribeLoadBalancers",
        "elbv2.DescribeListeners",
        "elbv2.DescribeSSLPolicies",
        "cloudfront.ListDistributions",
        "cloudfront.GetDistribution",
        "kms.ListKeys",
        "kms.ListAliases",
        "kms.DescribeKey",
        "acm-pca.ListCertificateAuthorities",
        "acm-pca.DescribeCertificateAuthority",
        "acm-pca.GetCertificateAuthorityCertificate",
        "sts.GetCallerIdentity",
    }
)

# Map IAM action → client.operation for cross-checks
IAM_ACTION_TO_OP = {
    "acm:ListCertificates": "acm.ListCertificates",
    "acm:DescribeCertificate": "acm.DescribeCertificate",
    "acm:GetCertificate": "acm.GetCertificate",
    "elasticloadbalancing:DescribeLoadBalancers": "elbv2.DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners": "elbv2.DescribeListeners",
    "elasticloadbalancing:DescribeSSLPolicies": "elbv2.DescribeSSLPolicies",
    "cloudfront:ListDistributions": "cloudfront.ListDistributions",
    "cloudfront:GetDistribution": "cloudfront.GetDistribution",
    "kms:ListKeys": "kms.ListKeys",
    "kms:ListAliases": "kms.ListAliases",
    "kms:DescribeKey": "kms.DescribeKey",
    "acm-pca:ListCertificateAuthorities": "acm-pca.ListCertificateAuthorities",
    "acm-pca:DescribeCertificateAuthority": "acm-pca.DescribeCertificateAuthority",
    "acm-pca:GetCertificateAuthorityCertificate": "acm-pca.GetCertificateAuthorityCertificate",
    "sts:GetCallerIdentity": "sts.GetCallerIdentity",
}


@lru_cache(maxsize=1)
def iam_policy_actions() -> frozenset[str]:
    data = json.loads(IAM_POLICY_PATH.read_text(encoding="utf-8"))
    actions: set[str] = set()
    for stmt in data.get("Statement") or []:
        act = stmt.get("Action")
        if isinstance(act, str):
            actions.add(act)
        else:
            actions.update(act)
    return frozenset(actions)


def assert_operation_allowed(service: str, operation: str) -> None:
    key = f"{service}.{operation}"
    if key not in ALLOWED_OPERATIONS:
        raise RuntimeError(f"refusing AWS call outside allow-list: {key}")
