"""Dry-run-by-default AWS inventory scan."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Protocol

from tlscliff.providers.aws.allowed_ops import ALLOWED_OPERATIONS, assert_operation_allowed
from tlscliff.cert_parse import analyze_chain, load_chrome_root_store, load_vendored_roots
from tlscliff.models import (
    AcmCertificate,
    CloudFrontDistribution,
    CoverageGap,
    ElbListener,
    Inventory,
    KmsKey,
    PrivateCA,
    ProviderCertificate,
)
from tlscliff.redaction import AccountAliaser
from tlscliff.ui import DryRunPlan, DryRunStep


class ClientFactory(Protocol):
    def __call__(self, service: str, *, region_name: str, profile: str | None) -> Any: ...


DRY_RUN_PLAN = [
    ("sts", "GetCallerIdentity", "us-east-1"),
    ("acm", "ListCertificates / DescribeCertificate / GetCertificate", "{region}"),
    ("elbv2", "DescribeLoadBalancers / DescribeListeners / DescribeSSLPolicies", "{region}"),
    ("kms", "ListKeys / ListAliases / DescribeKey(key_id only)", "{region}"),
    ("acm-pca", "ListCertificateAuthorities / Describe / GetCertificateAuthorityCertificate", "{region}"),
    ("cloudfront", "ListDistributions / GetDistribution", "us-east-1"),
]


def dry_run_plan(regions: list[str]) -> DryRunPlan:
    steps: list[DryRunStep] = []
    for service, ops, region in DRY_RUN_PLAN:
        scope = region if region != "{region}" else ", ".join(regions)
        steps.append(DryRunStep(service=service, operations=ops, scope=scope))
    return DryRunPlan(
        provider="aws",
        title="tlscliff aws scan dry-run (no AWS clients will be created)",
        meta=[("Regions", ", ".join(regions))],
        steps=steps,
        footnotes=[
            f"{len(ALLOWED_OPERATIONS)} read-only operations allow-listed — see iam/readonly.json",
        ],
        next_step="Pass --execute to contact AWS (read-only).",
    )


def default_boto3_factory(service: str, *, region_name: str, profile: str | None) -> Any:
    import boto3

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    return session.client(service, region_name=region_name)


class GuardedClient:
    """Wraps a boto3-like client and refuses non-allow-listed operations."""

    # Pass-through helpers that are not themselves AWS API operations
    _PASSTHROUGH = frozenset({"get_paginator", "exceptions", "meta", "waiter_names"})

    def __init__(self, service: str, client: Any) -> None:
        self.service = service
        self._client = client

    def __getattr__(self, name: str) -> Any:
        if name in self._PASSTHROUGH or name.startswith("_"):
            return getattr(self._client, name)
        # boto3 uses snake_case method names
        op = _snake_to_pascal(name)
        assert_operation_allowed(self.service, op)
        return getattr(self._client, name)


def _snake_to_pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_"))


def scan_account(
    regions: list[str],
    *,
    profile: str | None = None,
    execute: bool = False,
    include_account_ids: bool = False,
    client_factory: ClientFactory | None = None,
    aliaser: AccountAliaser | None = None,
    clock: datetime | None = None,
) -> Inventory | DryRunPlan:
    """Return Inventory when execute=True, or a dry-run plan when execute=False."""
    regions = [r.strip() for r in regions if r.strip()]
    if not regions:
        raise ValueError("at least one region is required")

    if not execute:
        return dry_run_plan(regions)

    factory = client_factory or default_boto3_factory
    aliaser = aliaser or AccountAliaser()
    clock = clock or datetime.now(timezone.utc)
    vendored = load_vendored_roots()
    chrome_roots = load_chrome_root_store()

    inv = Inventory(
        provider="aws",
        scanned_at=clock.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        regions=list(regions),
        include_account_ids=include_account_ids,
        notes=[
            "Chain evidence is ACM/Private CA material at scan time.",
            "CloudFront APIs are always called in us-east-1.",
            "CloudFront viewer TLS hybrid PQ is on by default (no opt-in signal rule).",
            "KMS DescribeKey is called with key ids from ListKeys only (never aliases).",
            "KMS KeySpec (incl. ML-DSA / ML-KEM) is inventoried only — no dated primary enforcement yet.",
        ],
    )

    # Optional identity for alias seed
    try:
        sts = GuardedClient("sts", factory("sts", region_name="us-east-1", profile=profile))
        ident = sts.get_caller_identity()
        acct = ident.get("Account")
        if acct:
            aliaser.alias_for(acct)
    except Exception as exc:  # noqa: BLE001 — coverage gap, continue
        inv.coverage_gaps.append(
            CoverageGap(service="sts", region="us-east-1", error=str(exc))
        )

    for region in regions:
        _collect_acm(inv, factory, profile, region, vendored, chrome_roots)
        _collect_elbv2(inv, factory, profile, region)
        _collect_kms(inv, factory, profile, region)
        _collect_pca(inv, factory, profile, region, vendored, chrome_roots)

    _collect_cloudfront(inv, factory, profile)

    if not include_account_ids:
        redacted = aliaser.redact_obj(inv.to_dict())
        return Inventory.from_dict(redacted)
    return inv


def _collect_acm(
    inv: Inventory,
    factory: ClientFactory,
    profile: str | None,
    region: str,
    vendored: list,
    chrome_roots: list,
) -> None:
    try:
        client = GuardedClient("acm", factory("acm", region_name=region, profile=profile))
        paginator = client.get_paginator("list_certificates")
        cert_summaries = []
        for page in paginator.paginate():
            cert_summaries.extend(page.get("CertificateSummaryList") or [])
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(CoverageGap(service="acm", region=region, error=str(exc)))
        return

    for summary in cert_summaries:
        arn = summary["CertificateArn"]
        try:
            desc = client.describe_certificate(CertificateArn=arn)["Certificate"]
        except Exception as exc:  # noqa: BLE001
            inv.acm_certificates.append(
                AcmCertificate(
                    arn=arn,
                    region=region,
                    domain_name=summary.get("DomainName"),
                    collection_status="error",
                    collection_error=f"DescribeCertificate: {exc}",
                )
            )
            continue

        try:
            pem = client.get_certificate(CertificateArn=arn)
        except Exception as exc:  # noqa: BLE001 — botocore ClientError or stub
            code = _error_code(exc)
            status = "pending" if code == "RequestInProgressException" else "error"
            inv.acm_certificates.append(
                AcmCertificate(
                    arn=arn,
                    region=region,
                    domain_name=desc.get("DomainName"),
                    status=desc.get("Status"),
                    type=desc.get("Type"),
                    key_algorithm=desc.get("KeyAlgorithm"),
                    in_use_by=list(desc.get("InUseBy") or []),
                    not_before=_iso(desc.get("NotBefore")),
                    not_after=_iso(desc.get("NotAfter")),
                    collection_status=status,
                    collection_error=str(exc),
                )
            )
            continue

        chain = analyze_chain(
            pem.get("Certificate") or "",
            pem.get("CertificateChain"),
            vendored_roots=vendored,
            chrome_roots=chrome_roots,
        )
        cert = AcmCertificate(
            arn=arn,
            region=region,
            domain_name=desc.get("DomainName"),
            subject_alternative_names=list(desc.get("SubjectAlternativeNames") or []),
            status=desc.get("Status"),
            type=desc.get("Type"),
            key_algorithm=desc.get("KeyAlgorithm"),
            in_use_by=list(desc.get("InUseBy") or []),
            not_before=_iso(desc.get("NotBefore")),
            not_after=_iso(desc.get("NotAfter")),
            collection_status="collected",
            chain=chain,
        )
        inv.acm_certificates.append(cert)
        inv.certificates.append(
            ProviderCertificate(
                resource_id=arn,
                resource_kind="acm_certificate",
                name=desc.get("DomainName"),
                subject_alternative_names=list(desc.get("SubjectAlternativeNames") or []),
                not_before=cert.not_before,
                not_after=cert.not_after,
                collection_status="collected",
                chain=chain,
                chain_note="ACM chain at scan time",
                is_public_trust=desc.get("Type") != "PRIVATE",
            )
        )


def _collect_elbv2(
    inv: Inventory,
    factory: ClientFactory,
    profile: str | None,
    region: str,
) -> None:
    try:
        client = GuardedClient("elbv2", factory("elbv2", region_name=region, profile=profile))
        lbs = []
        paginator = client.get_paginator("describe_load_balancers")
        for page in paginator.paginate():
            lbs.extend(page.get("LoadBalancers") or [])
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="elbv2", region=region, error=str(exc))
        )
        return

    # Warm DescribeSSLPolicies once (allow-listed); ignore result body in v0.1
    try:
        client.describe_ssl_policies()
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="elbv2.DescribeSSLPolicies", region=region, error=str(exc))
        )

    for lb in lbs:
        lb_arn = lb["LoadBalancerArn"]
        try:
            listeners_page = client.describe_listeners(LoadBalancerArn=lb_arn)
            listeners = listeners_page.get("Listeners") or []
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(
                    service="elbv2.DescribeListeners",
                    region=region,
                    error=f"{lb_arn}: {exc}",
                )
            )
            continue
        for listener in listeners:
            certs = [
                c.get("CertificateArn")
                for c in (listener.get("Certificates") or [])
                if c.get("CertificateArn")
            ]
            inv.elb_listeners.append(
                ElbListener(
                    listener_arn=listener["ListenerArn"],
                    load_balancer_arn=lb_arn,
                    region=region,
                    protocol=listener.get("Protocol") or "",
                    port=listener.get("Port"),
                    ssl_policy=listener.get("SslPolicy"),
                    certificate_arns=certs,
                )
            )


def _collect_kms(
    inv: Inventory,
    factory: ClientFactory,
    profile: str | None,
    region: str,
) -> None:
    try:
        client = GuardedClient("kms", factory("kms", region_name=region, profile=profile))
        keys = []
        paginator = client.get_paginator("list_keys")
        for page in paginator.paginate():
            keys.extend(page.get("Keys") or [])
        aliases: dict[str, list[str]] = {}
        alias_pag = client.get_paginator("list_aliases")
        for page in alias_pag.paginate():
            for a in page.get("Aliases") or []:
                kid = a.get("TargetKeyId")
                if kid:
                    aliases.setdefault(kid, []).append(a.get("AliasName") or "")
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(CoverageGap(service="kms", region=region, error=str(exc)))
        return

    for key in keys:
        key_id = key["KeyId"]
        # Refuse aliases — only key ids from ListKeys
        if key_id.startswith("alias/"):
            raise RuntimeError("ListKeys returned an alias; refusing DescribeKey")
        try:
            meta = client.describe_key(KeyId=key_id)["KeyMetadata"]
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(service="kms.DescribeKey", region=region, error=f"{key_id}: {exc}")
            )
            continue
        inv.kms_keys.append(
            KmsKey(
                key_id=key_id,
                arn=meta.get("Arn") or key.get("KeyArn") or key_id,
                region=region,
                key_spec=meta.get("KeySpec"),
                key_usage=meta.get("KeyUsage"),
                key_manager=meta.get("KeyManager"),
                enabled=meta.get("Enabled"),
                aliases=aliases.get(key_id, []),
            )
        )


def _collect_pca(
    inv: Inventory,
    factory: ClientFactory,
    profile: str | None,
    region: str,
    vendored: list,
    chrome_roots: list,
) -> None:
    try:
        client = GuardedClient(
            "acm-pca", factory("acm-pca", region_name=region, profile=profile)
        )
        cas = []
        paginator = client.get_paginator("list_certificate_authorities")
        for page in paginator.paginate():
            cas.extend(page.get("CertificateAuthorities") or [])
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="acm-pca", region=region, error=str(exc))
        )
        return

    public_spki = {r.spki_sha256 for r in vendored} | {r.spki_sha256 for r in chrome_roots}

    for ca in cas:
        arn = ca["Arn"]
        try:
            detail = client.describe_certificate_authority(CertificateAuthorityArn=arn)
            ca_body = detail.get("CertificateAuthority") or {}
        except Exception as exc:  # noqa: BLE001
            inv.private_cas.append(
                PrivateCA(
                    arn=arn,
                    region=region,
                    collection_status="error",
                    collection_error=str(exc),
                )
            )
            continue

        subject = (ca_body.get("CertificateAuthorityConfiguration") or {}).get("Subject") or {}
        common_name = subject.get("CommonName")

        try:
            pem = client.get_certificate_authority_certificate(CertificateAuthorityArn=arn)
            leaf = pem.get("Certificate") or ""
            chain_pem = pem.get("CertificateChain")
            chain = analyze_chain(
                leaf,
                chain_pem,
                vendored_roots=vendored,
                chrome_roots=chrome_roots,
            )
            reaches: bool | None
            if chain.matches_chrome_root_store or chain.matches_vendored_p256_root_issuer:
                reaches = True
            elif chain.root and chain.root.spki_sha256 in public_spki:
                reaches = True
            elif chain.root_present:
                # Root present but not in the Chrome Root Store — undeterminable
                reaches = None
            else:
                reaches = False
            inv.private_cas.append(
                PrivateCA(
                    arn=arn,
                    region=region,
                    status=ca_body.get("Status"),
                    type=ca_body.get("Type"),
                    common_name=common_name,
                    collection_status="collected",
                    chain=chain,
                    reaches_public_root=reaches,
                )
            )
        except Exception as exc:  # noqa: BLE001
            inv.private_cas.append(
                PrivateCA(
                    arn=arn,
                    region=region,
                    status=ca_body.get("Status"),
                    type=ca_body.get("Type"),
                    common_name=common_name,
                    collection_status="error",
                    collection_error=str(exc),
                )
            )


def _collect_cloudfront(
    inv: Inventory,
    factory: ClientFactory,
    profile: str | None,
) -> None:
    region = "us-east-1"
    try:
        client = GuardedClient(
            "cloudfront", factory("cloudfront", region_name=region, profile=profile)
        )
        dists = []
        paginator = client.get_paginator("list_distributions")
        for page in paginator.paginate():
            dist_list = (page.get("DistributionList") or {}).get("Items") or []
            dists.extend(dist_list)
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="cloudfront", region=region, error=str(exc))
        )
        return

    for summary in dists:
        dist_id = summary["Id"]
        try:
            full = client.get_distribution(Id=dist_id)["Distribution"]
            config = full.get("DistributionConfig") or {}
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(
                    service="cloudfront.GetDistribution",
                    region=region,
                    error=f"{dist_id}: {exc}",
                )
            )
            continue
        viewer = config.get("ViewerCertificate") or summary.get("ViewerCertificate") or {}
        aliases = ((config.get("Aliases") or {}).get("Items")) or (
            (summary.get("Aliases") or {}).get("Items")
        ) or []
        inv.cloudfront_distributions.append(
            CloudFrontDistribution(
                id=dist_id,
                arn=full.get("ARN") or summary.get("ARN") or dist_id,
                domain_name=full.get("DomainName") or summary.get("DomainName"),
                aliases=list(aliases),
                viewer_certificate_acm_arn=viewer.get("ACMCertificateArn"),
                viewer_certificate_iam_id=viewer.get("IAMCertificateId"),
                minimum_protocol_version=viewer.get("MinimumProtocolVersion"),
                ssl_support_method=viewer.get("SSLSupportMethod"),
            )
        )


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return str(value)


def _error_code(exc: BaseException) -> str | None:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return (response.get("Error") or {}).get("Code")
    return None
