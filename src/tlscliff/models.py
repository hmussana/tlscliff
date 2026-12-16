"""Inventory and finding data models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Outcome(str, Enum):
    MATCH = "match"
    NO_MATCH = "no_match"
    NOT_APPLICABLE = "not_applicable"
    UNDETERMINABLE = "undeterminable"


class Lifecycle(str, Enum):
    ANNOUNCED = "announced"
    ENFORCED = "enforced"
    SIGNAL = "signal"


@dataclass
class CertSummary:
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    key_type: str | None = None  # e.g. ECDSA_P256, RSA_2048
    spki_sha256: str | None = None
    is_ca: bool | None = None
    is_self_signed: bool | None = None
    parse_error: str | None = None


@dataclass
class ChainAnalysis:
    leaf: CertSummary | None = None
    intermediates: list[CertSummary] = field(default_factory=list)
    root_present: bool = False
    root: CertSummary | None = None
    ca_key_types: list[str] = field(default_factory=list)
    has_p256_ca: bool | None = None
    last_issuer: str | None = None
    matches_vendored_p256_root_issuer: bool | None = None
    matches_chrome_root_store: bool | None = None
    chain_complete_to_root: bool | None = None
    parse_error: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class AcmCertificate:
    arn: str
    region: str
    domain_name: str | None = None
    subject_alternative_names: list[str] = field(default_factory=list)
    status: str | None = None
    type: str | None = None  # AMAZON_ISSUED / IMPORTED / PRIVATE
    key_algorithm: str | None = None  # ACM DescribeCertificate field
    in_use_by: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    collection_status: str = "collected"  # collected | pending | error
    collection_error: str | None = None
    chain: ChainAnalysis | None = None


@dataclass
class ElbListener:
    listener_arn: str
    load_balancer_arn: str
    region: str
    protocol: str
    port: int | None = None
    ssl_policy: str | None = None
    certificate_arns: list[str] = field(default_factory=list)


@dataclass
class CloudFrontDistribution:
    id: str
    arn: str
    domain_name: str | None = None
    aliases: list[str] = field(default_factory=list)
    viewer_certificate_acm_arn: str | None = None
    viewer_certificate_iam_id: str | None = None
    minimum_protocol_version: str | None = None
    ssl_support_method: str | None = None
    collection_note: str = "CloudFront APIs called in us-east-1"


@dataclass
class KmsKey:
    key_id: str
    arn: str
    region: str
    key_spec: str | None = None
    key_usage: str | None = None
    key_manager: str | None = None
    enabled: bool | None = None
    aliases: list[str] = field(default_factory=list)


@dataclass
class PrivateCA:
    arn: str
    region: str
    status: str | None = None
    type: str | None = None
    common_name: str | None = None
    collection_status: str = "collected"
    collection_error: str | None = None
    chain: ChainAnalysis | None = None
    reaches_public_root: bool | None = None


@dataclass
class CoverageGap:
    service: str
    region: str
    error: str


@dataclass
class ProviderCertificate:
    """Cloud-agnostic certificate row used by the Chrome CA rule."""

    resource_id: str
    resource_kind: str
    name: str | None = None
    subject_alternative_names: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    collection_status: str = "collected"
    collection_error: str | None = None
    chain: ChainAnalysis | None = None
    chain_note: str = "chain at scan time"
    # True/False when known; None => Chrome rule undeterminable (avoid false matches)
    is_public_trust: bool | None = None


@dataclass
class TlsPolicyBinding:
    """Listener / custom-domain TLS or key-exchange policy binding."""

    resource_id: str
    resource_kind: str
    name: str | None = None
    policy_name: str | None = None
    policy_details: dict[str, Any] = field(default_factory=dict)
    region: str | None = None


@dataclass
class ProviderKey:
    resource_id: str
    resource_kind: str
    name: str | None = None
    key_type: str | None = None
    key_size: int | None = None
    region: str | None = None


@dataclass
class Inventory:
    schema_version: str = "0.2"
    provider: str = "aws"  # aws | az | gcp
    scanned_at: str | None = None
    regions: list[str] = field(default_factory=list)
    include_account_ids: bool = False
    cloudfront_api_region: str = "us-east-1"
    # AWS-shaped collections (kept for aws provider / backward compat)
    acm_certificates: list[AcmCertificate] = field(default_factory=list)
    elb_listeners: list[ElbListener] = field(default_factory=list)
    cloudfront_distributions: list[CloudFrontDistribution] = field(default_factory=list)
    kms_keys: list[KmsKey] = field(default_factory=list)
    private_cas: list[PrivateCA] = field(default_factory=list)
    # Cross-cloud collections
    certificates: list[ProviderCertificate] = field(default_factory=list)
    tls_policies: list[TlsPolicyBinding] = field(default_factory=list)
    provider_keys: list[ProviderKey] = field(default_factory=list)
    coverage_gaps: list[CoverageGap] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Inventory:
        inv = cls(
            schema_version=data.get("schema_version", "0.2"),
            provider=data.get("provider", "aws"),
            scanned_at=data.get("scanned_at"),
            regions=list(data.get("regions") or []),
            include_account_ids=bool(data.get("include_account_ids", False)),
            cloudfront_api_region=data.get("cloudfront_api_region", "us-east-1"),
            notes=list(data.get("notes") or []),
        )
        for item in data.get("acm_certificates") or []:
            chain = item.get("chain")
            inv.acm_certificates.append(
                AcmCertificate(
                    **{k: v for k, v in item.items() if k != "chain"},
                    chain=_chain_from_dict(chain) if chain else None,
                )
            )
        for item in data.get("elb_listeners") or []:
            inv.elb_listeners.append(ElbListener(**item))
        for item in data.get("cloudfront_distributions") or []:
            inv.cloudfront_distributions.append(CloudFrontDistribution(**item))
        for item in data.get("kms_keys") or []:
            inv.kms_keys.append(KmsKey(**item))
        for item in data.get("private_cas") or []:
            chain = item.get("chain")
            inv.private_cas.append(
                PrivateCA(
                    **{k: v for k, v in item.items() if k != "chain"},
                    chain=_chain_from_dict(chain) if chain else None,
                )
            )
        for item in data.get("certificates") or []:
            chain = item.get("chain")
            inv.certificates.append(
                ProviderCertificate(
                    **{k: v for k, v in item.items() if k != "chain"},
                    chain=_chain_from_dict(chain) if chain else None,
                )
            )
        for item in data.get("tls_policies") or []:
            inv.tls_policies.append(TlsPolicyBinding(**item))
        for item in data.get("provider_keys") or []:
            inv.provider_keys.append(ProviderKey(**item))
        for item in data.get("coverage_gaps") or []:
            inv.coverage_gaps.append(CoverageGap(**item))
        return inv


def _chain_from_dict(data: dict[str, Any]) -> ChainAnalysis:
    leaf = data.get("leaf")
    root = data.get("root")
    return ChainAnalysis(
        leaf=CertSummary(**leaf) if leaf else None,
        intermediates=[CertSummary(**c) for c in data.get("intermediates") or []],
        root_present=bool(data.get("root_present", False)),
        root=CertSummary(**root) if root else None,
        ca_key_types=list(data.get("ca_key_types") or []),
        has_p256_ca=data.get("has_p256_ca"),
        last_issuer=data.get("last_issuer"),
        matches_vendored_p256_root_issuer=data.get("matches_vendored_p256_root_issuer"),
        matches_chrome_root_store=data.get("matches_chrome_root_store"),
        chain_complete_to_root=data.get("chain_complete_to_root"),
        parse_error=data.get("parse_error"),
        notes=list(data.get("notes") or []),
    )


@dataclass
class Finding:
    rule_id: str
    resource_kind: str
    resource_id: str
    outcome: Outcome
    lifecycle_reported: Lifecycle
    effective_at: str | None
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str | None = None
    sources: list[dict[str, str]] = field(default_factory=list)
    priority: str | None = None  # high if valid past Chrome deadline

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["outcome"] = self.outcome.value
        d["lifecycle_reported"] = self.lifecycle_reported.value
        return d


def utc_now_iso(clock: datetime | None = None) -> str:
    from datetime import timezone

    dt = clock or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(microsecond=0).isoformat() + "Z"
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
