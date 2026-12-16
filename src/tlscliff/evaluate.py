"""Offline rule evaluation (multi-cloud)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from tlscliff.cert_parse import valid_on_chrome_deadline
from tlscliff.models import (
    AcmCertificate,
    ElbListener,
    Finding,
    Inventory,
    Lifecycle,
    Outcome,
    PrivateCA,
    ProviderCertificate,
    TlsPolicyBinding,
)
from tlscliff.rules import Rule, load_elb_pq_policies, load_rules, reported_lifecycle

# Groups that indicate hybrid PQ key exchange on Azure Front Door
AZURE_FD_PQ_GROUPS = frozenset(
    {
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    }
)


def evaluate_inventory(
    inventory: Inventory,
    *,
    rules: list[Rule] | None = None,
    clock: datetime | None = None,
    pq_policies: set[str] | None = None,
) -> list[Finding]:
    clock = clock or datetime.now(timezone.utc)
    if clock.tzinfo is None:
        clock = clock.replace(tzinfo=timezone.utc)
    rules = rules if rules is not None else load_rules()
    pq_policies = pq_policies if pq_policies is not None else load_elb_pq_policies()
    provider = inventory.provider or "aws"

    findings: list[Finding] = []
    for rule in rules:
        if rule.providers and provider not in rule.providers:
            continue
        life = reported_lifecycle(rule, clock)
        if rule.check == "chrome_p256_ca_chain":
            findings.extend(_eval_chrome(rule, life, inventory))
        elif rule.check == "elb_pq_policy":
            findings.extend(_eval_elb_pq(rule, life, inventory, pq_policies))
        elif rule.check == "azure_frontdoor_pq_kx":
            findings.extend(_eval_azure_fd_pq(rule, life, inventory))
        elif rule.check == "gcp_ssl_pq_deferred":
            findings.extend(_eval_gcp_ssl_pq(rule, life, inventory))
        else:
            raise ValueError(f"unknown check id: {rule.check}")
    return findings


def _sources(rule: Rule) -> list[dict[str, str]]:
    return [{"url": s.url, "local_copy": s.local_copy} for s in rule.sources]


def _effective(rule: Rule) -> str | None:
    if rule.effective_at is None:
        return None
    return rule.effective_at.isoformat().replace("+00:00", "Z")


def _eval_chrome(
    rule: Rule, life: Lifecycle, inventory: Inventory
) -> list[Finding]:
    out: list[Finding] = []
    # Prefer unified certificate list when present (az/gcp/aws dual-write)
    if inventory.certificates:
        for cert in inventory.certificates:
            out.append(_chrome_for_provider_cert(rule, life, cert))
    else:
        for cert in inventory.acm_certificates:
            out.append(_chrome_for_acm(rule, life, cert))
    for ca in inventory.private_cas:
        out.append(_chrome_for_private_ca(rule, life, ca))
    return out


def _chrome_outcome_from_chain(chain) -> tuple[Outcome, dict]:
    evidence: dict = {
        "ca_key_types": chain.ca_key_types,
        "has_p256_ca": chain.has_p256_ca,
        "root_present": chain.root_present,
        "last_issuer": chain.last_issuer,
        "matches_vendored_p256_root_issuer": chain.matches_vendored_p256_root_issuer,
        "matches_chrome_root_store": chain.matches_chrome_root_store,
        "leaf_key_type": chain.leaf.key_type if chain.leaf else None,
        "notes": chain.notes,
    }
    if chain.parse_error:
        return Outcome.UNDETERMINABLE, {**evidence, "reason": chain.parse_error}
    if chain.has_p256_ca is True:
        return Outcome.MATCH, evidence
    if chain.has_p256_ca is False and chain.root_present:
        return Outcome.NO_MATCH, evidence
    if chain.has_p256_ca is False and chain.root_present is False:
        return Outcome.UNDETERMINABLE, {
            **evidence,
            "reason": "root omitted; cannot prove omitted CA keys",
        }
    if not chain.intermediates and not chain.root_present:
        if chain.matches_vendored_p256_root_issuer:
            return Outcome.MATCH, evidence
        return Outcome.UNDETERMINABLE, {
            **evidence,
            "reason": "no chain certificates; cannot evaluate CA keys",
        }
    return Outcome.UNDETERMINABLE, evidence


def _priority_for_not_after(not_after: str | None) -> str | None:
    valid_past = valid_on_chrome_deadline(not_after)
    if valid_past is True:
        return "high"
    if valid_past is False:
        return "lower_expires_before_deadline"
    return None


def resolve_public_trust(cert: ProviderCertificate) -> bool | None:
    """Infer public-trust when scanners left ``is_public_trust`` unset."""
    if cert.is_public_trust is not None:
        return cert.is_public_trust
    from tlscliff.trust import infer_public_trust

    return infer_public_trust(cert.chain)


def _chrome_for_provider_cert(
    rule: Rule, life: Lifecycle, cert: ProviderCertificate
) -> Finding:
    public_trust = resolve_public_trust(cert)
    evidence: dict = {
        "name": cert.name,
        "collection_status": cert.collection_status,
        "not_after": cert.not_after,
        "chain_note": cert.chain_note,
        "is_public_trust": public_trust,
        "valid_on_2027_03_15": valid_on_chrome_deadline(cert.not_after),
    }
    priority = _priority_for_not_after(cert.not_after)

    if public_trust is False:
        return Finding(
            rule_id=rule.id,
            resource_kind=cert.resource_kind,
            resource_id=cert.resource_id,
            outcome=Outcome.NOT_APPLICABLE,
            lifecycle_reported=life,
            effective_at=_effective(rule),
            evidence={**evidence, "reason": "not a public-trust certificate"},
            remediation=rule.remediation,
            sources=_sources(rule),
            priority=priority,
        )

    if public_trust is None:
        return Finding(
            rule_id=rule.id,
            resource_kind=cert.resource_kind,
            resource_id=cert.resource_id,
            outcome=Outcome.UNDETERMINABLE,
            lifecycle_reported=life,
            effective_at=_effective(rule),
            evidence={
                **evidence,
                "reason": (
                    "public-trust unknown — Chrome rule applies to public Root Store "
                    "chains; mark inventory is_public_trust=true/false, or complete the "
                    "chain to a root in the shipped Chrome Root Store"
                ),
            },
            remediation=rule.remediation,
            sources=_sources(rule),
            priority=priority,
        )

    if cert.collection_status != "collected" or cert.chain is None:
        return Finding(
            rule_id=rule.id,
            resource_kind=cert.resource_kind,
            resource_id=cert.resource_id,
            outcome=Outcome.UNDETERMINABLE,
            lifecycle_reported=life,
            effective_at=_effective(rule),
            evidence={**evidence, "reason": cert.collection_error or "chain not collected"},
            remediation=rule.remediation,
            sources=_sources(rule),
            priority=priority,
        )

    outcome, chain_ev = _chrome_outcome_from_chain(cert.chain)
    evidence.update(chain_ev)
    return Finding(
        rule_id=rule.id,
        resource_kind=cert.resource_kind,
        resource_id=cert.resource_id,
        outcome=outcome,
        lifecycle_reported=life,
        effective_at=_effective(rule),
        evidence=evidence,
        remediation=rule.remediation,
        sources=_sources(rule),
        priority=priority,
    )


def _chrome_for_acm(rule: Rule, life: Lifecycle, cert: AcmCertificate) -> Finding:
    # Legacy path when inventory has only acm_certificates
    proxy = ProviderCertificate(
        resource_id=cert.arn,
        resource_kind="acm_certificate",
        name=cert.domain_name,
        subject_alternative_names=cert.subject_alternative_names,
        not_before=cert.not_before,
        not_after=cert.not_after,
        collection_status=cert.collection_status,
        collection_error=cert.collection_error,
        chain=cert.chain,
        chain_note="ACM chain at scan time",
        is_public_trust=cert.type != "PRIVATE",
    )
    return _chrome_for_provider_cert(rule, life, proxy)


def _chrome_for_private_ca(rule: Rule, life: Lifecycle, ca: PrivateCA) -> Finding:
    evidence: dict = {
        "common_name": ca.common_name,
        "status": ca.status,
        "type": ca.type,
        "reaches_public_root": ca.reaches_public_root,
        "collection_status": ca.collection_status,
    }
    if ca.collection_status != "collected" or ca.chain is None:
        return Finding(
            rule_id=rule.id,
            resource_kind="private_ca",
            resource_id=ca.arn,
            outcome=Outcome.UNDETERMINABLE,
            lifecycle_reported=life,
            effective_at=_effective(rule),
            evidence={**evidence, "reason": ca.collection_error or "chain not collected"},
            remediation=rule.remediation,
            sources=_sources(rule),
        )

    chain = ca.chain
    evidence.update(
        {
            "ca_key_types": chain.ca_key_types,
            "has_p256_ca": chain.has_p256_ca,
            "notes": chain.notes,
        }
    )

    if ca.reaches_public_root is False:
        outcome = Outcome.NOT_APPLICABLE
        evidence["reason"] = "private CA chain does not reach a public root"
    elif ca.reaches_public_root is None:
        outcome = Outcome.UNDETERMINABLE
        evidence["reason"] = "unable to determine whether chain reaches a public root"
    elif chain.parse_error:
        outcome = Outcome.UNDETERMINABLE
    elif chain.has_p256_ca is True:
        outcome = Outcome.MATCH
    elif chain.has_p256_ca is False and chain.root_present:
        outcome = Outcome.NO_MATCH
    else:
        outcome = Outcome.UNDETERMINABLE

    return Finding(
        rule_id=rule.id,
        resource_kind="private_ca",
        resource_id=ca.arn,
        outcome=outcome,
        lifecycle_reported=life,
        effective_at=_effective(rule),
        evidence=evidence,
        remediation=rule.remediation,
        sources=_sources(rule),
    )


def _eval_elb_pq(
    rule: Rule,
    life: Lifecycle,
    inventory: Inventory,
    pq_policies: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    for listener in inventory.elb_listeners:
        findings.append(_elb_one(rule, life, listener, pq_policies))
    return findings


def _elb_one(
    rule: Rule, life: Lifecycle, listener: ElbListener, pq_policies: set[str]
) -> Finding:
    if listener.protocol.upper() not in {"HTTPS", "TLS"}:
        return Finding(
            rule_id=rule.id,
            resource_kind="elb_listener",
            resource_id=listener.listener_arn,
            outcome=Outcome.NOT_APPLICABLE,
            lifecycle_reported=life,
            effective_at=None,
            evidence={"protocol": listener.protocol, "reason": "not a TLS/HTTPS listener"},
            remediation=rule.remediation,
            sources=_sources(rule),
        )

    policy = listener.ssl_policy
    if not policy:
        outcome = Outcome.UNDETERMINABLE
        reason = "SslPolicy missing"
    elif policy in pq_policies:
        outcome = Outcome.NO_MATCH
        reason = "listener uses a documented hybrid PQ policy"
    elif "PQ" in policy:
        outcome = Outcome.UNDETERMINABLE
        reason = "policy name contains PQ but is not in the vendored listener list"
    else:
        outcome = Outcome.MATCH
        reason = "listener policy is not in the documented hybrid PQ policy list"

    return Finding(
        rule_id=rule.id,
        resource_kind="elb_listener",
        resource_id=listener.listener_arn,
        outcome=outcome,
        lifecycle_reported=life,
        effective_at=None,
        evidence={
            "ssl_policy": policy,
            "load_balancer_arn": listener.load_balancer_arn,
            "protocol": listener.protocol,
            "port": listener.port,
            "reason": reason,
        },
        remediation=rule.remediation,
        sources=_sources(rule),
    )


def _eval_azure_fd_pq(
    rule: Rule, life: Lifecycle, inventory: Inventory
) -> list[Finding]:
    findings: list[Finding] = []
    for binding in inventory.tls_policies:
        if binding.resource_kind != "azure_frontdoor_custom_domain":
            continue
        findings.append(_azure_fd_one(rule, life, binding))
    return findings


def _azure_fd_one(
    rule: Rule, life: Lifecycle, binding: TlsPolicyBinding
) -> Finding:
    details = binding.policy_details or {}
    # Standard / Enhanced defaults include hybrid groups; Custom must list them.
    policy_name = (binding.policy_name or details.get("keyExchangePolicy") or "").strip()
    groups = set(details.get("supportedGroups") or details.get("groups") or [])

    if not policy_name and not groups:
        outcome = Outcome.UNDETERMINABLE
        reason = "Front Door key exchange policy not collected"
    elif policy_name.lower() in {"standard", "enhanced"}:
        # Microsoft docs: Standard default includes hybrid PQ groups
        outcome = Outcome.NO_MATCH
        reason = f"Front Door key exchange policy '{policy_name}' includes hybrid PQ by default"
    elif groups & AZURE_FD_PQ_GROUPS:
        outcome = Outcome.NO_MATCH
        reason = "custom policy includes at least one hybrid PQ group"
    elif groups:
        outcome = Outcome.MATCH
        reason = "custom policy has groups but no documented hybrid PQ group"
    elif policy_name.lower() == "custom":
        outcome = Outcome.UNDETERMINABLE
        reason = "custom policy without enumerated groups"
    else:
        outcome = Outcome.UNDETERMINABLE
        reason = f"unrecognised key exchange policy '{policy_name}'"

    return Finding(
        rule_id=rule.id,
        resource_kind=binding.resource_kind,
        resource_id=binding.resource_id,
        outcome=outcome,
        lifecycle_reported=life,
        effective_at=None,
        evidence={
            "policy_name": policy_name or None,
            "groups": sorted(groups),
            "name": binding.name,
            "reason": reason,
        },
        remediation=rule.remediation,
        sources=_sources(rule),
    )


def _eval_gcp_ssl_pq(
    rule: Rule, life: Lifecycle, inventory: Inventory
) -> list[Finding]:
    findings: list[Finding] = []
    for binding in inventory.tls_policies:
        if binding.resource_kind != "gcp_ssl_policy":
            continue
        findings.append(_gcp_ssl_one(rule, life, binding))
    return findings


def _gcp_ssl_one(
    rule: Rule, life: Lifecycle, binding: TlsPolicyBinding
) -> Finding:
    details = binding.policy_details or {}
    pq = (
        details.get("postQuantumKeyExchange")
        or details.get("post_quantum_key_exchange")
        or binding.policy_name
    )
    attachment_known = details.get("attachment_known")
    attached_count = details.get("attached_proxy_count")
    attached_proxies = details.get("attached_proxies") or []

    if pq is None:
        # No SSL policy / unset → GCP default enables PQ since Oct 2026
        outcome = Outcome.NO_MATCH
        reason = "no explicit postQuantumKeyExchange; GCP default enables hybrid PQ since 2026-10"
    else:
        value = str(pq).upper()
        if value in {"DEFERRED"}:
            if attachment_known is True and attached_count == 0:
                outcome = Outcome.NOT_APPLICABLE
                reason = (
                    "SSL policy is DEFERRED but not attached to any Target HTTPS/SSL "
                    "proxy (no edge impact until attached)"
                )
            elif attachment_known is False:
                outcome = Outcome.UNDETERMINABLE
                reason = (
                    "SSL policy is DEFERRED but proxy attachment could not be listed; "
                    "cannot tell whether it fronts traffic"
                )
            else:
                outcome = Outcome.MATCH
                reason = (
                    "SSL policy defers post-quantum key exchange (DEFERRED until 2027-10)"
                    + (
                        f"; attached to {attached_count} proxy(ies)"
                        if isinstance(attached_count, int) and attached_count > 0
                        else ""
                    )
                )
        elif value in {"ENABLED", "DEFAULT"}:
            outcome = Outcome.NO_MATCH
            reason = f"postQuantumKeyExchange={value}"
        else:
            outcome = Outcome.UNDETERMINABLE
            reason = f"unknown postQuantumKeyExchange value '{pq}'"

    return Finding(
        rule_id=rule.id,
        resource_kind=binding.resource_kind,
        resource_id=binding.resource_id,
        outcome=outcome,
        lifecycle_reported=life,
        effective_at=_effective(rule),
        evidence={
            "post_quantum_key_exchange": pq,
            "name": binding.name,
            "reason": reason,
            "attachment_known": attachment_known,
            "attached_proxy_count": attached_count,
            "attached_proxies": attached_proxies[:10],
        },
        remediation=rule.remediation,
        sources=_sources(rule),
    )


def exit_code(
    findings: Iterable[Finding],
    *,
    strict_signals: bool = False,
) -> int:
    """0 = clean, 1 = match on announced/enforced, 2 = undeterminable on announced/enforced."""
    relevant = []
    for f in findings:
        if f.lifecycle_reported == Lifecycle.SIGNAL and not strict_signals:
            continue
        relevant.append(f)

    has_match = any(f.outcome == Outcome.MATCH for f in relevant)
    has_undet = any(f.outcome == Outcome.UNDETERMINABLE for f in relevant)
    if has_match:
        return 1
    if has_undet:
        return 2
    return 0
