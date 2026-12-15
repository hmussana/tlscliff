"""High-level readiness summary and metric rollups for eval output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tlscliff.models import Finding, Inventory, Lifecycle, Outcome

# Resource kinds treated as "certificates" for the cert metric.
_CERT_KINDS = frozenset(
    {
        "acm_certificate",
        "private_ca",
        "azure_keyvault_certificate",
        "gcp_ssl_certificate",
        "gcp_certificate_manager_certificate",
    }
)

# TLS / edge policy bindings (ELB, Front Door, GCP SSL policy, etc.)
_TLS_KINDS = frozenset(
    {
        "elb_listener",
        "azure_frontdoor_custom_domain",
        "azure_app_gateway",
        "gcp_ssl_policy",
    }
)

_RULE_METRIC_LABELS = {
    "chrome-p256-ca-distrust": "certs with P-256 CA risk",
    "elb-pq-security-policy": "ELB listeners missing hybrid PQ policy",
    "azure-frontdoor-pq-kx": "Front Door domains without hybrid PQ KX",
    "gcp-ssl-pq-deferred": "GCP SSL policies still DEFERRED",
}


@dataclass
class Metric:
    key: str
    label: str
    attention: int
    total: int
    detail: str = ""

    @property
    def ratio(self) -> str:
        return f"{self.attention}/{self.total}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "attention": self.attention,
            "total": self.total,
            "ratio": self.ratio,
            "detail": self.detail,
        }


@dataclass
class EvalSummary:
    provider: str
    readiness: str  # READY | AT_RISK | UNKNOWN | SIGNALS_ONLY
    readiness_label: str
    headline: str
    outcomes: dict[str, int] = field(default_factory=dict)
    metrics: list[Metric] = field(default_factory=list)
    coverage_gaps: int = 0
    action_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "readiness": self.readiness,
            "readiness_label": self.readiness_label,
            "headline": self.headline,
            "outcomes": dict(self.outcomes),
            "metrics": [m.to_dict() for m in self.metrics],
            "coverage_gaps": self.coverage_gaps,
            "action_count": self.action_count,
        }


def build_summary(
    findings: list[Finding],
    inventory: Inventory,
    *,
    strict_signals: bool = False,
) -> EvalSummary:
    outcomes: dict[str, int] = {}
    for f in findings:
        outcomes[f.outcome.value] = outcomes.get(f.outcome.value, 0) + 1

    dated_match = _count_relevant(
        findings, Outcome.MATCH, include_signals=strict_signals, dated_only=True
    )
    dated_undet = _count_relevant(
        findings, Outcome.UNDETERMINABLE, include_signals=True, dated_only=True
    )
    signal_match = sum(
        1
        for f in findings
        if f.outcome == Outcome.MATCH and f.lifecycle_reported == Lifecycle.SIGNAL
    )

    if dated_match:
        readiness, label = "AT_RISK", "At risk — dated crypto deadlines will bite"
    elif dated_undet:
        readiness, label = "UNKNOWN", "Unknown — facts missing; not a clean bill of health"
    elif signal_match:
        readiness, label = "SIGNALS_ONLY", "Signals only — PQ posture gaps, no dated deadline hit"
    else:
        readiness, label = "READY", "Ready — no matches or undeterminable facts on dated rules"

    resource_metrics = _resource_metrics(findings, inventory)
    rule_metrics = _rule_metrics(findings)
    metrics = resource_metrics + rule_metrics
    action = [
        f
        for f in findings
        if f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}
    ]

    # Headline stays high-level (certs / TLS edges); rule rows live in metrics detail.
    parts = [f"{m.ratio} {m.label}" for m in resource_metrics if m.total or m.attention]
    if not parts:
        parts = [f"{m.ratio} {m.label}" for m in rule_metrics if m.attention]
    headline = " · ".join(parts[:4]) if parts else "No scored resources in this inventory"

    return EvalSummary(
        provider=inventory.provider,
        readiness=readiness,
        readiness_label=label,
        headline=headline,
        outcomes=outcomes,
        metrics=metrics,
        coverage_gaps=len(inventory.coverage_gaps),
        action_count=len(action),
    )


def _count_relevant(
    findings: list[Finding],
    outcome: Outcome,
    *,
    include_signals: bool,
    dated_only: bool,
) -> int:
    n = 0
    for f in findings:
        if f.outcome != outcome:
            continue
        if f.lifecycle_reported == Lifecycle.SIGNAL:
            if not include_signals:
                continue
            if dated_only:
                continue
        n += 1
    return n


def _inventory_cert_total(inventory: Inventory) -> int:
    return (
        len(inventory.acm_certificates)
        + len(inventory.private_cas)
        + len(inventory.certificates)
    )


def _inventory_tls_total(inventory: Inventory) -> int:
    return len(inventory.elb_listeners) + len(inventory.tls_policies)


def _resource_metrics(findings: list[Finding], inventory: Inventory) -> list[Metric]:
    cert_attn = {
        f.resource_id
        for f in findings
        if f.resource_kind in _CERT_KINDS
        and f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}
    }
    tls_attn = {
        f.resource_id
        for f in findings
        if f.resource_kind in _TLS_KINDS
        and f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}
    }
    cert_total = max(_inventory_cert_total(inventory), len(cert_attn))
    tls_total = max(_inventory_tls_total(inventory), len(tls_attn))

    metrics: list[Metric] = []
    if cert_total or cert_attn:
        metrics.append(
            Metric(
                key="certificates",
                label="certs need attention",
                attention=len(cert_attn),
                total=cert_total,
                detail="Chrome P-256 CA / chain collection issues",
            )
        )
    if tls_total or tls_attn:
        metrics.append(
            Metric(
                key="tls_policies",
                label="TLS edges missing PQ posture",
                attention=len(tls_attn),
                total=tls_total,
                detail="ELB / Front Door / GCP SSL policy signals",
            )
        )
    return metrics


def _rule_metrics(findings: list[Finding]) -> list[Metric]:
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        if f.outcome not in {Outcome.MATCH, Outcome.UNDETERMINABLE}:
            continue
        by_rule.setdefault(f.rule_id, []).append(f)

    metrics: list[Metric] = []
    for rule_id, group in sorted(by_rule.items()):
        label = _RULE_METRIC_LABELS.get(rule_id, rule_id)
        # total = how many findings for this rule that were scored match/undet/clear
        scored = [
            f
            for f in findings
            if f.rule_id == rule_id and f.outcome != Outcome.NOT_APPLICABLE
        ]
        metrics.append(
            Metric(
                key=rule_id,
                label=label,
                attention=len(group),
                total=max(len(scored), len(group)),
            )
        )
    return metrics
