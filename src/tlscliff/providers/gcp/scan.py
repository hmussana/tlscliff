"""GCP scanner — SSL certs, SSL policies (PQ), Cloud KMS keys."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from tlscliff.cert_parse import analyze_chain, load_chrome_root_store, load_vendored_roots
from tlscliff.models import (
    CoverageGap,
    Inventory,
    ProviderCertificate,
    ProviderKey,
    TlsPolicyBinding,
)
from tlscliff.redaction import AccountAliaser
from tlscliff.trust import infer_public_trust
from tlscliff.ui import DryRunPlan, DryRunStep

DRY_RUN_PLAN = [
    ("compute", "list SSL certificates; get PEM", "global (+ regional if configured)"),
    (
        "compute",
        "list SSL policies (postQuantumKeyExchange)",
        "global + regional from --locations",
    ),
    (
        "compute",
        "list target HTTPS/SSL proxies → policy attachment",
        "global + regional from --locations",
    ),
    ("certificatemanager", "list certificates (when API available)", "locations"),
    ("cloudkms", "list key rings + crypto keys (algorithm)", "regions"),
]


def dry_run_plan(project: str | None = None, locations: list[str] | None = None) -> DryRunPlan:
    return DryRunPlan(
        provider="gcp",
        title="tlscliff gcp scan dry-run (no GCP clients will be created)",
        meta=[
            ("Project", project or "(ADC / GOOGLE_CLOUD_PROJECT)"),
            (
                "Locations",
                ", ".join(locations or ["global", "(kms regions via --locations)"]),
            ),
        ],
        steps=[
            DryRunStep(service=s, operations=ops, scope=scope)
            for s, ops, scope in DRY_RUN_PLAN
        ],
        footnotes=[
            "Required packages on --execute: google-cloud-compute,",
            "  google-cloud-kms, google-cloud-certificate-manager",
        ],
        next_step="Pass --execute to contact Google Cloud (read-only).",
    )


def scan_project(
    *,
    project: str | None = None,
    locations: list[str] | None = None,
    execute: bool = False,
    include_account_ids: bool = False,
    aliaser: AccountAliaser | None = None,
    clock: datetime | None = None,
    clients: dict[str, Any] | None = None,
) -> Inventory | DryRunPlan:
    locations = locations or ["global"]
    if not execute:
        return dry_run_plan(project, locations)

    aliaser = aliaser or AccountAliaser()
    clock = clock or datetime.now(timezone.utc)
    vendored = load_vendored_roots()
    chrome_roots = load_chrome_root_store()

    project_id = project
    if not project_id:
        import os

        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT") or os.environ.get(
            "GCLOUD_PROJECT"
        )
    if not project_id and clients is None:
        raise RuntimeError(
            "GCP project not set. Pass --project or set GOOGLE_CLOUD_PROJECT."
        )
    assert project_id

    if not include_account_ids:
        aliaser.alias_for(project_id)

    inv = Inventory(
        provider="gcp",
        scanned_at=clock.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        regions=list(locations),
        include_account_ids=include_account_ids,
        notes=[
            "GCP chain evidence is Compute SSL / Certificate Manager material at scan time.",
            "SSL policy postQuantumKeyExchange=DEFERRED matches gcp-ssl-pq-deferred only when attached.",
            "Default (no policy / DEFAULT / ENABLED) keeps hybrid PQ on after 2026-10.",
            "Pass non-global --locations to include regional SSL policies and Certificate Manager certs.",
            "Cloud KMS algorithms are inventoried only (no dated primary enforcement rule yet).",
        ],
    )

    _collect_ssl_certs(inv, project_id, vendored, chrome_roots, clients)
    attachments = _collect_proxy_attachments(inv, project_id, clients, locations)
    _collect_ssl_policies(inv, project_id, clients, attachments, locations)
    _collect_cert_manager(inv, project_id, locations, vendored, chrome_roots, clients)
    _collect_kms(inv, project_id, locations, clients)

    if not include_account_ids:
        return Inventory.from_dict(aliaser.redact_obj(inv.to_dict()))
    return inv


def _compute_ssl_certs_client(clients: dict[str, Any] | None):
    if clients and "ssl_certificates" in clients:
        return clients["ssl_certificates"]
    from google.cloud import compute_v1

    return compute_v1.SslCertificatesClient()


def _collect_ssl_certs(
    inv: Inventory,
    project: str,
    vendored: list,
    chrome_roots: list,
    clients: dict[str, Any] | None,
) -> None:
    try:
        client = _compute_ssl_certs_client(clients)
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="compute.sslCertificates", region="global", error=str(exc))
        )
        return

    try:
        # Fake clients may expose list(project=...); real client uses list(request=...)
        if hasattr(client, "list") and clients and "ssl_certificates" in (clients or {}):
            pager = client.list(project=project)
        else:
            from google.cloud import compute_v1

            pager = client.list(request=compute_v1.ListSslCertificatesRequest(project=project))
        certs = list(pager)
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="compute.sslCertificates", region="global", error=str(exc))
        )
        return

    for cert in certs:
        name = getattr(cert, "name", None) or "unknown"
        rid = getattr(cert, "self_link", None) or f"projects/{project}/global/sslCertificates/{name}"
        leaf = getattr(cert, "certificate", None)
        if not leaf:
            inv.certificates.append(
                ProviderCertificate(
                    resource_id=rid,
                    resource_kind="gcp_ssl_certificate",
                    name=name,
                    collection_status="error",
                    collection_error="certificate PEM missing",
                )
            )
            continue
        # Compute API returns a single PEM blob that may contain the chain
        try:
            from tlscliff.cert_parse import load_pem_certificates

            parsed = load_pem_certificates(leaf, label=name)
            leaf_pem = _one_pem(parsed[0])
            chain_pem = "".join(_one_pem(c) for c in parsed[1:]) if len(parsed) > 1 else None
            chain = analyze_chain(
                leaf_pem,
                chain_pem,
                vendored_roots=vendored,
                chrome_roots=chrome_roots,
            )
            inv.certificates.append(
                ProviderCertificate(
                    resource_id=rid,
                    resource_kind="gcp_ssl_certificate",
                    name=name,
                    collection_status="collected",
                    chain=chain,
                    chain_note="GCP Compute SSL certificate at scan time",
                    not_after=chain.leaf.not_after if chain.leaf else None,
                    not_before=chain.leaf.not_before if chain.leaf else None,
                    is_public_trust=infer_public_trust(chain),
                )
            )
        except Exception as exc:  # noqa: BLE001
            inv.certificates.append(
                ProviderCertificate(
                    resource_id=rid,
                    resource_kind="gcp_ssl_certificate",
                    name=name,
                    collection_status="error",
                    collection_error=str(exc),
                )
            )


def _one_pem(cert) -> str:
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _collect_proxy_attachments(
    inv: Inventory,
    project: str,
    clients: dict[str, Any] | None,
    locations: list[str] | None = None,
) -> dict[str, Any]:
    """Map SSL policy name/selfLink → attached TargetHttps/Ssl proxy names.

    Returns ``{"known": bool, "by_key": {policy_key: [proxy_name, ...]}}``.
    """
    by_key: dict[str, list[str]] = {}
    known = True
    locations = locations or ["global"]

    def _record(policy_ref: str | None, proxy_name: str) -> None:
        if not policy_ref:
            return
        keys = {policy_ref, policy_ref.rstrip("/").rsplit("/", 1)[-1]}
        for key in keys:
            by_key.setdefault(key, []).append(proxy_name)

    def _list_global(kind: str, request_cls: str, client_attr: str) -> list[Any]:
        nonlocal known
        try:
            if clients and kind in clients:
                return list(clients[kind].list(project=project))
            from google.cloud import compute_v1

            client = getattr(compute_v1, client_attr)()
            req = getattr(compute_v1, request_cls)(project=project)
            return list(client.list(request=req))
        except ImportError as exc:
            known = False
            inv.coverage_gaps.append(
                CoverageGap(service=f"compute.{kind}", region="global", error=str(exc))
            )
            return []
        except Exception as exc:  # noqa: BLE001
            known = False
            inv.coverage_gaps.append(
                CoverageGap(service=f"compute.{kind}", region="global", error=str(exc))
            )
            return []

    for proxy in _list_global(
        "target_https_proxies", "ListTargetHttpsProxiesRequest", "TargetHttpsProxiesClient"
    ):
        _record(getattr(proxy, "ssl_policy", None), getattr(proxy, "name", None) or "https-proxy")
    for proxy in _list_global(
        "target_ssl_proxies", "ListTargetSslProxiesRequest", "TargetSslProxiesClient"
    ):
        _record(getattr(proxy, "ssl_policy", None), getattr(proxy, "name", None) or "ssl-proxy")

    for region in locations:
        if region == "global":
            continue
        try:
            if clients and "region_target_https_proxies" in clients:
                proxies = list(
                    clients["region_target_https_proxies"].list(
                        project=project, region=region
                    )
                )
            else:
                from google.cloud import compute_v1

                client = compute_v1.RegionTargetHttpsProxiesClient()
                proxies = list(
                    client.list(
                        request=compute_v1.ListRegionTargetHttpsProxiesRequest(
                            project=project, region=region
                        )
                    )
                )
            for proxy in proxies:
                _record(
                    getattr(proxy, "ssl_policy", None),
                    f"{region}/{getattr(proxy, 'name', None) or 'https-proxy'}",
                )
        except ImportError as exc:
            known = False
            inv.coverage_gaps.append(
                CoverageGap(
                    service="compute.regionTargetHttpsProxies",
                    region=region,
                    error=str(exc),
                )
            )
        except Exception as exc:  # noqa: BLE001
            known = False
            inv.coverage_gaps.append(
                CoverageGap(
                    service="compute.regionTargetHttpsProxies",
                    region=region,
                    error=str(exc),
                )
            )

    return {"known": known, "by_key": by_key}


def _collect_ssl_policies(
    inv: Inventory,
    project: str,
    clients: dict[str, Any] | None,
    attachments: dict[str, Any] | None = None,
    locations: list[str] | None = None,
) -> None:
    attachments = attachments or {"known": False, "by_key": {}}
    by_key: dict[str, list[str]] = attachments.get("by_key") or {}
    attachment_known = bool(attachments.get("known"))
    locations = locations or ["global"]

    def _append_policies(policies: list[Any], region: str) -> None:
        for policy in policies:
            name = getattr(policy, "name", None) or "unknown"
            rid = (
                getattr(policy, "self_link", None)
                or f"projects/{project}/{'global' if region == 'global' else f'regions/{region}'}/sslPolicies/{name}"
            )
            pq = getattr(policy, "post_quantum_key_exchange", None) or getattr(
                policy, "postQuantumKeyExchange", None
            )
            attached = list(
                dict.fromkeys(
                    (by_key.get(rid) or [])
                    + (by_key.get(name) or [])
                    + (by_key.get(rid.rstrip("/").rsplit("/", 1)[-1]) or [])
                )
            )
            inv.tls_policies.append(
                TlsPolicyBinding(
                    resource_id=rid,
                    resource_kind="gcp_ssl_policy",
                    name=name,
                    policy_name=str(pq) if pq is not None else None,
                    policy_details={
                        "postQuantumKeyExchange": pq,
                        "attachment_known": attachment_known,
                        "attached_proxy_count": len(attached),
                        "attached_proxies": attached[:20],
                    },
                    region=region,
                )
            )

    try:
        if clients and "ssl_policies" in clients:
            policies = list(clients["ssl_policies"].list(project=project))
        else:
            from google.cloud import compute_v1

            client = compute_v1.SslPoliciesClient()
            policies = list(
                client.list(request=compute_v1.ListSslPoliciesRequest(project=project))
            )
        _append_policies(policies, "global")
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="compute.sslPolicies", region="global", error=str(exc))
        )
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="compute.sslPolicies", region="global", error=str(exc))
        )

    for region in locations:
        if region == "global":
            continue
        try:
            if clients and "region_ssl_policies" in clients:
                policies = list(
                    clients["region_ssl_policies"].list(project=project, region=region)
                )
            else:
                from google.cloud import compute_v1

                client = compute_v1.RegionSslPoliciesClient()
                policies = list(
                    client.list(
                        request=compute_v1.ListRegionSslPoliciesRequest(
                            project=project, region=region
                        )
                    )
                )
            _append_policies(policies, region)
        except ImportError as exc:
            inv.coverage_gaps.append(
                CoverageGap(
                    service="compute.regionSslPolicies", region=region, error=str(exc)
                )
            )
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(
                    service="compute.regionSslPolicies", region=region, error=str(exc)
                )
            )


def _collect_cert_manager(
    inv: Inventory,
    project: str,
    locations: list[str],
    vendored: list,
    chrome_roots: list,
    clients: dict[str, Any] | None,
) -> None:
    try:
        if clients and "certificate_manager" in clients:
            client = clients["certificate_manager"]
        else:
            from google.cloud import certificate_manager_v1

            client = certificate_manager_v1.CertificateManagerClient()
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="certificate_manager", region="global", error=str(exc))
        )
        return

    for location in locations:
        parent = f"projects/{project}/locations/{location}"
        try:
            if clients and "certificate_manager" in clients:
                certs = list(client.list_certificates(parent=parent))
            else:
                certs = list(client.list_certificates(request={"parent": parent}))
        except Exception as exc:  # noqa: BLE001
            # Not all locations support the API; record and continue
            inv.coverage_gaps.append(
                CoverageGap(
                    service="certificate_manager",
                    region=location,
                    error=str(exc),
                )
            )
            continue

        for cert in certs:
            name = getattr(cert, "name", None) or "unknown"
            pem = getattr(cert, "pem_certificate", None)
            if not pem:
                inv.certificates.append(
                    ProviderCertificate(
                        resource_id=name,
                        resource_kind="gcp_certificate_manager_certificate",
                        name=name.split("/")[-1],
                        collection_status="error",
                        collection_error="pem_certificate missing",
                    )
                )
                continue
            try:
                from tlscliff.cert_parse import load_pem_certificates

                parsed = load_pem_certificates(pem, label=name)
                leaf_pem = _one_pem(parsed[0])
                chain_pem = (
                    "".join(_one_pem(c) for c in parsed[1:]) if len(parsed) > 1 else None
                )
                chain = analyze_chain(
                leaf_pem,
                chain_pem,
                vendored_roots=vendored,
                chrome_roots=chrome_roots,
            )
                inv.certificates.append(
                    ProviderCertificate(
                        resource_id=name,
                        resource_kind="gcp_certificate_manager_certificate",
                        name=name.split("/")[-1],
                        collection_status="collected",
                        chain=chain,
                        chain_note="GCP Certificate Manager certificate at scan time",
                        not_after=chain.leaf.not_after if chain.leaf else None,
                        not_before=chain.leaf.not_before if chain.leaf else None,
                        is_public_trust=infer_public_trust(chain),
                    )
                )
            except Exception as exc:  # noqa: BLE001
                inv.certificates.append(
                    ProviderCertificate(
                        resource_id=name,
                        resource_kind="gcp_certificate_manager_certificate",
                        name=name.split("/")[-1],
                        collection_status="error",
                        collection_error=str(exc),
                    )
                )


def _collect_kms(
    inv: Inventory,
    project: str,
    locations: list[str],
    clients: dict[str, Any] | None,
) -> None:
    try:
        if clients and "kms" in clients:
            client = clients["kms"]
        else:
            from google.cloud import kms_v1

            client = kms_v1.KeyManagementServiceClient()
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="cloudkms", region="global", error=str(exc))
        )
        return

    for location in locations:
        if location == "global":
            continue
        parent = f"projects/{project}/locations/{location}"
        try:
            if clients and "kms" in clients:
                rings = list(client.list_key_rings(parent=parent))
            else:
                rings = list(client.list_key_rings(request={"parent": parent}))
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(service="cloudkms", region=location, error=str(exc))
            )
            continue
        for ring in rings:
            ring_name = getattr(ring, "name", None)
            if not ring_name:
                continue
            try:
                if clients and "kms" in clients:
                    keys = list(client.list_crypto_keys(parent=ring_name))
                else:
                    keys = list(client.list_crypto_keys(request={"parent": ring_name}))
            except Exception as exc:  # noqa: BLE001
                inv.coverage_gaps.append(
                    CoverageGap(
                        service="cloudkms.keys",
                        region=location,
                        error=f"{ring_name}: {exc}",
                    )
                )
                continue
            for key in keys:
                version_template = getattr(key, "version_template", None)
                algo = None
                if version_template is not None:
                    algo = getattr(version_template, "algorithm", None)
                inv.provider_keys.append(
                    ProviderKey(
                        resource_id=getattr(key, "name", None) or "unknown",
                        resource_kind="gcp_kms_crypto_key",
                        name=(getattr(key, "name", "") or "").split("/")[-1],
                        key_type=str(algo) if algo is not None else None,
                        region=location,
                    )
                )
