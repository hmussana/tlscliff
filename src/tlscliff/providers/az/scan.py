"""Azure scanner — Key Vault certs/keys, App Gateway SSL policy, Front Door KX."""

from __future__ import annotations

import base64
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
    ("subscription", "resolve default subscription", "ARM"),
    (
        "keyvault",
        "list vaults; get certificates + secrets (full chain) + keys",
        "per vault",
    ),
    ("network", "list Application Gateways (SSL policy names)", "all RGs"),
    ("cdn/afd", "list Front Door profiles + custom domain key exchange policies", "all RGs"),
]


def dry_run_plan(subscription_id: str | None = None) -> DryRunPlan:
    return DryRunPlan(
        provider="az",
        title="tlscliff az scan dry-run (no Azure clients will be created)",
        meta=[
            (
                "Subscription",
                subscription_id or "(default from environment / az login)",
            )
        ],
        steps=[
            DryRunStep(service=s, operations=ops, scope=scope)
            for s, ops, scope in DRY_RUN_PLAN
        ],
        footnotes=[
            "Required packages on --execute: azure-identity, azure-mgmt-resource,",
            "  azure-mgmt-keyvault, azure-keyvault-certificates, azure-keyvault-keys,",
            "  azure-keyvault-secrets, azure-mgmt-network, azure-mgmt-cdn",
            "  (AFD needs azure-mgmt-cdn with afd_custom_domains / tls_settings)",
        ],
        next_step="Pass --execute to contact Azure (read-only).",
    )


def scan_subscription(
    *,
    subscription_id: str | None = None,
    execute: bool = False,
    include_account_ids: bool = False,
    aliaser: AccountAliaser | None = None,
    clock: datetime | None = None,
    credential_factory: Callable[[], Any] | None = None,
) -> Inventory | DryRunPlan:
    if not execute:
        return dry_run_plan(subscription_id)

    aliaser = aliaser or AccountAliaser()
    clock = clock or datetime.now(timezone.utc)
    vendored = load_vendored_roots()
    chrome_roots = load_chrome_root_store()

    try:
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.cdn import CdnManagementClient
        from azure.mgmt.keyvault import KeyVaultManagementClient
        from azure.mgmt.network import NetworkManagementClient
        from azure.mgmt.resource import SubscriptionClient
    except ImportError as exc:
        raise RuntimeError(
            "Azure SDKs not installed. pip install 'tlscliff[az]' "
            "(azure-identity, azure-mgmt-*, azure-keyvault-*)"
        ) from exc

    cred = credential_factory() if credential_factory else DefaultAzureCredential()
    sub = subscription_id
    if not sub:
        subs = list(SubscriptionClient(cred).subscriptions.list())
        if not subs:
            raise RuntimeError("No Azure subscriptions visible to this credential")
        sub = subs[0].subscription_id
    assert sub

    if not include_account_ids:
        aliaser.alias_for(sub)

    inv = Inventory(
        provider="az",
        scanned_at=clock.astimezone(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        regions=["global"],
        include_account_ids=include_account_ids,
        notes=[
            "Azure chain evidence is Key Vault certificate material at scan time (Secrets Get for full chain).",
            "Application Gateway has no documented PQ key-exchange setting; inventoried only.",
            "Front Door key exchange policies drive the azure-frontdoor-pq-kx signal.",
            "Chrome scoring needs public-trust inference or an explicit is_public_trust flag.",
        ],
    )

    _collect_keyvault(inv, cred, sub, vendored, chrome_roots)
    _collect_app_gateways(inv, cred, sub)
    _collect_frontdoor(inv, cred, sub)

    if not include_account_ids:
        return Inventory.from_dict(aliaser.redact_obj(inv.to_dict()))
    return inv


def _collect_keyvault(
    inv: Inventory, cred: Any, sub: str, vendored: list, chrome_roots: list
) -> None:
    try:
        from azure.keyvault.certificates import CertificateClient
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.secrets import SecretClient
        from azure.mgmt.keyvault import KeyVaultManagementClient
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="keyvault", region="global", error=str(exc))
        )
        return

    try:
        kv_mgmt = KeyVaultManagementClient(cred, sub)
        vaults = list(kv_mgmt.vaults.list())
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="keyvault.list", region="global", error=str(exc))
        )
        return

    for vault in vaults:
        props = getattr(vault, "properties", None)
        vault_uri = getattr(props, "vault_uri", None) or getattr(vault, "vault_uri", None)
        vault_id = getattr(vault, "id", None) or vault_uri or "unknown-vault"
        if not vault_uri:
            inv.coverage_gaps.append(
                CoverageGap(
                    service="keyvault",
                    region="global",
                    error=f"{vault_id}: missing vault_uri",
                )
            )
            continue

        try:
            cert_client = CertificateClient(vault_url=vault_uri, credential=cred)
            secret_client = SecretClient(vault_url=vault_uri, credential=cred)
            for props_c in cert_client.list_properties_of_certificates():
                name = props_c.name
                rid = f"{vault_id}/certificates/{name}"
                try:
                    bundle = cert_client.get_certificate(name)
                    pem = _cert_bundle_to_pem(
                        bundle,
                        secret_client=secret_client,
                        inv=inv,
                        vault_uri=vault_uri,
                        cert_name=name,
                    )
                    chain = analyze_chain(
                        pem["leaf"],
                        pem.get("chain"),
                        vendored_roots=vendored,
                        chrome_roots=chrome_roots,
                    )
                    note = "Azure Key Vault certificate at scan time"
                    if not pem.get("chain"):
                        note += " (leaf only — secrets get failed or chain absent)"
                    inv.certificates.append(
                        ProviderCertificate(
                            resource_id=rid,
                            resource_kind="azure_keyvault_certificate",
                            name=name,
                            not_before=_dt(getattr(bundle, "properties", None)
                                           and bundle.properties.not_before),
                            not_after=_dt(getattr(bundle, "properties", None)
                                          and bundle.properties.expires_on),
                            collection_status="collected",
                            chain=chain,
                            chain_note=note,
                            is_public_trust=infer_public_trust(chain),
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    inv.certificates.append(
                        ProviderCertificate(
                            resource_id=rid,
                            resource_kind="azure_keyvault_certificate",
                            name=name,
                            collection_status="error",
                            collection_error=str(exc),
                        )
                    )
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(service="keyvault.certificates", region="global", error=f"{vault_uri}: {exc}")
            )

        try:
            key_client = KeyClient(vault_url=vault_uri, credential=cred)
            for kprops in key_client.list_properties_of_keys():
                try:
                    key = key_client.get_key(kprops.name)
                    ktype = getattr(key, "key_type", None) or getattr(kprops, "key_type", None)
                    inv.provider_keys.append(
                        ProviderKey(
                            resource_id=f"{vault_id}/keys/{kprops.name}",
                            resource_kind="azure_keyvault_key",
                            name=kprops.name,
                            key_type=str(ktype) if ktype else None,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    inv.coverage_gaps.append(
                        CoverageGap(
                            service="keyvault.keys",
                            region="global",
                            error=f"{vault_uri}/{kprops.name}: {exc}",
                        )
                    )
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(service="keyvault.keys", region="global", error=f"{vault_uri}: {exc}")
            )


def _cert_bundle_to_pem(
    bundle: Any,
    *,
    secret_client: Any | None = None,
    inv: Inventory | None = None,
    vault_uri: str | None = None,
    cert_name: str | None = None,
) -> dict[str, str | None]:
    """Build leaf + chain PEM from Key Vault.

    ``cer`` is leaf-only. The linked secret (PKCS#12 or PEM) carries the full
    chain when Secrets Get is permitted — required for Chrome P-256 CA checks.
    """
    cer = getattr(bundle, "cer", None)
    if not cer:
        raise ValueError("certificate bundle has no cer bytes")
    leaf_pem = _der_to_pem(bytes(cer))
    chain_pem: str | None = None

    secret_id = getattr(bundle, "secret_id", None) or getattr(bundle, "sid", None)
    if secret_client is None:
        if inv is not None and vault_uri:
            inv.coverage_gaps.append(
                CoverageGap(
                    service="keyvault.secrets",
                    region="global",
                    error=f"{vault_uri}: SecretClient unavailable; chain is leaf-only",
                )
            )
        return {"leaf": leaf_pem, "chain": None}

    secret_name = cert_name
    if secret_id and "/secrets/" in str(secret_id):
        secret_name = str(secret_id).rstrip("/").split("/secrets/", 1)[1].split("/", 1)[0]

    if not secret_name:
        return {"leaf": leaf_pem, "chain": None}

    try:
        secret = secret_client.get_secret(secret_name)
        content_type = None
        props = getattr(secret, "properties", None)
        if props is not None:
            content_type = getattr(props, "content_type", None)
        chain_pem = _secret_value_to_chain_pem(
            getattr(secret, "value", None), content_type, leaf_pem
        )
    except Exception as exc:  # noqa: BLE001
        if inv is not None:
            inv.coverage_gaps.append(
                CoverageGap(
                    service="keyvault.secrets",
                    region="global",
                    error=(
                        f"{vault_uri or 'vault'}/secrets/{secret_name}: {exc} "
                        "(need Secrets Get for full chain)"
                    ),
                )
            )

    return {"leaf": leaf_pem, "chain": chain_pem}


def _secret_value_to_chain_pem(
    value: str | None, content_type: str | None, leaf_pem: str
) -> str | None:
    """Extract intermediate/root PEMs from a Key Vault certificate secret."""
    if not value:
        return None
    ctype = (content_type or "").lower()
    raw: bytes
    if "pkcs12" in ctype or "x-pkcs12" in ctype or "pfx" in ctype:
        raw = base64.b64decode(value)
        return _pkcs12_chain_pem(raw, leaf_pem)
    if "BEGIN CERTIFICATE" in value or "BEGIN PRIVATE KEY" in value or "BEGIN RSA" in value:
        return _pem_bundle_chain(value, leaf_pem)
    # Key Vault often stores PFX as base64 without a useful content type
    try:
        raw = base64.b64decode(value, validate=False)
        if raw.startswith(b"\x30"):  # DER SEQUENCE — likely PKCS#12
            return _pkcs12_chain_pem(raw, leaf_pem)
    except Exception:  # noqa: BLE001
        pass
    if "BEGIN CERTIFICATE" in value:
        return _pem_bundle_chain(value, leaf_pem)
    return None


def _pkcs12_chain_pem(raw: bytes, leaf_pem: str) -> str | None:
    from cryptography.hazmat.primitives.serialization import pkcs12

    for password in (None, b""):
        try:
            _key, cert, additional = pkcs12.load_key_and_certificates(raw, password)
            break
        except Exception:  # noqa: BLE001
            additional = None
            cert = None
    else:
        return None
    parts: list[str] = []
    if cert is not None:
        parts.append(_one_x509_pem(cert))
    for extra in additional or []:
        parts.append(_one_x509_pem(extra))
    if not parts:
        return None
    # Drop leaf duplicate; analyze_chain wants intermediates (+ optional root)
    joined = "".join(parts)
    if joined.strip() == leaf_pem.strip():
        return None
    without_leaf = joined.replace(leaf_pem, "")
    return without_leaf if without_leaf.strip() else joined


def _pem_bundle_chain(pem_text: str, leaf_pem: str) -> str | None:
    # Keep all CERTIFICATE blocks except an exact leaf duplicate when possible
    blocks = []
    current: list[str] = []
    for line in pem_text.splitlines():
        current.append(line)
        if line.strip() == "-----END CERTIFICATE-----":
            block = "\n".join(current) + "\n"
            blocks.append(block)
            current = []
    if len(blocks) <= 1:
        return None
    rest = "".join(b for b in blocks if b.strip() != leaf_pem.strip())
    return rest or None


def _one_x509_pem(cert: Any) -> str:
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _der_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def _collect_app_gateways(inv: Inventory, cred: Any, sub: str) -> None:
    try:
        from azure.mgmt.network import NetworkManagementClient
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="network", region="global", error=str(exc))
        )
        return
    try:
        client = NetworkManagementClient(cred, sub)
        gateways = list(client.application_gateways.list_all())
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="application_gateway", region="global", error=str(exc))
        )
        return

    for gw in gateways:
        ssl = getattr(gw, "ssl_policy", None)
        policy_name = None
        details: dict[str, Any] = {}
        if ssl is not None:
            policy_name = getattr(ssl, "policy_name", None) or getattr(ssl, "policy_type", None)
            details = {
                "policyType": getattr(ssl, "policy_type", None),
                "policyName": getattr(ssl, "policy_name", None),
                "minProtocolVersion": str(getattr(ssl, "min_protocol_version", None)),
            }
        inv.tls_policies.append(
            TlsPolicyBinding(
                resource_id=gw.id,
                resource_kind="azure_application_gateway",
                name=gw.name,
                policy_name=str(policy_name) if policy_name else None,
                policy_details=details,
            )
        )


def _collect_frontdoor(inv: Inventory, cred: Any, sub: str) -> None:
    """Collect AFD custom domain key exchange policies when the CDN SDK exposes them."""
    try:
        from azure.mgmt.cdn import CdnManagementClient
    except ImportError as exc:
        inv.coverage_gaps.append(
            CoverageGap(service="cdn", region="global", error=str(exc))
        )
        return

    try:
        client = CdnManagementClient(cred, sub)
        profiles = list(client.profiles.list())
    except Exception as exc:  # noqa: BLE001
        inv.coverage_gaps.append(
            CoverageGap(service="frontdoor.profiles", region="global", error=str(exc))
        )
        return

    for profile in profiles:
        # Resource id: /subscriptions/.../resourceGroups/{rg}/providers/Microsoft.Cdn/profiles/{name}
        parts = (profile.id or "").split("/")
        try:
            rg = parts[parts.index("resourceGroups") + 1]
        except (ValueError, IndexError):
            inv.coverage_gaps.append(
                CoverageGap(
                    service="frontdoor",
                    region="global",
                    error=f"cannot parse resource group from {profile.id}",
                )
            )
            continue

        # AFD custom domains (API shape varies by SDK version)
        list_fn = getattr(client, "afd_custom_domains", None) or getattr(
            client, "custom_domains", None
        )
        if list_fn is None:
            inv.coverage_gaps.append(
                CoverageGap(
                    service="frontdoor.custom_domains",
                    region="global",
                    error="CDN client has no custom domain API in this SDK version",
                )
            )
            continue

        try:
            if hasattr(list_fn, "list_by_profile"):
                domains = list(list_fn.list_by_profile(rg, profile.name))
            else:
                domains = list(list_fn.list(rg, profile.name))
        except Exception as exc:  # noqa: BLE001
            inv.coverage_gaps.append(
                CoverageGap(
                    service="frontdoor.custom_domains",
                    region="global",
                    error=f"{profile.name}: {exc}",
                )
            )
            continue

        for domain in domains:
            domain = _maybe_enrich_afd_domain(list_fn, rg, profile.name, domain)
            policy_name, groups, raw_kx = _extract_afd_kx(domain)
            inv.tls_policies.append(
                TlsPolicyBinding(
                    resource_id=getattr(domain, "id", None)
                    or f"{profile.id}/customDomains/{getattr(domain, 'name', 'unknown')}",
                    resource_kind="azure_frontdoor_custom_domain",
                    name=getattr(domain, "name", None),
                    policy_name=str(policy_name) if policy_name else None,
                    policy_details={
                        "keyExchangePolicy": policy_name,
                        "supportedGroups": list(groups) if groups else [],
                        "tlsSettingsRawKeys": sorted(raw_kx.keys()) if raw_kx else [],
                    },
                )
            )


def _maybe_enrich_afd_domain(list_fn: Any, rg: str, profile: str, domain: Any) -> Any:
    """GET the domain when the list payload omits tls_settings."""
    name = getattr(domain, "name", None)
    if not name:
        return domain
    kx = getattr(domain, "tls_settings", None) or getattr(domain, "properties", None)
    if kx is not None:
        return domain
    get_fn = getattr(list_fn, "get", None)
    if get_fn is None:
        return domain
    try:
        return get_fn(rg, profile, name)
    except Exception:  # noqa: BLE001
        return domain


def _extract_afd_kx(domain: Any) -> tuple[Any, list[Any], dict[str, Any]]:
    props = getattr(domain, "properties", None)
    kx = getattr(domain, "tls_settings", None) or getattr(
        domain, "tls_settings_properties", None
    )
    if kx is None and props is not None:
        kx = getattr(props, "tls_settings", None) or props
    raw: dict[str, Any] = {}
    if hasattr(kx, "as_dict"):
        raw = dict(kx.as_dict())
    elif isinstance(kx, dict):
        raw = dict(kx)
    elif kx is not None:
        raw = {
            "keyExchangePolicy": getattr(kx, "key_exchange_policy", None)
            or getattr(kx, "certificate_type", None),
            "supportedGroups": getattr(kx, "supported_groups", None)
            or getattr(kx, "cipher_suite", None),
        }
    policy_name = (
        raw.get("keyExchangePolicy")
        or raw.get("key_exchange_policy")
        or raw.get("policy")
        or raw.get("certificateType")
    )
    groups = raw.get("supportedGroups") or raw.get("supported_groups") or []
    if isinstance(groups, str):
        groups = [groups]
    return policy_name, list(groups) if groups else [], raw


def _dt(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return (
            value.astimezone(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    return str(value)
