from __future__ import annotations

from tlscliff.cert_parse import analyze_chain
from tlscliff.models import Inventory
from tlscliff.providers.gcp.scan import scan_project


class _Cert:
    def __init__(self, name: str, pem: str) -> None:
        self.name = name
        self.self_link = f"projects/demo/global/sslCertificates/{name}"
        self.certificate = pem


class _Policy:
    def __init__(self, name: str, pq: str) -> None:
        self.name = name
        self.self_link = f"projects/demo/global/sslPolicies/{name}"
        self.post_quantum_key_exchange = pq


class _SslCerts:
    def __init__(self, certs: list[_Cert]) -> None:
        self._certs = certs

    def list(self, project: str):
        assert project == "demo"
        return self._certs


class _SslPolicies:
    def __init__(self, policies: list[_Policy]) -> None:
        self._policies = policies

    def list(self, project: str, region: str | None = None):
        return self._policies


class _RegionSslPolicies:
    def __init__(self, policies: list[_Policy]) -> None:
        self._policies = policies

    def list(self, project: str, region: str):
        assert region == "europe-west1"
        return self._policies


class _EmptyCM:
    def list_certificates(self, parent: str):
        return []


class _EmptyKms:
    def list_key_rings(self, parent: str):
        return []


class _HttpsProxy:
    def __init__(self, name: str, ssl_policy: str) -> None:
        self.name = name
        self.ssl_policy = ssl_policy


class _Proxies:
    def __init__(self, proxies: list[_HttpsProxy]) -> None:
        self._proxies = proxies

    def list(self, project: str, region: str | None = None):
        return self._proxies


def test_gcp_scan_execute_with_fakes(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", leaf_curve="P-256", include_root=True)
    chain_pem = pems["leaf"] + pems["chain"]
    policy_link = "projects/demo/global/sslPolicies/defer"
    clients = {
        "ssl_certificates": _SslCerts([_Cert("web", chain_pem)]),
        "ssl_policies": _SslPolicies([_Policy("defer", "DEFERRED")]),
        "target_https_proxies": _Proxies([_HttpsProxy("edge", policy_link)]),
        "target_ssl_proxies": _Proxies([]),
        "certificate_manager": _EmptyCM(),
        "kms": _EmptyKms(),
    }
    inv = scan_project(
        project="demo",
        locations=["global"],
        execute=True,
        include_account_ids=False,
        clients=clients,
    )
    assert isinstance(inv, Inventory)
    assert inv.provider == "gcp"
    assert len(inv.certificates) == 1
    assert inv.certificates[0].collection_status == "collected"
    assert "demo" not in inv.certificates[0].resource_id
    assert "acct_1" in inv.certificates[0].resource_id
    details = inv.tls_policies[0].policy_details
    assert details["postQuantumKeyExchange"] == "DEFERRED"
    assert details["attachment_known"] is True
    assert details["attached_proxy_count"] == 1
    assert "edge" in details["attached_proxies"]


def test_gcp_scan_collects_regional_ssl_policies(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", include_root=True)
    chain_pem = pems["leaf"] + pems["chain"]
    clients = {
        "ssl_certificates": _SslCerts([_Cert("web", chain_pem)]),
        "ssl_policies": _SslPolicies([]),
        "region_ssl_policies": _RegionSslPolicies([_Policy("reg-defer", "DEFERRED")]),
        "target_https_proxies": _Proxies([]),
        "target_ssl_proxies": _Proxies([]),
        "region_target_https_proxies": _Proxies([]),
        "certificate_manager": _EmptyCM(),
        "kms": _EmptyKms(),
    }
    inv = scan_project(
        project="demo",
        locations=["global", "europe-west1"],
        execute=True,
        include_account_ids=True,
        clients=clients,
    )
    assert isinstance(inv, Inventory)
    regional = [p for p in inv.tls_policies if p.region == "europe-west1"]
    assert len(regional) == 1
    assert regional[0].name == "reg-defer"
    assert regional[0].policy_details["postQuantumKeyExchange"] == "DEFERRED"
