from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import NoEncryption, pkcs12
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime as dt

from tlscliff.models import Inventory
from tlscliff.providers.az.scan import _cert_bundle_to_pem, _secret_value_to_chain_pem


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _build_chain_pems() -> tuple[str, str, bytes]:
    before = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    after = dt.datetime(2028, 1, 1, tzinfo=dt.timezone.utc)
    root_key = ec.generate_private_key(ec.SECP384R1())
    int_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP384R1())

    root = (
        x509.CertificateBuilder()
        .subject_name(_name("Root"))
        .issuer_name(_name("Root"))
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    intermediate = (
        x509.CertificateBuilder()
        .subject_name(_name("Intermediate"))
        .issuer_name(_name("Root"))
        .public_key(int_key.public_key())
        .serial_number(2)
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name("app.example.com"))
        .issuer_name(_name("Intermediate"))
        .public_key(leaf_key.public_key())
        .serial_number(3)
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(int_key, hashes.SHA256())
    )
    leaf_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
    chain_pem = (
        intermediate.public_bytes(serialization.Encoding.PEM).decode()
        + root.public_bytes(serialization.Encoding.PEM).decode()
    )
    pfx = pkcs12.serialize_key_and_certificates(
        name=b"app",
        key=leaf_key,
        cert=leaf,
        cas=[intermediate, root],
        encryption_algorithm=NoEncryption(),
    )
    return leaf_pem, chain_pem, pfx


def test_secret_pkcs12_yields_chain() -> None:
    leaf_pem, _chain, pfx = _build_chain_pems()
    b64 = base64.b64encode(pfx).decode("ascii")
    out = _secret_value_to_chain_pem(b64, "application/x-pkcs12", leaf_pem)
    assert out is not None
    assert "BEGIN CERTIFICATE" in out
    assert out.count("BEGIN CERTIFICATE") >= 1


def test_cert_bundle_uses_secret_client() -> None:
    leaf_pem, _chain, pfx = _build_chain_pems()

    class Bundle:
        cer = x509.load_pem_x509_certificate(leaf_pem.encode()).public_bytes(
            serialization.Encoding.DER
        )
        secret_id = "https://vault.vault.azure.net/secrets/app/abc"

    class Props:
        content_type = "application/x-pkcs12"

    class Secret:
        value = base64.b64encode(pfx).decode("ascii")
        properties = Props()

    class SecretClient:
        def get_secret(self, name: str):
            assert name == "app"
            return Secret()

    inv = Inventory(provider="az")
    pem = _cert_bundle_to_pem(
        Bundle(),
        secret_client=SecretClient(),
        inv=inv,
        vault_uri="https://vault.vault.azure.net/",
        cert_name="app",
    )
    assert pem["leaf"].startswith("-----BEGIN CERTIFICATE-----")
    assert pem["chain"] is not None
    assert inv.coverage_gaps == []
