"""Shared fixtures: generated certificates and paths."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from tlscliff.cert_parse import load_vendored_roots
from tlscliff.paths import REPO_ROOT


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _build_cert(
    *,
    subject: x509.Name,
    issuer: x509.Name,
    public_key,
    issuer_key,
    is_ca: bool,
    not_before: dt.datetime,
    not_after: dt.datetime,
    serial: int = 1,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture
def cert_factory():
    """Build PEM chains for evaluator tests."""

    def _make(
        *,
        ca_curve: str = "P-256",
        root_curve: str | None = None,
        leaf_curve: str = "P-256",
        include_root: bool = True,
        not_after: dt.datetime | None = None,
        issuer_cn: str | None = None,
        ca_cn: str = "Test Intermediate CA",
        leaf_cn: str = "app.example.com",
        self_signed_root_cn: str = "Test Root CA",
    ) -> dict[str, str]:
        before = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        after = not_after or dt.datetime(2028, 1, 1, tzinfo=dt.timezone.utc)

        def key_for(curve: str):
            if curve == "P-256":
                return ec.generate_private_key(ec.SECP256R1())
            if curve == "P-384":
                return ec.generate_private_key(ec.SECP384R1())
            if curve == "RSA":
                return rsa.generate_private_key(public_exponent=65537, key_size=2048)
            raise ValueError(curve)

        root_key = key_for(root_curve or ca_curve)
        inter_key = key_for(ca_curve)
        leaf_key = key_for(leaf_curve)

        root = _build_cert(
            subject=_name(self_signed_root_cn),
            issuer=_name(self_signed_root_cn),
            public_key=root_key.public_key(),
            issuer_key=root_key,
            is_ca=True,
            not_before=before,
            not_after=after,
            serial=1,
        )
        inter_issuer = _name(self_signed_root_cn)
        if issuer_cn:
            # Force last issuer string without embedding that root
            inter_issuer = _name(issuer_cn)

        intermediate = _build_cert(
            subject=_name(ca_cn),
            issuer=inter_issuer if not include_root or issuer_cn else root.subject,
            public_key=inter_key.public_key(),
            issuer_key=root_key if include_root and not issuer_cn else inter_key,
            is_ca=True,
            not_before=before,
            not_after=after,
            serial=2,
        )
        # When forging issuer_cn without the real root, re-sign intermediate with inter_key
        # so cryptography accepts a cert; chain analysis only needs PEMs.
        if issuer_cn:
            intermediate = _build_cert(
                subject=_name(ca_cn),
                issuer=_name(issuer_cn),
                public_key=inter_key.public_key(),
                issuer_key=inter_key,
                is_ca=True,
                not_before=before,
                not_after=after,
                serial=2,
            )

        leaf = _build_cert(
            subject=_name(leaf_cn),
            issuer=intermediate.subject,
            public_key=leaf_key.public_key(),
            issuer_key=inter_key,
            is_ca=False,
            not_before=before,
            not_after=after,
            serial=3,
        )

        chain_certs = [_pem(intermediate)]
        if include_root and not issuer_cn:
            chain_certs.append(_pem(root))
        return {
            "leaf": _pem(leaf),
            "chain": "".join(chain_certs),
            "root": _pem(root),
        }

    return _make


@pytest.fixture
def vendored_roots():
    return load_vendored_roots()
