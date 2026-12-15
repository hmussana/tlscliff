from __future__ import annotations

import datetime as dt

import pytest

from tlscliff.cert_parse import analyze_chain, load_pem_certificates, load_vendored_roots


def test_vendored_roots_are_p256() -> None:
    roots = load_vendored_roots()
    assert len(roots) == 3
    assert {r.key_type for r in roots} == {"ECDSA_P256"}
    cns = {r.subject_cn for r in roots}
    assert "Amazon Root CA 3" in cns
    assert "e-Szigno Root CA 2017" in cns


def test_p256_ca_in_chain_is_detected(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-256", leaf_curve="P-384", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.parse_error is None
    assert chain.has_p256_ca is True
    assert chain.root_present is True


def test_p384_ca_chain_no_p256(cert_factory) -> None:
    pems = cert_factory(ca_curve="P-384", leaf_curve="P-256", include_root=True)
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.has_p256_ca is False
    assert chain.leaf is not None
    assert chain.leaf.key_type == "ECDSA_P256"


def test_missing_root_unknown_issuer_undeterminable_hint(cert_factory) -> None:
    pems = cert_factory(
        ca_curve="P-384",
        leaf_curve="P-256",
        include_root=False,
        issuer_cn="Unknown Public Root CA",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.root_present is False
    assert chain.matches_vendored_p256_root_issuer is False
    assert chain.has_p256_ca is False


def test_missing_root_amazon_issuer_matches(cert_factory) -> None:
    pems = cert_factory(
        ca_curve="P-384",
        leaf_curve="P-256",
        include_root=False,
        issuer_cn="Amazon Root CA 3",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.matches_vendored_p256_root_issuer is True
    assert chain.has_p256_ca is True


def test_truncated_pem_raises() -> None:
    with pytest.raises(ValueError, match="truncated"):
        load_pem_certificates("-----BEGIN CERTIFICATE-----\nMIIB\n", label="x")


def test_size_cap() -> None:
    huge = "A" * (2 * 1024 * 1024 + 10)
    with pytest.raises(ValueError, match="size cap"):
        load_pem_certificates(huge, label="huge")
