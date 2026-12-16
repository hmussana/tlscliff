from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from tlscliff.cert_parse import analyze_chain, load_vendored_roots, spki_sha256
from tlscliff.paths import VENDORED_ROOTS_DIR
from tlscliff.trust import infer_public_trust


def test_infer_public_trust_unknown_root_is_undeterminable(cert_factory) -> None:
    pems = cert_factory(
        ca_curve="P-256",
        root_curve="P-384",
        include_root=True,
        self_signed_root_cn="GTS Root R4",
        ca_cn="WE1",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.has_p256_ca is True
    assert chain.chain_complete_to_root is True
    assert infer_public_trust(chain) is None


def test_infer_public_trust_never_false_for_corp_root(cert_factory) -> None:
    """Private-looking roots must not become False — that was the silent pass."""
    pems = cert_factory(
        ca_curve="P-256",
        include_root=True,
        self_signed_root_cn="Corp Root",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"])
    assert chain.chain_complete_to_root is True
    assert infer_public_trust(chain) is None


def test_infer_public_trust_vendored_issuer_omitted_root(cert_factory) -> None:
    roots = load_vendored_roots()
    amazon = next(r for r in roots if r.subject_cn == "Amazon Root CA 3")
    pems = cert_factory(
        ca_curve="P-256",
        include_root=False,
        issuer_cn="Amazon Root CA 3",
    )
    chain = analyze_chain(pems["leaf"], pems["chain"], vendored_roots=roots)
    assert chain.matches_vendored_p256_root_issuer is True
    assert infer_public_trust(chain) is True
    assert amazon.key_type == "ECDSA_P256"


def test_infer_public_trust_vendored_root_pem_embedded(cert_factory) -> None:
    """Full chain that embeds Amazon Root CA 3 is public, not undeterminable."""
    roots = load_vendored_roots()
    amazon_pem = (Path(VENDORED_ROOTS_DIR) / "amazon-root-ca-3.pem").read_bytes()
    amazon = x509.load_pem_x509_certificate(amazon_pem)
    pems = cert_factory(
        ca_curve="P-256",
        include_root=False,
        issuer_cn="Amazon Root CA 3",
    )
    chain_pem = pems["chain"] + amazon.public_bytes(serialization.Encoding.PEM).decode()
    chain = analyze_chain(pems["leaf"], chain_pem, vendored_roots=roots)
    assert chain.root_present is True
    assert chain.root is not None
    assert chain.root.spki_sha256 == spki_sha256(amazon)
    assert chain.matches_vendored_p256_root_issuer is True
    assert infer_public_trust(chain) is True


def test_infer_public_trust_none_chain() -> None:
    assert infer_public_trust(None) is None


def test_chrome_root_store_loads_gts_and_isrg() -> None:
    from tlscliff.cert_parse import load_chrome_root_store

    roots = load_chrome_root_store()
    assert len(roots) >= 90
    cns = {r.subject_cn for r in roots if r.subject_cn}
    assert "GTS Root R4" in cns
    assert "ISRG Root X1" in cns
    assert "Amazon Root CA 3" in cns
