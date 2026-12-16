"""Certificate and chain parsing (no network)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from tlscliff.models import ChainAnalysis, CertSummary
from tlscliff.paths import CHROME_ROOT_STORE_DIR, VENDORED_ROOTS_DIR

MAX_PEM_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap


@dataclass(frozen=True)
class VendoredRoot:
    path: Path
    cert: x509.Certificate
    subject: str
    subject_cn: str | None
    key_type: str
    spki_sha256: str


def _name_to_str(name: x509.Name) -> str:
    return name.rfc4514_string()


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def key_type_of(public_key: object) -> str:
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA_{public_key.key_size}"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve
        name = getattr(curve, "name", type(curve).__name__)
        # cryptography uses secp256r1 / secp384r1
        mapping = {
            "secp256r1": "ECDSA_P256",
            "secp384r1": "ECDSA_P384",
            "secp521r1": "ECDSA_P521",
            "secp256k1": "ECDSA_SECP256K1",
        }
        return mapping.get(name, f"ECDSA_{name}")
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "ED25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "ED448"
    if isinstance(public_key, dsa.DSAPublicKey):
        return f"DSA_{public_key.key_size}"
    return type(public_key).__name__


def spki_sha256(cert: x509.Certificate) -> str:
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def is_ca_cert(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
        return bool(bc.value.ca)
    except x509.ExtensionNotFound:
        # Self-signed without BC: treat as possible root/CA for chain analysis
        return cert.subject == cert.issuer


def summarize(cert: x509.Certificate) -> CertSummary:
    return CertSummary(
        subject=_name_to_str(cert.subject),
        issuer=_name_to_str(cert.issuer),
        not_before=_fmt_dt(cert.not_valid_before_utc),
        not_after=_fmt_dt(cert.not_valid_after_utc),
        key_type=key_type_of(cert.public_key()),
        spki_sha256=spki_sha256(cert),
        is_ca=is_ca_cert(cert),
        is_self_signed=cert.subject == cert.issuer,
    )


def _fmt_dt(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_pem_certificates(pem_text: str, *, label: str = "pem") -> list[x509.Certificate]:
    raw = pem_text.encode("utf-8") if isinstance(pem_text, str) else pem_text
    if len(raw) > MAX_PEM_BYTES:
        raise ValueError(f"{label} exceeds {MAX_PEM_BYTES} byte size cap")
    certs: list[x509.Certificate] = []
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    start = 0
    while True:
        i = raw.find(begin, start)
        if i < 0:
            break
        j = raw.find(end, i)
        if j < 0:
            raise ValueError(f"{label}: truncated PEM (missing END CERTIFICATE)")
        block = raw[i : j + len(end)]
        certs.append(x509.load_pem_x509_certificate(block))
        start = j + len(end)
    if not certs:
        raise ValueError(f"{label}: no certificates found")
    return certs


def load_vendored_roots(directory: Path | None = None) -> list[VendoredRoot]:
    root_dir = directory or VENDORED_ROOTS_DIR
    roots: list[VendoredRoot] = []
    for path in sorted(root_dir.glob("*.pem")):
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        roots.append(
            VendoredRoot(
                path=path,
                cert=cert,
                subject=_name_to_str(cert.subject),
                subject_cn=_cn(cert.subject),
                key_type=key_type_of(cert.public_key()),
                spki_sha256=spki_sha256(cert),
            )
        )
    return roots


def load_chrome_root_store(directory: Path | None = None) -> list[VendoredRoot]:
    """Load the shipped Chrome Root Store PEM bundle."""
    import warnings

    root_dir = directory or CHROME_ROOT_STORE_DIR
    bundle = root_dir / "roots.pem"
    roots: list[VendoredRoot] = []
    if not bundle.is_file():
        return roots
    # One Chromium-shipped root historically uses a non-positive serial; cryptography
    # warns today and may refuse it later. Keep loading with the warning suppressed.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        certs = load_pem_certificates(bundle.read_text(), label="chrome-root-store")
    for cert in certs:
        roots.append(
            VendoredRoot(
                path=bundle,
                cert=cert,
                subject=_name_to_str(cert.subject),
                subject_cn=_cn(cert.subject),
                key_type=key_type_of(cert.public_key()),
                spki_sha256=spki_sha256(cert),
            )
        )
    return roots


def issuer_matches_vendored_p256_root(issuer: str, roots: list[VendoredRoot]) -> bool:
    issuer_l = issuer.lower()
    for root in roots:
        if root.key_type != "ECDSA_P256":
            continue
        if root.subject.lower() == issuer_l:
            return True
        # ACM chains often name the root by CN only in prose; match CN token
        if root.subject_cn and root.subject_cn.lower() in issuer_l:
            return True
        # GlobalSign: OU contains "GlobalSign ECC Root CA - R4"
        if "globalsign ecc root ca - r4" in issuer_l and "globalsign" in root.subject.lower():
            return True
    return False


def analyze_chain(
    leaf_pem: str,
    chain_pem: str | None,
    *,
    vendored_roots: list[VendoredRoot] | None = None,
    chrome_roots: list[VendoredRoot] | None = None,
) -> ChainAnalysis:
    roots = vendored_roots if vendored_roots is not None else load_vendored_roots()
    crs = chrome_roots if chrome_roots is not None else load_chrome_root_store()
    crs_spki = {r.spki_sha256 for r in crs}
    notes: list[str] = []
    try:
        leaf_certs = load_pem_certificates(leaf_pem, label="leaf")
    except ValueError as exc:
        return ChainAnalysis(parse_error=str(exc), notes=[str(exc)])

    leaf = leaf_certs[0]
    if len(leaf_certs) > 1:
        notes.append("leaf PEM contained multiple certificates; using the first")

    intermediates: list[x509.Certificate] = []
    if chain_pem:
        try:
            intermediates = load_pem_certificates(chain_pem, label="chain")
        except ValueError as exc:
            return ChainAnalysis(
                leaf=summarize(leaf),
                parse_error=str(exc),
                last_issuer=_name_to_str(leaf.issuer),
                notes=[str(exc)],
            )
    else:
        notes.append("CertificateChain omitted")

    leaf_sum = summarize(leaf)
    inter_sums = [summarize(c) for c in intermediates]

    # Identify root if present (self-signed CA at end, or matches known public SPKI)
    known_spki = {r.spki_sha256 for r in roots} | crs_spki
    root_cert: x509.Certificate | None = None
    remaining = list(intermediates)
    if remaining:
        last = remaining[-1]
        if last.subject == last.issuer or spki_sha256(last) in known_spki:
            root_cert = last
            remaining = remaining[:-1]
            inter_sums = [summarize(c) for c in remaining]

    ca_certs = remaining + ([root_cert] if root_cert else [])
    # Also consider: if no separate root, intermediates are the only CA material we see
    ca_key_types = [key_type_of(c.public_key()) for c in ca_certs]
    has_p256_ca = any(kt == "ECDSA_P256" for kt in ca_key_types) if ca_certs else None

    last_issuer = _name_to_str(remaining[-1].issuer) if remaining else _name_to_str(leaf.issuer)
    if root_cert is None and intermediates:
        last_issuer = _name_to_str(intermediates[-1].issuer)

    matches_vendored: bool | None = None
    matches_crs: bool | None = None
    if root_cert is not None:
        root_spki = spki_sha256(root_cert)
        root_subject = _name_to_str(root_cert.subject).lower()
        matches_vendored = any(
            root_spki == r.spki_sha256 or root_subject == r.subject.lower()
            for r in roots
            if r.key_type == "ECDSA_P256"
        )
        matches_crs = root_spki in crs_spki
        if matches_crs:
            notes.append("Chain root matches the shipped Chrome Root Store")
        elif matches_vendored:
            notes.append("Chain root matches a vendored P-256 public root")
        else:
            notes.append(
                "Chain completes to a self-signed root that is not in the Chrome Root Store; "
                "public-trust left undeterminable"
            )
    else:
        matches_vendored = issuer_matches_vendored_p256_root(last_issuer, roots)
        matches_crs = False
        if matches_vendored:
            has_p256_ca = True
            notes.append(
                "Root omitted from CertificateChain; last issuer matches a vendored P-256 public root"
            )
        else:
            notes.append(
                "Root omitted from CertificateChain; last issuer is not a known vendored P-256 root"
            )

    return ChainAnalysis(
        leaf=leaf_sum,
        intermediates=inter_sums,
        root_present=root_cert is not None,
        root=summarize(root_cert) if root_cert else None,
        ca_key_types=ca_key_types,
        has_p256_ca=has_p256_ca,
        last_issuer=last_issuer,
        matches_vendored_p256_root_issuer=matches_vendored,
        matches_chrome_root_store=matches_crs,
        chain_complete_to_root=root_cert is not None,
        notes=notes,
    )


CHROME_DEADLINE = datetime(2027, 3, 15, 0, 0, 0, tzinfo=timezone.utc)


def valid_on_chrome_deadline(not_after_iso: str | None) -> bool | None:
    if not not_after_iso:
        return None
    text = not_after_iso.rstrip("Z")
    try:
        dt = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return dt >= CHROME_DEADLINE
