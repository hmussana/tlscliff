"""Helpers for public-trust inference on inventoried certificate chains."""

from __future__ import annotations

from tlscliff.models import ChainAnalysis


def infer_public_trust(chain: ChainAnalysis | None) -> bool | None:
    """Best-effort public-trust guess from chain shape.

    Returns:
    - ``True`` when the chain root is in the shipped Chrome Root Store, or when
      an omitted root's issuer matches one of the three vendored Chrome Root
      Store ECDSA P-256 roots (Amazon Root CA 3, GlobalSign ECC R4, e-Szigno 2017)
    - ``None`` when trust cannot be decided — including a complete chain that
      ends at a self-signed root the tool does not recognise

    Never returns ``False`` from chain shape alone. An unknown self-signed root
    must not be treated as private: that would class a public P-256 CA chain as
    ``not_applicable`` and silently pass the Chrome rule on Azure Key Vault and
    GCP uploads. Callers that know the cert is private (AWS ACM
    ``Type == PRIVATE``) set ``is_public_trust`` explicitly instead.
    """
    if chain is None:
        return None
    if chain.matches_chrome_root_store:
        return True
    if chain.matches_vendored_p256_root_issuer:
        return True
    return None
