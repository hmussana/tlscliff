"""Helpers for public-trust inference on inventoried certificate chains."""

from __future__ import annotations

from tlscliff.models import ChainAnalysis


def infer_public_trust(chain: ChainAnalysis | None) -> bool | None:
    """Best-effort public-trust guess from chain shape.

    - Matches a vendored public P-256 root issuer → public
    - Completes to a non-vendored self-signed root → private
    - Otherwise unknown (caller should leave Chrome undeterminable)
    """
    if chain is None:
        return None
    if chain.matches_vendored_p256_root_issuer:
        return True
    if (
        chain.chain_complete_to_root
        and chain.root is not None
        and chain.root.is_self_signed
        and not chain.matches_vendored_p256_root_issuer
    ):
        return False
    return None
