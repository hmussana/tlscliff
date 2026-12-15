# Keeping HTTPS Connections Safe in Chrome

- **Source URL:** https://blog.google/security/keeping-https-connections-safe-in-chrome/
- **Publisher:** Chrome Security Team / Google
- **Date:** 2026-12-03
- **Retrieved:** 2026-12-09
- **Status:** primary

## Excerpt

As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1). Websites whose certificates chain to a P-256 CA will need a new certificate to stay trusted by default in Chrome. After that date, Chrome will display a full-page interstitial to users visiting sites using TLS certificates that chain to an ECDSA P-256 CA.

Operators should check whether any certificate in the chain has an ECDSA P-256 CA key and obtain a replacement before March 15, 2027. Chrome also encourages migration of server leaf keys away from ECDSA P-256 and adoption of hybrid ML-KEM key agreement (X25519MLKEM768).

## Use in tlscliff

Corroborates the CCADB announcement for rule `chrome-p256-ca-distrust`. Leaf-key migration advice is inventory context only in v0.1 (not a separate enforced rule).
