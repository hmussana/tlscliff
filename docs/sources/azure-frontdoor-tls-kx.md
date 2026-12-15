# Azure Front Door TLS key exchange policy

- **Source URL:** https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy
- **Publisher:** Microsoft
- **Retrieved:** 2026-12-10
- **Status:** primary (product docs)

## Facts used by tlscliff

Azure Front Door Standard and Premium support TLS key exchange policies that can include hybrid post-quantum groups:

- `X25519MLKEM768`
- `SecP256r1MLKEM768`
- `SecP384r1MLKEM1024`

Policy behaviour (as of this retrieval):

- **Standard** (default) — includes hybrid PQ groups alongside classical groups.
- **Enhanced** — always includes hybrid PQ (`SecP256r1MLKEM768`); drops `X25519` classical.
- **Custom** — operator-selected groups; may include or exclude hybrid PQ.

Hybrid groups apply on TLS 1.3 connections.

Application Gateway TLS policies document cipher suites and protocol versions but not hybrid PQ key-exchange groups. tlscliff inventories App Gateway SSL policy names but does not encode a PQ signal for them without a primary source that names PQ settings.

## Use in tlscliff

Rule `azure-frontdoor-pq-kx` (`signal`): match when a Front Door custom-domain key exchange policy is custom/enumerated without any documented hybrid PQ group. Standard and Enhanced are `no_match`.
