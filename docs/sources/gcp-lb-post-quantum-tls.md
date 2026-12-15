# Google Cloud load balancing — post-quantum TLS

- **Source URL:** https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls
- **Related:** https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts
- **Publisher:** Google Cloud
- **Retrieved:** 2026-12-10
- **Status:** primary

## Facts used by tlscliff

Post-quantum key exchange (`X25519MLKEM768` hybrid) is supported on frontend TLS for several Application and proxy Network load balancers.

- Enabled by default since October 2026 when no SSL policy is attached, or when the SSL policy does not defer PQ.
- An SSL policy may set `postQuantumKeyExchange` / `--post-quantum-key-exchange` to `DEFERRED` to delay PQ until October 2027.
- After October 2027, PQ key exchange is always enabled per the documented rollout.

## Use in tlscliff

Rule `gcp-ssl-pq-deferred`: match when an inventoried SSL policy explicitly sets post-quantum key exchange to `DEFERRED`.
