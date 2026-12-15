# Security policies for Application Load Balancers

- **Source URL:** https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
- **Publisher:** Amazon Web Services
- **Retrieved:** 2026-12-09
- **Status:** primary

## Facts used by tlscliff

Security policies whose names contain `PQ` offer hybrid post-quantum key exchange (ML-KEM) alongside classical groups. Examples documented for listener use include:

- `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`
- `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`
- `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`
- `ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09`
- `ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09`
- `ELBSecurityPolicy-TLS13-1-0-PQ-2025-09`
- FIPS variants with `FIPS-PQ` in the name (e.g. `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`)

Console default for new HTTPS listeners is documented as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`. CLI / CloudFormation / CDK default is documented as `ELBSecurityPolicy-2016-08`.

AWS recommends implementing a PQ-TLS policy such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` or `ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`. Hybrid PQ key exchange applies on TLS 1.3 connections; TLS 1.2 on a PQ policy uses classical key exchange.

`ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07` is documented as backend-only (not selectable for a listener).

## Use in tlscliff

Rule `elb-pq-security-policy` is a `signal`: match when an HTTPS listener’s `SslPolicy` is not in the vendored listener-selectable PQ policy list. It does not change the default `eval` exit code unless `--strict-signals` is set.
