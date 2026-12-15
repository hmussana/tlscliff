# AWS ACM GetCertificate

- **Source URL:** https://docs.aws.amazon.com/acm/latest/APIReference/API_GetCertificate.html
- **Publisher:** Amazon Web Services
- **Retrieved:** 2026-12-09
- **Status:** primary API reference

## Facts used by tlscliff

`GetCertificate` returns:

- `Certificate` — the ACM leaf certificate (PEM)
- `CertificateChain` — certificates forming the chain of trust: the issuing CA and intermediate certificates of any other subordinate CAs

The API does not promise that the root is included in `CertificateChain`.

Errors relevant to scanning:

- `RequestInProgressException` — certificate request still in progress; tlscliff records the cert as not collected
- `ResourceNotFoundException` / `InvalidArnException` — coverage / collection errors

## Use in tlscliff

Chrome rule evaluation uses the parsed leaf + chain from `GetCertificate`, not `DescribeCertificate.Issuer` alone and not the leaf `KeyAlgorithm` alone.
