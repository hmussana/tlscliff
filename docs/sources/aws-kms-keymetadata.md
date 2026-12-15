# AWS KMS KeyMetadata / KeySpec

- **Source URLs:**
  - https://docs.aws.amazon.com/kms/latest/APIReference/API_KeyMetadata.html
  - https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html
  - https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html
- **Publisher:** Amazon Web Services
- **Retrieved:** 2026-12-09
- **Status:** primary

## Facts used by tlscliff

`KeySpec` values include classical and post-quantum options, among them:

- `ECC_NIST_P256`, `ECC_NIST_P384`, `ECC_NIST_P521`, `ECC_NIST_EDWARDS25519`
- `RSA_2048`, `RSA_3072`, `RSA_4096`
- `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`
- `ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`

`DescribeKey` is documented as generally non-mutating, with an important exception: describing a predefined AWS alias with no key id can cause AWS to associate/create an AWS managed key. tlscliff therefore calls `DescribeKey` only with key ids returned by `ListKeys`.

## Use in tlscliff

KMS keys are inventoried in v0.1. There is no enforced KMS finding until a dated primary rule is added.
