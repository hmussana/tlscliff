# GCP read-only permissions for `tlscliff gcp scan --execute`

Grant a custom role (or use Viewer plus the extras below) including:

## Global

- `compute.sslCertificates.list`
- `compute.sslCertificates.get`
- `compute.sslPolicies.list`
- `compute.sslPolicies.get`
- `compute.targetHttpsProxies.list`
- `compute.targetSslProxies.list`

## Regional (when `--locations` includes regions)

- `compute.regionSslPolicies.list`
- `compute.regionSslPolicies.get`
- `compute.regionTargetHttpsProxies.list`

## Other

- `certificatemanager.certs.list`
- `certificatemanager.certs.get`
- `cloudkms.keyRings.list`
- `cloudkms.cryptoKeys.list`
- `cloudkms.cryptoKeys.get`

Target HTTPS/SSL proxy list permissions are required so DEFERRED SSL policies are only flagged when attached to edge proxies. Pass the regions you care about via `--locations` (plus `global` if needed) so regional SSL policies and Certificate Manager certs are included.

No encrypt/decrypt/sign permissions are required. Scope to projects you own. Application Default Credentials (`gcloud auth application-default login` or workload identity) is used when `--execute` is set.
