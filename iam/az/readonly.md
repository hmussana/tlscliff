# Azure read-only permissions for `tlscliff az scan --execute`

Assign a custom role (or equivalent Graph/RBAC grants) with at least:

## Control plane

- `Microsoft.KeyVault/vaults/read`
- `Microsoft.KeyVault/vaults/secrets/read`
- `Microsoft.Network/applicationGateways/read`
- `Microsoft.Cdn/profiles/read`
- `Microsoft.Cdn/profiles/customdomains/read` (and AFD equivalents under `Microsoft.Cdn/profiles/*/afdCustomDomains/read` when using AFD)

## Data plane (Key Vault)

- Certificates: Get, List
- Secrets: Get, List — **required** to load the full PKCS#12/PEM chain for Chrome P-256 CA evaluation (`cer` alone is leaf-only)
- Keys: Get, List

No write, delete, purge, or crypto operation permissions (`unwrap`, `sign`, etc.) are required.

Use a user-assigned managed identity or service principal with **DefaultAzureCredential**-compatible login. Prefer subscription-scoped assignment limited to the subscriptions you own.
