<p align="center">
  <img src="https://raw.githubusercontent.com/hmussana/tlscliff/main/assets/banner.png" alt="tlscliff. Find what breaks before the date. 15 March 2027." width="900" />
</p>

# tlscliff

**Find cloud certificates and TLS policies that will break on hard crypto dates — before the date hits.**

Read-only inventory + evaluation for **AWS**, **Azure**, and **GCP**. Dry-run by default. No host probing. No remediation.

<p align="center">
  <img src="https://raw.githubusercontent.com/hmussana/tlscliff/main/assets/demo.gif" alt="tlscliff CLI: help, dry-run scan, eval" width="900" />
</p>

```bash
tlscliff aws scan --regions eu-central-1 --execute -o inventory.json
tlscliff aws eval --inventory inventory.json
```

## Why this exists

Cloud estates still carry classical crypto that browsers and load balancers are phasing out. tlscliff maps your inventory against **dated** and **signal** rules backed by primary sources:

| Deadline / signal | What tlscliff checks | Primary source |
|---|---|---|
| **2027-03-15** — Chrome distrust of ECDSA P-256 CAs | Cert chains with a P-256 CA (any cloud) | [CCADB](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) · [Chrome blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/) |
| ALB/NLB hybrid PQ TLS policies | Listener not on a documented PQ policy (console defaults to one; CLI / CloudFormation / CDK still default to `ELBSecurityPolicy-2016-08`) | [AWS ALB SSL policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) · [PQ announcement](https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls/) |
| Azure Front Door key exchange | Custom domain without hybrid PQ KX | [Front Door TLS KX](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
| **2027-10** — GCP PQ deferral ends | SSL policy still `DEFERRED` | [GCP post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls) |

Local copies live under [`docs/sources/`](docs/sources/). Outcomes are `match` / `no_match` / `not_applicable` / **`undeterminable`** — missing facts never silently pass.

## Install

| Method | macOS | Linux | Windows |
|---|:---:|:---:|:---:|
| [Release binary](docs/install.md#release-binary) | ✓ | ✓ | ✓ |
| [Homebrew](docs/install.md#homebrew) | ✓ | ✓ | — |
| [Scoop](docs/install.md#scoop-windows) | — | — | ✓ |
| [GHCR](docs/install.md#container-ghcr) | ✓ | ✓ | ✓ |
| [pipx / uv](docs/install.md#pipx--uv) | ✓ | ✓ | ✓ |
| [Docker](docs/install.md#docker) | ✓ | ✓ | ✓ |
| [Build from source](docs/install.md#from-source) | ✓ | ✓ | ✓ |

Published binaries are Apple silicon, Linux x86_64, and Windows x64.

**Quickest today** (Apple silicon):

```bash
curl -fsSL -o tlscliff "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-darwin-arm64"
chmod +x tlscliff && sudo mv tlscliff /usr/local/bin/
tlscliff --help
```

Linux x86_64, Windows x64, Homebrew, and Scoop: **[docs/install.md](docs/install.md)**.

Azure / GCP SDKs are optional: `pip install 'tlscliff[az]'`, `'tlscliff[gcp]'`, or `'tlscliff[all]'`. The release binary covers the core CLI (AWS deps bundled); use pipx/Docker for az/gcp extras until those land in the binary.

## Usage

```bash
# Dry-run (default) — prints the planned API calls, contacts nothing
tlscliff aws scan --regions eu-west-1

# Live read-only scan + evaluate
tlscliff aws scan --regions eu-west-1 --execute -o inventory.json
tlscliff aws eval --inventory inventory.json --format markdown

tlscliff az scan --execute -o az.json && tlscliff az eval --inventory az.json
tlscliff gcp scan --project my-proj --locations global --execute -o gcp.json
tlscliff gcp eval --inventory gcp.json
```

`eval` prints a **readiness** summary first (`READY` / `AT_RISK` / `UNKNOWN` / `SIGNALS_ONLY`) with metrics like `1/1 certs need attention`. Exit codes for dated rules: `0` clean · `1` announced/enforced match · `2` undeterminable (also used for scan/usage errors). The PQ checks (ALB/NLB, Azure Front Door) count toward the exit code only with `--strict-signals`.

```bash
tlscliff aws eval --inventory inventory.json                 # terminal summary
tlscliff aws eval --inventory inventory.json -o report        # writes report.md
tlscliff aws eval --inventory inventory.json --format json -o report
tlscliff aws eval --inventory inventory.json --format xml -o report
```

Least-privilege: [`iam/readonly.json`](iam/readonly.json) · [`iam/az/`](iam/az/readonly.md) · [`iam/gcp/`](iam/gcp/readonly.md). Account IDs are aliased (`acct_N`) unless `--include-account-ids`.

## Docs

| Doc | Purpose |
|---|---|
| [install.md](docs/install.md) | macOS / Linux / Windows install |
| [release.md](docs/release.md) | Tag → GitHub Release binary |
| [packaging.md](docs/packaging.md) | Homebrew / PyPI / Scoop / GHCR |
| [brand.md](docs/brand.md) | Palette + mark |
| [CHANGELOG.md](CHANGELOG.md) | What shipped |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

## Develop

```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

`NO_COLOR=1` disables CLI colour. Brand tokens: ink `#12141A` · paper `#F2EDE6` · copper `#C45C26` · signal `#2F6F6A`.
