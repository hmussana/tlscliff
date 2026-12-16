# Changelog

## 0.1.4 — 2026-12-16

- Ship the Chrome Root Store and classify Azure/GCP chains against it. An unrecognised self-signed root is undeterminable, never private (fixes the silent Chrome-rule pass for P-256 CAs under roots like GTS Root R4).
- AWS PQ source notes and README: console defaults to a PQ listener policy; CLI / CloudFormation / CDK still default to `ELBSecurityPolicy-2016-08`.
- README exit-code wording: PQ signal rules affect exit only with `--strict-signals`.
- Tests: WE1-shaped silent-pass regression (Azure + GCP), real GTS Root R4 MATCH, explicit public/private trust, ACM PRIVATE vs IMPORTED, exit-code contract, banner wordmark.

## 0.1.3 — 2026-12-16

- Published builds show the tlscliff terminal banner.
- Install docs list the binaries that exist, and include Homebrew trust and the Scoop bucket.

## 0.1.2 — 2026-12-16

- README images use public URLs so the PyPI page can load the banner and the demo.

## 0.1.1 — 2026-12-10

- The project is named **tlscliff**. The mark is unchanged.
- Readiness summary + JSON/XML/Markdown exports.
- Azure Key Vault full-chain via Secrets Get; public-trust inference.
- GCP Target HTTPS/SSL proxy attachment; regional SSL policies via `--locations`.
- Packaging: Homebrew tap formula, Scoop manifest, GHCR + PyPI workflows.
- Eval `--format` names the `-o` file and rejects a suffix that belongs to another format.

## 0.1.0 — 2026-12-10

- Initial multi-cloud CLI (`aws` / `az` / `gcp`), dry-run default, brand colours.
- Rules: Chrome P-256 CA; ALB PQ signal; Azure Front Door PQ KX; GCP SSL `DEFERRED`.
- Docker / one-file binary / GitHub Release assets.
