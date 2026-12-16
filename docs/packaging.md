# Packaging

| Channel | Status | Install |
|---|---|---|
| **GitHub Releases** | Ready | See [install.md](install.md) |
| **Homebrew** | Public tap | `brew tap hmussana/tap && brew trust hmussana/tap && brew install tlscliff` |
| **PyPI** | Published | `pipx install tlscliff` |
| **Scoop** | Manifest in the tap | `scoop bucket add hmussana https://github.com/hmussana/homebrew-tap` then `scoop install tlscliff` |
| **GHCR** | Published on tag | `docker pull ghcr.io/hmussana/tlscliff:latest` |

## Homebrew tap

Formula source of truth in this repo: [`packaging/homebrew/tlscliff.rb`](../packaging/homebrew/tlscliff.rb).

After each release:

```bash
python scripts/update_homebrew_sha.py --tag v0.1.4
# copy Formula/tlscliff.rb and bucket/tlscliff.json into hmussana/homebrew-tap and push
```

Install:

```bash
brew tap hmussana/tap
brew trust hmussana/tap
brew install tlscliff
```

## PyPI

Workflow: `.github/workflows/pypi.yml` (OIDC trusted publishing, environment `pypi`). A release created by the Release workflow does not start this workflow; run it with `gh workflow run pypi.yml` after the version is on `main`.

## Scoop

Manifest: [`packaging/scoop/tlscliff.json`](../packaging/scoop/tlscliff.json). Hash is filled by `scripts/update_homebrew_sha.py`. Publish that file as `bucket/tlscliff.json` in the tap so this works:

```powershell
scoop bucket add hmussana https://github.com/hmussana/homebrew-tap
scoop install tlscliff
```

## GHCR

Workflow: `.github/workflows/docker.yml` pushes `ghcr.io/hmussana/tlscliff` on version tags.

## Versioning

SemVer. Tag `vMAJOR.MINOR.PATCH`. Changelog is the source of release notes.
