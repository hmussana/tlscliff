# Packaging

| Channel | Status | Install |
|---|---|---|
| **GitHub Releases** | Ready | See [install.md](install.md) |
| **Homebrew** | Formula in this repo | `brew tap hmussana/tap && brew install tlscliff` |
| **PyPI** | Workflow ready | `pipx install tlscliff` after trusted publishing is configured |
| **Scoop** | Manifest ready | `packaging/scoop/tlscliff.json` |
| **GHCR** | Workflow on tag | `docker pull ghcr.io/hmussana/tlscliff:0.1.1` |

## Homebrew tap

Formula source of truth in this repo: [`packaging/homebrew/tlscliff.rb`](../packaging/homebrew/tlscliff.rb).

After each release:

```bash
python scripts/update_homebrew_sha.py --tag v0.1.1
# copy into the tap repo Formula/tlscliff.rb and push
```

Install:

```bash
brew tap hmussana/tap
brew install tlscliff
```

## PyPI

Workflow: `.github/workflows/pypi.yml` (OIDC trusted publishing). On pypi.org, add a trusted publisher for GitHub owner `hmussana`, repository `tlscliff`, workflow `pypi.yml`, environment `pypi`.

## Scoop

Manifest: [`packaging/scoop/tlscliff.json`](../packaging/scoop/tlscliff.json). Hash is filled by `scripts/update_homebrew_sha.py` after a Windows release asset exists.

## GHCR

Workflow: `.github/workflows/docker.yml` pushes `ghcr.io/hmussana/tlscliff` on version tags.

## Versioning

SemVer. Tag `vMAJOR.MINOR.PATCH`. Changelog is the source of release notes.
