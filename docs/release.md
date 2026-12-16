# Release (published binary)

Goal: tag → CI builds OS binaries → GitHub Release with assets + checksums.

## Prerequisites

- Repo secrets: the default `GITHUB_TOKEN` is enough to publish the release
- Version in [`pyproject.toml`](../pyproject.toml) **and** [`src/tlscliff/__init__.py`](../src/tlscliff/__init__.py) matches the tag (`0.1.3` ↔ `v0.1.3`)
- Changelog entry for that version in [`CHANGELOG.md`](../CHANGELOG.md)

## Cut a release

```bash
# 1. Bump version + changelog, commit as yourself
git status
git commit -am "Release v0.1.3"

# 2. Tag and push (triggers .github/workflows/release.yml + docker.yml)
git tag -s -a v0.1.3 -m "tlscliff v0.1.3"
git push origin main
git push origin v0.1.3
```

CI builds:

| Runner | Asset name |
|---|---|
| `ubuntu-latest` | `tlscliff-linux-x86_64` (+ `.tar.gz`) |
| `windows-latest` | `tlscliff-windows-amd64.exe` (+ `.zip`) |

macOS assets are attached from a Mac after the release exists:

```bash
.venv/bin/python scripts/sync_share.py
.venv/bin/python scripts/build_binary.py --output dist/tlscliff
cp dist/tlscliff dist/tlscliff-darwin-arm64
tar -C dist -czf dist/tlscliff-darwin-arm64.tar.gz tlscliff-darwin-arm64
gh release upload v0.1.3 \
  dist/tlscliff-darwin-arm64 \
  dist/tlscliff-darwin-arm64.tar.gz \
  --clobber
# Rebuild SHA256SUMS from every asset, then upload it again with --clobber.
python scripts/update_homebrew_sha.py --tag v0.1.3
# push Formula/tlscliff.rb and bucket/tlscliff.json into hmussana/homebrew-tap
```

The workflow creates a GitHub Release for the tag, uploads the CI binaries, and attaches `SHA256SUMS`.

## Manual / local binary

```bash
make binary    # dist/tlscliff on the current OS (needs `python` on PATH)
```

## After release

1. Fill Homebrew / Scoop hashes: `python scripts/update_homebrew_sha.py --tag vX.Y.Z`
2. Sync `packaging/homebrew/tlscliff.rb` → `hmussana/homebrew-tap` `Formula/tlscliff.rb`
3. Sync `packaging/scoop/tlscliff.json` → `hmussana/homebrew-tap` `bucket/tlscliff.json`
4. Publish the Python package: `gh workflow run pypi.yml` (the Release workflow's token does not start it)
