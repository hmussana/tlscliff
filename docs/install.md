# Install

Pick one path. Prefer a **release binary** or **Docker** if you do not want a Python environment.

## Release binary

Assets are published on [GitHub Releases](https://github.com/hmussana/tlscliff/releases) as:

Published assets are `tlscliff-darwin-arm64`, `tlscliff-linux-x86_64`, and `tlscliff-windows-amd64.exe`.

### macOS

Apple silicon only.

```bash
curl -fsSL -o tlscliff \
  "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-darwin-arm64"
chmod +x tlscliff
sudo mv tlscliff /usr/local/bin/   # or: mkdir -p ~/bin && mv tlscliff ~/bin && export PATH="$HOME/bin:$PATH"
tlscliff --help
```

Gatekeeper: if macOS quarantines the download, clear it once you trust the release:

```bash
xattr -d com.apple.quarantine "$(command -v tlscliff)"
```

### Linux

x86_64 only.

```bash
curl -fsSL -o tlscliff \
  "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-linux-x86_64"
chmod +x tlscliff
sudo mv tlscliff /usr/local/bin/
tlscliff --help
```

### Windows (PowerShell)

Windows x64.

```powershell
Invoke-WebRequest -Uri "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-windows-amd64.exe" `
  -OutFile "$env:LOCALAPPDATA\tlscliff.exe"
# Add %LOCALAPPDATA% to PATH, or:
& "$env:LOCALAPPDATA\tlscliff.exe" --help
```

Verify checksums when a `SHA256SUMS` file is attached to the release:

```bash
# macOS / Linux
shasum -a 256 -c SHA256SUMS --ignore-missing
```

## Homebrew

```bash
brew tap hmussana/tap
brew trust hmussana/tap
brew install tlscliff
tlscliff --help
```

Homebrew requires the trust step before it will install from a third-party tap. The formula is Apple silicon and Linux x86_64.

Formula: [`packaging/homebrew/tlscliff.rb`](../packaging/homebrew/tlscliff.rb). Tap: `hmussana/homebrew-tap`.

## Scoop (Windows)

```powershell
scoop bucket add hmussana https://github.com/hmussana/homebrew-tap
scoop install tlscliff
```

Manifest source: [`packaging/scoop/tlscliff.json`](../packaging/scoop/tlscliff.json), published as `bucket/tlscliff.json` in the tap.

## Container (GHCR)

```bash
docker pull ghcr.io/hmussana/tlscliff:latest
docker run --rm ghcr.io/hmussana/tlscliff --help
```

## pipx / uv

Requires **Python 3.12+**.

```bash
# macOS (Homebrew Python) / Linux / Windows
pipx install tlscliff
# or from a local clone:
pipx install .
# or:
uv tool install .
```

Extras:

```bash
pipx install 'tlscliff[all]'          # aws + az + gcp SDKs
# from clone:
pipx install '.[all]'
```

## Docker

Works the same on macOS, Linux, and Windows (Docker Desktop).

```bash
docker build -t tlscliff .
docker run --rm tlscliff --help

# AWS example (mount credentials + cwd)
docker run --rm \
  -v "$HOME/.aws:/root/.aws:ro" \
  -v "$PWD:/work" -w /work \
  -e AWS_PROFILE=your-profile \
  tlscliff aws scan --regions eu-central-1 --execute -o inventory.json
```

## From source

```bash
git clone https://github.com/hmussana/tlscliff.git
cd tlscliff
python3 -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows:
# .venv\Scripts\activate
pip install -e ".[dev]"
tlscliff --help
pytest -q
```

Local one-file binary (needs PyInstaller):

```bash
make binary          # → dist/tlscliff
./dist/tlscliff --help
```
