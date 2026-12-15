# Install

Pick one path. Prefer a **release binary** or **Docker** if you do not want a Python environment.

## Release binary

Assets are published on [GitHub Releases](https://github.com/hmussana/tlscliff/releases) as:

`tlscliff-<os>-<arch>` — e.g. `tlscliff-darwin-arm64`, `tlscliff-linux-x86_64`, `tlscliff-windows-amd64.exe`

### macOS

```bash
ARCH=$(uname -m)   # arm64 or x86_64
curl -fsSL -o tlscliff \
  "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-darwin-${ARCH}"
chmod +x tlscliff
sudo mv tlscliff /usr/local/bin/   # or: mkdir -p ~/bin && mv tlscliff ~/bin && export PATH="$HOME/bin:$PATH"
tlscliff --help
```

Gatekeeper: if macOS quarantines the download, clear it once you trust the release:

```bash
xattr -d com.apple.quarantine "$(command -v tlscliff)"
```

### Linux

```bash
ARCH=$(uname -m)   # x86_64 or aarch64
# release uses x86_64 / arm64 naming — map aarch64 → arm64
case "$ARCH" in aarch64) ARCH=arm64 ;; esac
curl -fsSL -o tlscliff \
  "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-linux-${ARCH}"
chmod +x tlscliff
sudo mv tlscliff /usr/local/bin/
tlscliff --help
```

### Windows (PowerShell)

```powershell
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
Invoke-WebRequest -Uri "https://github.com/hmussana/tlscliff/releases/latest/download/tlscliff-windows-$arch.exe" `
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
brew install tlscliff
tlscliff --help
```

Formula: [`packaging/homebrew/tlscliff.rb`](../packaging/homebrew/tlscliff.rb). Tap: `hmussana/homebrew-tap`.

## Scoop (Windows)

Manifest: [`packaging/scoop/tlscliff.json`](../packaging/scoop/tlscliff.json) (hash filled per release).

## Container (GHCR)

```bash
docker pull ghcr.io/hmussana/tlscliff:latest
docker run --rm ghcr.io/hmussana/tlscliff --help
```

## pipx / uv

Requires **Python 3.12+**.

```bash
# macOS (Homebrew Python) / Linux / Windows
pipx install tlscliff                 # from PyPI once published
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
