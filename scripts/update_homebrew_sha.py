#!/usr/bin/env python3
"""Pull SHA256SUMS from a GitHub Release and patch packaging/homebrew/tlscliff.rb."""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMULA = ROOT / "packaging" / "homebrew" / "tlscliff.rb"
SCOOP = ROOT / "packaging" / "scoop" / "tlscliff.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=None, help="Release tag (default: v + formula version)")
    args = parser.parse_args()

    text = FORMULA.read_text(encoding="utf-8")
    version_match = re.search(r'version\s+"([^"]+)"', text)
    if not version_match:
        raise SystemExit("no version in formula")
    version = args.tag.lstrip("v") if args.tag else version_match.group(1)
    tag = args.tag if args.tag and args.tag.startswith("v") else f"v{version}"

    with tempfile.TemporaryDirectory() as tmp:
        subprocess.check_call(
            [
                "gh",
                "release",
                "download",
                tag,
                "--repo",
                "hmussana/tlscliff",
                "--pattern",
                "SHA256SUMS",
                "--dir",
                tmp,
                "--clobber",
            ],
        )
        sums = Path(tmp, "SHA256SUMS").read_text(encoding="utf-8")

    mapping: dict[str, str] = {}
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            mapping[parts[1]] = parts[0]

    text = re.sub(r'version\s+"[^"]+"', f'version "{version}"', text, count=1)
    replacements = {
        "tlscliff-darwin-arm64.tar.gz": "PLACEHOLDER_DARWIN_ARM64",
        "tlscliff-linux-x86_64.tar.gz": "PLACEHOLDER_LINUX_X86_64",
        "tlscliff-darwin-x86_64.tar.gz": "PLACEHOLDER_DARWIN_X86_64",
    }
    for asset, digest in mapping.items():
        text = re.sub(
            rf'(url "[^"]*{re.escape(asset)}"\n\s*sha256 )"([^"]+)"',
            rf'\1"{digest}"',
            text,
        )
        placeholder = replacements.get(asset)
        if placeholder:
            text = text.replace(placeholder, digest)

    FORMULA.write_text(text, encoding="utf-8")
    print(f"updated {FORMULA} for {tag}")

    if SCOOP.is_file() and "tlscliff-windows-amd64.exe" in mapping:
        scoop = SCOOP.read_text(encoding="utf-8")
        scoop = re.sub(r'"version":\s*"[^"]+"', f'"version": "{version}"', scoop, count=1)
        scoop = re.sub(
            r'"url":\s*"https://github.com/hmussana/tlscliff/releases/download/v[^/]+/tlscliff-windows-amd64.exe"',
            f'"url": "https://github.com/hmussana/tlscliff/releases/download/v{version}/tlscliff-windows-amd64.exe"',
            scoop,
        )
        scoop = re.sub(
            r'"hash":\s*"[^"]+"',
            f'"hash": "{mapping["tlscliff-windows-amd64.exe"]}"',
            scoop,
            count=1,
        )
        SCOOP.write_text(scoop, encoding="utf-8")
        print(f"updated {SCOOP}")

    for asset in (
        "tlscliff-darwin-arm64.tar.gz",
        "tlscliff-linux-x86_64.tar.gz",
        "tlscliff-windows-amd64.exe",
    ):
        if asset in mapping:
            print(f"  {asset}: {mapping[asset]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
