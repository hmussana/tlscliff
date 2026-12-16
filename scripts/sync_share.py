#!/usr/bin/env python3
"""Copy repo-root data into src/tlscliff/share for wheel installs."""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHARE = ROOT / "src" / "tlscliff" / "share"


def main() -> None:
    if SHARE.exists():
        shutil.rmtree(SHARE)
    SHARE.mkdir(parents=True)
    for name in ("rules", "data", "iam"):
        shutil.copytree(ROOT / name, SHARE / name)
    docs = SHARE / "docs"
    docs.mkdir()
    shutil.copytree(ROOT / "docs" / "sources", docs / "sources")
    shutil.copytree(ROOT / "docs" / "vendored-roots", docs / "vendored-roots")
    shutil.copytree(ROOT / "docs" / "chrome-root-store", docs / "chrome-root-store")
    schemas = ROOT / "docs" / "schemas"
    if schemas.is_dir():
        shutil.copytree(schemas, docs / "schemas")
    print(f"synced -> {SHARE}")


if __name__ == "__main__":
    main()
