#!/usr/bin/env python3
"""Build a one-file ``tlscliff`` CLI with PyInstaller (packaging only)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHARE = ROOT / "src" / "tlscliff" / "share"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "dist" / "tlscliff"))
    args = parser.parse_args()

    subprocess.check_call([sys.executable, str(ROOT / "scripts" / "sync_share.py")])
    if not (SHARE / "rules").is_dir():
        print("share/ missing after sync", file=sys.stderr)
        return 1

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "pyinstaller>=6"]
        )

    sep = ";" if os.name == "nt" else ":"
    add_data = f"{SHARE}{sep}share"
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        out_path.name,
        "--distpath",
        str(out_path.parent),
        "--workpath",
        str(ROOT / "build" / "pyinstaller"),
        "--specpath",
        str(ROOT / "build"),
        f"--add-data={add_data}",
        "--hidden-import=tlscliff",
        "--hidden-import=tlscliff.cli",
        "--collect-all=cryptography",
        "--collect-all=boto3",
        "--collect-all=botocore",
        str(ROOT / "src" / "tlscliff" / "__main__.py"),
    ]
    print(" ".join(cmd))
    subprocess.check_call(cmd)
    print(f"binary: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
