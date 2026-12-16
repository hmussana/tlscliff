"""Resolve paths to rules, sources, roots, and IAM policy."""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path


def _looks_like_root(path: Path) -> bool:
    return (
        (path / "rules").is_dir()
        and (path / "data").is_dir()
        and (path / "iam" / "readonly.json").is_file()
        and (path / "docs" / "vendored-roots").is_dir()
        and (path / "docs" / "chrome-root-store").is_dir()
    )


def _meipass() -> Path | None:
    """PyInstaller one-file/one-dir extraction directory, if frozen."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS"))
    return None


@lru_cache(maxsize=1)
def find_repo_root() -> Path:
    """Locate project data root.

    Order: PyInstaller bundle, repo checkout walk-up, then ``tlscliff/share``.
    """
    meipass = _meipass()
    if meipass is not None:
        for candidate in (meipass / "share", meipass):
            if _looks_like_root(candidate):
                return candidate

    here = Path(__file__).resolve().parent
    for candidate in [here, *here.parents]:
        if _looks_like_root(candidate):
            return candidate

    bundled = here / "share"
    if _looks_like_root(bundled):
        return bundled

    raise RuntimeError(
        "Cannot locate tlscliff data (rules/, data/, iam/, docs/vendored-roots, "
        "docs/chrome-root-store)."
    )


def repo_path(*parts: str) -> Path:
    return find_repo_root().joinpath(*parts)


REPO_ROOT = find_repo_root()
RULES_DIR = REPO_ROOT / "rules"
SOURCES_DIR = REPO_ROOT / "docs" / "sources"
VENDORED_ROOTS_DIR = REPO_ROOT / "docs" / "vendored-roots"
CHROME_ROOT_STORE_DIR = REPO_ROOT / "docs" / "chrome-root-store"
DATA_DIR = REPO_ROOT / "data"
IAM_POLICY_PATH = REPO_ROOT / "iam" / "readonly.json"
CYCLONEDX_SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "bom-1.5.schema.json"
