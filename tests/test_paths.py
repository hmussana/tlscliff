from __future__ import annotations

from pathlib import Path

from tlscliff.paths import (
    CHROME_ROOT_STORE_DIR,
    DATA_DIR,
    IAM_POLICY_PATH,
    REPO_ROOT,
    RULES_DIR,
    VENDORED_ROOTS_DIR,
    find_repo_root,
)


def test_find_repo_root_has_expected_layout() -> None:
    root = find_repo_root()
    assert root == REPO_ROOT
    assert RULES_DIR.is_dir()
    assert DATA_DIR.is_dir()
    assert IAM_POLICY_PATH.is_file()
    assert VENDORED_ROOTS_DIR.is_dir()
    assert CHROME_ROOT_STORE_DIR.is_dir()
    assert (CHROME_ROOT_STORE_DIR / "roots.pem").is_file()
    assert (RULES_DIR / "chrome-p256-ca-distrust.yml").is_file()


def test_find_repo_root_from_nested_package_path() -> None:
    # Import path resolution must survive being called again (cached)
    assert find_repo_root() == Path(REPO_ROOT)
