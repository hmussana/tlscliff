from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tlscliff.rules import RuleLoadError, load_rule_file, load_rules


def test_all_shipped_rules_have_local_sources(repo_root: Path) -> None:
    rules = load_rules(repo_root / "rules", repo_root=repo_root)
    assert {r.id for r in rules} >= {"chrome-p256-ca-distrust", "elb-pq-security-policy"}
    for rule in rules:
        for src in rule.sources:
            assert (repo_root / src.local_copy).is_file()


def test_loader_rejects_missing_local_copy(tmp_path: Path, repo_root: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    bad = {
        "id": "broken",
        "title": "Broken",
        "lifecycle": "signal",
        "effective_at": None,
        "resource_kinds": ["elb_listener"],
        "check": "elb_pq_policy",
        "sources": [
            {
                "url": "https://example.invalid",
                "local_copy": "docs/sources/does-not-exist.md",
            }
        ],
        "remediation": "n/a",
    }
    path = rules_dir / "broken.yml"
    path.write_text(yaml.safe_dump(bad), encoding="utf-8")
    with pytest.raises(RuleLoadError, match="missing local_copy"):
        load_rule_file(path, repo_root=repo_root)
