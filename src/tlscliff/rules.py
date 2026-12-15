"""YAML rule loader (data only; validates local_copy presence)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from tlscliff.models import Lifecycle
from tlscliff.paths import DATA_DIR, REPO_ROOT, RULES_DIR


@dataclass(frozen=True)
class RuleSource:
    url: str
    local_copy: str


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    lifecycle: Lifecycle
    effective_at: datetime | None
    resource_kinds: tuple[str, ...]
    check: str
    sources: tuple[RuleSource, ...]
    remediation: str
    providers: tuple[str, ...] = ()  # empty => all providers
    priority_note: str | None = None
    raw: dict[str, Any] | None = None


class RuleLoadError(ValueError):
    pass


def _parse_effective_at(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise RuleLoadError(f"effective_at must be ISO string or null, got {type(value)}")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_rule_file(path: Path, *, repo_root: Path | None = None) -> Rule:
    root = repo_root or REPO_ROOT
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RuleLoadError(f"{path}: root must be a mapping")

    sources_raw = data.get("sources") or []
    sources: list[RuleSource] = []
    for s in sources_raw:
        local = s["local_copy"]
        local_path = root / local
        if not local_path.is_file():
            raise RuleLoadError(
                f"{path}: missing local_copy for source {s.get('url')}: {local}"
            )
        sources.append(RuleSource(url=s["url"], local_copy=local))

    lifecycle = Lifecycle(data["lifecycle"])
    return Rule(
        id=data["id"],
        title=data["title"],
        lifecycle=lifecycle,
        effective_at=_parse_effective_at(data.get("effective_at")),
        resource_kinds=tuple(data.get("resource_kinds") or []),
        check=data["check"],
        sources=tuple(sources),
        remediation=(data.get("remediation") or "").strip(),
        providers=tuple(data.get("providers") or []),
        priority_note=(data.get("priority_note") or None),
        raw=data,
    )


def load_rules(rules_dir: Path | None = None, *, repo_root: Path | None = None) -> list[Rule]:
    directory = rules_dir or RULES_DIR
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yml")):
        rules.append(load_rule_file(path, repo_root=repo_root))
    return rules


def load_elb_pq_policies(data_dir: Path | None = None) -> set[str]:
    path = (data_dir or DATA_DIR) / "elb_pq_policies.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return set(data.get("listener_selectable_pq_policies") or [])


def reported_lifecycle(rule: Rule, clock: datetime) -> Lifecycle:
    """announced becomes enforced when clock is at/after effective_at."""
    if rule.lifecycle == Lifecycle.SIGNAL:
        return Lifecycle.SIGNAL
    if rule.lifecycle == Lifecycle.ENFORCED:
        return Lifecycle.ENFORCED
    if rule.effective_at is not None and clock >= rule.effective_at:
        return Lifecycle.ENFORCED
    return Lifecycle.ANNOUNCED
