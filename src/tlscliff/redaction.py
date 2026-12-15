"""Account / subscription / project aliasing for share-safe reports."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# AWS account IDs are 12 digits in ARNs.
ACCOUNT_IN_ARN = re.compile(
    r"(arn:aws(?:-cn|-us-gov)?:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:|/)"
)
BARE_ACCOUNT = re.compile(r"\b(\d{12})\b")
# Azure subscription GUIDs in resource IDs
AZURE_SUB = re.compile(
    r"(?i)(/subscriptions/)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
# GCP project id segment in resource names
GCP_PROJECT = re.compile(r"(projects/)([a-z0-9][a-z0-9-]{0,28}[a-z0-9]|[a-z0-9])(/)")


class AccountAliaser:
    """Maps cloud account identifiers to stable aliases (acct_N)."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self._id_to_alias: dict[str, str] = dict(mapping or {})
        self._alias_to_id: dict[str, str] = {v: k for k, v in self._id_to_alias.items()}

    @classmethod
    def load(cls, path: Path) -> AccountAliaser:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            return cls(data.get("id_to_alias") or {})
        return cls()

    def save(self, path: Path) -> None:
        path.write_text(
            json.dumps({"id_to_alias": self._id_to_alias}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def alias_for(self, account_id: str) -> str:
        if account_id not in self._id_to_alias:
            alias = f"acct_{len(self._id_to_alias) + 1}"
            self._id_to_alias[account_id] = alias
            self._alias_to_id[alias] = account_id
        return self._id_to_alias[account_id]

    def redact_text(self, text: str) -> str:
        def repl_arn(m: re.Match[str]) -> str:
            return f"{m.group(1)}{self.alias_for(m.group(2))}{m.group(3)}"

        text = ACCOUNT_IN_ARN.sub(repl_arn, text)

        def repl_az(m: re.Match[str]) -> str:
            return f"{m.group(1)}{self.alias_for(m.group(2).lower())}"

        text = AZURE_SUB.sub(repl_az, text)

        def repl_gcp(m: re.Match[str]) -> str:
            return f"{m.group(1)}{self.alias_for(m.group(2))}{m.group(3)}"

        text = GCP_PROJECT.sub(repl_gcp, text)

        def repl_bare(m: re.Match[str]) -> str:
            return self.alias_for(m.group(1))

        return BARE_ACCOUNT.sub(repl_bare, text)

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj
