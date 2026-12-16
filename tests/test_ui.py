from __future__ import annotations

from tlscliff.ui import (
    COPPER,
    INK,
    SIGNAL,
    DryRunPlan,
    DryRunStep,
    banner,
    print_dry_run,
    use_color,
)


def test_brand_tokens() -> None:
    assert INK.startswith("#")
    assert COPPER == "#C45C26"
    assert SIGNAL == "#2F6F6A"


def test_no_color_env(monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    assert use_color() is False


def test_force_color_overrides_nontty(monkeypatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert use_color() is True


def test_plain_banner_is_tlscliff(monkeypatch, capsys) -> None:
    import tlscliff.ui as ui

    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    ui._console = None
    banner("aws")
    out = capsys.readouterr().out
    assert "tlscliff aws" in out
    assert "tlscliff" in out


def test_colored_banner_spells_tlscliff(monkeypatch, capsys) -> None:
    import re

    import tlscliff.ui as ui

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    ui._console = None
    banner("aws")
    out = capsys.readouterr().out
    plain = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
    assert "tls" in plain and "cliff" in plain
    assert "aws" in plain


def test_dry_run_plain_is_structured(monkeypatch, capsys) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    plan = DryRunPlan(
        provider="aws",
        title="tlscliff aws scan dry-run (no AWS clients will be created)",
        meta=[("Regions", "eu-central-1")],
        steps=[DryRunStep("acm", "ListCertificates", "eu-central-1")],
        next_step="Pass --execute to contact AWS (read-only).",
    )
    print_dry_run(plan)
    out = capsys.readouterr().out
    assert "dry-run" in out
    assert "acm: ListCertificates" in out
    assert "scope: eu-central-1" in out
