"""Terminal branding and structured colored output for tlscliff."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any

# Brand tokens (docs/brand.md)
INK = "#12141A"
PAPER = "#F2EDE6"
COPPER = "#C45C26"
SIGNAL = "#2F6F6A"
WARN = "#B08900"
MUTE = "#6B6560"

try:
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
    from rich.theme import Theme

    _THEME = Theme(
        {
            "brand": f"bold {COPPER}",
            "ok": SIGNAL,
            "match": f"bold {COPPER}",
            "warn": WARN,
            "mute": MUTE,
            "paper": PAPER,
        }
    )
    _RICH = True
except ImportError:  # pragma: no cover
    Console = None  # type: ignore[misc, assignment]
    Group = None  # type: ignore[misc, assignment]
    Panel = None  # type: ignore[misc, assignment]
    Rule = None  # type: ignore[misc, assignment]
    Table = None  # type: ignore[misc, assignment]
    Text = None  # type: ignore[misc, assignment]
    _RICH = False

_console: Any = None


def _force_color_env() -> bool:
    """True when the user/tooling explicitly asks for color (e.g. VHS demos)."""
    force = os.environ.get("FORCE_COLOR")
    if force not in (None, "", "0"):
        return True
    return os.environ.get("CLICOLOR_FORCE") == "1"


def _make_console() -> Any:
    assert Console is not None
    # Build after env is known so NO_COLOR / FORCE_COLOR are respected.
    # force_terminal keeps ANSI on under ttyd/VHS even when detection is flaky.
    force = use_color()
    return Console(
        theme=_THEME,
        highlight=False,
        soft_wrap=True,
        force_terminal=True if force else None,
        color_system="truecolor" if force else "auto",
    )


def get_console() -> Any:
    global _console
    if not _RICH:
        return None
    if _console is None:
        _console = _make_console()
    return _console


class _ConsoleProxy:
    """Lazy Rich console so import-time NO_COLOR does not freeze color_system=None."""

    def __getattr__(self, name: str) -> Any:
        c = get_console()
        if c is None:
            raise RuntimeError("rich is not available")
        return getattr(c, name)


console = _ConsoleProxy()


@dataclass(frozen=True)
class DryRunStep:
    service: str
    operations: str
    scope: str


@dataclass
class DryRunPlan:
    provider: str
    title: str
    meta: list[tuple[str, str]] = field(default_factory=list)
    steps: list[DryRunStep] = field(default_factory=list)
    footnotes: list[str] = field(default_factory=list)
    next_step: str = "Pass --execute for a live read-only scan."

    def plain(self) -> str:
        lines = [self.title, ""]
        for label, value in self.meta:
            lines.append(f"{label}: {value}")
        lines.append(self.next_step)
        lines.append("")
        for step in self.steps:
            lines.append(f"- {step.service}: {step.operations}")
            lines.append(f"  scope: {step.scope}")
        if self.footnotes:
            lines.append("")
            for note in self.footnotes:
                lines.append(note)
        lines.append("")
        return "\n".join(lines)


def use_color() -> bool:
    if not _RICH:
        return False
    # NO_COLOR wins when set to any non-empty value (https://no-color.org).
    if os.environ.get("NO_COLOR"):
        return False
    if _force_color_env():
        return True
    return bool(sys.stdout.isatty())


def banner(cloud: str | None = None) -> None:
    """Print a small brand line before command output."""
    if not use_color():
        label = f"tlscliff {cloud}" if cloud else "tlscliff"
        print(label)
        return
    c = get_console()
    assert c is not None and Text is not None and Panel is not None
    title = Text()
    title.append("tls", style="paper")
    title.append("cliff", style="brand")
    if cloud:
        title.append("  ", style="mute")
        title.append(cloud, style="ok")
    c.print(Panel(title, border_style=COPPER, expand=False, padding=(0, 1)))


def print_text(text: str, *, style: str | None = None) -> None:
    if use_color() and style:
        c = get_console()
        assert c is not None
        c.print(text, style=style)
    else:
        print(text)


def print_dry_run(plan: DryRunPlan | str) -> None:
    if isinstance(plan, str):
        if not use_color():
            print(plan)
            return
        assert console is not None
        console.print(plan, style="mute")
        return

    if not use_color():
        print(plan.plain())
        return

    assert console is not None and Table is not None and Panel is not None and Rule is not None

    console.print(f"[warn]dry-run[/warn]  [paper]{plan.title}[/paper]")
    for label, value in plan.meta:
        console.print(f"  [mute]{label}[/mute]  [paper]{value}[/paper]")
    console.print(f"  [ok]→[/ok] {plan.next_step}")
    console.print()

    table = Table(
        show_header=True,
        header_style="mute",
        border_style=MUTE,
        box=None,
        pad_edge=False,
        expand=True,
    )
    table.add_column("Service", style="ok", no_wrap=True)
    table.add_column("Will call", style="paper")
    table.add_column("Scope", style="mute")
    for step in plan.steps:
        table.add_row(step.service, step.operations, step.scope)
    console.print(table)

    if plan.footnotes:
        console.print()
        console.print(Rule(style=MUTE))
        for note in plan.footnotes:
            console.print(f"[mute]{note}[/mute]")


def print_scan_summary(inventory: Any, *, output: Any = None) -> None:
    """Human summary after a live scan writes inventory."""
    from tlscliff.models import Inventory

    assert isinstance(inventory, Inventory)
    counts = {
        "certificates": (
            len(inventory.acm_certificates)
            + len(inventory.certificates)
            + len(inventory.private_cas)
        ),
        "tls_policies": len(inventory.elb_listeners) + len(inventory.tls_policies),
        "keys": len(inventory.kms_keys) + len(inventory.provider_keys),
        "cloudfront": len(inventory.cloudfront_distributions),
        "gaps": len(inventory.coverage_gaps),
    }

    if not use_color():
        print(
            f"scanned {inventory.provider}: "
            f"{counts['certificates']} certs, "
            f"{counts['tls_policies']} tls policies, "
            f"{counts['keys']} keys"
            + (f", {counts['cloudfront']} cloudfront" if counts["cloudfront"] else "")
            + (f", {counts['gaps']} coverage gaps" if counts["gaps"] else "")
        )
        if output:
            print(f"wrote {output}")
        print("next: tlscliff {0} eval --inventory {1}".format(
            inventory.provider,
            output or "inventory.json",
        ))
        return

    assert console is not None and Table is not None and Panel is not None
    table = Table(show_header=False, box=None, pad_edge=False, padding=(0, 2))
    table.add_column(style="mute")
    table.add_column(style="paper", justify="right")
    table.add_row("certificates", str(counts["certificates"]))
    table.add_row("tls policies", str(counts["tls_policies"]))
    table.add_row("keys", str(counts["keys"]))
    if counts["cloudfront"]:
        table.add_row("cloudfront", str(counts["cloudfront"]))
    gap_style = "warn" if counts["gaps"] else "ok"
    table.add_row("coverage gaps", f"[{gap_style}]{counts['gaps']}[/{gap_style}]")

    dest = str(output) if output else "(not saved — pass -o)"
    assert Group is not None and Text is not None
    body = Group(
        Text.from_markup(
            f"[ok]scan complete[/ok]  [mute]{inventory.provider}[/mute]  "
            f"[mute]regions[/mute] [paper]{', '.join(inventory.regions) or '—'}[/paper]"
        ),
        table,
        Text.from_markup(f"[mute]wrote[/mute]  [paper]{dest}[/paper]"),
        Text.from_markup(
            f"[ok]→[/ok] [paper]tlscliff {inventory.provider} eval --inventory "
            f"{output or 'inventory.json'}[/paper]"
        ),
    )
    console.print(Panel(body, border_style=SIGNAL, title="inventory", title_align="left"))


def print_eval_summary(counts: dict[str, int], provider: str) -> None:
    """Legacy one-line counts — prefer print_eval_report for interactive use."""
    if not use_color():
        for k, v in counts.items():
            print(f"  {k}: {v}")
        return
    assert console is not None
    styles = {
        "match": "match",
        "no_match": "ok",
        "not_applicable": "mute",
        "undeterminable": "warn",
    }
    console.print(f"[mute]provider[/mute] [paper]{provider}[/paper]")
    for key in ("match", "no_match", "not_applicable", "undeterminable"):
        style = styles.get(key, "mute")
        console.print(f"  [{style}]{key}[/{style}]: {counts.get(key, 0)}")


def print_eval_report(
    findings: list[Any],
    inventory: Any,
    *,
    rule_titles: dict[str, str] | None = None,
    strict_signals: bool = False,
    show_export_tip: bool = True,
) -> None:
    """Interactive eval view: readiness summary first, then action items."""
    from tlscliff.models import Inventory, Outcome
    from tlscliff.summary import build_summary

    assert isinstance(inventory, Inventory)
    titles = rule_titles or {}
    summary = build_summary(findings, inventory, strict_signals=strict_signals)
    counts = summary.outcomes
    action = [
        f
        for f in findings
        if f.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}
    ]
    clear = [f for f in findings if f.outcome == Outcome.NO_MATCH]
    skipped = [f for f in findings if f.outcome == Outcome.NOT_APPLICABLE]

    if not use_color():
        _print_eval_plain(
            findings,
            inventory,
            summary,
            action,
            clear,
            skipped,
            titles,
            show_export_tip=show_export_tip,
        )
        return

    assert (
        console is not None
        and Table is not None
        and Panel is not None
        and Rule is not None
        and Text is not None
        and Group is not None
    )

    status_style = {
        "READY": "ok",
        "SIGNALS_ONLY": "warn",
        "UNKNOWN": "warn",
        "AT_RISK": "match",
    }.get(summary.readiness, "mute")
    border = SIGNAL if summary.readiness == "READY" else COPPER

    # Prefer rollup metrics (certificates / TLS) in the panel; skip duplicate rule rows.
    rollup = [m for m in summary.metrics if m.key in {"certificates", "tls_policies"}]
    if not rollup:
        rollup = [m for m in summary.metrics if m.attention]
    metric_lines = "\n".join(
        f"[{status_style if m.attention else 'ok'}]{m.ratio}[/{status_style if m.attention else 'ok'}]  "
        f"[paper]{m.label}[/paper]"
        for m in rollup
        if m.total or m.attention
    ) or "[ok]No scored resources[/ok]"

    body = Group(
        Text.from_markup(
            f"[{status_style}]{summary.readiness}[/{status_style}]  "
            f"[paper]{summary.readiness_label}[/paper]"
        ),
        Text.from_markup(metric_lines),
        Text.from_markup(
            f"[mute]outcomes[/mute]  "
            f"[match]{counts.get('match', 0)} match[/match]  "
            f"[warn]{counts.get('undeterminable', 0)} undeterminable[/warn]  "
            f"[ok]{counts.get('no_match', 0)} clear[/ok]"
        ),
    )
    console.print(
        Panel(
            body,
            border_style=border,
            title=f"eval · {inventory.provider}",
            title_align="left",
            padding=(0, 1),
        )
    )

    meta = (
        f"[mute]scanned[/mute] [paper]{inventory.scanned_at or 'unknown'}[/paper]  "
        f"[mute]scope[/mute] [paper]{', '.join(inventory.regions) or '—'}[/paper]"
    )
    console.print(meta)

    if inventory.coverage_gaps:
        console.print()
        console.print("[warn]coverage gaps[/warn]  [mute](incomplete inventory — not a clean bill of health)[/mute]")
        for g in inventory.coverage_gaps:
            console.print(f"  [warn]![/warn] [paper]{g.service}[/paper] [mute]{g.region}[/mute]  {g.error}")

    console.print()
    if action:
        console.print(Rule("[match]needs attention[/match]", style=COPPER))
        for f in _sorted_findings(action):
            _print_finding_card(f, titles.get(f.rule_id, f.rule_id))
    else:
        console.print(Rule("[ok]nothing needs attention[/ok]", style=SIGNAL))
        console.print("[ok]No announced/enforced matches or undeterminable facts.[/ok]")

    if clear:
        console.print()
        console.print(Rule(f"[ok]clear[/ok]  [mute]{len(clear)}[/mute]", style=SIGNAL))
        table = Table(show_header=True, header_style="mute", box=None, pad_edge=False)
        table.add_column("Resource", style="paper", overflow="fold")
        table.add_column("Rule", style="mute")
        for f in _sorted_findings(clear)[:20]:
            table.add_row(_resource_label(f), titles.get(f.rule_id, f.rule_id))
        if len(clear) > 20:
            table.add_row(f"… +{len(clear) - 20} more", "")
        console.print(table)

    if skipped:
        console.print()
        console.print(f"[mute]not applicable: {len(skipped)}[/mute]")

    if show_export_tip:
        console.print()
        console.print(
            "[mute]Tip:[/mute] [paper]--format json -o report[/paper]  writes report.json"
        )


def _print_finding_card(finding: Any, title: str) -> None:
    assert console is not None and Text is not None
    from tlscliff.models import Outcome

    if finding.outcome == Outcome.MATCH:
        badge = "[match]MATCH[/match]"
    else:
        badge = "[warn]UNDETERMINABLE[/warn]"

    life = finding.lifecycle_reported.value
    when = f"  [mute]effective[/mute] [paper]{finding.effective_at}[/paper]" if finding.effective_at else ""
    prio = f"  [match]{finding.priority}[/match]" if finding.priority else ""

    console.print()
    console.print(Text.from_markup(f"{badge}  [paper]{title}[/paper]  [mute]{life}[/mute]{when}{prio}"))
    console.print(
        f"  [mute]{_kind_label(finding.resource_kind)}[/mute]  "
        f"[paper]{_resource_label(finding)}[/paper]"
    )
    for line in _evidence_lines(finding.evidence):
        console.print(f"  [mute]·[/mute] {line}")
    if finding.remediation and finding.outcome in {Outcome.MATCH, Outcome.UNDETERMINABLE}:
        first = finding.remediation.strip().splitlines()[0]
        console.print(f"  [ok]fix[/ok]  {first}")


def _print_eval_plain(
    findings: list[Any],
    inventory: Any,
    summary: Any,
    action: list[Any],
    clear: list[Any],
    skipped: list[Any],
    titles: dict[str, str],
    *,
    show_export_tip: bool = True,
) -> None:
    counts = summary.outcomes
    print(f"readiness: {summary.readiness} — {summary.readiness_label}")
    print(summary.headline)
    print(
        f"outcomes: {counts.get('match', 0)} match, "
        f"{counts.get('undeterminable', 0)} undeterminable, "
        f"{counts.get('no_match', 0)} clear"
    )
    for m in summary.metrics:
        if m.key in {"certificates", "tls_policies"} and (m.total or m.attention):
            print(f"  {m.ratio} {m.label}")
    print(f"scanned: {inventory.scanned_at or 'unknown'}")
    print(f"scope: {', '.join(inventory.regions) or '—'}")
    if inventory.coverage_gaps:
        print("coverage gaps:")
        for g in inventory.coverage_gaps:
            print(f"  ! {g.service} / {g.region}: {g.error}")
    print()
    print("needs attention:" if action else "needs attention: none")
    for f in _sorted_findings(action):
        title = titles.get(f.rule_id, f.rule_id)
        print(f"  [{f.outcome.value}] {title} ({f.lifecycle_reported.value})")
        print(f"    {_kind_label(f.resource_kind)}  {_resource_label(f)}")
        for line in _evidence_lines(f.evidence):
            print(f"    - {line}")
        if f.remediation:
            print(f"    fix: {f.remediation.strip().splitlines()[0]}")
    if clear:
        print()
        print(f"clear: {len(clear)}")
        for f in _sorted_findings(clear)[:20]:
            print(f"  {_resource_label(f)}  ({titles.get(f.rule_id, f.rule_id)})")
    if skipped:
        print(f"not applicable: {len(skipped)}")
    if show_export_tip:
        print()
        print("Tip: --format json -o report  writes report.json")


def _sorted_findings(findings: list[Any]) -> list[Any]:
    from tlscliff.models import Outcome

    order = {
        (Outcome.MATCH, "high"): 0,
        (Outcome.MATCH, None): 1,
        (Outcome.MATCH, "lower_expires_before_deadline"): 2,
        (Outcome.UNDETERMINABLE, "high"): 3,
        (Outcome.UNDETERMINABLE, None): 4,
        (Outcome.NO_MATCH, None): 5,
        (Outcome.NOT_APPLICABLE, None): 6,
    }

    def key(f: Any) -> tuple:
        return (order.get((f.outcome, f.priority), 50), f.rule_id, f.resource_id)

    return sorted(findings, key=key)


def _kind_label(kind: str) -> str:
    return kind.replace("_", " ")


def _resource_label(finding: Any) -> str:
    evidence = finding.evidence or {}
    name = evidence.get("name") or evidence.get("domain_name")
    if name:
        return str(name)
    if evidence.get("ssl_policy") or evidence.get("policy_name"):
        proto = evidence.get("protocol")
        port = evidence.get("port")
        policy = evidence.get("ssl_policy") or evidence.get("policy_name")
        if proto and port is not None:
            return f"{proto}:{port} · {policy}"
        return str(policy)
    rid = str(finding.resource_id)
    # Prefer a stable suffix for ARNs / resource names, but keep enough context
    if ":listener/" in rid or ":loadbalancer/" in rid:
        return rid.split(":listener/", 1)[-1] if ":listener/" in rid else rid
    if "/" in rid and len(rid) > 48:
        return "…/" + rid.rsplit("/", 1)[-1]
    if len(rid) > 72:
        return rid[:69] + "…"
    return rid


def _evidence_lines(evidence: dict[str, Any]) -> list[str]:
    """Pick the few facts a human needs; skip noisy internal keys."""
    if not evidence:
        return []
    skip = {
        "notes",
        "collection_status",
        "chain_note",
        "is_public_trust",
        "matches_vendored_p256_root_issuer",
        "matches_chrome_root_store",
        "root_present",
        "load_balancer_arn",
    }
    preferred = [
        "reason",
        "has_p256_ca",
        "ca_key_types",
        "leaf_key_type",
        "ssl_policy",
        "policy_name",
        "post_quantum_key_exchange",
        "not_after",
        "valid_on_2027_03_15",
        "protocol",
        "port",
        "last_issuer",
    ]
    lines: list[str] = []
    seen: set[str] = set()
    for key in preferred:
        if key not in evidence or key in skip:
            continue
        seen.add(key)
        lines.append(f"[paper]{key}[/paper]  {_fmt_val(evidence[key])}" if use_color() else f"{key}: {_fmt_val(evidence[key])}")
    for key, value in sorted(evidence.items()):
        if key in seen or key in skip or value in (None, "", [], {}):
            continue
        if len(lines) >= 6:
            break
        lines.append(f"[paper]{key}[/paper]  {_fmt_val(value)}" if use_color() else f"{key}: {_fmt_val(value)}")
    # Strip rich markup when caller already in plain mode — plain path passes through without tags
    if not use_color():
        return [line.replace("[paper]", "").replace("[/paper]", "") for line in lines]
    return lines


def _fmt_val(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) if value else "—"
    return str(value)


def outcome_style(outcome: str) -> str:
    return {
        "match": "match",
        "no_match": "ok",
        "not_applicable": "mute",
        "undeterminable": "warn",
    }.get(outcome, "mute")
