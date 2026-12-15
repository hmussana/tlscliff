"""tlscliff CLI — dated crypto posture checks, cloud providers as subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from tlscliff import __version__
from tlscliff.evaluate import evaluate_inventory, exit_code
from tlscliff.models import Inventory
from tlscliff.redaction import AccountAliaser
from tlscliff.reports import (
    certificate_register_csv,
    findings_to_json,
    findings_to_markdown,
    findings_to_xml,
    try_cyclonedx,
    write_output,
)
from tlscliff.rules import load_rules
from tlscliff.ui import banner, print_dry_run, print_eval_report, print_scan_summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlscliff",
        description=(
            "Countdown to hard crypto dates across your cloud estate. "
            "Providers: aws, az, gcp."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tlscliff {__version__}")
    clouds = parser.add_subparsers(dest="cloud", required=True, metavar="CLOUD")

    _add_aws(clouds)
    _add_az(clouds)
    _add_gcp(clouds)
    return parser


def _add_eval(sub: argparse._SubParsersAction, *, help_text: str) -> argparse.ArgumentParser:
    ev = sub.add_parser("eval", help=help_text)
    ev.add_argument("--inventory", type=Path, required=True, help="Inventory JSON from scan")
    ev.add_argument(
        "--format",
        choices=("markdown", "json", "xml", "csv", "cyclonedx"),
        default="markdown",
        help="File type for -o. A bare name gets the matching extension (.md, .json, .xml, .csv, .cdx.json)",
    )
    ev.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Detail file. Leave off the extension and --format names it (report → report.md)",
    )
    ev.add_argument(
        "--strict-signals",
        action="store_true",
        help="Include signal-lifecycle findings in the process exit code",
    )
    ev.add_argument(
        "--as-of",
        default=None,
        help="Evaluation clock as ISO-8601 (default: now). Example: 2027-03-15T00:00:00Z",
    )
    return ev


def _add_aws(clouds: argparse._SubParsersAction) -> None:
    aws = clouds.add_parser(
        "aws",
        help="AWS certificate and crypto inventory (ACM, ELB, CloudFront, KMS, Private CA)",
    )
    cmds = aws.add_subparsers(dest="command", required=True, metavar="COMMAND")
    scan = cmds.add_parser("scan", help="Inventory AWS crypto posture (dry-run by default)")
    scan.add_argument(
        "--regions",
        required=True,
        help="Comma-separated AWS regions (CloudFront always uses us-east-1)",
    )
    scan.add_argument("--profile", default=None, help="AWS shared-credentials profile")
    scan.add_argument("--execute", action="store_true", help="Contact AWS")
    scan.add_argument("-o", "--output", type=Path, default=None)
    scan.add_argument("--include-account-ids", action="store_true")
    scan.add_argument(
        "--alias-map", type=Path, default=Path(".account_aliases.json")
    )
    _add_eval(cmds, help_text="Evaluate a saved AWS inventory offline")


def _add_az(clouds: argparse._SubParsersAction) -> None:
    az = clouds.add_parser(
        "az",
        help="Azure Key Vault certs/keys, App Gateway SSL policy, Front Door key exchange",
    )
    cmds = az.add_subparsers(dest="command", required=True, metavar="COMMAND")
    scan = cmds.add_parser("scan", help="Inventory Azure crypto posture (dry-run by default)")
    scan.add_argument("--subscription", default=None, help="Azure subscription ID")
    scan.add_argument("--execute", action="store_true", help="Contact Azure")
    scan.add_argument("-o", "--output", type=Path, default=None)
    scan.add_argument("--include-account-ids", action="store_true")
    scan.add_argument(
        "--alias-map", type=Path, default=Path(".account_aliases.json")
    )
    _add_eval(cmds, help_text="Evaluate a saved Azure inventory offline")


def _add_gcp(clouds: argparse._SubParsersAction) -> None:
    gcp = clouds.add_parser(
        "gcp",
        help="GCP SSL certs, SSL policies (PQ), Certificate Manager, Cloud KMS",
    )
    cmds = gcp.add_subparsers(dest="command", required=True, metavar="COMMAND")
    scan = cmds.add_parser("scan", help="Inventory GCP crypto posture (dry-run by default)")
    scan.add_argument("--project", default=None, help="GCP project ID")
    scan.add_argument(
        "--locations",
        default="global",
        help="Comma-separated locations (Certificate Manager / KMS). Default: global",
    )
    scan.add_argument("--execute", action="store_true", help="Contact Google Cloud")
    scan.add_argument("-o", "--output", type=Path, default=None)
    scan.add_argument("--include-account-ids", action="store_true")
    scan.add_argument(
        "--alias-map", type=Path, default=Path(".account_aliases.json")
    )
    _add_eval(cmds, help_text="Evaluate a saved GCP inventory offline")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "eval":
        return _cmd_eval(args)
    if args.cloud == "aws" and args.command == "scan":
        return _cmd_aws_scan(args)
    if args.cloud == "az" and args.command == "scan":
        return _cmd_az_scan(args)
    if args.cloud == "gcp" and args.command == "scan":
        return _cmd_gcp_scan(args)
    parser.error(f"unknown command: {args.cloud} {getattr(args, 'command', None)}")
    return 2


def _write_inventory(result: Inventory, args: argparse.Namespace, aliaser: AccountAliaser) -> int:
    if not args.include_account_ids:
        aliaser.save(args.alias_map)
    text = json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.output is None:
        if sys.stdout.isatty():
            print_scan_summary(result, output=None)
            print(
                "Pass -o inventory.json to save the inventory, then run eval.",
                file=sys.stderr,
            )
        else:
            # Non-TTY stdout: keep JSON pipe-friendly
            sys.stdout.write(text)
    else:
        write_output(args.output, text)
        print_scan_summary(result, output=args.output)
    return 0


def _cmd_aws_scan(args: argparse.Namespace) -> int:
    from tlscliff.providers.aws.scan import scan_account

    banner("aws")
    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    aliaser = AccountAliaser.load(args.alias_map) if args.execute else AccountAliaser()
    result = scan_account(
        regions,
        profile=args.profile,
        execute=args.execute,
        include_account_ids=args.include_account_ids,
        aliaser=aliaser,
    )
    if not args.execute:
        print_dry_run(result)
        return 0
    assert isinstance(result, Inventory)
    return _write_inventory(result, args, aliaser)


def _cmd_az_scan(args: argparse.Namespace) -> int:
    from tlscliff.providers.az.scan import scan_subscription

    banner("az")
    aliaser = AccountAliaser.load(args.alias_map) if args.execute else AccountAliaser()
    try:
        result = scan_subscription(
            subscription_id=args.subscription,
            execute=args.execute,
            include_account_ids=args.include_account_ids,
            aliaser=aliaser,
        )
    except RuntimeError as exc:
        print(f"tlscliff: {exc}", file=sys.stderr)
        return 2
    if not args.execute:
        print_dry_run(result)
        return 0
    assert isinstance(result, Inventory)
    return _write_inventory(result, args, aliaser)


def _cmd_gcp_scan(args: argparse.Namespace) -> int:
    from tlscliff.providers.gcp.scan import scan_project

    banner("gcp")
    locations = [x.strip() for x in args.locations.split(",") if x.strip()]
    aliaser = AccountAliaser.load(args.alias_map) if args.execute else AccountAliaser()
    try:
        result = scan_project(
            project=args.project,
            locations=locations,
            execute=args.execute,
            include_account_ids=args.include_account_ids,
            aliaser=aliaser,
        )
    except RuntimeError as exc:
        print(f"tlscliff: {exc}", file=sys.stderr)
        return 2
    if not args.execute:
        print_dry_run(result)
        return 0
    assert isinstance(result, Inventory)
    return _write_inventory(result, args, aliaser)


_FORMAT_SUFFIX = {
    "markdown": ".md",
    "json": ".json",
    "xml": ".xml",
    "csv": ".csv",
    "cyclonedx": ".cdx.json",
}


def resolve_eval_output(fmt: str, output: Path | None) -> tuple[Path | None, str | None]:
    """Name the export from --format. Reject a suffix that belongs to another format."""
    if output is None:
        return None, None
    expected = _FORMAT_SUFFIX[fmt]
    name = output.name
    lower = name.lower()
    owners = {suffix: kind for kind, suffix in _FORMAT_SUFFIX.items()}
    for known in sorted(_FORMAT_SUFFIX.values(), key=len, reverse=True):
        if lower.endswith(known):
            if known == expected:
                return output, None
            stem = name[: -len(known)]
            return None, (
                f"--format {fmt} writes {stem}{expected}, but {name} matches --format {owners[known]}. "
                f"Use -o {stem}, or pass --format {owners[known]}."
            )
    if output.suffix:
        stem = name[: -len(output.suffix)]
        return None, (
            f"--format {fmt} writes {stem}{expected}, but -o is {name}. "
            f"Use -o {stem}."
        )
    return output.with_name(name + expected), None


def _cmd_eval(args: argparse.Namespace) -> int:
    output, name_error = resolve_eval_output(args.format, args.output)
    if name_error:
        print(f"tlscliff: {name_error}", file=sys.stderr)
        return 2
    renamed = output is not None and output != args.output

    data = json.loads(args.inventory.read_text(encoding="utf-8"))
    inventory = Inventory.from_dict(data)
    banner(inventory.provider)
    clock = _parse_clock(args.as_of) if args.as_of else datetime.now(timezone.utc)
    rules = load_rules()
    findings = evaluate_inventory(inventory, rules=rules, clock=clock)
    titles = {r.id: r.title for r in rules}

    # File exports carry full detail; terminal always shows readiness summary
    # except when piping machine formats without -o.
    writers = {
        "markdown": findings_to_markdown,
        "json": findings_to_json,
        "xml": findings_to_xml,
        "csv": lambda f, inv: certificate_register_csv(inv),
    }
    if args.format == "cyclonedx":
        text, err = try_cyclonedx(inventory, findings)
        if err or text is None:
            print(f"tlscliff: refusing CycloneDX output: {err}", file=sys.stderr)
            return 2
        write_output(output, text)
        if renamed and output is not None:
            print(f"tlscliff: wrote {output}", file=sys.stderr)
    elif args.format in writers:
        payload = writers[args.format](findings, inventory)
        if args.format == "markdown" and output is None:
            print_eval_report(
                findings,
                inventory,
                rule_titles=titles,
                strict_signals=args.strict_signals,
            )
        else:
            write_output(output, payload)
            if renamed and output is not None:
                print(f"tlscliff: wrote {output}", file=sys.stderr)
            if output is not None or args.format == "markdown":
                print_eval_report(
                    findings,
                    inventory,
                    rule_titles=titles,
                    strict_signals=args.strict_signals,
                    show_export_tip=output is None,
                )

    return exit_code(findings, strict_signals=args.strict_signals)


def _parse_clock(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


if __name__ == "__main__":
    raise SystemExit(main())
