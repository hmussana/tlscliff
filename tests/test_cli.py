from __future__ import annotations

import json
from pathlib import Path

from tlscliff.cli import main, resolve_eval_output
from tlscliff.models import AcmCertificate, Inventory


def test_cli_aws_scan_dry_run(capsys, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["aws", "scan", "--regions", "eu-central-1"]) == 0
    out = capsys.readouterr().out
    assert "dry-run" in out
    assert "--execute" in out
    assert "tlscliff aws scan" in out


def test_cli_az_scan_dry_run(capsys, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["az", "scan"]) == 0
    out = capsys.readouterr().out
    assert "tlscliff az scan dry-run" in out
    assert "keyvault" in out.lower()


def test_cli_gcp_scan_dry_run(capsys, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["gcp", "scan", "--project", "demo-proj"]) == 0
    out = capsys.readouterr().out
    assert "tlscliff gcp scan dry-run" in out
    assert "ssl" in out.lower()


def test_cli_aws_eval_undeterminable_exit(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    inv = Inventory(
        provider="aws",
        regions=["eu-central-1"],
        scanned_at="2026-12-09T00:00:00Z",
        acm_certificates=[
            AcmCertificate(
                arn="arn:aws:acm:eu-central-1:acct_1:certificate/x",
                region="eu-central-1",
                collection_status="pending",
                collection_error="pending",
            )
        ],
    )
    path = tmp_path / "inv.json"
    path.write_text(json.dumps(inv.to_dict()), encoding="utf-8")
    assert main(["aws", "eval", "--inventory", str(path), "--format", "json"]) == 2


def test_resolve_eval_output_follows_format() -> None:
    path, err = resolve_eval_output("json", Path("out/report"))
    assert err is None
    assert path == Path("out/report.json")
    path, err = resolve_eval_output("xml", Path("report.xml"))
    assert err is None and path == Path("report.xml")
    path, err = resolve_eval_output("cyclonedx", Path("report"))
    assert path == Path("report.cdx.json")
    path, err = resolve_eval_output("json", Path("report.cdx.json"))
    assert path is None and err is not None
    assert "--format cyclonedx" in err
    path, err = resolve_eval_output("markdown", None)
    assert path is None and err is None


def test_cli_eval_bare_output_name_gets_format_suffix(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    bare = tmp_path / "report"
    code = main(
        [
            "aws",
            "eval",
            "--inventory",
            "docs/demo-inventory.json",
            "--format",
            "json",
            "-o",
            str(bare),
        ]
    )
    assert code == 1
    written = tmp_path / "report.json"
    assert written.is_file()
    assert not bare.exists()
    assert written.read_text(encoding="utf-8").lstrip().startswith("{")
    captured = capsys.readouterr()
    assert "wrote" in captured.err
    assert "report.json" in captured.err
    assert "Tip:" not in captured.out


def test_cli_eval_rejects_format_output_mismatch(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    out = tmp_path / "report.xml"
    code = main(
        [
            "aws",
            "eval",
            "--inventory",
            "docs/demo-inventory.json",
            "--format",
            "json",
            "-o",
            str(out),
        ]
    )
    assert code == 2
    assert not out.exists()
    err = capsys.readouterr().err
    assert "report.json" in err
    assert "report.xml" in err
    assert "--format xml" in err


def test_cli_eval_tip_names_one_export(monkeypatch, capsys) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["aws", "eval", "--inventory", "docs/demo-inventory.json"]) == 1
    out = capsys.readouterr().out
    assert "report.(md|json|xml)" not in out
    assert "--format json -o report" in out
    assert "writes report.json" in out


def test_cli_eval_terminal_highlights_matches(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    path = Path("docs/demo-inventory.json")
    assert path.is_file()
    code = main(["aws", "eval", "--inventory", str(path)])
    assert code == 1
    out = capsys.readouterr().out
    assert "readiness: AT_RISK" in out
    assert "needs attention" in out
    assert "MATCH" in out or "match" in out
    assert "Chrome" in out or "chrome-p256" in out
    assert "Evidence:" not in out  # no raw evidence blob
