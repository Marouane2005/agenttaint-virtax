"""CLI tests for demo, exec, benchmark, and audit subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from agenttaint_virtax.cli import main


def test_cli_demo_and_audit_verify(tmp_path: Path, capsys) -> None:
    rc = main(["demo", "--backend", "mock", "--warm-snapshot", "--audit-dir", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ALLOW_HOST" in out
    assert "SANDBOX_MICROVM" in out
    assert "BLOCK" in out
    assert (tmp_path / "audit-ledger.sqlite").is_file()
    assert (tmp_path / "audit-ledger.jsonl").is_file()

    rc_audit = main(["audit", "--audit-dir", str(tmp_path), "--verify"])
    assert rc_audit == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["total_calls"] == 5
    assert summary["chain_valid"] is True


def test_cli_exec_and_benchmark(tmp_path: Path, capsys) -> None:
    rc = main(
        [
            "exec",
            "--backend",
            "mock",
            "--tool",
            "shell_exec",
            "--cmd",
            "echo hello-cli",
            "--taint-source",
            "read_email",
            "--audit-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "SANDBOX_MICROVM"
    assert "hello-cli" in payload["stdout"]

    rc_b = main(["benchmark", "--backend", "mock", "--count", "2", "--warm-snapshot", "--audit-dir", str(tmp_path)])
    assert rc_b == 0
    bench = json.loads(capsys.readouterr().out)
    assert bench["cold_oci_boot"]["avg_ms"] is not None
    assert bench["warm_point_clone"]["avg_ms"] is not None
