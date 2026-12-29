"""Unit tests for the SQLite + JSONL hash-chained audit ledger."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from agenttaint_virtax.ledger import AuditLedger
from agenttaint_virtax.models import EnforcementTier, PolicyDecision, SandboxResult


def test_ledger_writes_sqlite_and_jsonl_and_verifies_chain(tmp_path: Path) -> None:
    db = tmp_path / "audit.sqlite"
    jl = tmp_path / "audit.jsonl"
    ledger = AuditLedger(sqlite_path=db, jsonl_path=jl)

    d1 = PolicyDecision(tier=EnforcementTier.ALLOW_HOST, tool_name="get_time", reason="clean")
    d2 = PolicyDecision(
        tier=EnforcementTier.SANDBOX_MICROVM,
        tool_name="shell_exec",
        reason="tainted",
        taint_origins=("UNTRUSTED_TOOL",),
    )
    sbx = SandboxResult(
        call_id="c2",
        backend="virtax",
        machine_id="mch_123",
        machine_name="at-sbx-c2",
        network_id="net_1",
        image="docker.io/library/busybox:1.37",
        egress_profile="none",
        exit_code=0,
        stdout="ok",
        stderr="",
        boot_latency_ms=180.5,
        exec_latency_ms=12.3,
        teardown_latency_ms=45.0,
        teardown_status="removed",
    )

    r1 = ledger.record(call_id="c1", tool_name="get_time", arguments={}, decision=d1, backend="host", host_exit_code=0, host_exec_ms=0.4)
    r2 = ledger.record(call_id="c2", tool_name="shell_exec", arguments={"command": "id"}, decision=d2, backend="virtax", sandbox_result=sbx)

    assert r2.prev_hash == r1.record_hash
    ok, errs = ledger.verify_integrity()
    assert ok is True
    assert errs == []

    summary = ledger.summary()
    assert summary["total_calls"] == 2
    assert summary["decisions"]["ALLOW_HOST"] == 1
    assert summary["decisions"]["SANDBOX_MICROVM"] == 1
    assert summary["avg_vm_boot_ms"] == 180.5

    lines = [json.loads(line) for line in jl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[1]["machine_id"] == "mch_123"
    ledger.close()

    # Tamper with SQLite directly and verify integrity check catches it
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE audit_records SET reason = 'tampered' WHERE call_id = 'c1'")
    conn.commit()
    conn.close()

    ledger2 = AuditLedger(sqlite_path=db, jsonl_path=jl)
    ok2, errs2 = ledger2.verify_integrity()
    assert ok2 is False
    assert len(errs2) >= 1
    ledger2.close()
