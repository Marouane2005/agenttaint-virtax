"""Structured SQLite + JSONL hash-chained audit ledger for tool-call enforcement."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agenttaint_core import redact_sensitive

from .models import AuditRecord, EnforcementTier, PolicyDecision, SandboxResult

_GENESIS_HASH = "0" * 64


def _redact_args(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive(value)
    if isinstance(value, dict):
        return {str(k): _redact_args(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_args(v) for v in value]
    if isinstance(value, tuple):
        return [_redact_args(v) for v in value]
    return value


def _compute_record_hash(payload: dict[str, Any], prev_hash: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{prev_hash}:{canonical}".encode("utf-8")).hexdigest()


class AuditLedger:
    """Dual SQLite + JSONL append-only audit ledger with SHA-256 hash chaining."""

    def __init__(
        self,
        *,
        sqlite_path: str | Path = "audit-ledger.sqlite",
        jsonl_path: str | Path = "audit-ledger.jsonl",
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.jsonl_path = Path(jsonl_path)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.sqlite_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_records (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                call_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_redacted TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                risk_tier TEXT NOT NULL,
                taint_origins TEXT NOT NULL,
                ancestor_span_ids TEXT NOT NULL,
                matched_rules TEXT NOT NULL,
                egress_profile TEXT NOT NULL,
                backend TEXT NOT NULL,
                machine_id TEXT,
                boot_latency_ms REAL,
                exec_latency_ms REAL,
                exit_code INTEGER,
                teardown_status TEXT NOT NULL,
                timed_out INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _last_hash(self) -> str:
        row = self._conn.execute(
            "SELECT record_hash FROM audit_records ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return str(row["record_hash"]) if row is not None else _GENESIS_HASH

    def record(
        self,
        *,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        decision: PolicyDecision,
        backend: str,
        sandbox_result: SandboxResult | None = None,
        host_exit_code: int | None = None,
        host_exec_ms: float | None = None,
    ) -> AuditRecord:
        record_id = f"aud_{uuid.uuid4().hex[:16]}"
        timestamp = AuditRecord.now_iso()
        redacted = _redact_args(arguments)
        prev_hash = self._last_hash()

        machine_id = sandbox_result.machine_id if sandbox_result else None
        boot_ms = sandbox_result.boot_latency_ms if sandbox_result else None
        exec_ms = sandbox_result.exec_latency_ms if sandbox_result else host_exec_ms
        exit_code = sandbox_result.exit_code if sandbox_result else host_exit_code
        teardown_status = (
            sandbox_result.teardown_status
            if sandbox_result
            else ("not_applicable" if decision.tier != EnforcementTier.SANDBOX_MICROVM else "skipped")
        )
        timed_out = sandbox_result.timed_out if sandbox_result else False

        hash_payload = {
            "record_id": record_id,
            "timestamp": timestamp,
            "call_id": call_id,
            "tool_name": tool_name,
            "arguments_redacted": redacted,
            "decision": decision.tier.value,
            "reason": decision.reason,
            "risk_tier": decision.risk_tier,
            "taint_origins": list(decision.taint_origins),
            "ancestor_span_ids": list(decision.ancestor_span_ids),
            "matched_rules": list(decision.matched_rules),
            "egress_profile": decision.egress_profile.name,
            "backend": backend,
            "machine_id": machine_id,
            "boot_latency_ms": boot_ms,
            "exec_latency_ms": exec_ms,
            "exit_code": exit_code,
            "teardown_status": teardown_status,
            "timed_out": timed_out,
        }
        record_hash = _compute_record_hash(hash_payload, prev_hash)

        entry = AuditRecord(
            record_id=record_id,
            timestamp=timestamp,
            call_id=call_id,
            tool_name=tool_name,
            arguments_redacted=redacted,
            decision=decision.tier,
            reason=decision.reason,
            risk_tier=decision.risk_tier,
            taint_origins=list(decision.taint_origins),
            ancestor_span_ids=list(decision.ancestor_span_ids),
            matched_rules=list(decision.matched_rules),
            egress_profile=decision.egress_profile.name,
            backend=backend,
            machine_id=machine_id,
            boot_latency_ms=boot_ms,
            exec_latency_ms=exec_ms,
            exit_code=exit_code,
            teardown_status=teardown_status,
            timed_out=timed_out,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )

        self._conn.execute(
            """
            INSERT INTO audit_records (
                record_id, timestamp, call_id, tool_name, arguments_redacted,
                decision, reason, risk_tier, taint_origins, ancestor_span_ids,
                matched_rules, egress_profile, backend, machine_id,
                boot_latency_ms, exec_latency_ms, exit_code, teardown_status,
                timed_out, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.record_id,
                entry.timestamp,
                entry.call_id,
                entry.tool_name,
                json.dumps(entry.arguments_redacted, sort_keys=True),
                entry.decision.value,
                entry.reason,
                entry.risk_tier,
                json.dumps(entry.taint_origins),
                json.dumps(entry.ancestor_span_ids),
                json.dumps(entry.matched_rules),
                entry.egress_profile,
                entry.backend,
                entry.machine_id,
                entry.boot_latency_ms,
                entry.exec_latency_ms,
                entry.exit_code,
                entry.teardown_status,
                1 if entry.timed_out else 0,
                entry.prev_hash,
                entry.record_hash,
            ),
        )
        self._conn.commit()

        row_dict = asdict(entry)
        row_dict["decision"] = entry.decision.value
        with self.jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row_dict, sort_keys=True) + "\n")

        return entry

    def query(
        self,
        *,
        decision: EnforcementTier | str | None = None,
        tool_name: str | None = None,
        limit: int = 100,
    ) -> list[AuditRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision.value if isinstance(decision, EnforcementTier) else str(decision))
        if tool_name is not None:
            clauses.append("tool_name = ?")
            params.append(tool_name)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM audit_records {where} ORDER BY seq ASC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditRecord:
        return AuditRecord(
            record_id=str(row["record_id"]),
            timestamp=str(row["timestamp"]),
            call_id=str(row["call_id"]),
            tool_name=str(row["tool_name"]),
            arguments_redacted=json.loads(row["arguments_redacted"]),
            decision=EnforcementTier(row["decision"]),
            reason=str(row["reason"]),
            risk_tier=str(row["risk_tier"]),
            taint_origins=json.loads(row["taint_origins"]),
            ancestor_span_ids=json.loads(row["ancestor_span_ids"]),
            matched_rules=json.loads(row["matched_rules"]),
            egress_profile=str(row["egress_profile"]),
            backend=str(row["backend"]),
            machine_id=row["machine_id"],
            boot_latency_ms=row["boot_latency_ms"],
            exec_latency_ms=row["exec_latency_ms"],
            exit_code=row["exit_code"],
            teardown_status=str(row["teardown_status"]),
            timed_out=bool(row["timed_out"]),
            prev_hash=str(row["prev_hash"]),
            record_hash=str(row["record_hash"]),
        )

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Verify the SHA-256 hash chain across all persisted SQLite records."""
        rows = self._conn.execute("SELECT * FROM audit_records ORDER BY seq ASC").fetchall()
        errors: list[str] = []
        expected_prev = _GENESIS_HASH
        for row in rows:
            rec = self._row_to_record(row)
            if rec.prev_hash != expected_prev:
                errors.append(
                    f"{rec.record_id}: prev_hash mismatch (expected {expected_prev[:12]}, got {rec.prev_hash[:12]})"
                )
            payload = {
                "record_id": rec.record_id,
                "timestamp": rec.timestamp,
                "call_id": rec.call_id,
                "tool_name": rec.tool_name,
                "arguments_redacted": rec.arguments_redacted,
                "decision": rec.decision.value,
                "reason": rec.reason,
                "risk_tier": rec.risk_tier,
                "taint_origins": rec.taint_origins,
                "ancestor_span_ids": rec.ancestor_span_ids,
                "matched_rules": rec.matched_rules,
                "egress_profile": rec.egress_profile,
                "backend": rec.backend,
                "machine_id": rec.machine_id,
                "boot_latency_ms": rec.boot_latency_ms,
                "exec_latency_ms": rec.exec_latency_ms,
                "exit_code": rec.exit_code,
                "teardown_status": rec.teardown_status,
                "timed_out": rec.timed_out,
            }
            computed = _compute_record_hash(payload, rec.prev_hash)
            if computed != rec.record_hash:
                errors.append(f"{rec.record_id}: record_hash mismatch")
            expected_prev = rec.record_hash
        return (len(errors) == 0, errors)

    def summary(self) -> dict[str, Any]:
        records = self.query(limit=10000)
        counts = {
            EnforcementTier.ALLOW_HOST.value: 0,
            EnforcementTier.SANDBOX_MICROVM.value: 0,
            EnforcementTier.BLOCK.value: 0,
        }
        boot_times: list[float] = []
        exec_times: list[float] = []
        for r in records:
            counts[r.decision.value] = counts.get(r.decision.value, 0) + 1
            if r.boot_latency_ms is not None:
                boot_times.append(r.boot_latency_ms)
            if r.exec_latency_ms is not None:
                exec_times.append(r.exec_latency_ms)
        ok, errs = self.verify_integrity()
        return {
            "total_calls": len(records),
            "decisions": counts,
            "avg_vm_boot_ms": round(sum(boot_times) / len(boot_times), 2) if boot_times else None,
            "avg_exec_ms": round(sum(exec_times) / len(exec_times), 2) if exec_times else None,
            "chain_valid": ok,
            "chain_errors": errs,
        }

    def close(self) -> None:
        self._conn.close()
