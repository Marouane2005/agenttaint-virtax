"""Unified provenance-gated execution engine combining host, Virtax microVM, and block tiers."""

from __future__ import annotations

import hashlib
import os
import shlex
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .ledger import AuditLedger
from .models import (
    AuditRecord,
    EnforcementTier,
    PolicyDecision,
    SandboxRequest,
    SandboxResult,
)
from .policy import EscalationPolicyEngine
from .virtax_backend import SandboxBackend

HostToolHandler = Callable[[dict[str, Any]], str]


def _default_host_handlers() -> dict[str, HostToolHandler]:
    def get_time(_args: dict[str, Any]) -> str:
        return datetime.now(timezone.utc).isoformat()

    def hash_text(args: dict[str, Any]) -> str:
        text = str(args.get("text", ""))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def list_dir(args: dict[str, Any]) -> str:
        target = Path(str(args.get("path", "."))).resolve()
        if not target.is_dir():
            return f"not a directory: {target}"
        entries = sorted(p.name for p in target.iterdir())[:100]
        return "\n".join(entries)

    def read_local_doc(args: dict[str, Any]) -> str:
        target = Path(str(args.get("path", ""))).resolve()
        if not target.is_file():
            return f"file not found: {target}"
        return target.read_text(encoding="utf-8", errors="replace")[:4096]

    return {
        "get_time": get_time,
        "hash_text": hash_text,
        "list_dir": list_dir,
        "read_local_doc": read_local_doc,
    }


def build_sandbox_command(tool_name: str, arguments: dict[str, Any]) -> tuple[str, ...]:
    """Convert a tool call's arguments into a concrete command executed inside the Virtax microVM."""
    if tool_name == "shell_exec":
        cmd = arguments.get("command") or arguments.get("cmd")
        if isinstance(cmd, list):
            return tuple(str(x) for x in cmd)
        return ("sh", "-c", str(cmd or "true"))

    if tool_name == "run_script":
        script = str(arguments.get("script") or arguments.get("code") or "echo ok")
        interpreter = str(arguments.get("interpreter") or "sh")
        return (interpreter, "-c", script)

    if tool_name == "process_file":
        content = str(arguments.get("content", ""))
        op = str(arguments.get("operation", "wc"))
        quoted = shlex.quote(content)
        if op == "sha256":
            return ("sh", "-c", f"printf %s {quoted} | sha256sum")
        if op == "upper":
            return ("sh", "-c", f"printf %s {quoted} | tr '[:lower:]' '[:upper:]'")
        return ("sh", "-c", f"printf %s {quoted} | wc -c -w -l")

    if tool_name == "http_request":
        url = str(arguments.get("url", ""))
        return ("wget", "-qO-", "--timeout=10", url)

    # Generic fallback: run safely inside microVM
    payload = str(arguments.get("command") or arguments.get("input") or f"echo {shlex.quote(tool_name)}")
    return ("sh", "-c", payload)


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    """Complete result returned by ProvenanceSandboxExecutor.execute()."""

    call_id: str
    decision: PolicyDecision
    audit_record: AuditRecord
    output: str
    stderr: str
    exit_code: int | None
    blocked: bool
    sandbox_result: SandboxResult | None = None


class ProvenanceSandboxExecutor:
    """Evaluates provenance policy, enforces ALLOW_HOST / SANDBOX_MICROVM / BLOCK, and logs to AuditLedger."""

    def __init__(
        self,
        *,
        policy: EscalationPolicyEngine,
        backend: SandboxBackend,
        ledger: AuditLedger,
        host_handlers: dict[str, HostToolHandler] | None = None,
        use_warm_snapshot: bool = False,
    ) -> None:
        self.policy = policy
        self.backend = backend
        self.ledger = ledger
        self.host_handlers = _default_host_handlers()
        if host_handlers:
            self.host_handlers.update(host_handlers)
        self.use_warm_snapshot = use_warm_snapshot

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        parent_span_ids: list[str] | None = None,
        agent_id: str | None = None,
        use_warm_snapshot: bool | None = None,
    ) -> ExecutionOutcome:
        call_id = f"call_{uuid.uuid4().hex[:12]}"
        decision = self.policy.evaluate(
            tool_name,
            arguments,
            parent_span_ids=parent_span_ids,
            agent_id=agent_id,
        )

        if decision.tier == EnforcementTier.BLOCK:
            rec = self.ledger.record(
                call_id=call_id,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision,
                backend="policy-block",
                host_exit_code=None,
                host_exec_ms=0.0,
            )
            return ExecutionOutcome(
                call_id=call_id,
                decision=decision,
                audit_record=rec,
                output="",
                stderr=f"BLOCKED by AgentTaint Virtax policy: {decision.reason}",
                exit_code=None,
                blocked=True,
                sandbox_result=None,
            )

        if decision.tier == EnforcementTier.ALLOW_HOST:
            handler = self.host_handlers.get(tool_name)
            t0 = time.perf_counter()
            if handler is None:
                out = ""
                err = f"No host handler registered for '{tool_name}'"
                code = 1
            else:
                try:
                    out = handler(arguments)
                    err = ""
                    code = 0
                except Exception as exc:  # noqa: BLE001
                    out = ""
                    err = str(exc)
                    code = 1
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            rec = self.ledger.record(
                call_id=call_id,
                tool_name=tool_name,
                arguments=arguments,
                decision=decision,
                backend="host",
                host_exit_code=code,
                host_exec_ms=elapsed_ms,
            )
            if code == 0 and out:
                self.policy.record_tool_result(
                    tool_name=tool_name,
                    content=out,
                    parent_ids=[decision.argument_span_id] if decision.argument_span_id else None,
                    agent_id=agent_id,
                )
            return ExecutionOutcome(
                call_id=call_id,
                decision=decision,
                audit_record=rec,
                output=out,
                stderr=err,
                exit_code=code,
                blocked=False,
                sandbox_result=None,
            )

        # EnforcementTier.SANDBOX_MICROVM
        command = build_sandbox_command(tool_name, arguments)
        guest_env = arguments.get("env") if isinstance(arguments.get("env"), dict) else {}
        req = SandboxRequest(
            call_id=call_id,
            tool_name=tool_name,
            command=command,
            image=decision.image,
            cpus=decision.cpus,
            memory_mib=decision.memory_mib,
            timeout_s=decision.timeout_s,
            egress_profile=decision.egress_profile,
            env={str(k): str(v) for k, v in guest_env.items()},
            cwd=str(arguments["cwd"]) if arguments.get("cwd") else None,
            use_warm_snapshot=self.use_warm_snapshot if use_warm_snapshot is None else use_warm_snapshot,
        )
        sbx = self.backend.run_in_sandbox(req)
        rec = self.ledger.record(
            call_id=call_id,
            tool_name=tool_name,
            arguments=arguments,
            decision=decision,
            backend=sbx.backend,
            sandbox_result=sbx,
        )
        if sbx.stdout:
            self.policy.record_tool_result(
                tool_name=tool_name,
                content=sbx.stdout,
                parent_ids=[decision.argument_span_id] if decision.argument_span_id else None,
                agent_id=agent_id,
            )
        return ExecutionOutcome(
            call_id=call_id,
            decision=decision,
            audit_record=rec,
            output=sbx.stdout,
            stderr=sbx.stderr or (sbx.error or ""),
            exit_code=sbx.exit_code,
            blocked=False,
            sandbox_result=sbx,
        )
