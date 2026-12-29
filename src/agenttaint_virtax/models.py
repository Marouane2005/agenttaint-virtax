"""Typed data models for AgentTaint Virtax provenance-gated microVM sandboxing."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class EnforcementTier(StrEnum):
    """Three-tier enforcement decision produced by the provenance policy engine."""

    ALLOW_HOST = "ALLOW_HOST"
    SANDBOX_MICROVM = "SANDBOX_MICROVM"
    BLOCK = "BLOCK"


@dataclass(frozen=True, slots=True)
class EgressRuleSpec:
    """One Virtax eBPF egress rule for a microVM network interface."""

    action: str  # "allow" or "deny"
    to: str  # CIDR block, e.g. "1.1.1.1/32"
    protocol: str | None = None  # "tcp", "udp", "icmp"
    ports: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class EgressProfile:
    """Named egress policy enforced on the microVM's Virtax NetDevice."""

    name: str
    allow_all: bool = False
    rules: tuple[EgressRuleSpec, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating a tool call against AgentTaint provenance and escalation rules."""

    tier: EnforcementTier
    tool_name: str
    reason: str
    taint_origins: tuple[str, ...] = ()
    ancestor_span_ids: tuple[str, ...] = ()
    argument_span_id: str | None = None
    risk_tier: str = "MEDIUM"
    egress_profile: EgressProfile = field(
        default_factory=lambda: EgressProfile(name="none", allow_all=False, rules=())
    )
    image: str = "docker.io/library/busybox:1.37"
    cpus: int = 1
    memory_mib: int = 256
    timeout_s: float = 30.0
    matched_rules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SandboxRequest:
    """Execution request sent to a Virtax microVM sandbox backend."""

    call_id: str
    tool_name: str
    command: tuple[str, ...]
    image: str = "docker.io/library/busybox:1.37"
    cpus: int = 1
    memory_mib: int = 256
    timeout_s: float = 30.0
    egress_profile: EgressProfile = field(
        default_factory=lambda: EgressProfile(name="none", allow_all=False, rules=())
    )
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    use_warm_snapshot: bool = False


@dataclass(frozen=True, slots=True)
class SandboxResult:
    """Outcome of running a tool payload inside a disposable Virtax microVM."""

    call_id: str
    backend: str
    machine_id: str
    machine_name: str
    network_id: str
    image: str
    egress_profile: str
    exit_code: int | None
    stdout: str
    stderr: str
    boot_latency_ms: float
    exec_latency_ms: float
    teardown_latency_ms: float
    teardown_status: str  # "removed", "failed", "skipped"
    timed_out: bool = False
    signalled: str | None = None
    cloned_from_point: str | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Structured audit ledger entry persisted to both SQLite and JSONL."""

    record_id: str
    timestamp: str
    call_id: str
    tool_name: str
    arguments_redacted: dict[str, Any]
    decision: EnforcementTier
    reason: str
    risk_tier: str
    taint_origins: list[str]
    ancestor_span_ids: list[str]
    matched_rules: list[str]
    egress_profile: str
    backend: str
    machine_id: str | None
    boot_latency_ms: float | None
    exec_latency_ms: float | None
    exit_code: int | None
    teardown_status: str
    timed_out: bool
    prev_hash: str
    record_hash: str

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()
