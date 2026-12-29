"""AgentTaint Virtax: provenance-gated disposable microVM sandboxing for AI agent tool calls."""

from .executor import ProvenanceSandboxExecutor
from .ledger import AuditLedger
from .mcp_gateway import MCPVirtaxGateway
from .models import (
    AuditRecord,
    EgressProfile,
    EgressRuleSpec,
    EnforcementTier,
    PolicyDecision,
    SandboxRequest,
    SandboxResult,
)
from .policy import EscalationPolicyEngine, PolicyConfig
from .virtax_backend import MockVirtaxBackend, SandboxBackend, VirtaxBackend

__version__ = "0.1.0"

__all__ = [
    "AuditLedger",
    "AuditRecord",
    "EgressProfile",
    "EgressRuleSpec",
    "EnforcementTier",
    "EscalationPolicyEngine",
    "MCPVirtaxGateway",
    "MockVirtaxBackend",
    "PolicyConfig",
    "PolicyDecision",
    "ProvenanceSandboxExecutor",
    "SandboxBackend",
    "SandboxRequest",
    "SandboxResult",
    "VirtaxBackend",
    "__version__",
]
