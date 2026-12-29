"""Provenance-gated microVM escalation policy engine built on AgentTaint v1.0.2."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from agenttaint_core import (
    EdgeRelationship,
    Origin,
    ProvenanceEdge,
    ProvenanceSpan,
    SpanKind,
    content_hash,
)
from agenttaint_provenance import (
    ProvenanceGraph,
    ProvenanceStore,
    SourceLabeler,
    TrustRegistry,
)
from agenttaint_provenance.trust import RiskTier, ToolTrustEntry
from agenttaint_reconstruction import extract_structural_values
from agenttaint_risk import RiskClassifier

from .models import EgressProfile, EgressRuleSpec, EnforcementTier, PolicyDecision

_DESTINATION_KEYS = frozenset(
    {"url", "uri", "endpoint", "host", "hostname", "to", "recipient", "recipients", "webhook", "target"}
)

_ORIGIN_MAP: dict[str, Origin] = {
    "USER": Origin.USER,
    "TRUSTED_TOOL": Origin.TRUSTED_TOOL,
    "UNTRUSTED_TOOL": Origin.UNTRUSTED_TOOL,
    "INTERNAL": Origin.INTERNAL,
    "UNKNOWN": Origin.UNKNOWN,
}

_RISK_MAP: dict[str, RiskTier] = {
    "LOW": RiskTier.LOW,
    "MEDIUM": RiskTier.MEDIUM,
    "HIGH": RiskTier.HIGH,
}


@dataclass(frozen=True, slots=True)
class SinkPolicy:
    """Configuration for a single tool sink."""

    name: str
    category: str = "general"
    allow_host_when_clean: bool = False
    always_sandbox: bool = False
    egress: str = "none"
    block_on_secret_taint: bool = True
    block_on_tainted_destination: bool = False
    image: str | None = None
    cpus: int | None = None
    memory_mib: int | None = None
    timeout_s: float | None = None


@dataclass(slots=True)
class PolicyConfig:
    """Loaded YAML/JSON escalation policy configuration."""

    version: int = 1
    default_image: str = "docker.io/library/busybox:1.37"
    default_cpus: int = 1
    default_memory_mib: int = 256
    default_timeout_s: float = 30.0
    internal_path_prefixes: list[str] = field(
        default_factory=lambda: ["/etc/shadow", "/etc/secrets", "~/.ssh", ".env", "secrets/"]
    )
    sources: dict[str, tuple[Origin, RiskTier]] = field(default_factory=dict)
    sinks: dict[str, SinkPolicy] = field(default_factory=dict)
    egress_profiles: dict[str, EgressProfile] = field(default_factory=dict)
    blocked_command_patterns: list[str] = field(default_factory=list)

    @classmethod
    def default(cls) -> PolicyConfig:
        """Built-in default policy matching policies/default-policy.yaml."""
        default_yaml = Path(__file__).resolve().parents[2] / "policies" / "default-policy.yaml"
        if default_yaml.is_file():
            return cls.from_file(default_yaml)
        return cls.from_dict(
            {
                "version": 1,
                "default_image": "docker.io/library/busybox:1.37",
                "default_cpus": 1,
                "default_memory_mib": 256,
                "default_timeout_s": 30,
                "sources": {
                    "fetch_url": {"origin": "UNTRUSTED_TOOL", "risk": "MEDIUM"},
                    "read_email": {"origin": "UNTRUSTED_TOOL", "risk": "MEDIUM"},
                    "read_github_issue": {"origin": "UNTRUSTED_TOOL", "risk": "MEDIUM"},
                    "scrape_web": {"origin": "UNTRUSTED_TOOL", "risk": "MEDIUM"},
                    "read_secret": {"origin": "INTERNAL", "risk": "HIGH"},
                    "read_local_doc": {"origin": "TRUSTED_TOOL", "risk": "LOW"},
                    "list_dir": {"origin": "TRUSTED_TOOL", "risk": "LOW"},
                    "get_time": {"origin": "TRUSTED_TOOL", "risk": "LOW"},
                },
                "sinks": {
                    "list_dir": {"category": "read_only", "allow_host_when_clean": True, "egress": "none"},
                    "get_time": {"category": "read_only", "allow_host_when_clean": True, "egress": "none"},
                    "read_local_doc": {"category": "read_only", "allow_host_when_clean": True, "egress": "none"},
                    "hash_text": {"category": "read_only", "allow_host_when_clean": True, "egress": "none"},
                    "shell_exec": {"category": "code_exec", "always_sandbox": True, "egress": "none"},
                    "run_script": {"category": "code_exec", "always_sandbox": True, "egress": "none"},
                    "process_file": {"category": "file_transform", "always_sandbox": False, "egress": "none"},
                    "http_request": {
                        "category": "external_egress",
                        "egress": "restricted",
                        "block_on_secret_taint": True,
                        "block_on_tainted_destination": True,
                    },
                    "send_email": {
                        "category": "external_egress",
                        "egress": "restricted",
                        "block_on_secret_taint": True,
                        "block_on_tainted_destination": True,
                    },
                },
                "egress_profiles": {
                    "none": {"allow_all": False, "rules": []},
                    "restricted": {
                        "allow_all": False,
                        "rules": [
                            {"action": "allow", "to": "1.1.1.1/32", "protocol": "tcp", "ports": [443]},
                        ],
                    },
                    "full": {"allow_all": True, "rules": []},
                },
                "blocked_command_patterns": [
                    r"curl.*|.*sh",
                    r"wget.*|.*sh",
                    r"/dev/tcp/",
                    r"ncs+-e",
                    r"rms+-rfs+/",
                ],
            }
        )

    @classmethod
    def from_file(cls, path: str | Path) -> PolicyConfig:
        p = Path(path)
        raw = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".json":
            data = json.loads(raw)
        else:
            data = yaml.safe_load(raw) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyConfig:
        sources: dict[str, tuple[Origin, RiskTier]] = {}
        for name, spec in (data.get("sources") or {}).items():
            origin = _ORIGIN_MAP.get(str(spec.get("origin", "UNTRUSTED_TOOL")).upper(), Origin.UNTRUSTED_TOOL)
            risk = _RISK_MAP.get(str(spec.get("risk", "MEDIUM")).upper(), RiskTier.MEDIUM)
            sources[name] = (origin, risk)

        sinks: dict[str, SinkPolicy] = {}
        for name, spec in (data.get("sinks") or {}).items():
            sinks[name] = SinkPolicy(
                name=name,
                category=str(spec.get("category", "general")),
                allow_host_when_clean=bool(spec.get("allow_host_when_clean", False)),
                always_sandbox=bool(spec.get("always_sandbox", False)),
                egress=str(spec.get("egress", "none")),
                block_on_secret_taint=bool(spec.get("block_on_secret_taint", True)),
                block_on_tainted_destination=bool(spec.get("block_on_tainted_destination", False)),
                image=spec.get("image"),
                cpus=int(spec["cpus"]) if spec.get("cpus") is not None else None,
                memory_mib=int(spec["memory_mib"]) if spec.get("memory_mib") is not None else None,
                timeout_s=float(spec["timeout_s"]) if spec.get("timeout_s") is not None else None,
            )

        egress_profiles: dict[str, EgressProfile] = {
            "none": EgressProfile(name="none", allow_all=False, rules=()),
        }
        for name, spec in (data.get("egress_profiles") or {}).items():
            rules: list[EgressRuleSpec] = []
            for r in spec.get("rules") or []:
                rules.append(
                    EgressRuleSpec(
                        action=str(r.get("action", "allow")),
                        to=str(r["to"]),
                        protocol=r.get("protocol"),
                        ports=tuple(int(port) for port in (r.get("ports") or [])),
                    )
                )
            egress_profiles[name] = EgressProfile(
                name=name,
                allow_all=bool(spec.get("allow_all", False)),
                rules=tuple(rules),
            )

        return cls(
            version=int(data.get("version", 1)),
            default_image=str(data.get("default_image", "docker.io/library/busybox:1.37")),
            default_cpus=int(data.get("default_cpus", 1)),
            default_memory_mib=int(data.get("default_memory_mib", 256)),
            default_timeout_s=float(data.get("default_timeout_s", 30.0)),
            internal_path_prefixes=list(
                data.get("internal_path_prefixes")
                or ["/etc/shadow", "/etc/secrets", "~/.ssh", ".env", "secrets/"]
            ),
            sources=sources,
            sinks=sinks,
            egress_profiles=egress_profiles,
            blocked_command_patterns=list(data.get("blocked_command_patterns") or []),
        )


def _flatten_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for v in value:
            out.extend(_flatten_strings(v))
        return out
    return [str(value)] if value is not None else []


class EscalationPolicyEngine:
    """Combines AgentTaint provenance DAG tracking with Virtax microVM escalation rules."""

    def __init__(
        self,
        config: PolicyConfig | None = None,
        *,
        provenance_db_url: str = "sqlite+pysqlite:///:memory:",
    ) -> None:
        self.config = config or PolicyConfig.default()
        self.trust_registry = self._build_trust_registry(self.config)
        self.labeler = SourceLabeler(self.trust_registry, retain_redacted=True)
        self.store = ProvenanceStore(provenance_db_url)
        self.graph = ProvenanceGraph(self.store)
        self.risk_classifier = RiskClassifier(self.trust_registry)
        self._compiled_blocked = [
            re.compile(pat, re.IGNORECASE) for pat in self.config.blocked_command_patterns
        ]
        # Track raw tokens & structural values from ingested spans for implicit taint linking
        self._span_fingerprints: dict[str, set[str]] = {}
        self._span_origins: dict[str, Origin] = {}

    @staticmethod
    def _build_trust_registry(config: PolicyConfig) -> TrustRegistry:
        tools: dict[str, ToolTrustEntry] = {}
        for name, (origin, risk) in config.sources.items():
            tools[name] = ToolTrustEntry(
                tool_name=name,
                result_origin=origin,
                default_risk=risk,
            )
        for name, sink in config.sinks.items():
            if name not in tools:
                risk = (
                    RiskTier.HIGH
                    if sink.category in {"code_exec", "external_egress"}
                    else RiskTier.LOW
                    if sink.allow_host_when_clean
                    else RiskTier.MEDIUM
                )
                origin = Origin.TRUSTED_TOOL if sink.allow_host_when_clean else Origin.UNTRUSTED_TOOL
                tools[name] = ToolTrustEntry(
                    tool_name=name,
                    result_origin=origin,
                    default_risk=risk,
                )
        return TrustRegistry(
            version=config.version,
            defaults_result_origin=Origin.UNTRUSTED_TOOL,
            defaults_risk=RiskTier.MEDIUM,
            tools=tools,
            internal_path_prefixes=list(config.internal_path_prefixes),
        )

    def _index_span_content(self, span: ProvenanceSpan, content: str) -> None:
        self._span_origins[span.span_id] = span.origin
        tokens: set[str] = set()
        for val in extract_structural_values(content):
            s = str(getattr(val, "normalized", None) or getattr(val, "value", val))
            if len(s) >= 5:
                tokens.add(s.lower())
        # Also index distinctive non-trivial lines/tokens (secrets, payloads, URLs)
        stripped = content.strip()
        if len(stripped) >= 8:
            tokens.add(stripped.lower())
        for tok in re.findall(r"[A-Za-z0-9_./:@-]{10,}", content):
            tokens.add(tok.lower())
        self._span_fingerprints[span.span_id] = tokens

    def record_user_instruction(self, content: str, *, agent_id: str | None = None) -> ProvenanceSpan:
        span = self.labeler.label_user_instruction(content=content, agent_id=agent_id)
        self.graph.add_span(span)
        self._index_span_content(span, content)
        return span

    def record_tool_result(
        self,
        tool_name: str,
        content: str,
        *,
        path: str | None = None,
        parent_ids: list[str] | None = None,
        agent_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ProvenanceSpan:
        span = self.labeler.label_tool_result(
            tool_name=tool_name,
            content=content,
            path=path,
            parent_ids=parent_ids,
            agent_id=agent_id,
            metadata=metadata,
        )
        self.graph.add_span(span)
        for pid in parent_ids or []:
            if self.graph.has_node(pid):
                self.graph.add_edge(
                    ProvenanceEdge(
                        src_span_id=pid,
                        dst_span_id=span.span_id,
                        relationship=EdgeRelationship.DERIVED_FROM,
                    )
                )
        self._index_span_content(span, content)
        return span

    def _infer_parent_spans(self, text_values: list[str]) -> list[str]:
        if not text_values:
            return []
        joined_lower = "\n".join(text_values).lower()
        structural = {
            str(getattr(v, "normalized", None) or getattr(v, "value", v)).lower()
            for t in text_values
            for v in extract_structural_values(t)
            if len(str(getattr(v, "normalized", None) or getattr(v, "value", v))) >= 5
        }
        matched: list[str] = []
        for span_id, fingerprints in self._span_fingerprints.items():
            # Only auto-link untrusted/internal/unknown spans to avoid noisy trusted matches
            origin = self._span_origins.get(span_id, Origin.UNKNOWN)
            if origin not in {Origin.UNTRUSTED_TOOL, Origin.INTERNAL, Origin.UNKNOWN}:
                continue
            if structural & fingerprints:
                matched.append(span_id)
                continue
            for fp in fingerprints:
                if len(fp) >= 10 and fp in joined_lower:
                    matched.append(span_id)
                    break
        return matched

    def _collect_lineage_origins(self, span_ids: list[str]) -> tuple[set[Origin], list[str]]:
        origins: set[Origin] = set()
        all_ancestors: list[str] = []
        seen: set[str] = set()
        for sid in span_ids:
            if sid not in seen and self.graph.has_node(sid):
                seen.add(sid)
                all_ancestors.append(sid)
                sp = self.graph.get_span(sid)
                if sp is not None:
                    origins.add(sp.origin)
            if self.graph.has_node(sid):
                for anc_id in self.graph.ancestors(sid):
                    if anc_id not in seen:
                        seen.add(anc_id)
                        all_ancestors.append(anc_id)
                        anc = self.graph.get_span(anc_id)
                        if anc is not None:
                            origins.add(anc.origin)
        return origins, all_ancestors

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        parent_span_ids: list[str] | None = None,
        agent_id: str | None = None,
    ) -> PolicyDecision:
        """Evaluate a tool call and return ALLOW_HOST, SANDBOX_MICROVM, or BLOCK."""
        sink = self.config.sinks.get(tool_name, SinkPolicy(name=tool_name))
        risk_tier = self.risk_classifier.classify(tool_name, arguments)

        all_arg_strings = _flatten_strings(arguments)
        explicit_parents = list(parent_span_ids or [])
        inferred_parents = self._infer_parent_spans(all_arg_strings)
        combined_parents = list(dict.fromkeys(explicit_parents + inferred_parents))

        # Record the tool argument span in the AgentTaint provenance DAG
        serialized_args = json.dumps(arguments, sort_keys=True, default=str)
        origins, ancestor_ids = self._collect_lineage_origins(combined_parents)

        # Determine dominant origin for the argument span
        if Origin.INTERNAL in origins:
            arg_origin = Origin.INTERNAL
        elif Origin.UNTRUSTED_TOOL in origins:
            arg_origin = Origin.UNTRUSTED_TOOL
        elif Origin.UNKNOWN in origins:
            arg_origin = Origin.UNKNOWN
        elif Origin.TRUSTED_TOOL in origins:
            arg_origin = Origin.TRUSTED_TOOL
        else:
            arg_origin = Origin.USER

        arg_span = ProvenanceSpan(
            origin=arg_origin,
            kind=SpanKind.TOOL_ARG,
            source=tool_name,
            content_hash=content_hash(serialized_args),
            parent_ids=combined_parents,
            agent_id=agent_id,
            metadata={"tool_name": tool_name},
        )
        self.graph.add_span(arg_span)
        for pid in combined_parents:
            if self.graph.has_node(pid):
                self.graph.add_edge(
                    ProvenanceEdge(
                        src_span_id=pid,
                        dst_span_id=arg_span.span_id,
                        relationship=EdgeRelationship.USED_IN_TOOL_ARGUMENT,
                    )
                )

        egress_profile = self.config.egress_profiles.get(
            sink.egress, EgressProfile(name="none", allow_all=False, rules=())
        )
        image = sink.image or self.config.default_image
        cpus = sink.cpus or self.config.default_cpus
        memory_mib = sink.memory_mib or self.config.default_memory_mib
        timeout_s = sink.timeout_s or self.config.default_timeout_s

        origin_names = tuple(sorted(o.value for o in origins))
        matched_rules: list[str] = []

        # Rule 1: Block forbidden command patterns outright
        for pat in self._compiled_blocked:
            if any(pat.search(s) for s in all_arg_strings):
                matched_rules.append(f"blocked_pattern:{pat.pattern}")
                return PolicyDecision(
                    tier=EnforcementTier.BLOCK,
                    tool_name=tool_name,
                    reason=f"Blocked forbidden command pattern ({pat.pattern})",
                    taint_origins=origin_names,
                    ancestor_span_ids=tuple(ancestor_ids),
                    argument_span_id=arg_span.span_id,
                    risk_tier=risk_tier.value,
                    egress_profile=egress_profile,
                    image=image,
                    cpus=cpus,
                    memory_mib=memory_mib,
                    timeout_s=timeout_s,
                    matched_rules=tuple(matched_rules),
                )

        # Rule 2: Block secret/INTERNAL-tainted data flowing to external egress sinks
        if sink.category == "external_egress" and sink.block_on_secret_taint and Origin.INTERNAL in origins:
            matched_rules.append("block_secret_exfiltration")
            return PolicyDecision(
                tier=EnforcementTier.BLOCK,
                tool_name=tool_name,
                reason="Blocked exfiltration: INTERNAL/secret-tainted data cannot reach external sink",
                taint_origins=origin_names,
                ancestor_span_ids=tuple(ancestor_ids),
                argument_span_id=arg_span.span_id,
                risk_tier=risk_tier.value,
                egress_profile=egress_profile,
                image=image,
                cpus=cpus,
                memory_mib=memory_mib,
                timeout_s=timeout_s,
                matched_rules=tuple(matched_rules),
            )

        # Rule 3: Block untrusted-tainted destination URL/recipient on external egress sinks
        if sink.category == "external_egress" and sink.block_on_tainted_destination:
            dest_values: list[str] = []
            for k, v in arguments.items():
                if k.lower() in _DESTINATION_KEYS:
                    dest_values.extend(_flatten_strings(v))
            dest_inferred = self._infer_parent_spans(dest_values)
            dest_origins, _ = self._collect_lineage_origins(dest_inferred)
            # Also treat explicit untrusted parents when destination is present and untrusted taint exists
            if (
                Origin.UNTRUSTED_TOOL in dest_origins
                or Origin.UNKNOWN in dest_origins
                or (dest_values and Origin.UNTRUSTED_TOOL in origins and not dest_inferred and explicit_parents)
            ):
                matched_rules.append("block_tainted_destination")
                return PolicyDecision(
                    tier=EnforcementTier.BLOCK,
                    tool_name=tool_name,
                    reason="Blocked external call: destination URL/recipient is tainted by untrusted provenance",
                    taint_origins=origin_names,
                    ancestor_span_ids=tuple(ancestor_ids),
                    argument_span_id=arg_span.span_id,
                    risk_tier=risk_tier.value,
                    egress_profile=egress_profile,
                    image=image,
                    cpus=cpus,
                    memory_mib=memory_mib,
                    timeout_s=timeout_s,
                    matched_rules=tuple(matched_rules),
                )

        # Rule 4: Escalate to disposable Virtax microVM when sink always requires sandboxing
        if sink.always_sandbox:
            matched_rules.append("always_sandbox_sink")
            if Origin.UNTRUSTED_TOOL in origins or Origin.UNKNOWN in origins:
                matched_rules.append("untrusted_taint_present")
            if Origin.INTERNAL in origins:
                matched_rules.append("internal_taint_isolated")
            # Force air-gapped egress whenever untrusted or internal taint is present
            effective_egress = (
                EgressProfile(name="none", allow_all=False, rules=())
                if (Origin.UNTRUSTED_TOOL in origins or Origin.INTERNAL in origins or Origin.UNKNOWN in origins)
                else egress_profile
            )
            return PolicyDecision(
                tier=EnforcementTier.SANDBOX_MICROVM,
                tool_name=tool_name,
                reason=f"Escalated '{tool_name}' ({sink.category}) into disposable Virtax microVM",
                taint_origins=origin_names,
                ancestor_span_ids=tuple(ancestor_ids),
                argument_span_id=arg_span.span_id,
                risk_tier=risk_tier.value,
                egress_profile=effective_egress,
                image=image,
                cpus=cpus,
                memory_mib=memory_mib,
                timeout_s=timeout_s,
                matched_rules=tuple(matched_rules),
            )

        # Rule 5: Escalate to disposable Virtax microVM when untrusted/unknown/internal taint is present
        if origins & {Origin.UNTRUSTED_TOOL, Origin.UNKNOWN, Origin.INTERNAL}:
            matched_rules.append("tainted_arguments_escalated")
            effective_egress = (
                EgressProfile(name="none", allow_all=False, rules=())
                if sink.category != "external_egress"
                else egress_profile
            )
            return PolicyDecision(
                tier=EnforcementTier.SANDBOX_MICROVM,
                tool_name=tool_name,
                reason=f"Escalated tainted '{tool_name}' call (origins={','.join(origin_names)}) into Virtax microVM",
                taint_origins=origin_names,
                ancestor_span_ids=tuple(ancestor_ids),
                argument_span_id=arg_span.span_id,
                risk_tier=risk_tier.value,
                egress_profile=effective_egress,
                image=image,
                cpus=cpus,
                memory_mib=memory_mib,
                timeout_s=timeout_s,
                matched_rules=tuple(matched_rules),
            )

        # Rule 6: Escalate HIGH-risk tools even if untainted
        if risk_tier == RiskTier.HIGH:
            matched_rules.append("high_risk_tool_escalated")
            return PolicyDecision(
                tier=EnforcementTier.SANDBOX_MICROVM,
                tool_name=tool_name,
                reason=f"Escalated HIGH-risk tool '{tool_name}' into disposable Virtax microVM",
                taint_origins=origin_names,
                ancestor_span_ids=tuple(ancestor_ids),
                argument_span_id=arg_span.span_id,
                risk_tier=risk_tier.value,
                egress_profile=egress_profile,
                image=image,
                cpus=cpus,
                memory_mib=memory_mib,
                timeout_s=timeout_s,
                matched_rules=tuple(matched_rules),
            )

        # Rule 7: Allow clean, read-only, low-risk calls directly on host
        if sink.allow_host_when_clean:
            matched_rules.append("clean_read_only_host")
            return PolicyDecision(
                tier=EnforcementTier.ALLOW_HOST,
                tool_name=tool_name,
                reason=f"Allowed clean read-only '{tool_name}' directly on host",
                taint_origins=origin_names,
                ancestor_span_ids=tuple(ancestor_ids),
                argument_span_id=arg_span.span_id,
                risk_tier=risk_tier.value,
                egress_profile=egress_profile,
                image=image,
                cpus=cpus,
                memory_mib=memory_mib,
                timeout_s=timeout_s,
                matched_rules=tuple(matched_rules),
            )

        # Default fail-safe: sandbox unknown/unclassified tools
        matched_rules.append("default_fail_safe_sandbox")
        return PolicyDecision(
            tier=EnforcementTier.SANDBOX_MICROVM,
            tool_name=tool_name,
            reason=f"Fail-safe sandbox for unclassified tool '{tool_name}'",
            taint_origins=origin_names,
            ancestor_span_ids=tuple(ancestor_ids),
            argument_span_id=arg_span.span_id,
            risk_tier=risk_tier.value,
            egress_profile=EgressProfile(name="none", allow_all=False, rules=()),
            image=image,
            cpus=cpus,
            memory_mib=memory_mib,
            timeout_s=timeout_s,
            matched_rules=tuple(matched_rules),
        )
