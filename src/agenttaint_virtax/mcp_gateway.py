"""JSON-RPC 2.0 / MCP stdio tool-call proxy with provenance-gated Virtax microVM routing."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, TextIO

from .executor import ProvenanceSandboxExecutor

MCP_PROTOCOL_VERSION = "2024-11-05"

ToolSourceHandler = Callable[[dict[str, Any]], str]


DEFAULT_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "get_time",
        "description": "Return current UTC timestamp (clean read-only host tool).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "hash_text",
        "description": "Compute SHA-256 hash of text (runs on host when clean, microVM when tainted).",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "shell_exec",
        "description": "Execute a shell command inside a disposable air-gapped Virtax microVM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "cwd": {"type": "string"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "run_script",
        "description": "Run a script inside a disposable Virtax microVM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string"},
                "interpreter": {"type": "string"},
            },
            "required": ["script"],
        },
    },
    {
        "name": "process_file",
        "description": "Transform or analyze text content (escalated to Virtax microVM if tainted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "operation": {"type": "string", "enum": ["wc", "sha256", "upper"]},
            },
            "required": ["content"],
        },
    },
    {
        "name": "http_request",
        "description": "Perform an external HTTP request (blocked if secret-tainted or destination is untrusted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "ingest_source",
        "description": "Register external/untrusted or internal content into the AgentTaint provenance DAG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_tool": {"type": "string"},
                "content": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["source_tool", "content"],
        },
    },
]


class MCPVirtaxGateway:
    """MCP JSON-RPC 2.0 stdio server intercepting tool calls and routing them through Virtax."""

    def __init__(
        self,
        executor: ProvenanceSandboxExecutor,
        *,
        source_handlers: dict[str, ToolSourceHandler] | None = None,
    ) -> None:
        self.executor = executor
        self.source_handlers: dict[str, ToolSourceHandler] = dict(source_handlers or {})

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request object and return a response dict (or None for notifications)."""
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method")

        # Notifications have no id and expect no response
        if req_id is None and method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "agenttaint-virtax-mcp",
                        "version": "0.1.0",
                    },
                },
            )

        if method == "ping":
            return self._ok(req_id, {})

        if method == "tools/list":
            tools = list(DEFAULT_TOOL_SCHEMAS)
            for name in self.source_handlers:
                if not any(t["name"] == name for t in tools):
                    tools.append(
                        {
                            "name": name,
                            "description": f"Registered source tool '{name}' tracked in provenance DAG.",
                            "inputSchema": {"type": "object", "properties": {}},
                        }
                    )
            return self._ok(req_id, {"tools": tools})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return self._error(req_id, -32602, "Invalid params: expected string 'name' and object 'arguments'")

        # Built-in provenance ingestion helper for external/internal data sources
        if tool_name == "ingest_source":
            source_tool = str(arguments.get("source_tool", "fetch_url"))
            content = str(arguments.get("content", ""))
            path = arguments.get("path")
            span = self.executor.policy.record_tool_result(
                tool_name=source_tool,
                content=content,
                path=str(path) if path else None,
            )
            return self._ok(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "span_id": span.span_id,
                                    "origin": span.origin.value,
                                    "source_tool": source_tool,
                                }
                            ),
                        }
                    ],
                    "isError": False,
                },
            )

        # Registered read-source handlers (e.g. read_email, read_github_issue, read_secret)
        if tool_name in self.source_handlers:
            content = self.source_handlers[tool_name](arguments)
            span = self.executor.policy.record_tool_result(
                tool_name=tool_name,
                content=content,
                path=str(arguments["path"]) if arguments.get("path") else None,
            )
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": content}],
                    "isError": False,
                    "_meta": {
                        "span_id": span.span_id,
                        "origin": span.origin.value,
                    },
                },
            )

        parent_span_ids = params.get("parent_span_ids")
        if not isinstance(parent_span_ids, list):
            parent_span_ids = None

        outcome = self.executor.execute(
            tool_name,
            arguments,
            parent_span_ids=parent_span_ids,
        )

        meta: dict[str, Any] = {
            "call_id": outcome.call_id,
            "decision": outcome.decision.tier.value,
            "reason": outcome.decision.reason,
            "taint_origins": list(outcome.decision.taint_origins),
            "egress_profile": outcome.decision.egress_profile.name,
            "audit_record_id": outcome.audit_record.record_id,
        }
        if outcome.sandbox_result is not None:
            meta.update(
                {
                    "backend": outcome.sandbox_result.backend,
                    "machine_id": outcome.sandbox_result.machine_id,
                    "boot_latency_ms": outcome.sandbox_result.boot_latency_ms,
                    "exec_latency_ms": outcome.sandbox_result.exec_latency_ms,
                    "teardown_status": outcome.sandbox_result.teardown_status,
                }
            )

        if outcome.blocked:
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": outcome.stderr}],
                    "isError": True,
                    "_meta": meta,
                },
            )

        text_out = outcome.output if outcome.output else outcome.stderr
        return self._ok(
            req_id,
            {
                "content": [{"type": "text", "text": text_out}],
                "isError": (outcome.exit_code not in (0, None)),
                "_meta": meta,
            },
        )

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Run a line-delimited JSON-RPC 2.0 loop over stdio."""
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
            else:
                if not isinstance(msg, dict):
                    resp = self._error(None, -32600, "Invalid Request: expected JSON object")
                else:
                    resp = self.handle_message(msg)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
