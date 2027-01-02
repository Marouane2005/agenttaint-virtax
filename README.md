# AgentTaint Virtax

**Full AgentTaint kernel:** [AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2) · **2,000+ PyPI downloads** ([PyPI](https://pypi.org/project/agenttaint/))

**Provenance-gated disposable microVM sandboxing for AI agent tool calls**, built on [Virtax](https://virtax.dev) and [AgentTaint](https://pypi.org/project/agenttaint/) (`agenttaint==1.0.2`).

## What It Does

AI agents routinely ingest untrusted data (web pages, emails, GitHub issues, external files) and then invoke high-impact tools (shell commands, script runners, file processors, HTTP clients). Container-only sandboxes share the host kernel, while sandboxing every single read-only call adds unnecessary latency.

**AgentTaint Virtax** connects provenance taint tracking directly to Virtax's KVM microVM primitives so each tool call is routed to the exact isolation tier its data lineage requires:

```
                        ┌─────────────────────────────┐
   Untrusted / Internal │   AgentTaint v1.0.2 DAG     │
   Sources (web, email, │  SourceLabeler + Provenance │
   issues, secrets) ───▶│  Graph + RiskClassifier     │
                        └──────────────┬──────────────┘
                                       │
                                       ▼
                        ┌─────────────────────────────┐
                        │  EscalationPolicyEngine     │
                        │  (YAML/JSON policy rules)   │
                        └──────┬───────┬───────┬──────┘
                               │       │       │
            ┌──────────────────┘       │       └──────────────────┐
            ▼                          ▼                          ▼
   ┌─────────────────┐      ┌─────────────────────┐     ┌──────────────────┐
   │   ALLOW_HOST    │      │   SANDBOX_MICROVM   │     │      BLOCK       │
   │ Clean, read-    │      │ Disposable Virtax   │     │ Secret exfil,    │
   │ only, low-risk  │      │ KVM microVM via     │     │ tainted egress   │
   │ (<1 ms)         │      │ virtax.Client       │     │ destination, or  │
   └────────┬────────┘      │ • OCI or Point CoW  │     │ forbidden cmd    │
            │               │ • eBPF egress rules │     └────────┬─────────┘
            │               │ • 0 host secrets    │              │
            │               │ • finally teardown  │              │
            │               └──────────┬──────────┘              │
            └──────────────────────────┴─────────────────────────┘
                                       ▼
                        ┌─────────────────────────────┐
                        │  SQLite + JSONL Audit       │
                        │  Ledger (SHA-256 chained)   │
                        └─────────────────────────────┘
```

### Three Enforcement Tiers

1. **`ALLOW_HOST`**: Untainted, read-only, low-risk calls (e.g. `get_time`, `hash_text`, `list_dir`) run directly on the host with sub-millisecond overhead.
2. **`SANDBOX_MICROVM`**: Tool calls with arguments tainted by untrusted sources (explicitly via `parent_span_ids` or implicitly via structural/content provenance matching) or code-execution sinks (`shell_exec`, `run_script`) are automatically routed into a fresh, disposable Virtax OCI microVM:
   - Private isolated Virtax network (`client.network.create`)
   - Per-VM eBPF network egress policy (`virtax.NetDevice(egress=False)` for air-gapped sandboxes, or explicit `virtax.Rule` allowlists)
   - Strict CPU and memory caps and stripped host secret environment variables
   - Optional warm copy-on-write snapshot cloning via `client.machine.capture` + `client.image.point`
   - Streaming execution via `client.inside.exec` with timeout enforcement
   - Deterministic `finally:` teardown (`client.machine.stop` + `client.machine.remove(disks="boot")`)
3. **`BLOCK`**: High-risk exfiltration attempts (e.g. `INTERNAL` secret-tainted data sent to an external sink, untrusted-tainted destination URLs/recipients, or forbidden shell patterns such as `curl | sh`) are blocked before any microVM or host process launches.

## Demo Videos

- [**Virtax demo**](media/demo.mp4) (1:43, captioned): this entry's functional demo, showing actual output from the [successful live KVM run](https://github.com/Marouane2005/agenttaint-virtax/actions/runs/52615605145).
- [**Latest AgentTaint walkthrough**](media/agenttaint-demo-full.mp4) (2:32, [transcript](media/agenttaint-demo-full.srt)): a hidden instruction in an invoice email makes an unprotected MCP agent forward the invoice to an attacker. Behind the AgentTaint proxy, the same forward is blocked while a legitimate internal copy is allowed, and every decision is recorded. This is a deterministic replay with a scripted model.
- [**Latest AgentTaint walkthrough, short cut**](media/agenttaint-demo-short.mp4) (0:49, [transcript](media/agenttaint-demo-short.srt)): highlights of the same replay.

## AgentTaint v2 Kernel

[AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2) is the separate Rust security kernel built around the same provenance approach. This Virtax entry runs on the published Python package `agenttaint==1.0.2`; it does not bundle the v2 kernel.

- **Provenance firewall:** tracks where MCP tool-call arguments and HTTP requests came from, and uses default-deny policies to allow, block, or hold actions for one-time human approval.
- **Custom and signed policies:** custom policies in Cedar or the AgentTaint policy language, signed policy bundles, capability tokens, and multi-agent sessions.
- **Budgets:** capabilities can limit tokens, money, and network bytes for an agent and for everyone it starts. When a budget is used up, further actions are held.
- **Policy simulation:** decisions can be simulated from the command line and in an editor before a gateway uses a policy.
- **Auditing and replay:** a hash-chained audit log with signed checkpoints, optional protection of log contents, external witness and timestamp anchoring, session replay, and exports for auditors and SIEMs.
- **Sandboxes:** process, eBPF, and microVM sandboxes for running commands.
- **REWIND recovery:** journals calls before forwarding them, surfaces calls whose outcome is unknown after a crash, and supports compensation without automatically repeating a call.
- **Fleet dashboard and SDKs:** a dashboard for answering held calls and stopping sessions across gateways, with SDKs for Python, TypeScript, and Go.

Local verification of v2 commit [4df7d69](https://github.com/Marouane2005/AgentTaint/commit/4df7d69536a774e121c78b272a281a83e1b54440) on 2 Jan 2027:

| Suite | Result |
| --- | --- |
| Rust workspace | 532 passed, 30 skipped |
| Python SDK (Python 3.12, reference tests) | 820 passed, 1 skipped |
| Python SDK (Python 3.12, MCP client tests) | 515 passed, 2 skipped |
| Python SDK (Python 3.10) | 507 passed, 3 skipped |
| TypeScript SDK | 454 passed |
| Go SDK (race detector) | 31 passed |

The Python runs overlap and are not added together. The [GitHub CI run for this commit](https://github.com/Marouane2005/AgentTaint/actions/runs/53286369743) still reports failures in the `check`, `release`, `benchmark`, and `sandbox-ebpf` jobs, with several other per-crate jobs cancelled.

## Pre-Existing Code vs. Built for the Virtax Holiday Hackathon

In accordance with the Virtax Holiday Hackathon rules, this repository explicitly separates pre-existing code from new work:

- **Pre-existing dependency (`agenttaint==1.0.2` on PyPI):** Provides the core provenance schemas (`Origin`, `ProvenanceSpan`, `ProvenanceEdge`), `SourceLabeler`, `ProvenanceStore`, `ProvenanceGraph`, `TrustRegistry`, `RiskClassifier`, `extract_structural_values`, and `redact_sensitive`. Installed unmodified from PyPI.
- **Built during the Virtax Holiday Hackathon (100% of this repository):**
  - `src/agenttaint_virtax/policy.py`: YAML/JSON-configurable microVM escalation policy engine integrating AgentTaint provenance DAGs with `ALLOW_HOST` / `SANDBOX_MICROVM` / `BLOCK` decisions and per-VM eBPF egress profiles.
  - `src/agenttaint_virtax/virtax_backend.py`: Production Virtax microVM orchestrator built on the official `virtax` Python SDK (isolated networks, OCI boot disks, warm `Point` CoW snapshot capture/cloning, `NetDevice` eBPF egress enforcement, streaming `inside.exec`, timeout handling, and deterministic teardown), plus a local test-only `MockVirtaxBackend`.
  - `src/agenttaint_virtax/executor.py`: Unified three-tier execution engine.
  - `src/agenttaint_virtax/ledger.py`: Dual SQLite + JSONL audit ledger with SHA-256 hash chaining and tamper detection.
  - `src/agenttaint_virtax/mcp_gateway.py`: JSON-RPC 2.0 / MCP stdio tool-call proxy that tracks provenance across turns and transparently routes tainted calls into Virtax microVMs.
  - `src/agenttaint_virtax/cli.py`: `agenttaint-virtax` CLI (`demo`, `exec`, `benchmark`, `audit`, `mcp-proxy`).
  - `.github/workflows/virtax-live.yml`: Reproducible single-node Virtax live KVM workflow on GitHub Actions `ubuntu-24.04` (kernel 7.0 + `/dev/kvm` + 6 GiB pool).
  - `tests/`: Automated unit and live Virtax KVM integration test suite.

## How to Run

### 1. Against a Live Virtax KVM Cluster (Linux Kernel 6.17+ with `/dev/kvm`)

Install a single-node Virtax cluster using `virtax-install` (see [docs.virtax.dev/setup/install/one-server](https://docs.virtax.dev/setup/install/one-server)), then export the control API address and operator key:

```bash
pip install -e ".[dev]"

export VIRTAX_API="<server-ipv4>"
export VIRTAX_API_KEY="$(cat .virtax-state/api-key)"

# Run the 5-scenario provenance-gated microVM demo
agenttaint-virtax demo --backend virtax --audit-dir ./artifacts

# Benchmark cold OCI boot vs warm Virtax Point CoW clones
agenttaint-virtax benchmark --backend virtax --count 3 --warm-snapshot --audit-dir ./artifacts

# Run live KVM integration tests
pytest tests/test_live_virtax.py -v -s

# Verify the SHA-256 hash-chained SQLite/JSONL audit ledger
agenttaint-virtax audit --audit-dir ./artifacts --verify
```

### 2. Reproducible Live KVM Run on GitHub Actions

**Successful live KVM run:** [https://github.com/Marouane2005/agenttaint-virtax/actions/runs/52615605145](https://github.com/Marouane2005/agenttaint-virtax/actions/runs/52615605145). This run executed real microVM sandboxed tool calls with `ALLOW_HOST`, `SANDBOX_MICROVM`, and `BLOCK` verdicts, verified warm snapshot clones, passed the live integration test, and verified the audit ledger.

This repository includes [`.github/workflows/virtax-live.yml`](.github/workflows/virtax-live.yml), which boots a real single-node Virtax cluster on GitHub's `ubuntu-24.04` runner (kernel 7.0 with `CONFIG_MAPPING_DIRTY_HELPERS=y` and `/dev/kvm`), shrinks the storage pool to 6 GiB, runs the full live demo, warm snapshot benchmark, and `test_live_virtax.py`, and uploads the JSONL/SQLite audit ledger as workflow artifacts.

### 3. Local Unit Tests & Mock Mode (No KVM Required)

This entry has 19 unit tests passing locally.

```bash
pip install -e ".[dev]"
pytest -v
agenttaint-virtax demo --backend mock --warm-snapshot --audit-dir ./local-artifacts
```

### 4. MCP Stdio Proxy Mode

```bash
export VIRTAX_API="<server-ipv4>"
export VIRTAX_API_KEY="$(cat .virtax-state/api-key)"
agenttaint-virtax mcp-proxy --backend virtax --audit-dir ./artifacts
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
