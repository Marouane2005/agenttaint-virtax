"""Virtax microVM sandbox orchestrator using the real virtax Python SDK."""

from __future__ import annotations

import os
import re
import subprocess
import time
import uuid
from datetime import timedelta
from typing import Any, Protocol, runtime_checkable

import virtax

from .models import EgressProfile, SandboxRequest, SandboxResult

_SECRET_ENV_PATTERNS = re.compile(
    r"(SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|AWS_|GCP_|OPENAI_|ANTHROPIC_|VIRTAX_)",
    re.IGNORECASE,
)


def sanitize_guest_env(env: dict[str, str] | None) -> dict[str, str]:
    """Strip any secret-like environment variables before injecting into a microVM."""
    if not env:
        return {}
    return {k: v for k, v in env.items() if not _SECRET_ENV_PATTERNS.search(k)}


def build_virtax_egress(profile: EgressProfile) -> bool | tuple[virtax.Rule, ...]:
    """Translate an EgressProfile into a Virtax NetDevice egress value."""
    if profile.allow_all:
        return True
    if not profile.rules:
        return False
    return tuple(
        virtax.Rule(
            action=r.action,
            to=r.to,
            protocol=r.protocol,
            ports=r.ports,
        )
        for r in profile.rules
    )


@runtime_checkable
class SandboxBackend(Protocol):
    """Protocol implemented by VirtaxBackend and local test-only MockVirtaxBackend."""

    name: str

    def run_in_sandbox(self, request: SandboxRequest) -> SandboxResult:
        ...

    def warm_snapshot(self, image: str) -> str:
        ...

    def cluster_info(self) -> dict[str, Any]:
        ...

    def close(self) -> None:
        ...


class VirtaxBackend:
    """Production microVM orchestrator backed by a real Virtax cluster via virtax.Client."""

    name = "virtax"

    def __init__(
        self,
        *,
        api: str | None = None,
        proof: str | None = None,
        network_name: str = "agenttaint-sandbox-net",
        client: Any | None = None,
    ) -> None:
        self._owns_client = client is None
        self.client: Any = client if client is not None else virtax.Client(api, proof=proof)
        self.network_name = network_name
        self._network_id: str | None = None
        self._warm_points: dict[str, str] = {}

    def ensure_network(self) -> str:
        """Create or reuse the isolated Virtax private network for sandbox microVMs."""
        if self._network_id is not None:
            return self._network_id
        existing = self.client.network.list(name=self.network_name)
        if existing:
            self._network_id = str(existing[0].id)
            return self._network_id
        net = self.client.network.create(
            name=self.network_name,
            labels={"managed-by": "agenttaint-virtax"},
        )
        self._network_id = str(net.id)
        return self._network_id

    def warm_snapshot(self, image: str) -> str:
        """Boot a template OCI microVM, capture a Virtax Point (memory+disk CoW snapshot), and cache it."""
        if image in self._warm_points:
            return self._warm_points[image]
        network_id = self.ensure_network()
        boot = self.client.image.oci(image, labels={"role": "agenttaint-template"})
        tpl_name = f"at-tpl-{uuid.uuid4().hex[:8]}"
        machine = None
        try:
            arrival = self.client.machine.create(
                boot,
                name=tpl_name,
                cpus=1,
                memory=256 * virtax.MiB,
                command=["sh", "-c", "sleep 3600"],
                devices=[
                    virtax.NetDevice(
                        name="eth0",
                        network=network_id,
                        egress=False,
                    )
                ],
                labels={"managed-by": "agenttaint-virtax", "role": "template"},
                wait=True,
            )
            if isinstance(arrival, virtax.Arrived):
                machine = arrival.machine
            else:
                why = getattr(arrival, "why", str(arrival))
                raise RuntimeError(f"Template microVM failed to reach running state: {why}")

            point_name = f"at-pt-{uuid.uuid4().hex[:8]}"
            point = self.client.machine.capture(
                machine,
                name=point_name,
                labels={"managed-by": "agenttaint-virtax", "image": image[:48]},
                wait=True,
            )
            point_id = str(point.id)
            self._warm_points[image] = point_id
            return point_id
        finally:
            if machine is not None:
                try:
                    self.client.machine.stop(machine, force=True, wait=True)
                finally:
                    self.client.machine.remove(machine, disks="boot")

    def run_in_sandbox(self, request: SandboxRequest) -> SandboxResult:
        """Launch a fresh disposable microVM, execute the payload, and deterministically tear it down."""
        network_id = self.ensure_network()
        machine_name = f"at-sbx-{request.call_id[:8]}-{uuid.uuid4().hex[:6]}".lower()
        guest_env = sanitize_guest_env(request.env)
        egress = build_virtax_egress(request.egress_profile)

        cloned_from_point: str | None = None
        machine = None
        machine_id = ""
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        exit_code: int | None = None
        timed_out = False
        signalled: str | None = None
        error_msg: str | None = None

        boot_start = time.perf_counter()
        boot_latency_ms = 0.0
        exec_latency_ms = 0.0
        teardown_latency_ms = 0.0
        teardown_status = "skipped"

        try:
            if (
                request.use_warm_snapshot
                and request.image in self._warm_points
                and request.cpus == 1
                and request.memory_mib == 256
            ):
                # Clones inherit the template's size; Virtax rejects cpus and memory here.
                # Requests with different resource limits boot a fresh microVM instead.
                cloned_from_point = self._warm_points[request.image]
                start_spec: Any = self.client.image.point(cloned_from_point)
                arrival = self.client.machine.create(
                    start_spec,
                    name=machine_name,
                    devices=[
                        virtax.NetDevice(
                            name="eth0",
                            network=network_id,
                            egress=egress,
                        )
                    ],
                    labels={
                        "managed-by": "agenttaint-virtax",
                        "tool": request.tool_name[:48],
                        "egress": request.egress_profile.name,
                    },
                    wait=True,
                )
            else:
                start_spec = self.client.image.oci(
                    request.image,
                    labels={"managed-by": "agenttaint-virtax"},
                )
                arrival = self.client.machine.create(
                    start_spec,
                    name=machine_name,
                    cpus=request.cpus,
                    memory=request.memory_mib * virtax.MiB,
                    command=["sh", "-c", "sleep 3600"],
                    env=guest_env or None,
                    devices=[
                        virtax.NetDevice(
                            name="eth0",
                            network=network_id,
                            egress=egress,
                        )
                    ],
                    labels={
                        "managed-by": "agenttaint-virtax",
                        "tool": request.tool_name[:48],
                        "egress": request.egress_profile.name,
                    },
                    wait=True,
                )

            boot_latency_ms = (time.perf_counter() - boot_start) * 1000.0

            if isinstance(arrival, virtax.Arrived):
                machine = arrival.machine
                machine_id = str(machine.id)
            elif isinstance(arrival, virtax.CalledOff):
                machine = arrival.machine
                machine_id = str(machine.id)
                raise RuntimeError(f"Virtax microVM called off ({arrival.doing}): {arrival.why}")
            elif isinstance(arrival, virtax.Overtaken):
                machine = arrival.machine
                machine_id = str(machine.id)
                raise RuntimeError(f"Virtax microVM overtaken before running: {arrival.machine.wanted}")
            else:
                machine = arrival
                machine_id = str(getattr(machine, "id", ""))

            exec_start = time.perf_counter()
            with self.client.inside.exec(
                machine,
                list(request.command),
                cwd=request.cwd,
                env=guest_env or None,
                timeout=timedelta(seconds=request.timeout_s),
            ) as cmd:
                cmd.end()
                for event in cmd:
                    if isinstance(event, virtax.Output):
                        stdout_chunks.append(event.bytes)
                    elif isinstance(event, virtax.Errors):
                        stderr_chunks.append(event.bytes)
                    elif isinstance(event, virtax.Exited):
                        exit_code = int(event.code)
                    elif isinstance(event, virtax.Signalled):
                        signalled = str(event.signal)
                    elif isinstance(event, virtax.TimedOut):
                        timed_out = True
            exec_latency_ms = (time.perf_counter() - exec_start) * 1000.0
        except Exception as exc:  # noqa: BLE001
            error_msg = str(exc)
            if boot_latency_ms == 0.0:
                boot_latency_ms = (time.perf_counter() - boot_start) * 1000.0
        finally:
            if machine is not None:
                td_start = time.perf_counter()
                try:
                    self.client.machine.stop(machine, force=True, wait=True)
                    self.client.machine.remove(machine, disks="boot")
                    teardown_status = "removed"
                except Exception as td_exc:  # noqa: BLE001
                    teardown_status = f"failed: {td_exc}"
                teardown_latency_ms = (time.perf_counter() - td_start) * 1000.0

        return SandboxResult(
            call_id=request.call_id,
            backend=self.name,
            machine_id=machine_id,
            machine_name=machine_name,
            network_id=network_id,
            image=request.image,
            egress_profile=request.egress_profile.name,
            exit_code=exit_code,
            stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
            stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
            boot_latency_ms=round(boot_latency_ms, 2),
            exec_latency_ms=round(exec_latency_ms, 2),
            teardown_latency_ms=round(teardown_latency_ms, 2),
            teardown_status=teardown_status,
            timed_out=timed_out,
            signalled=signalled,
            cloned_from_point=cloned_from_point,
            error=error_msg,
        )

    def cluster_info(self) -> dict[str, Any]:
        version = self.client.cluster.version()
        nodes = self.client.cluster.nodes()
        pool = self.client.cluster.pool()
        return {
            "backend": self.name,
            "build": getattr(version, "build", str(version)),
            "node_count": len(nodes.controls) + len(nodes.members),
            "pool_total": sum(volume.size for volume in pool.volumes),
            "pool_used": sum(volume.used for volume in pool.volumes),
        }

    def close(self) -> None:
        if self._owns_client and hasattr(self.client, "close"):
            self.client.close()


class MockVirtaxBackend:
    """Local test-only backend simulating Virtax microVM lifecycle without a KVM cluster."""

    name = "mock-virtax"

    def __init__(self, *, execute_locally: bool = True) -> None:
        self.execute_locally = execute_locally
        self.network_id = f"net_mock_{uuid.uuid4().hex[:8]}"
        self._warm_points: dict[str, str] = {}
        self.history: list[SandboxResult] = []

    def warm_snapshot(self, image: str) -> str:
        point_id = self._warm_points.get(image)
        if point_id is None:
            point_id = f"pt_mock_{uuid.uuid4().hex[:10]}"
            self._warm_points[image] = point_id
        return point_id

    def run_in_sandbox(self, request: SandboxRequest) -> SandboxResult:
        machine_id = f"mch_mock_{uuid.uuid4().hex[:12]}"
        machine_name = f"at-mock-{request.call_id[:8]}"
        cloned_from = self._warm_points.get(request.image) if request.use_warm_snapshot else None

        boot_ms = 1.2 if cloned_from else 4.5
        exec_start = time.perf_counter()
        stdout = ""
        stderr = ""
        exit_code: int | None = 0
        timed_out = False
        error_msg: str | None = None

        if self.execute_locally:
            safe_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"}
            safe_env.update(sanitize_guest_env(request.env))
            try:
                proc = subprocess.run(
                    list(request.command),
                    capture_output=True,
                    text=True,
                    timeout=request.timeout_s,
                    env=safe_env,
                    cwd=request.cwd or "/tmp",
                    check=False,
                )
                stdout = proc.stdout
                stderr = proc.stderr
                exit_code = proc.returncode
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = None
                stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            except Exception as exc:  # noqa: BLE001
                error_msg = str(exc)
                exit_code = 1
        else:
            stdout = f"[mock-virtax:{machine_id}] ran {' '.join(request.command)}\n"

        exec_ms = (time.perf_counter() - exec_start) * 1000.0
        result = SandboxResult(
            call_id=request.call_id,
            backend=self.name,
            machine_id=machine_id,
            machine_name=machine_name,
            network_id=self.network_id,
            image=request.image,
            egress_profile=request.egress_profile.name,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            boot_latency_ms=boot_ms,
            exec_latency_ms=round(exec_ms, 2),
            teardown_latency_ms=0.8,
            teardown_status="removed",
            timed_out=timed_out,
            cloned_from_point=cloned_from,
            error=error_msg,
        )
        self.history.append(result)
        return result

    def cluster_info(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "build": "mock-local",
            "node_count": 1,
            "pool_total": 6 * 1024**3,
            "pool_used": 0,
        }

    def close(self) -> None:
        return None
