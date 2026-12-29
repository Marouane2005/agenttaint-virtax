"""Unit tests for the real VirtaxBackend against realistic virtax SDK test doubles."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import virtax

from agenttaint_virtax.models import EgressProfile, EgressRuleSpec, SandboxRequest
from agenttaint_virtax.virtax_backend import (
    VirtaxBackend,
    build_virtax_egress,
    sanitize_guest_env,
)


@dataclass
class _FakeNetwork:
    id: str
    name: str


@dataclass
class _FakeMachine:
    id: str
    name: str
    phase: str = "running"
    wanted: str = "running"


@dataclass
class _FakePoint:
    id: str
    name: str


class _FakeCommand:
    def __init__(self, events: list[Any], *, raise_on_iter: Exception | None = None) -> None:
        self._events = events
        self._raise = raise_on_iter
        self.ended = False

    def __enter__(self) -> _FakeCommand:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None

    def end(self) -> None:
        self.ended = True

    def __iter__(self):
        if self._raise is not None:
            raise self._raise
        yield from self._events


class _FakeVirtaxClient:
    def __init__(self, exec_events: list[Any] | None = None, *, exec_error: Exception | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._exec_events = exec_events or [
            virtax.Output(bytes=b"hello from microvm\n"),
            virtax.Errors(bytes=b"minor warn\n"),
            virtax.Exited(code=0),
        ]
        self._exec_error = exec_error
        self._counter = 0

        self.network = self._NetworkAPI(self)
        self.image = self._ImageAPI(self)
        self.machine = self._MachineAPI(self)
        self.inside = self._InsideAPI(self)
        self.cluster = self._ClusterAPI(self)

    class _NetworkAPI:
        def __init__(self, parent: _FakeVirtaxClient) -> None:
            self.p = parent
            self.nets: list[_FakeNetwork] = []

        def list(self, *, name: str | None = None) -> list[_FakeNetwork]:
            self.p.calls.append(("network.list", {"name": name}))
            return [n for n in self.nets if name is None or n.name == name]

        def create(self, *, name: str | None = None, labels: dict[str, str] | None = None) -> _FakeNetwork:
            self.p.calls.append(("network.create", {"name": name, "labels": labels}))
            net = _FakeNetwork(id=f"net_fake_{len(self.nets)+1}", name=name or "net")
            self.nets.append(net)
            return net

    class _ImageAPI:
        def __init__(self, parent: _FakeVirtaxClient) -> None:
            self.p = parent

        def oci(self, image: str, **kwargs: Any) -> dict[str, Any]:
            self.p.calls.append(("image.oci", {"image": image, **kwargs}))
            return {"kind": "oci", "image": image}

        def point(self, point: Any, **kwargs: Any) -> dict[str, Any]:
            self.p.calls.append(("image.point", {"point": point, **kwargs}))
            return {"kind": "point", "point": point}

    class _MachineAPI:
        def __init__(self, parent: _FakeVirtaxClient) -> None:
            self.p = parent

        def create(self, start: Any, **kwargs: Any) -> virtax.Arrived:
            self.p._counter += 1
            m = _FakeMachine(id=f"mch_fake_{self.p._counter}", name=kwargs.get("name", "m"))
            self.p.calls.append(("machine.create", {"start": start, **kwargs}))
            return virtax.Arrived(machine=m)  # type: ignore[arg-type]

        def capture(self, machine: Any, **kwargs: Any) -> _FakePoint:
            self.p.calls.append(("machine.capture", {"machine": machine.id, **kwargs}))
            return _FakePoint(id="pt_fake_1", name=kwargs.get("name", "pt"))

        def stop(self, machine: Any, **kwargs: Any) -> None:
            self.p.calls.append(("machine.stop", {"machine": machine.id, **kwargs}))

        def remove(self, machine: Any, **kwargs: Any) -> None:
            self.p.calls.append(("machine.remove", {"machine": machine.id, **kwargs}))

    class _InsideAPI:
        def __init__(self, parent: _FakeVirtaxClient) -> None:
            self.p = parent

        def exec(self, machine: Any, command: list[str], **kwargs: Any) -> _FakeCommand:
            self.p.calls.append(("inside.exec", {"machine": machine.id, "command": command, **kwargs}))
            return _FakeCommand(self.p._exec_events, raise_on_iter=self.p._exec_error)

    class _ClusterAPI:
        def __init__(self, parent: _FakeVirtaxClient) -> None:
            self.p = parent

        def version(self) -> Any:
            return type("V", (), {"build": "0.1.26-test"})()

        def nodes(self) -> Any:
            return type("N", (), {"controls": ("ctl-0",), "members": ("worker-0", "ingress-0")})()

        def pool(self) -> Any:
            volume = type("Volume", (), {"size": 6 * virtax.GiB, "used": 128 * virtax.MiB})()
            return type("P", (), {"volumes": (volume,), "reserve": 0})()


def test_sanitize_guest_env_strips_secrets() -> None:
    cleaned = sanitize_guest_env(
        {
            "SAFE_VAR": "1",
            "OPENAI_API_KEY": "sk-secret",
            "DB_PASSWORD": "pw",
            "VIRTAX_API_KEY": "vk_123",
            "APP_MODE": "sandbox",
        }
    )
    assert cleaned == {"SAFE_VAR": "1", "APP_MODE": "sandbox"}


def test_build_virtax_egress_profiles() -> None:
    assert build_virtax_egress(EgressProfile(name="none", allow_all=False, rules=())) is False
    assert build_virtax_egress(EgressProfile(name="full", allow_all=True, rules=())) is True
    rules = build_virtax_egress(
        EgressProfile(
            name="restricted",
            allow_all=False,
            rules=(EgressRuleSpec(action="allow", to="1.1.1.1/32", protocol="tcp", ports=(443,)),),
        )
    )
    assert isinstance(rules, tuple)
    assert len(rules) == 1
    assert isinstance(rules[0], virtax.Rule)
    assert rules[0].to == "1.1.1.1/32"


def test_virtax_backend_lifecycle_and_guaranteed_teardown() -> None:
    fake = _FakeVirtaxClient()
    backend = VirtaxBackend(client=fake)
    req = SandboxRequest(
        call_id="call_abc12345",
        tool_name="shell_exec",
        command=("sh", "-c", "uname -a"),
        cpus=1,
        memory_mib=256,
        timeout_s=15.0,
        env={"SAFE": "yes", "AWS_SECRET_KEY": "never"},
    )
    res = backend.run_in_sandbox(req)

    assert res.exit_code == 0
    assert "hello from microvm" in res.stdout
    assert "minor warn" in res.stderr
    assert res.teardown_status == "removed"
    assert res.machine_id == "mch_fake_1"

    call_names = [c[0] for c in fake.calls]
    assert call_names == [
        "network.list",
        "network.create",
        "image.oci",
        "machine.create",
        "inside.exec",
        "machine.stop",
        "machine.remove",
    ]
    create_kwargs = fake.calls[3][1]
    assert create_kwargs["cpus"] == 1
    assert create_kwargs["memory"] == 256 * virtax.MiB
    assert create_kwargs["env"] == {"SAFE": "yes"}
    assert create_kwargs["devices"][0].egress is False

    exec_kwargs = fake.calls[4][1]
    assert exec_kwargs["timeout"] == timedelta(seconds=15.0)
    assert fake.calls[6][1]["disks"] == "boot"


def test_virtax_backend_timeout_still_tears_down_vm() -> None:
    fake = _FakeVirtaxClient(exec_events=[virtax.Output(bytes=b"partial"), virtax.TimedOut()])
    backend = VirtaxBackend(client=fake)
    res = backend.run_in_sandbox(
        SandboxRequest(call_id="call_timeout1", tool_name="shell_exec", command=("sleep", "99"), timeout_s=1.0)
    )
    assert res.timed_out is True
    assert res.exit_code is None
    assert res.teardown_status == "removed"
    assert any(c[0] == "machine.stop" for c in fake.calls)
    assert any(c[0] == "machine.remove" for c in fake.calls)


def test_virtax_backend_exception_during_exec_still_tears_down_vm() -> None:
    fake = _FakeVirtaxClient(exec_error=RuntimeError("stream lost"))
    backend = VirtaxBackend(client=fake)
    res = backend.run_in_sandbox(
        SandboxRequest(call_id="call_err1", tool_name="shell_exec", command=("sh", "-c", "echo x"))
    )
    assert res.error == "stream lost"
    assert res.teardown_status == "removed"
    assert any(c[0] == "machine.remove" for c in fake.calls)


def test_virtax_backend_warm_snapshot_and_clone() -> None:
    fake = _FakeVirtaxClient()
    backend = VirtaxBackend(client=fake)
    point_id = backend.warm_snapshot("docker.io/library/busybox:1.37")
    assert point_id == "pt_fake_1"

    res = backend.run_in_sandbox(
        SandboxRequest(
            call_id="call_warm1",
            tool_name="shell_exec",
            command=("sh", "-c", "echo fast"),
            use_warm_snapshot=True,
        )
    )
    assert res.cloned_from_point == "pt_fake_1"
    assert res.teardown_status == "removed"
    clone = [kw for name, kw in fake.calls if name == "machine.create"][-1]
    assert "cpus" not in clone and "memory" not in clone
    assert clone["devices"][0].egress is False
    assert any(c[0] == "image.point" and c[1]["point"] == "pt_fake_1" for c in fake.calls)

def test_virtax_backend_cluster_info() -> None:
    info = VirtaxBackend(client=_FakeVirtaxClient()).cluster_info()
    assert info == {
        "backend": "virtax",
        "build": "0.1.26-test",
        "node_count": 3,
        "pool_total": 6 * virtax.GiB,
        "pool_used": 128 * virtax.MiB,
    }
