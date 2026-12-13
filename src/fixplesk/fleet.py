"""Bounded Plesk fleet orchestration, per-host leases, and non-replaying resume (FIX-014)."""
from __future__ import annotations

import concurrent.futures
import contextlib
import fcntl
import hashlib
import os
import threading
from pathlib import Path
from typing import Callable, Iterator, Literal

from pydantic import ConfigDict, Field

from .errors import ExecutionError
from .models import Model
from .security import atomic_write, private_dir, redact


class FleetStep(Model):
    model_config = ConfigDict(extra="forbid")

    step_id: str
    mutating: bool = True
    description: str = ""


class FleetHostPlan(Model):
    model_config = ConfigDict(extra="forbid")

    host: str
    steps: list[FleetStep] = Field(min_length=1)


class FleetStepRecord(Model):
    model_config = ConfigDict(extra="forbid")

    step_id: str
    mutating: bool
    status: Literal["pending", "dispatched", "completed", "failed", "skipped"] = "pending"
    detail: str = ""


class FleetHostState(Model):
    model_config = ConfigDict(extra="forbid")

    host: str
    status: Literal["pending", "running", "completed", "failed", "interrupted"] = "pending"
    steps: list[FleetStepRecord] = Field(default_factory=list)
    error: str = ""


class FleetRunState(Model):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    max_concurrency: int
    hosts: dict[str, FleetHostState] = Field(default_factory=dict)


class FleetOrchestrator:
    """Schedule bounded fleet work with per-host concurrency 1 and non-replaying resume."""

    def __init__(self, state_dir: Path, *, max_concurrency: int = 4) -> None:
        self.state_dir = private_dir(state_dir)
        self.leases_dir = private_dir(self.state_dir / "fleet_leases")
        self.runs_dir = private_dir(self.state_dir / "fleet_runs")
        self.max_concurrency = max(1, int(max_concurrency))
        self._state_lock = threading.Lock()
        self._active_hosts: set[str] = set()

    @contextlib.contextmanager
    def acquire_host_lease(self, host: str) -> Iterator[None]:
        """Enforce per-host concurrency == 1 across threads and processes."""
        with self._state_lock:
            if host in self._active_hosts:
                raise ExecutionError(
                    f"Nakładająca się naprawa dla hosta '{host}' jest zablokowana",
                    error_code="FIXPLESK-LEASE-001",
                )
            self._active_hosts.add(host)

        digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:24]
        lease_path = self.leases_dir / f"{digest}.lease.lock"
        fd = os.open(lease_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        handle = os.fdopen(fd, "a+")
        locked = False
        try:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError as exc:
                raise ExecutionError(
                    f"Host '{host}' posiada aktywną blokadę innego procesu",
                    error_code="FIXPLESK-LEASE-001",
                ) from exc
            yield
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.close()
            with self._state_lock:
                self._active_hosts.discard(host)

    def _run_path(self, run_id: str) -> Path:
        safe = hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:24]
        return self.runs_dir / f"{safe}.json"

    def save_state(self, state: FleetRunState) -> None:
        with self._state_lock:
            atomic_write(self._run_path(state.run_id), state.model_dump_json(indent=2), mode=0o600)

    def load_state(self, run_id: str) -> FleetRunState:
        p = self._run_path(run_id)
        if not p.is_file():
            raise ExecutionError(f"Nie znaleziono stanu uruchomienia floty: {run_id}", error_code="FIXPLESK-EXEC-001")
        return FleetRunState.model_validate_json(p.read_text(encoding="utf-8"))

    def _run_one_host(
        self,
        state: FleetRunState,
        host_plan: FleetHostPlan,
        executor_fn: Callable[[str, FleetStep], str],
    ) -> None:
        host = host_plan.host
        with self.acquire_host_lease(host):
            hstate = state.hosts[host]
            hstate.status = "running"
            self.save_state(state)

            for rec, step in zip(hstate.steps, host_plan.steps):
                # Never replay already completed OR already dispatched mutating steps on resume.
                if rec.status == "completed":
                    continue
                if rec.mutating and rec.status == "dispatched":
                    rec.status = "skipped"
                    rec.detail = "Pominięto ponowne wysłanie mutacji po przerwaniu (wymaga uzgodnienia)"
                    self.save_state(state)
                    continue
                try:
                    if rec.mutating:
                        rec.status = "dispatched"
                        self.save_state(state)
                    detail = executor_fn(host, step)
                    rec.status = "completed"
                    rec.detail = redact(str(detail))[:240]
                    self.save_state(state)
                except Exception as exc:  # noqa: BLE001
                    rec.status = "failed"
                    rec.detail = redact(f"{type(exc).__name__}: {exc}")[:240]
                    hstate.status = "failed"
                    hstate.error = rec.detail
                    self.save_state(state)
                    return

            hstate.status = "completed"
            self.save_state(state)

    def execute(
        self,
        run_id: str,
        plans: list[FleetHostPlan],
        executor_fn: Callable[[str, FleetStep], str],
    ) -> FleetRunState:
        """Execute plans across hosts with bounded concurrency and host isolation."""
        hosts_list = [p.host for p in plans]
        if len(hosts_list) != len(set(hosts_list)):
            raise ExecutionError("Zduplikowany host w jednym uruchomieniu floty (konflikt concurrency=1)", error_code="FIXPLESK-LEASE-001")

        state = FleetRunState(
            run_id=run_id,
            max_concurrency=self.max_concurrency,
            hosts={
                p.host: FleetHostState(
                    host=p.host,
                    steps=[FleetStepRecord(step_id=s.step_id, mutating=s.mutating) for s in p.steps],
                )
                for p in plans
            },
        )
        self.save_state(state)
        return self._dispatch_pool(state, plans, executor_fn)

    def resume(
        self,
        run_id: str,
        plans: list[FleetHostPlan],
        executor_fn: Callable[[str, FleetStep], str],
    ) -> FleetRunState:
        """Resume an interrupted fleet run without replaying already-completed or dispatched mutations."""
        state = self.load_state(run_id)
        plan_by_host = {p.host: p for p in plans}
        pending_plans = [
            plan_by_host[host]
            for host, hstate in state.hosts.items()
            if host in plan_by_host and hstate.status != "completed"
        ]
        return self._dispatch_pool(state, pending_plans, executor_fn)

    def _dispatch_pool(
        self,
        state: FleetRunState,
        plans: list[FleetHostPlan],
        executor_fn: Callable[[str, FleetStep], str],
    ) -> FleetRunState:
        if not plans:
            return state
        workers = min(self.max_concurrency, len(plans))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(self._run_one_host, state, plan, executor_fn) for plan in plans]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()
        return self.load_state(state.run_id)
