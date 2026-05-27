"""
Drives an analysis through the VM:

    1. revert to clean snapshot
    2. start VM (headless)
    3. wait for VMware Tools
    4. mkdir guest workdir
    5. copy agent.py + sample into guest
    6. runProgramInGuest python agent.py <sample> <out>
    7. copy report.json back
    8. stop VM
    9. parse → DynamicFindings
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..models import BehaviorEvent, DynamicFindings
from .config import VMConfig
from .vmrun import VMRun, VMRunError

AGENT_PATH = Path(__file__).resolve().parent / "agent.py"


def _to_findings(raw: dict) -> DynamicFindings:
    events = [
        BehaviorEvent(
            ts=float(e.get("ts", 0.0)),
            kind=str(e.get("event", "")),
            detail=json.dumps(e.get("detail", {}), default=str),
        )
        for e in raw.get("events", [])
    ]
    return DynamicFindings(
        ran=bool(raw.get("ran", True)),
        timed_out=bool(raw.get("timed_out", False)),
        exit_code=raw.get("exit_code"),
        stdout_tail=raw.get("stdout_tail", "") or "",
        stderr_tail=raw.get("stderr_tail", "") or "",
        events=events,
        files_opened=raw.get("files_opened", []) or [],
        files_written=raw.get("files_written", []) or [],
        py_files_touched=raw.get("py_files_touched", []) or [],
        network_attempts=raw.get("network_attempts", []) or [],
        subprocesses=raw.get("subprocesses", []) or [],
        code_compiled=int(raw.get("code_compiled", 0) or 0),
        code_exec_calls=int(raw.get("code_exec_calls", 0) or 0),
    )


def run_sample_in_vm(sample_path: Path, cfg: VMConfig | None = None) -> DynamicFindings:
    cfg = cfg or VMConfig.load()
    ok, msg = cfg.is_ready()
    if not ok:
        raise RuntimeError(f"VM not ready: {msg}")

    vm = VMRun(cfg)
    # Each analysis gets its own subdir under the configured workdir so
    # decoys are isolated even when not reverting between samples.
    import uuid
    run_id = uuid.uuid4().hex[:8]
    workdir = f"{cfg.guest_workdir.rstrip(chr(92))}\\run_{run_id}"
    guest_agent = f"{workdir}\\agent.py"
    guest_sample = f"{workdir}\\sample_under_test.py"
    guest_report = f"{workdir}\\report.json"

    try:
        if cfg.revert_per_analysis:
            vm.revert_to(cfg.clean_snapshot)

        # Ensure VM is running; start if not.
        running = vm.list_running()
        if cfg.vmx_path not in running:
            vm.start(gui=False)

        vm.wait_tools(timeout=240.0)
        vm.mkdir_in_guest(cfg.guest_workdir)
        vm.mkdir_in_guest(workdir)
        vm.copy_to_guest(AGENT_PATH, guest_agent)
        vm.copy_to_guest(sample_path, guest_sample)

        vm.run_in_guest(
            cfg.guest_python,
            [guest_agent, guest_sample, guest_report, str(cfg.sample_timeout_seconds)],
            timeout=cfg.sample_timeout_seconds + 60,
        )

        with tempfile.NamedTemporaryFile(prefix="vmi-rep-", suffix=".json", delete=False) as tf:
            host_report = Path(tf.name)
        vm.copy_from_guest(guest_report, host_report)
        raw = json.loads(host_report.read_text())
        host_report.unlink(missing_ok=True)
        return _to_findings(raw)
    except VMRunError as e:
        return DynamicFindings(
            ran=False, timed_out=False, exit_code=None,
            stdout_tail="", stderr_tail=f"vmrun error: {e}",
            events=[], files_opened=[], files_written=[],
            py_files_touched=[], network_attempts=[], subprocesses=[],
            code_compiled=0, code_exec_calls=0,
        )
