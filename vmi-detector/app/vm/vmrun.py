"""
Thin wrapper around `vmrun` (VMware Fusion CLI). All methods raise VMRunError
on non-zero exit so the orchestrator can treat them uniformly.

Note: vmrun under Fusion uses `-T fusion`. For encrypted VMs we pass
`--vp <encryption_pw>`. For runProgramInGuest / copy* we pass `-gu` / `-gp`.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import VMConfig


class VMRunError(RuntimeError):
    pass


@dataclass
class VMRunResult:
    rc: int
    stdout: str
    stderr: str


class VMRun:
    def __init__(self, cfg: VMConfig):
        self.cfg = cfg

    # ---- low-level ----
    def _base(self) -> list[str]:
        argv = [self.cfg.vmrun_path, "-T", "fusion"]
        if self.cfg.encryption_password:
            argv += ["-vp", self.cfg.encryption_password]
        return argv

    def _guest_args(self) -> list[str]:
        return ["-gu", self.cfg.guest_username, "-gp", self.cfg.guest_password]

    def _run(self, args: list[str], timeout: float = 60.0) -> VMRunResult:
        proc = subprocess.run(
            self._base() + args,
            capture_output=True, text=True, timeout=timeout,
        )
        return VMRunResult(rc=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)

    def _check(self, args: list[str], timeout: float = 60.0) -> VMRunResult:
        r = self._run(args, timeout=timeout)
        if r.rc != 0:
            raise VMRunError(
                f"vmrun {args[0]} failed (rc={r.rc})\nstdout: {r.stdout}\nstderr: {r.stderr}"
            )
        return r

    # ---- vm lifecycle ----
    def list_running(self) -> list[str]:
        r = self._check(["list"])
        return [ln for ln in r.stdout.splitlines() if ln.endswith(".vmx")]

    def list_snapshots(self) -> list[str]:
        r = self._check(["listSnapshots", self.cfg.vmx_path])
        # First line is "Total snapshots: N"
        return [ln.strip() for ln in r.stdout.splitlines()[1:] if ln.strip()]

    def revert_to(self, snapshot: str) -> None:
        self._check(["revertToSnapshot", self.cfg.vmx_path, snapshot])

    def snapshot(self, name: str) -> None:
        self._check(["snapshot", self.cfg.vmx_path, name])

    def delete_snapshot(self, name: str) -> None:
        self._check(["deleteSnapshot", self.cfg.vmx_path, name])

    def start(self, gui: bool = False) -> None:
        # vmrun start is broken on Fusion 13 / Apple Silicon ("operation not
        # supported"). Use `open -a "VMware Fusion" <vmx>` to launch via the
        # Fusion app, then poll until the VM appears in `vmrun list`.
        import time
        # Try vmrun start first — works on Fusion/Intel and on some setups.
        r = self._run(
            ["start", self.cfg.vmx_path, "gui" if gui else "nogui"],
            timeout=15.0,
        )
        if r.rc == 0:
            return
        # Fallback: ask the Fusion app to open the VMX
        subprocess.Popen(["open", "-a", "VMware Fusion", self.cfg.vmx_path])
        deadline = time.time() + 180.0
        while time.time() < deadline:
            running = self._run(["list"], timeout=10.0).stdout
            if self.cfg.vmx_path in running:
                return
            time.sleep(2.0)
        raise VMRunError("VM did not appear in `vmrun list` after `open`")

    def stop(self, hard: bool = True) -> None:
        # Use 'stop hard' to skip guest-OS cooperation; we always revert anyway.
        try:
            self._check(["stop", self.cfg.vmx_path, "hard" if hard else "soft"], timeout=120.0)
        except VMRunError:
            pass  # already off

    # ---- guest interaction (needs VMware Tools running) ----
    def wait_tools(self, timeout: float = 180.0) -> None:
        # Polls until VMware Tools responds.
        self._check(
            ["checkToolsState", self.cfg.vmx_path],
            timeout=30.0,
        )
        # checkToolsState returns one of: running / installed / notRunning
        # If not running, do a wait via repeated poll.
        import time
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = self._run(["checkToolsState", self.cfg.vmx_path], timeout=10.0)
            if "running" in r.stdout.lower():
                return
            time.sleep(2.0)
        raise VMRunError("VMware Tools never became 'running' in guest")

    def copy_to_guest(self, host_path: Path, guest_path: str) -> None:
        self._check(
            self._guest_args() + ["copyFileFromHostToGuest",
                                  self.cfg.vmx_path, str(host_path), guest_path],
            timeout=120.0,
        )

    def copy_from_guest(self, guest_path: str, host_path: Path) -> None:
        self._check(
            self._guest_args() + ["copyFileFromGuestToHost",
                                  self.cfg.vmx_path, guest_path, str(host_path)],
            timeout=120.0,
        )

    def mkdir_in_guest(self, guest_path: str) -> None:
        # createDirectoryInGuest is allowed; ignore "already exists"
        r = self._run(
            self._guest_args() + ["createDirectoryInGuest",
                                  self.cfg.vmx_path, guest_path],
            timeout=60.0,
        )
        if r.rc != 0 and "already exists" not in (r.stderr + r.stdout).lower():
            raise VMRunError(f"createDirectoryInGuest failed: {r.stderr}")

    def run_in_guest(self, program: str, args: list[str], wait: bool = True,
                     active_window: bool = False, no_wait: bool = False,
                     timeout: float = 300.0) -> VMRunResult:
        flags = []
        if no_wait:
            flags.append("-noWait")
        if active_window:
            flags.append("-activeWindow")
        return self._check(
            self._guest_args() + ["runProgramInGuest", self.cfg.vmx_path] +
            flags + [program] + args,
            timeout=timeout,
        )
