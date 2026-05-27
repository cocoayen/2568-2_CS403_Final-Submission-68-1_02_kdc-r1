"""
VM configuration. Read from vmi_config.toml at the project root.

Example vmi_config.toml:

    [vm]
    enabled = true
    vmrun_path = "/Applications/VMware Fusion.app/Contents/Public/vmrun"
    vmx_path = "/Users/pnut/Virtual Machines.localized/VMWIsoImages/Windows 11 64-bit Arm.vmwarevm/Windows 11 64-bit Arm.vmx"
    encryption_password = ""        # leave empty if VM is not encrypted
    guest_username = "User"
    guest_password = "REDACTED"
    clean_snapshot = "clean"
    guest_python = "C:\\\\Users\\\\User\\\\AppData\\\\Local\\\\Programs\\\\Python\\\\Python312\\\\python.exe"
    guest_workdir = "C:\\\\sandbox"
    sample_timeout_seconds = 12
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_PATH = ROOT / "vmi_config.toml"


@dataclass
class VMConfig:
    enabled: bool = False
    vmrun_path: str = "/Applications/VMware Fusion.app/Contents/Public/vmrun"
    vmx_path: str = ""
    encryption_password: str = ""
    guest_username: str = ""
    guest_password: str = ""
    clean_snapshot: str = "clean"
    guest_python: str = "python"
    guest_workdir: str = "C:\\sandbox"
    sample_timeout_seconds: int = 12
    # If true, revert+start before every analysis. Requires memory-included
    # snapshot or guest autologin. Disabled by default on Fusion 13 ARM.
    revert_per_analysis: bool = False

    @classmethod
    def load(cls) -> "VMConfig":
        if not CONFIG_PATH.exists():
            return cls()
        data = tomllib.loads(CONFIG_PATH.read_text())
        vm = data.get("vm", {})
        return cls(
            enabled=bool(vm.get("enabled", False)),
            vmrun_path=str(vm.get("vmrun_path", cls.vmrun_path)),
            vmx_path=str(vm.get("vmx_path", "")),
            encryption_password=str(vm.get("encryption_password", "")),
            guest_username=str(vm.get("guest_username", "")),
            guest_password=str(vm.get("guest_password", "")),
            clean_snapshot=str(vm.get("clean_snapshot", "clean")),
            guest_python=str(vm.get("guest_python", "python")),
            guest_workdir=str(vm.get("guest_workdir", "C:\\sandbox")),
            sample_timeout_seconds=int(vm.get("sample_timeout_seconds", 12)),
            revert_per_analysis=bool(vm.get("revert_per_analysis", False)),
        )

    def is_ready(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "VM mode disabled in config"
        if not self.vmx_path or not Path(self.vmx_path).exists():
            return False, f"vmx_path missing or not found: {self.vmx_path}"
        if not Path(self.vmrun_path).exists():
            return False, f"vmrun not found: {self.vmrun_path}"
        if not self.guest_username or not self.guest_password:
            return False, "guest credentials missing"
        return True, "ok"
