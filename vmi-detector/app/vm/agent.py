"""
In-guest agent. Copied into the Windows VM and executed by the host
orchestrator. Runs inside the Windows guest:

  python agent.py <sample_path> <output_json> [timeout_seconds]

Behavior:
- Builds a sandbox dir alongside the sample with decoy .py files
- Spawns `python sample` with a child audit hook installed via sitecustomize
- Streams audit events to a temp file, then collects them
- Hashes decoys before/after to detect infection writes
- Writes a single JSON report at <output_json>

Stays self-contained — no external deps beyond stdlib + cryptography
(which the malware samples need to actually run).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

DECOY_NAMES = ["alpha.py", "beta.py", "gamma.py", "calc.py", "utils.py"]
DECOY_BODY = (
    "# decoy\n"
    "def hello():\n    return 'hi'\n\n"
    "if __name__ == '__main__':\n    print(hello())\n"
)

SITECUSTOMIZE = textwrap.dedent(r'''
    import json, os, sys, time
    _START = time.time()
    _PATH = os.environ.get("VMI_AUDIT_LOG", "")
    try:
        _OUT = open(_PATH, "w", buffering=1, encoding="utf-8") if _PATH else sys.stderr
    except Exception:
        _OUT = sys.stderr

    _INTERESTING = {
        "open", "exec", "compile", "import",
        "os.system", "os.exec", "os.spawn",
        "subprocess.Popen",
        "socket.connect", "socket.gethostbyname", "socket.bind",
        "urllib.Request",
        "winreg.OpenKey", "ctypes.dlopen",
    }

    def _safe(x):
        try: s = repr(x)
        except Exception: s = "<unreprable>"
        return s[:200]

    def _hook(event, args):
        if event not in _INTERESTING:
            return
        try:
            if event == "open":
                detail = {"path": str(args[0]), "mode": str(args[1]) if args[1] is not None else ""}
            elif event == "compile":
                detail = {"len": len(args[0]) if hasattr(args[0], "__len__") else -1}
            elif event == "exec":
                detail = {"obj": type(args[0]).__name__ if args else ""}
            elif event == "import":
                detail = {"module": args[0]}
            elif event == "subprocess.Popen":
                detail = {"argv": _safe(args[1] if len(args) > 1 else args[0])}
            elif event in {"socket.connect", "socket.bind"}:
                detail = {"addr": _safe(args[1] if len(args) > 1 else "")}
            elif event == "socket.gethostbyname":
                detail = {"host": str(args[0]) if args else ""}
            else:
                detail = {"args": _safe(args)}
            _OUT.write(json.dumps(
                {"ts": round(time.time() - _START, 4), "event": event, "detail": detail},
                default=str) + "\n")
        except Exception:
            pass

    sys.addaudithook(_hook)
''').lstrip()


def _hashes(paths: list[Path]) -> dict[str, str]:
    out = {}
    for p in paths:
        if p.exists():
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: agent.py <sample> <output_json> [timeout]", file=sys.stderr)
        return 2

    sample = Path(sys.argv[1]).resolve()
    out_json = Path(sys.argv[2]).resolve()
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 12.0

    sandbox = Path(tempfile.mkdtemp(prefix="vmi-guest-"))
    audit_log = sandbox / "audit.jsonl"

    try:
        # decoys
        decoys = []
        for name in DECOY_NAMES:
            p = sandbox / name
            p.write_text(DECOY_BODY)
            decoys.append(p)
        before = _hashes(decoys)

        # Copy sample into sandbox so __file__ resolves there
        target = sandbox / "sample_under_test.py"
        shutil.copyfile(sample, target)

        # sitecustomize that the child python will auto-load
        site_dir = sandbox / "_sitecust"
        site_dir.mkdir()
        (site_dir / "sitecustomize.py").write_text(SITECUSTOMIZE)

        env = os.environ.copy()
        env["PYTHONPATH"] = str(site_dir) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["VMI_AUDIT_LOG"] = str(audit_log)

        t0 = time.time()
        proc = subprocess.Popen(
            [sys.executable, target.name],
            cwd=str(sandbox), env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        timed_out = False
        try:
            stdout_b, stderr_b = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            stdout_b, stderr_b = proc.communicate()
        wall_seconds = time.time() - t0

        # Parse audit log
        events = []
        if audit_log.exists():
            for line in audit_log.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    events.append({"ts": 0.0, "event": "raw", "detail": {"line": line}})

        after = _hashes(decoys)
        py_files_touched = [p for p, h in before.items() if after.get(p) != h]

        files_opened = []
        files_written = []
        network_attempts = []
        subprocesses_called = []
        code_compiled = 0
        code_exec_calls = 0
        for ev in events:
            kind = ev.get("event", "")
            d = ev.get("detail", {}) or {}
            if kind == "open":
                files_opened.append(f"{d.get('path','')}  [{d.get('mode','')}]")
                if any(c in d.get("mode", "") for c in ("w", "a", "+")):
                    files_written.append(d.get("path", ""))
            elif kind in {"socket.connect", "socket.gethostbyname", "urllib.Request"}:
                network_attempts.append(f"{kind} {d}")
            elif kind == "subprocess.Popen":
                subprocesses_called.append(d.get("argv", ""))
            elif kind == "compile":
                code_compiled += 1
            elif kind == "exec":
                code_exec_calls += 1

        report = {
            "ran": True,
            "timed_out": timed_out,
            "wall_seconds": round(wall_seconds, 3),
            "exit_code": proc.returncode,
            "stdout_tail": (stdout_b or b"").decode("utf-8", errors="replace")[-2000:],
            "stderr_tail": (stderr_b or b"").decode("utf-8", errors="replace")[-2000:],
            "events": events,
            "files_opened": files_opened[:200],
            "files_written": sorted(set(files_written)),
            "py_files_touched": py_files_touched,
            "network_attempts": network_attempts,
            "subprocesses": subprocesses_called,
            "code_compiled": code_compiled,
            "code_exec_calls": code_exec_calls,
        }
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2))
        return 0
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
