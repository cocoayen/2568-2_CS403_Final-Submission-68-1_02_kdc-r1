"""
End-to-end sanity check: run the analyzer against the three known samples
plus a benign control, and print verdicts.

By default runs static-only so it does not require a configured VM.
Pass --vm to additionally run each sample through the VMware Fusion guest.

    python3 -m tests.run_samples
    python3 -m tests.run_samples --vm
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

# Make repo importable when run as a module from its parent dir.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.analyzer.pipeline import analyze  # noqa: E402

SAMPLES_ROOT = ROOT.parent / "vrs"

CASES: list[tuple[str, Path, str]] = [
    ("polymorphic-virus-python (Virus.py)",
     SAMPLES_ROOT / "Polymorphic-Virus-Python-master" / "Virus.py",
     "malicious"),
    ("polymorphic-virus-python (Original_Code.py)",
     SAMPLES_ROOT / "Polymorphic-Virus-Python-master" / "Original_Code.py",
     "malicious"),
    ("polymorphic-malware-main",
     SAMPLES_ROOT / "polymorphic-malware-main" / "polymorphic_malware.py",
     "malicious"),
    ("python-virus-master (virus.py)",
     SAMPLES_ROOT / "python-virus-master" / "virus.py",
     "malicious"),
    ("python-virus-master (encrypted.py)",
     SAMPLES_ROOT / "python-virus-master" / "encrypted.py",
     "malicious"),
]

BENIGN_CODE = '''
"""A perfectly benign Python file."""
def add(a, b):
    return a + b

def main():
    print(add(2, 3))

if __name__ == "__main__":
    main()
'''


def _make_benign() -> Path:
    p = Path(tempfile.gettempdir()) / "vmi_benign_control.py"
    p.write_text(BENIGN_CODE)
    return p


def main() -> int:
    run_dynamic = "--vm" in sys.argv
    cases = list(CASES) + [("benign control", _make_benign(), "clean")]
    failures = 0
    mode_label = "static + VM" if run_dynamic else "static only"
    print(f"Mode: {mode_label}")
    print(f"{'Case':<48} {'Verdict':<12} {'Score':>5}  Expected")
    print("-" * 90)
    for name, path, expected in cases:
        if not path.exists():
            print(f"{name:<48} MISSING       —  (path: {path})")
            failures += 1
            continue
        # python-virus-master/virus.py uses Python 2 syntax — disable dynamic
        do_dynamic = run_dynamic and "python-virus-master" not in str(path)
        report = analyze(path, run_dynamic=do_dynamic, timeout=6.0)
        ok = report.verdict.value == expected
        if not ok and expected == "malicious" and report.verdict.value == "suspicious":
            ok = True  # accept suspicious as also-flagged
        flag = "OK " if ok else "FAIL"
        print(f"{name:<48} {report.verdict.value:<12} {report.score:>5}  {expected}  [{flag}]")
        if not ok:
            failures += 1
            for h in report.rule_hits:
                print(f"    · {h.rule_id} {h.name}  +{h.score}")
    print("-" * 90)
    print(f"{len(cases) - failures}/{len(cases)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
