from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from ..models import Report, Verdict
from ..vm.config import VMConfig
from ..vm.orchestrator import run_sample_in_vm
from . import rules
from .static import analyze_path


def analyze(sample_path: Path, run_dynamic: bool = True, timeout: float = 8.0) -> Report:
    report_id = uuid.uuid4().hex[:12]
    try:
        static = analyze_path(sample_path)
    except Exception as e:
        return Report(
            report_id=report_id,
            filename=sample_path.name,
            submitted_at=datetime.utcnow(),
            verdict=Verdict.error,
            score=0,
            summary=f"Static analysis failed: {e}",
            error=str(e),
        )

    dynamic = None
    if run_dynamic:
        try:
            cfg = VMConfig.load()
            cfg.sample_timeout_seconds = int(timeout)
            dynamic = run_sample_in_vm(sample_path, cfg)
        except Exception as e:
            return Report(
                report_id=report_id,
                filename=sample_path.name,
                submitted_at=datetime.utcnow(),
                verdict=Verdict.error,
                score=0,
                summary=f"Dynamic analysis failed: {e}",
                static=static,
                error=str(e),
            )

    hits, score, verdict, summary = rules.evaluate(static, dynamic)
    return Report(
        report_id=report_id,
        filename=sample_path.name,
        submitted_at=datetime.utcnow(),
        verdict=verdict,
        score=score,
        summary=summary,
        rule_hits=hits,
        static=static,
        dynamic=dynamic,
    )
