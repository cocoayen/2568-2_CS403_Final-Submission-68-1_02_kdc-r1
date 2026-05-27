from __future__ import annotations

import json
from pathlib import Path

from .models import Report

ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = ROOT / "reports"
UPLOADS_DIR = ROOT / "uploads"
REPORTS_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)


def save_report(report: Report) -> Path:
    path = REPORTS_DIR / f"{report.report_id}.json"
    path.write_text(report.model_dump_json(indent=2))
    return path


def load_report(report_id: str) -> Report | None:
    path = REPORTS_DIR / f"{report_id}.json"
    if not path.exists():
        return None
    return Report.model_validate(json.loads(path.read_text()))


def list_reports() -> list[Report]:
    out: list[Report] = []
    for p in sorted(REPORTS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            out.append(Report.model_validate(json.loads(p.read_text())))
        except Exception:
            continue
    return out
