from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape

from .analyzer.pipeline import analyze
from .storage import UPLOADS_DIR, list_reports, load_report, save_report
from .vm.config import VMConfig

ROOT = Path(__file__).resolve().parent
# Python 3.14 + Jinja2 LRUCache has a hashing issue; disable cache.
_env = Environment(
    loader=FileSystemLoader(str(ROOT / "templates")),
    autoescape=select_autoescape(["html", "xml"]),
    cache_size=0,
    auto_reload=True,
)
templates = Jinja2Templates(env=_env)

app = FastAPI(title="VMI Malware Detector")
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    reports = list_reports()
    cfg = VMConfig.load()
    vm_ready, vm_msg = cfg.is_ready()
    return templates.TemplateResponse(
        request, "index.html",
        {"reports": reports, "vm_ready": vm_ready, "vm_msg": vm_msg},
    )


@app.post("/submit")
async def submit(
    file: UploadFile = File(...),
    timeout: float = Form(8.0),
    run_dynamic: bool = Form(True),
):
    if not file.filename:
        raise HTTPException(400, "No filename")
    if not file.filename.endswith(".py"):
        raise HTTPException(400, "Only .py samples supported")

    dest = UPLOADS_DIR / file.filename
    body = await file.read()
    dest.write_bytes(body)

    report = analyze(dest, run_dynamic=run_dynamic, timeout=timeout)
    save_report(report)
    return RedirectResponse(url=f"/report/{report.report_id}", status_code=303)


@app.get("/report/{report_id}", response_class=HTMLResponse)
def report_view(request: Request, report_id: str):
    report = load_report(report_id)
    if not report:
        raise HTTPException(404, "Report not found")
    return templates.TemplateResponse(
        request, "report.html", {"r": report}
    )


@app.get("/api/report/{report_id}")
def report_json(report_id: str):
    report = load_report(report_id)
    if not report:
        raise HTTPException(404, "Report not found")
    return report.model_dump()
