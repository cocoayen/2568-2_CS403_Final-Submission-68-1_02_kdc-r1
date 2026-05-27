from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    clean = "clean"
    suspicious = "suspicious"
    malicious = "malicious"
    error = "error"


class RuleHit(BaseModel):
    rule_id: str
    name: str
    severity: Literal["low", "medium", "high", "critical"]
    source: Literal["static", "dynamic"]
    evidence: str
    score: int


class BehaviorEvent(BaseModel):
    ts: float
    kind: str
    detail: str


class StaticFindings(BaseModel):
    sha256: str
    size_bytes: int
    line_count: int
    imports: list[str] = Field(default_factory=list)
    suspicious_calls: list[str] = Field(default_factory=list)
    has_exec_or_eval: bool = False
    has_self_read: bool = False
    has_py_enumeration: bool = False
    has_crypto_decrypt: bool = False
    has_key_regen: bool = False
    embedded_blobs: list[str] = Field(default_factory=list)


class DynamicFindings(BaseModel):
    ran: bool
    timed_out: bool
    exit_code: int | None = None
    stdout_tail: str = ""
    stderr_tail: str = ""
    events: list[BehaviorEvent] = Field(default_factory=list)
    files_opened: list[str] = Field(default_factory=list)
    files_written: list[str] = Field(default_factory=list)
    py_files_touched: list[str] = Field(default_factory=list)
    network_attempts: list[str] = Field(default_factory=list)
    subprocesses: list[str] = Field(default_factory=list)
    code_compiled: int = 0
    code_exec_calls: int = 0


class Report(BaseModel):
    report_id: str
    filename: str
    submitted_at: datetime
    verdict: Verdict
    score: int
    summary: str
    rule_hits: list[RuleHit] = Field(default_factory=list)
    static: StaticFindings | None = None
    dynamic: DynamicFindings | None = None
    error: str | None = None
