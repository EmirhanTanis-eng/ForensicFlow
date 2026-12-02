from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Counts(BaseModel):
    total_cases: int
    total_evidence: int
    completed_analyses: int
    pending_analyses: int
    verified_evidence: int
    unverified_evidence: int


class Integrity(BaseModel):
    verified: int
    unverified: int
    modified: int
    verification_failed: int


class CaseSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    number: str
    status: str
    created_at: datetime


class EvidenceSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    kind: str
    integrity: str
    acquired_at: datetime


class AnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    module: str
    status: str
    created_at: datetime


class ActivitySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str | None
    action: str
    outcome: str
    occurred_at: datetime


class ActivityPage(BaseModel):
    rows: list[ActivitySummary]
    next_before: str | None


class DayCount(BaseModel):
    date: date
    count: int


class Dashboard(BaseModel):
    counts: Counts
    integrity: Integrity
    analysis_activity: list[DayCount]
    cases: list[CaseSummary]
    evidence: list[EvidenceSummary]
    analyses: list[AnalysisSummary]
    activity: list[ActivitySummary]


class ToolStatus(BaseModel):
    name: str
    available: bool


class Health(BaseModel):
    api: Literal["available"] = "available"
    database: Literal["available", "unavailable"]
    platform: str
    tools: list[ToolStatus]
