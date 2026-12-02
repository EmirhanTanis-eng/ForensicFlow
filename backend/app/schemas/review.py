from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

from app.schemas.workspace import Person

ManualOperation = Literal["received", "transferred", "accessed", "stored", "note"]
ReportFormat = Literal["pdf", "docx"]
TextNote = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)]


class CustodyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: Person
    operation: ManualOperation
    description: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


class CustodyRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    evidence_id: str
    analysis_id: str | None
    sequence: int
    actor: str
    operation: str
    description: str
    outcome: str
    prior_sha256: str | None
    observed_sha256: str | None
    previous_digest: str | None
    digest: str
    occurred_at: datetime


class ChainStatus(BaseModel):
    status: Literal["valid", "invalid", "empty"]
    count: int
    head: str | None
    problem_sequence: int | None = None


class CustodyPage(BaseModel):
    rows: list[CustodyRecord]
    has_more: bool


class TimelineEvent(BaseModel):
    id: str
    source: str
    event_type: str
    item: str
    timestamp: datetime | None
    time_label: str | None = None
    time_basis: str
    original_timestamp: str | None = None
    evidence_id: str | None
    analysis_id: str | None
    details: dict[str, str | None]


class TimelinePage(BaseModel):
    rows: list[TimelineEvent]
    total: int
    sources: list[str]
    event_types: list[str]
    warnings: list[str]


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: ReportFormat
    actor: Person
    scope: TextNote = ""
    assessment: TextNote = ""
    conclusion: TextNote = ""


class ReportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    format: ReportFormat
    actor: str
    created_at: datetime
    sha256: str
    size_bytes: int
