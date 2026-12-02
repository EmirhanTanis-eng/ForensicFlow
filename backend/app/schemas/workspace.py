from datetime import UTC, date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator, model_validator

from app.schemas.dashboard import ActivitySummary, AnalysisSummary, EvidenceSummary

CaseStatus = Literal["open", "in_progress", "closed"]
Priority = Literal["low", "normal", "high", "critical"]
Algorithm = Literal["md5", "sha1", "sha256", "sha512"]
ShortName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Person = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=150)]
LongText = Annotated[str, StringConstraints(max_length=4000)]


class CaseInput(BaseModel):
    name: ShortName
    number: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    investigation_date: date
    investigator: Person
    status: CaseStatus = "open"
    priority: Priority = "normal"
    description: LongText = ""
    notes: LongText = ""


class CaseRecord(CaseInput):
    model_config = ConfigDict(from_attributes=True)

    id: str
    created_at: datetime


class CaseDetails(CaseRecord):
    evidence: list[EvidenceSummary]
    analyses: list[AnalysisSummary]
    activity: list[ActivitySummary]
    reports_count: int = 0


class Acquisition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: ShortName
    filename: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    source_path: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    kind: Literal["file", "folder_file", "disk_image", "usb_copy", "log", "memory_image", "archive"]
    investigator: Person
    acquisition_method: Person = "Browser file copy"
    description: Annotated[str, StringConstraints(max_length=500)] = ""
    source_modified_at: datetime | None = None

    @field_validator("filename")
    @classmethod
    def basename_only(cls, value: str) -> str:
        if value in {".", ".."} or any(char in value for char in ("/", "\\", "\x00")):
            raise ValueError("A file basename is required")
        return value

    @field_validator("source_modified_at")
    @classmethod
    def timezone_required(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.utcoffset() is None:
            raise ValueError("A UTC offset is required")
        return value.astimezone(UTC) if value is not None else None


class EvidenceRecord(EvidenceSummary):
    case_id: str
    original_path: str
    size_bytes: int
    sha256: str
    md5: str
    acquisition_method: str
    investigator: str
    description: str
    filename: str | None
    source_modified_at: datetime | None


class HashRequest(BaseModel):
    evidence_ids: list[str]
    algorithms: tuple[Algorithm, ...] = ("sha256",)

    @model_validator(mode="after")
    def validate_batch(self):
        if not 1 <= len(self.evidence_ids) <= 20 or len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("Select 1 to 20 distinct evidence records")
        if not 1 <= len(self.algorithms) <= 4 or len(set(self.algorithms)) != len(self.algorithms):
            raise ValueError("Select 1 to 4 distinct algorithms")
        return self


class Comparison(BaseModel):
    algorithm: Algorithm = "sha256"
    expected: Annotated[str, StringConstraints(strip_whitespace=True, max_length=128)]
    observed: Annotated[str, StringConstraints(strip_whitespace=True, max_length=128)]


class Verification(BaseModel):
    evidence_id: str
    status: Literal["verified", "modified", "verification_failed"]
    expected: str
    observed: str | None


class AnalysisRecord(AnalysisSummary):
    evidence_id: str | None
    finished_at: datetime | None
    result: dict | None
    error: str | None
