from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


ArtifactModule = Literal["windows", "usb", "browser"]
ArtifactKind = Literal["registry", "evtx", "prefetch", "lnk", "recycle", "browser", "live_registry", "live_events"]

ALLOWED_ARTIFACTS = {
    "windows": ("registry", "evtx", "prefetch", "lnk", "recycle", "live_registry", "live_events"),
    "usb": ("registry", "live_registry"),
    "browser": ("browser",),
}


class ArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: ArtifactKind
    evidence_id: UUID | None = None
    wal_id: UUID | None = None
    limit: Annotated[int, Field(ge=1, le=250)] = 100
    hive: Literal["auto", "system", "software", "sam", "ntuser"] = "auto"
    channel: Literal["application", "security", "system", "setup", "forwarded"] = "system"
    browser: Literal["auto", "chrome", "edge", "firefox"] = "auto"
    confirm_live: bool = False

    @model_validator(mode="after")
    def validate_source(self):
        live = self.kind.startswith("live_")
        if live and (self.evidence_id is not None or not self.confirm_live):
            raise ValueError("Confirm a live local Windows analysis.")
        if not live and self.evidence_id is None:
            raise ValueError("Select an acquired evidence file.")
        if self.wal_id is not None and (self.kind != "browser" or self.wal_id == self.evidence_id):
            raise ValueError("A browser WAL companion must be a different browser artifact.")
        return self
