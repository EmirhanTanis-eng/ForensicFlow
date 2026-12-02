from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


AdvancedModule = Literal["disk", "memory", "yara"]
MemoryPlugin = Literal["info", "pslist", "pstree", "netscan", "netstat", "modules",
                       "dlllist", "cmdline", "cmdscan", "process_review"]


class AdvancedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_ids: list[UUID] = Field(min_length=1, max_length=40)
    limit: int = Field(default=150, ge=1, le=500)


class DiskRequest(AdvancedRequest):
    format: Literal["auto", "raw", "ewf"] = "auto"
    offset_bytes: int | None = Field(default=None, ge=0, le=1024**4)
    recursive: bool = True
    entries: Literal["all", "allocated", "deleted"] = "all"

    @model_validator(mode="after")
    def segment_count(self):
        if len(self.evidence_ids) > 8:
            raise ValueError("Select at most eight E01 segments.")
        return self


class MemoryRequest(AdvancedRequest):
    plugin: MemoryPlugin = "info"

    @model_validator(mode="after")
    def one_image(self):
        if len(self.evidence_ids) != 1:
            raise ValueError("Select exactly one memory image.")
        return self


class YaraRequest(AdvancedRequest):
    rule_ids: list[UUID] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def distinct_roles(self):
        if set(self.evidence_ids).intersection(self.rule_ids):
            raise ValueError("Select separate evidence records for files and rules.")
        return self
