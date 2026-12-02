import os

from fastapi import APIRouter, HTTPException, Request

from app.api.routes import DatabaseSession
from app.api.workspace import AnalysisSlot, require_case, require_evidence
from app.models.records import EvidenceSource
from app.schemas.artifacts import ALLOWED_ARTIFACTS, ArtifactModule, ArtifactRequest
from app.schemas.workspace import AnalysisRecord
from app.services.artifacts.jobs import run_analysis
from app.services.custody import declared_operator

router = APIRouter(prefix="/api")


@router.get("/artifacts/capabilities")
def capabilities():
    return {"live_windows": os.name == "nt"}


@router.post("/cases/{case_id}/artifacts/{module}", response_model=AnalysisRecord)
def analyze_artifact(case_id: str, module: ArtifactModule, options: ArtifactRequest, request: Request,
                     session: DatabaseSession, _slot: AnalysisSlot):
    if options.kind not in ALLOWED_ARTIFACTS[module]:
        raise HTTPException(422, "This artifact type is unavailable in the selected module.")
    if options.kind.startswith("live_") and os.name != "nt":
        raise HTTPException(409, "Live analysis is available only on Windows. Use an acquired artifact.")
    if module == "usb":
        if options.hive not in {"auto", "system"}:
            raise HTTPException(422, "USB analysis requires a SYSTEM hive.")
        options.hive = "system"
    with session.begin():
        require_case(session, case_id)
        evidence = require_evidence(session, str(options.evidence_id)) if options.evidence_id else None
        wal = require_evidence(session, str(options.wal_id)) if options.wal_id else None
        if any(item is not None and item.case_id != case_id for item in (evidence, wal)):
            raise HTTPException(404, "Select artifacts from the current case.")
        if wal is not None:
            source = session.get(EvidenceSource, evidence.id)
            companion = session.get(EvidenceSource, wal.id)
            expected_path = evidence.original_path.replace("\\", "/") + "-wal"
            if (source is None or companion is None or companion.filename != source.filename + "-wal"
                    or wal.original_path.replace("\\", "/") != expected_path):
                raise HTTPException(422, "The selected WAL file does not match the database name and source path.")
        return run_analysis(session, request.app.state.storage, case_id, module, options, evidence, wal,
                            actor=declared_operator(request.headers.get("x-forensicflow-operator")))
