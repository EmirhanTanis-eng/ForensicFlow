from fastapi import APIRouter, HTTPException, Request

from app.api.routes import DatabaseSession
from app.api.workspace import AnalysisSlot, require_case, require_evidence
from app.schemas.advanced import AdvancedModule, DiskRequest, MemoryRequest, YaraRequest
from app.schemas.workspace import AnalysisRecord
from app.services.artifacts.advanced import run_advanced
from app.services.artifacts.advanced_tools import advanced_capabilities
from app.services.custody import declared_operator

router = APIRouter(prefix="/api")


@router.get("/advanced/capabilities")
def capabilities():
    return advanced_capabilities()


def analyze(case_id, module: AdvancedModule, options, request, session):
    identifiers = options.evidence_ids + (options.rule_ids if module == "yara" else [])
    if len(set(identifiers)) != len(identifiers):
        raise HTTPException(422, "Each evidence record may only be selected once.")
    with session.begin():
        require_case(session, case_id)
        evidence = [require_evidence(session, str(identifier)) for identifier in identifiers]
        if any(item.case_id != case_id for item in evidence):
            raise HTTPException(404, "Select evidence from the current case.")
        return run_advanced(session, request.app.state.storage, case_id, module, options, evidence,
                            actor=declared_operator(request.headers.get("x-forensicflow-operator")))


@router.post("/cases/{case_id}/advanced/disk", response_model=AnalysisRecord)
def disk(case_id: str, options: DiskRequest, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    return analyze(case_id, "disk", options, request, session)


@router.post("/cases/{case_id}/advanced/memory", response_model=AnalysisRecord)
def memory(case_id: str, options: MemoryRequest, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    return analyze(case_id, "memory", options, request, session)


@router.post("/cases/{case_id}/advanced/yara", response_model=AnalysisRecord)
def yara(case_id: str, options: YaraRequest, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    return analyze(case_id, "yara", options, request, session)
