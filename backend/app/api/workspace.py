import asyncio
import logging
import re
from time import monotonic
from typing import Annotated
from urllib.parse import unquote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from app.api.routes import DatabaseSession
from app.models.records import Analysis, Case, Evidence, EvidenceSource
from app.schemas.workspace import (
    Acquisition, AnalysisRecord, CaseDetails, CaseInput, CaseRecord, CaseStatus, Comparison,
    EvidenceRecord, HashRequest, Priority, Verification,
)
from app.services.evidence_storage import AcquisitionWriter, HASH_TIMEOUT, UploadLimitExceeded
from app.services.custody import declared_operator, record_analysis_custody
from app.services.investigations import (
    analysis_record, case_details, evidence_record, log_activity, record_acquisition, run_file_operation,
)

router = APIRouter(prefix="/api")
logger = logging.getLogger("uvicorn.error").getChild("forensicflow")


def reserve_analysis(request: Request):
    slots = request.app.state.analysis_slots
    if not slots.acquire(blocking=False):
        raise HTTPException(429, "Two analyses are already running. Retry after one finishes.")
    try:
        yield
    finally:
        slots.release()


AnalysisSlot = Annotated[None, Depends(reserve_analysis)]


def require_case(session: Session, case_id: str) -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise HTTPException(404, "Case not found.")
    return case


def require_evidence(session: Session, evidence_id: str) -> Evidence:
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise HTTPException(404, "Evidence not found.")
    return evidence


@router.get("/cases", response_model=list[CaseRecord])
def list_cases(session: DatabaseSession, q: str = Query("", max_length=200),
               status: CaseStatus | None = None, priority: Priority | None = None):
    statement = select(Case)
    if q.strip():
        term = q.strip()
        statement = statement.where(or_(*(column.icontains(term, autoescape=True)
                                         for column in (Case.name, Case.number, Case.investigator))))
    if status:
        statement = statement.where(Case.status == status)
    if priority:
        statement = statement.where(Case.priority == priority)
    return session.scalars(statement.order_by(Case.created_at.desc(), Case.id)).all()


@router.post("/cases", response_model=CaseRecord, status_code=201)
def create_case(payload: CaseInput, session: DatabaseSession):
    try:
        with session.begin():
            case = Case(**payload.model_dump())
            session.add(case)
            session.flush()
            log_activity(session, "Case created", "success", case.id)
            record = CaseRecord.model_validate(case)
    except IntegrityError:
        raise HTTPException(409, "This case number already exists.") from None
    return record


@router.get("/cases/{case_id}", response_model=CaseDetails)
def get_case(case_id: str, session: DatabaseSession):
    return case_details(session, require_case(session, case_id))


@router.put("/cases/{case_id}", response_model=CaseRecord)
def update_case(case_id: str, payload: CaseInput, session: DatabaseSession):
    try:
        with session.begin():
            case = require_case(session, case_id)
            for key, value in payload.model_dump().items():
                setattr(case, key, value)
            log_activity(session, "Case updated", "success", case.id)
            record = CaseRecord.model_validate(case)
    except IntegrityError:
        raise HTTPException(409, "This case number already exists.") from None
    return record


@router.delete("/cases/{case_id}", status_code=204)
def delete_case(case_id: str, session: DatabaseSession):
    try:
        with session.begin():
            case = require_case(session, case_id)
            session.delete(case)
            session.flush()
            log_activity(session, "Case deleted", "success", None)
    except IntegrityError:
        raise HTTPException(409, "A case with linked evidence, analyses, or reports cannot be deleted.") from None
    return Response(status_code=204)


@router.get("/cases/{case_id}/evidence", response_model=list[EvidenceRecord])
def list_evidence(case_id: str, session: DatabaseSession):
    require_case(session, case_id)
    query = (
        select(Evidence, EvidenceSource).outerjoin(EvidenceSource, EvidenceSource.evidence_id == Evidence.id)
        .where(Evidence.case_id == case_id).order_by(Evidence.acquired_at.desc(), Evidence.id)
    )
    return [evidence_record(evidence, source) for evidence, source in session.execute(query)]


def case_exists(engine, case_id):
    with Session(engine) as session:
        return session.get(Case, case_id) is not None


@router.post("/cases/{case_id}/evidence", response_model=EvidenceRecord, status_code=201)
async def acquire_evidence(case_id: str, request: Request):
    if request.headers.get("content-type") != "application/octet-stream" or request.headers.get("content-encoding"):
        raise HTTPException(415, "Send the file as an unencoded application/octet-stream body.")
    raw = request.headers.get("x-evidence-metadata", "")
    if not raw or len(raw) > 12000:
        raise HTTPException(422, "Evidence metadata is missing or too large.")
    try:
        metadata = Acquisition.model_validate_json(unquote(raw, errors="strict"))
    except (ValidationError, UnicodeError):
        raise HTTPException(422, "Evidence metadata is invalid.") from None
    state = request.app.state
    declared_length = request.headers.get("content-length")
    if declared_length is not None and not re.fullmatch(r"[0-9]{1,15}", declared_length):
        raise HTTPException(400, "Invalid content length.")
    if declared_length is not None and int(declared_length) > state.upload_limit:
        raise HTTPException(413, "The upload exceeds the configured size limit.")
    if not await run_in_threadpool(case_exists, state.engine, case_id):
        raise HTTPException(404, "Case not found.")
    if state.upload_slots.locked():
        raise HTTPException(429, "Two acquisitions are already running. Retry after one finishes.")
    async with state.upload_slots:
        writer = AcquisitionWriter(state.storage, state.upload_limit)
        try:
            await run_in_threadpool(writer.open)
            deadline = monotonic() + 600
            chunks = request.stream()
            while True:
                async with asyncio.timeout(max(0, deadline - monotonic())):
                    chunk = await anext(chunks, None)
                if chunk is None:
                    break
                if chunk:
                    await run_in_threadpool(writer.write, chunk)
            if declared_length is not None and int(declared_length) != writer.size:
                raise HTTPException(400, "The upload ended before the declared file size.")
            hashes = await run_in_threadpool(writer.finish)
            record = await run_in_threadpool(record_acquisition, state.engine, writer, case_id, metadata, hashes)
            if record is None:
                raise HTTPException(404, "Case not found.")
            return record
        except UploadLimitExceeded as error:
            raise HTTPException(413, str(error)) from None
        except TimeoutError:
            raise HTTPException(408, "Evidence acquisition timed out.") from None
        except ClientDisconnect:
            raise HTTPException(400, "Evidence upload was disconnected.") from None
        except IntegrityError:
            raise HTTPException(409, "The case changed during evidence acquisition.") from None
        except OSError:
            logger.error("FORENSICFLOW evidence storage operation failed")
            raise HTTPException(503, "Evidence storage is unavailable.") from None
        finally:
            try:
                await run_in_threadpool(writer.close)
            except OSError:
                logger.error("FORENSICFLOW could not clean up a partial acquisition")


@router.post("/hash/compare")
def compare_hashes(payload: Comparison):
    lengths = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
    pattern = re.compile(f"[0-9a-fA-F]{{{lengths[payload.algorithm]}}}")
    if not all(pattern.fullmatch(value) for value in (payload.expected, payload.observed)):
        raise HTTPException(422, "Both values must be hexadecimal digests of the selected algorithm.")
    return {"match": payload.expected.casefold() == payload.observed.casefold()}


@router.post("/hash", response_model=list[AnalysisRecord])
def analyze_hashes(payload: HashRequest, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    with session.begin():
        records = [require_evidence(session, key) for key in payload.evidence_ids]
        deadline = monotonic() + HASH_TIMEOUT
        actor = declared_operator(request.headers.get("x-forensicflow-operator"))
        results = [run_file_operation(session, request.app.state.storage, evidence, "hash", payload.algorithms, deadline)
                   for evidence in records]
        for evidence, analysis in zip(records, results, strict=True):
            observed = analysis.result["hashes"].get("sha256") if analysis.result else None
            record_analysis_custody(session, analysis, [evidence], actor, observed_sha256=observed)
        return results


@router.post("/evidence/{evidence_id}/verify", response_model=Verification)
def verify_evidence(evidence_id: str, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    with session.begin():
        evidence = require_evidence(session, evidence_id)
        analysis = run_file_operation(session, request.app.state.storage, evidence, "verification",
                                      actor=declared_operator(request.headers.get("x-forensicflow-operator")))
        return analysis.result


@router.post("/evidence/{evidence_id}/inspect", response_model=AnalysisRecord)
def inspect_evidence(evidence_id: str, request: Request, session: DatabaseSession, _slot: AnalysisSlot):
    with session.begin():
        evidence = require_evidence(session, evidence_id)
        return run_file_operation(session, request.app.state.storage, evidence, "file",
                                  actor=declared_operator(request.headers.get("x-forensicflow-operator")))


@router.get("/cases/{case_id}/analyses", response_model=list[AnalysisRecord])
def analysis_history(case_id: str, session: DatabaseSession, module: str | None = Query(None, max_length=40),
                     limit: int = Query(100, ge=1, le=100), offset: int = Query(0, ge=0)):
    require_case(session, case_id)
    query = select(Analysis).where(Analysis.case_id == case_id)
    if module:
        query = query.where(Analysis.module == module)
    rows = session.scalars(query.order_by(Analysis.created_at.desc(), Analysis.id).limit(limit).offset(offset))
    return [analysis_record(row) for row in rows]


@router.get("/analyses/{analysis_id}", response_model=AnalysisRecord)
def get_analysis(analysis_id: str, session: DatabaseSession):
    analysis = session.get(Analysis, analysis_id)
    if analysis is None:
        raise HTTPException(404, "Analysis not found.")
    return analysis_record(analysis)
