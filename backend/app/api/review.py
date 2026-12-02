import hashlib
import hmac
import logging
from typing import Annotated
from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import AwareDatetime
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.routes import DatabaseSession
from app.api.workspace import AnalysisSlot, require_case, require_evidence
from app.models.records import CaseReport, CustodyEvent, new_id, utc_now
from app.schemas.review import ChainStatus, CustodyInput, CustodyPage, CustodyRecord, ReportInput, ReportSummary, TimelinePage
from app.services.custody import append_event, check_chain
from app.services.investigations import log_activity
from app.services.report_data import build_report
from app.services.report_render import render_docx, render_pdf
from app.services.timeline import MAX_CSV_ROWS, timeline_csv, timeline_page

router = APIRouter(prefix="/api")
logger = logging.getLogger("uvicorn.error").getChild("forensicflow")
MAX_REPORT_BYTES = 8 * 1024**2
REPORT_MEDIA = {"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}


def timeline_filters(source: str | None = Query(None, max_length=80),
                     event_type: str | None = Query(None, max_length=100),
                     first: AwareDatetime | None = None, last: AwareDatetime | None = None,
                     search: str | None = Query(None, max_length=200), include_undated: bool = True):
    try:
        first = first.astimezone(UTC) if first else None
        last = last.astimezone(UTC) if last else None
    except (OverflowError, ValueError):
        raise HTTPException(422, "The supplied time is outside the supported UTC range.") from None
    if first and last and first > last:
        raise HTTPException(422, "The end time must be on or after the start time.")
    return dict(source=source, event_type=event_type, first=first, last=last, search=search,
                include_undated=include_undated)


TimelineFilters = Annotated[dict, Depends(timeline_filters)]


@router.get("/cases/{case_id}/timeline", response_model=TimelinePage)
def get_timeline(case_id: str, session: DatabaseSession, filters: TimelineFilters,
                 limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    with session.begin():
        session.connection().exec_driver_sql("BEGIN")
        require_case(session, case_id)
        return timeline_page(session, case_id, **filters, limit=limit, offset=offset)


@router.get("/cases/{case_id}/timeline.csv")
def export_timeline(case_id: str, session: DatabaseSession, filters: TimelineFilters):
    with session.begin():
        session.connection().exec_driver_sql("BEGIN")
        require_case(session, case_id)
        findings = timeline_page(session, case_id, **filters, limit=MAX_CSV_ROWS)
    if findings.total > MAX_CSV_ROWS:
        raise HTTPException(422, f"Narrow the timeline filters to export at most {MAX_CSV_ROWS:,} rows.")
    return Response(timeline_csv(findings.rows), media_type="text/csv", headers={
        "Content-Disposition": "attachment; filename=FORENSICFLOW-timeline.csv",
        "Cache-Control": "no-store",
    })


@router.get("/evidence/{evidence_id}/custody", response_model=CustodyPage)
def get_custody(evidence_id: str, session: DatabaseSession, limit: int = Query(25, ge=1, le=100),
                before: int | None = Query(None, ge=1)):
    require_evidence(session, evidence_id)
    statement = select(CustodyEvent).where(CustodyEvent.evidence_id == evidence_id)
    if before is not None:
        statement = statement.where(CustodyEvent.sequence < before)
    rows = session.scalars(statement.order_by(CustodyEvent.sequence.desc()).limit(limit + 1)).all()
    return CustodyPage(rows=rows[:limit], has_more=len(rows) > limit)


@router.get("/evidence/{evidence_id}/custody/verify", response_model=ChainStatus)
def verify_chain(evidence_id: str, session: DatabaseSession):
    with session.begin():
        session.connection().exec_driver_sql("BEGIN")
        require_evidence(session, evidence_id)
        return check_chain(session, evidence_id)


@router.post("/evidence/{evidence_id}/custody", response_model=CustodyRecord, status_code=201)
def record_custody(evidence_id: str, payload: CustodyInput, session: DatabaseSession):
    with session.begin():
        session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        evidence = require_evidence(session, evidence_id)
        event = append_event(session, evidence, **payload.model_dump(), outcome="recorded")
        log_activity(session, "Custody entry recorded", "success", evidence.case_id)
        return CustodyRecord.model_validate(event)


@router.get("/cases/{case_id}/reports", response_model=list[ReportSummary])
def reports(case_id: str, session: DatabaseSession, limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0)):
    require_case(session, case_id)
    return session.scalars(select(CaseReport).where(CaseReport.case_id == case_id)
                           .order_by(CaseReport.created_at.desc(), CaseReport.id).limit(limit).offset(offset)).all()


@router.post("/cases/{case_id}/reports", response_model=ReportSummary, status_code=201)
def generate_report(case_id: str, payload: ReportInput, session: DatabaseSession, _slot: AnalysisSlot):
    report_id = new_id()
    with session.begin():
        session.connection().exec_driver_sql("BEGIN")
        now = utc_now()
        report = build_report(session, require_case(session, case_id), payload, report_id, now)
    try:
        content = render_pdf(report) if payload.format == "pdf" else render_docx(report)
    except ImportError:
        raise HTTPException(503, "The report renderer is unavailable. Install backend/requirements.txt.") from None
    except (OSError, ValueError, RuntimeError):
        logger.error("FORENSICFLOW could not render a case report")
        raise HTTPException(503, "The case report could not be rendered.") from None
    if len(content) > MAX_REPORT_BYTES:
        raise HTTPException(422, "The generated report exceeded the 8 MiB storage limit.")
    try:
        with session.begin():
            record = CaseReport(id=report_id, case_id=case_id, format=payload.format, actor=payload.actor,
                                created_at=now, sha256=hashlib.sha256(content).hexdigest(),
                                size_bytes=len(content), content=content)
            session.add(record)
            log_activity(session, "Case report generated", "success", case_id)
            return ReportSummary.model_validate(record)
    except IntegrityError:
        raise HTTPException(409, "The case changed while the report was being created.") from None


@router.get("/cases/{case_id}/reports/{report_id}")
def download_report(case_id: str, report_id: str, session: DatabaseSession):
    report = session.get(CaseReport, report_id)
    if report is None or report.case_id != case_id:
        raise HTTPException(404, "Report not found.")
    content = report.content
    if len(content) != report.size_bytes or not hmac.compare_digest(hashlib.sha256(content).hexdigest(), report.sha256):
        raise HTTPException(409, "The stored report does not match its recorded SHA-256.")
    name = f"FORENSICFLOW-{report.id}.{report.format}"
    return Response(content, media_type=REPORT_MEDIA[report.format], headers={
        "Content-Disposition": f"attachment; filename={name}",
        "Cache-Control": "no-store",
    })
