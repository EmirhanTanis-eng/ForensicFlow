import json
from pathlib import Path
from time import monotonic

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.records import Activity, Analysis, Case, CaseReport, Evidence, EvidenceSource, new_id, utc_now
from app.schemas.workspace import Acquisition, AnalysisRecord, CaseDetails, CaseRecord, EvidenceRecord
from app.services.custody import UNKNOWN_ACTOR, append_event, record_analysis_custody
from app.services.evidence_storage import (
    HASH_TIMEOUT, AcquisitionWriter, EvidenceUnavailable, stream_hash, working_file,
)
from app.services.file_inspection import inspect_file


def log_activity(session: Session, action: str, outcome: str, case_id: str | None):
    session.add(Activity(case_id=case_id, action=action, outcome=outcome))


def case_details(session: Session, case: Case) -> CaseDetails:
    data = CaseRecord.model_validate(case).model_dump()
    return CaseDetails(
        **data,
        evidence=session.scalars(select(Evidence).where(Evidence.case_id == case.id)
                                 .order_by(Evidence.acquired_at.desc(), Evidence.id)).all(),
        analyses=session.scalars(select(Analysis).where(Analysis.case_id == case.id)
                                 .order_by(Analysis.created_at.desc(), Analysis.id)).all(),
        activity=session.scalars(select(Activity).where(Activity.case_id == case.id)
                                 .order_by(Activity.occurred_at.desc(), Activity.id)).all(),
        reports_count=session.scalar(select(func.count()).select_from(CaseReport).where(CaseReport.case_id == case.id)),
    )


def evidence_record(evidence: Evidence, source: EvidenceSource | None) -> EvidenceRecord:
    return EvidenceRecord.model_validate({
        **{key: getattr(evidence, key) for key in EvidenceRecord.model_fields
           if key not in {"filename", "source_modified_at"}},
        "filename": source.filename if source else None,
        "source_modified_at": source.source_modified_at if source else None,
    })


def record_acquisition(engine, writer: AcquisitionWriter, case_id: str, metadata: Acquisition, hashes: dict):
    with Session(engine) as session, session.begin():
        if session.get(Case, case_id) is None:
            return None
        evidence = Evidence(
            id=writer.evidence_id, case_id=case_id, name=metadata.name, kind=metadata.kind,
            original_path=metadata.source_path, working_path=f"evidence/working/{writer.evidence_id}",
            size_bytes=writer.size, sha256=hashes["sha256"], md5=hashes["md5"],
            investigator=metadata.investigator, acquisition_method=metadata.acquisition_method,
            description=metadata.description,
        )
        session.add(evidence)
        session.flush()
        source = EvidenceSource(evidence_id=evidence.id, filename=metadata.filename,
                                source_modified_at=metadata.source_modified_at)
        session.add(source)
        append_event(session, evidence, actor=metadata.investigator, operation="acquired",
                     description=metadata.acquisition_method, outcome="recorded", observed_sha256=evidence.sha256)
        log_activity(session, "Evidence acquired", "success", case_id)
        record = evidence_record(evidence, source)
    writer.committed = True
    return record


def analysis_record(analysis: Analysis) -> AnalysisRecord:
    fields = {key: getattr(analysis, key) for key in AnalysisRecord.model_fields if key != "result"}
    return AnalysisRecord(**fields, result=json.loads(analysis.result) if analysis.result else None)


def run_file_operation(session: Session, storage: Path, evidence: Evidence, module: str,
                       algorithms=(), deadline: float | None = None, *, actor=UNKNOWN_ACTOR):
    started = utc_now()
    analysis = Analysis(
        id=new_id(), case_id=evidence.case_id, evidence_id=evidence.id,
        name={"hash": "File hashes", "verification": "Evidence verification", "file": "File inspection"}[module],
        module=module, status="completed", created_at=started, started_at=started,
    )
    deadline = monotonic() + HASH_TIMEOUT if deadline is None else deadline
    result = None
    try:
        with working_file(storage, evidence.id) as (handle, info):
            if module == "file":
                source = session.get(EvidenceSource, evidence.id)
                filename = source.filename if source else evidence.name
                modified_at = source.source_modified_at if source else None
                result = inspect_file(handle, info, filename, modified_at, deadline)
                observed = result["hashes"]["sha256"]
                result["integrity_match"] = observed == evidence.sha256 and info.st_size == evidence.size_bytes
            else:
                hashes = stream_hash(handle, ("sha256",) if module == "verification" else algorithms, deadline)
                if module == "verification":
                    observed = hashes["sha256"]
                    integrity = "verified" if observed == evidence.sha256 and info.st_size == evidence.size_bytes else "modified"
                    result = {"evidence_id": evidence.id, "status": integrity, "expected": evidence.sha256, "observed": observed}
                else:
                    result = {"hashes": hashes, "size_bytes": info.st_size}
    except OSError as error:
        analysis.status = "failed"
        analysis.error = str(error) if isinstance(error, EvidenceUnavailable) else "The working copy could not be read."
        result = None
        if module == "verification":
            result = {"evidence_id": evidence.id, "status": "verification_failed", "expected": evidence.sha256, "observed": None}
    if module == "verification":
        evidence.integrity = result["status"]
    analysis.finished_at = utc_now()
    analysis.result = json.dumps(result, ensure_ascii=True) if result is not None else None
    session.add(analysis)
    outcome = evidence.integrity if module == "verification" else analysis.status
    if module != "hash":
        observed_sha256 = None
        if result is not None:
            observed_sha256 = result.get("observed") if module == "verification" else result["hashes"]["sha256"]
        record_analysis_custody(session, analysis, [evidence], actor, observed_sha256=observed_sha256, outcome=outcome)
    log_activity(session, analysis.name, outcome, evidence.case_id)
    return analysis_record(analysis)
