import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from sqlalchemy.orm import Session

from app.models.records import Analysis, Evidence, EvidenceSource, new_id, utc_now
from app.services.artifacts.common import ArtifactError
from app.services.custody import UNKNOWN_ACTOR, record_analysis_custody
from app.services.evidence_storage import CHUNK_SIZE, working_file
from app.services.investigations import analysis_record, log_activity

MAX_ARTIFACT_BYTES = 128 * 1024**2
BACKEND_DIR = Path(__file__).resolve().parents[3]
PROCESS_TIMEOUT = 40


def verified_copy(storage: Path, item: Evidence, destination: Path, *, byte_limit=MAX_ARTIFACT_BYTES, deadline=None):
    digest = hashlib.sha256()
    deadline = monotonic() + 30 if deadline is None else deadline
    with working_file(storage, item.id) as (source, info), destination.open("xb") as staged:
        if info.st_size > byte_limit:
            raise ArtifactError(f"The artifact exceeds the {byte_limit:,}-byte analysis limit.")
        if info.st_size != item.size_bytes:
            raise ArtifactError("The working copy differs from the acquired evidence.")
        size = 0
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            size += len(chunk)
            if monotonic() > deadline or size > byte_limit:
                raise ArtifactError("The artifact exceeded the staging time or size limit.")
            staged.write(chunk)
            digest.update(chunk)
    if size != item.size_bytes or digest.hexdigest() != item.sha256:
        raise ArtifactError("The working copy differs from the acquired evidence.")


def run_worker(job, *, timeout=PROCESS_TIMEOUT):
    try:
        worker = subprocess.run([sys.executable, "-m", "app.services.artifacts.worker"],
                                input=json.dumps(job), capture_output=True, encoding="utf-8",
                                cwd=BACKEND_DIR, timeout=timeout, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise ArtifactError("Artifact analysis exceeded its time limit.") from None
    if worker.returncode:
        raise ArtifactError("The isolated artifact parser stopped before completing.")
    try:
        result = json.loads(worker.stdout)
    except ValueError:
        raise ArtifactError("The isolated artifact parser returned an invalid result.") from None
    if "error" in result:
        raise ArtifactError(result["error"])
    return result["data"]


def run_analysis(session: Session, storage: Path, case_id: str, module: str, options,
                 evidence: Evidence | None, wal: Evidence | None, *, actor=UNKNOWN_ACTOR):
    began = utc_now()
    name = {"windows": "Windows artifact analysis", "usb": "USB device analysis", "browser": "Browser artifact analysis"}[module]
    analysis = Analysis(id=new_id(), name=name, case_id=case_id, evidence_id=evidence.id if evidence else None,
                        module=module, status="completed", started_at=began, created_at=began)
    job = options.model_dump(exclude={"evidence_id", "wal_id", "confirm_live"})
    job["module"] = module
    result = None
    try:
        if evidence is None:
            result = run_worker(job)
        else:
            source = session.get(EvidenceSource, evidence.id)
            with TemporaryDirectory(prefix=".artifact-", dir=storage) as tmp:
                path = Path(tmp) / "artifact.bin"
                job.update(path=str(path), filename=source.filename if source else evidence.name,
                           source=evidence.original_path, wal=wal is not None)
                verified_copy(storage, evidence, path)
                if wal is not None:
                    verified_copy(storage, wal, path.with_name("artifact.bin-wal"))
                result = run_worker(job)
    except (ArtifactError, OSError) as error:
        analysis.status = "failed"
        analysis.error = str(error) if isinstance(error, ArtifactError) else "The evidence working copy or parser could not be opened."
    if result is not None:
        result["kind"] = options.kind
        result["input_evidence"] = [record.id for record in (evidence, wal) if record is not None]
        result["live"] = evidence is None
        analysis.result = json.dumps(result, ensure_ascii=True)
    analysis.finished_at = utc_now()
    session.add(analysis)
    record_analysis_custody(session, analysis, [item for item in (evidence, wal) if item is not None], actor)
    log_activity(session, name, analysis.status, case_id)
    return analysis_record(analysis)
