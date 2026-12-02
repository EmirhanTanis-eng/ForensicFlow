import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from sqlalchemy.orm import Session

from app.models.records import Analysis, Evidence, EvidenceSource, new_id, utc_now
from app.services.artifacts.advanced_tools import advanced_capabilities
from app.services.artifacts.common import ArtifactError
from app.services.artifacts.jobs import run_worker, verified_copy
from app.services.custody import UNKNOWN_ACTOR, record_analysis_custody
from app.services.investigations import analysis_record, log_activity

MIB = 1024**2
GIB = 1024**3
MAX_RULE_BYTES = 256 * 1024
MAX_SCAN_FILE = 64 * MIB
MAX_SCAN_BATCH = 512 * MIB

NAMES = {"disk": "Disk image analysis", "memory": "Memory image analysis", "yara": "YARA scan"}
REQUIRED = {"disk": "pytsk3", "memory": "Volatility 3", "yara": "yara-python"}


def filename(session: Session, item: Evidence):
    source = session.get(EvidenceSource, item.id)
    return source.filename if source else item.name


def segment_keys(items):
    first = re.fullmatch(r"(.+)\.E01", items[0]["filename"], flags=re.IGNORECASE)
    if not first:
        raise ArtifactError("The first segment must be an E01 evidence file.")
    folder = items[0]["source"].replace("\\", "/").rpartition("/")[0]
    numbered = {}
    for item in items:
        name = re.fullmatch(r"(.+)\.E(\d{2})", item["filename"], flags=re.IGNORECASE)
        if not name or name[1].casefold() != first[1].casefold() or item["source"].replace("\\", "/").rpartition("/")[0] != folder:
            raise ArtifactError("E01 segments must share a basename and source folder.")
        number = int(name[2])
        if number in numbered:
            raise ArtifactError("An E01 segment number was selected twice.")
        numbered[number] = item
    if sorted(numbered) != list(range(1, len(items) + 1)):
        raise ArtifactError("Select the E01 segments in one contiguous sequence.")
    return [numbered[key] for key in sorted(numbered)]


def stage_inputs(session, storage, directory, module, options, evidence):
    artifacts = [
        {"evidence_id": item.id, "filename": filename(session, item), "source": item.original_path,
         "sha256": item.sha256, "size_bytes": item.size_bytes}
        for item in evidence
    ]
    if module == "disk":
        format = options.format
        if format == "auto":
            first = Path(artifacts[0]["filename"]).suffix.casefold()
            if first not in {".e01", ".raw", ".dd", ".img", ".bin"}:
                raise ArtifactError("Select RAW/DD explicitly for a raw image without a recognized extension.")
            format = "ewf" if first == ".e01" else "raw"
        if format == "ewf":
            artifacts = segment_keys(artifacts)
        elif len(artifacts) != 1:
            raise ArtifactError("Select exactly one RAW/DD image file.")
        return stage_files(storage, directory, artifacts, evidence, media_limit()), {"format": format}
    if module == "memory":
        return stage_files(storage, directory, artifacts, evidence, media_limit()), {}
    number_files = len(options.evidence_ids)
    if sum(item.size_bytes for item in evidence[:number_files]) > MAX_SCAN_BATCH:
        raise ArtifactError("A YARA batch can contain at most 512 MiB of files.")
    if any(item.size_bytes > MAX_SCAN_FILE for item in evidence[:number_files]):
        raise ArtifactError("Each YARA target must be at most 64 MiB.")
    if any(item.size_bytes > MAX_RULE_BYTES for item in evidence[number_files:]):
        raise ArtifactError("Each YARA rule source must be at most 256 KiB.")
    return stage_files(storage, directory, artifacts, evidence, MAX_SCAN_BATCH + 8 * MAX_RULE_BYTES), {"target_count": number_files}


def media_limit():
    try:
        limit = int(os.environ.get("FORENSICFLOW_MAX_MEDIA_BYTES", 16 * GIB))
    except ValueError:
        raise ArtifactError("FORENSICFLOW_MAX_MEDIA_BYTES must be a positive byte count.") from None
    if not 1 <= limit <= 1024**4:
        raise ArtifactError("FORENSICFLOW_MAX_MEDIA_BYTES must be between 1 byte and 1 TiB.")
    return limit


def stage_files(storage, directory, artifacts, evidence, total_limit):
    if sum(item.size_bytes for item in evidence) > total_limit:
        raise ArtifactError(f"Selected files exceed the {total_limit:,}-byte analysis limit.")
    by_id = {item.id: item for item in evidence}
    deadline = monotonic() + 300
    for index, artifact in enumerate(artifacts):
        item = by_id[artifact["evidence_id"]]
        target = directory / f"source-{index:02}.bin"
        verified_copy(storage, item, target, byte_limit=total_limit, deadline=deadline)
        artifact["path"] = str(target)
    return artifacts


def run_advanced(session: Session, storage: Path, case_id: str, module: str, options, evidence: list[Evidence],
                 *, actor=UNKNOWN_ACTOR):
    began = utc_now()
    analysis = Analysis(id=new_id(), case_id=case_id, evidence_id=evidence[0].id, module=module,
                        name=NAMES[module], status="completed", started_at=began, created_at=began)
    try:
        detected = advanced_capabilities()
        if not detected[module]:
            raise ArtifactError(f"{REQUIRED[module]} is unavailable. Install backend/requirements-analysis.txt.")
        uses_ewf = module == "disk" and (options.format == "ewf" or (
            options.format == "auto" and filename(session, evidence[0]).casefold().endswith(".e01")
        ))
        if uses_ewf and not detected["ewf"]:
            raise ArtifactError("E01 support requires dissect.evidence. Install backend/requirements-analysis.txt.")
        with TemporaryDirectory(prefix=".media-analysis-", dir=storage) as tmp:
            directory = Path(tmp)
            artifacts, extra = stage_inputs(session, storage, directory, module, options, evidence)
            job = options.model_dump(exclude={"evidence_ids", "rule_ids"}) | extra
            job.update(kind=module, module=module, files=artifacts, temporary=str(directory))
            result = run_worker(job, timeout=135)
        result.update(kind=module, live=False, input_evidence=[item.id for item in evidence])
        analysis.result = json.dumps(result, ensure_ascii=True)
    except (ArtifactError, OSError) as problem:
        analysis.status = "failed"
        analysis.error = str(problem) if isinstance(problem, ArtifactError) else "The working copy or analysis engine could not be opened."
    analysis.finished_at = utc_now()
    session.add(analysis)
    record_analysis_custody(session, analysis, evidence, actor)
    log_activity(session, analysis.name, analysis.status, case_id)
    return analysis_record(analysis)
