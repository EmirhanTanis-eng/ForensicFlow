import csv
import io
import json
from datetime import UTC, datetime
from heapq import nsmallest

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.records import Analysis, Evidence, EvidenceSource
from app.schemas.review import TimelineEvent, TimelinePage

MAX_RUNS = 500
MAX_EVENTS = 20000
MAX_CSV_ROWS = 10000
UNDATED = datetime.max.replace(tzinfo=UTC)
SOURCES = {
    "evtx": "Windows events", "live_events": "Windows events", "registry": "Registry",
    "live_registry": "Registry", "prefetch": "Prefetch", "lnk": "Shortcuts", "recycle": "Recycle Bin",
    "browser": "Browser", "disk": "Disk image", "memory": "Memory image",
}
COPY_TIMES = {
    "copy_created_at": "Working copy created",
    "copy_modified_at": "Working copy modified",
    "copy_accessed_at_before_read": "Working copy accessed before inspection",
}


def timestamp_of(raw):
    if isinstance(raw, datetime):
        parsed = raw
    elif isinstance(raw, str):
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    try:
        return parsed.astimezone(UTC) if parsed.utcoffset() is not None else None
    except (OverflowError, ValueError):
        return None


def stored_result(value):
    try:
        result = json.loads(value) if value else {}
    except (ValueError, RecursionError):
        return {}
    return result if isinstance(result, dict) else {}


def event_text(value):
    return str(value)[:2048] if isinstance(value, (str, int, float, bool)) else None


def analysis_events(analysis):
    result = stored_result(analysis.result)
    if analysis.module == "file":
        stamps = result.get("timestamps")
        if not isinstance(stamps, dict):
            return
        for key, label in COPY_TIMES.items():
            if stamps.get(key) is None:
                continue
            yield TimelineEvent(
                id=f"{analysis.id}:{key}", source="File metadata", event_type=label, item=result.get("filename") or analysis.name,
                timestamp=timestamp_of(stamps[key]), time_label=label, time_basis="FORENSICFLOW working copy",
                original_timestamp=event_text(stamps[key]), evidence_id=analysis.evidence_id,
                analysis_id=analysis.id, details={"scope": "working copy"},
            )
        return
    source = "USB" if analysis.module == "usb" else SOURCES.get(event_text(result.get("kind")) or analysis.module)
    rows = result.get("rows")
    if not source or not isinstance(rows, list):
        return
    for index, entry in enumerate(rows):
        if not isinstance(entry, dict):
            continue
        kind = event_text(entry.get("kind"))
        if not kind:
            continue
        raw = entry.get("timestamp")
        if source in {"Disk image", "Memory image"} and not raw:
            continue
        details = entry.get("details")
        details = {key: event_text(value) for key, value in details.items()} if isinstance(details, dict) else {}
        stamp = timestamp_of(raw)
        time_basis = "Recorded by source, normalized to UTC" if stamp else "Source time unavailable or ambiguous"
        if result.get("live"):
            time_basis += " (live host)"
        explicit_original = details.get("original_timestamp")
        label = event_text(entry.get("time_label"))
        yield TimelineEvent(
            id=f"{analysis.id}:{index}", source="USB" if kind.startswith("USB ") else source, event_type=kind,
            item=event_text(entry.get("item")) or analysis.name, timestamp=stamp, time_label=label,
            time_basis=time_basis, original_timestamp=explicit_original or (event_text(raw) if stamp is None else None),
            evidence_id=analysis.evidence_id, analysis_id=analysis.id, details=details,
        )


def iter_events(session: Session, case_id: str, warnings: list[str]):
    count = 0
    evidence_metadata = (
        select(Evidence.id, Evidence.name, EvidenceSource.source_modified_at)
        .join(EvidenceSource, EvidenceSource.evidence_id == Evidence.id)
        .where(Evidence.case_id == case_id, EvidenceSource.source_modified_at.is_not(None))
        .order_by(EvidenceSource.source_modified_at.desc(), Evidence.id).limit(MAX_EVENTS + 1)
    )
    for item in session.execute(evidence_metadata.execution_options(yield_per=100)):
        if count == MAX_EVENTS:
            warnings.append("The timeline reached its evidence metadata limit.")
            return
        count += 1
        yield TimelineEvent(
            id=f"{item.id}:source-modified", source="File metadata", event_type="Source modified",
            item=item.name, timestamp=item.source_modified_at, time_label="Source modified",
            time_basis="Browser-reported source time, normalized to UTC", evidence_id=item.id, analysis_id=None,
            details={"scope": "source metadata reported during acquisition"},
        )

    runs = (
        select(Analysis).where(Analysis.case_id == case_id, Analysis.status == "completed",
                               Analysis.module.in_(("windows", "usb", "browser", "file", "disk", "memory")))
        .order_by(Analysis.created_at.desc(), Analysis.id).limit(MAX_RUNS + 1).execution_options(yield_per=8)
    )
    for index, analysis in enumerate(session.scalars(runs)):
        if index >= MAX_RUNS:
            warnings.append(f"The timeline used the latest {MAX_RUNS} eligible runs.")
            break
        for event in analysis_events(analysis):
            if count >= MAX_EVENTS:
                warnings.append(f"The timeline reached its {MAX_EVENTS:,}-event processing limit.")
                return
            count += 1
            yield event


def timeline_page(session, case_id, *, source=None, event_type=None, first=None, last=None, search=None,
                  include_undated=True, offset=0, limit=100):
    warnings = []
    needle = search.casefold().strip() if search else ""
    sources = set()
    types = set()
    total = 0
    minimum = first.astimezone(UTC) if first else None
    maximum = last.astimezone(UTC) if last else None

    def matches(event):
        if (source and event.source != source) or (event_type and event.event_type != event_type):
            return False
        if event.timestamp is None and (not include_undated or minimum is not None or maximum is not None):
            return False
        if minimum and event.timestamp < minimum or maximum and event.timestamp > maximum:
            return False
        if needle and not any(needle in value.casefold() for value in (event.item, *event.details.values()) if value):
            return False
        return True

    def candidates():
        nonlocal total
        for event in iter_events(session, case_id, warnings):
            sources.add(event.source)
            if not source or event.source == source:
                types.add(event.event_type)
            if matches(event):
                total += 1
                yield event

    def sort_key(event):
        return event.timestamp is None, event.timestamp or UNDATED, event.id

    end = offset + limit
    ordered = nsmallest(end, candidates(), key=sort_key) if end <= 1000 else sorted(candidates(), key=sort_key)
    return TimelinePage(rows=ordered[offset:end], total=total, sources=sorted(sources),
                        event_types=sorted(types), warnings=warnings)


def csv_safe(value):
    phrase = str(value) if value is not None else ""
    if phrase.lstrip().startswith(("=", "+", "-", "@")) or phrase.startswith(("\t", "\n", "\r", "\ufeff")):
        return "'" + phrase
    return phrase


def timeline_csv(events):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(("timestamp_utc", "original_timestamp", "time_basis", "source", "event_type",
                     "item", "evidence_id", "analysis_id", "details"))
    for event in events:
        writer.writerow(csv_safe(value) for value in (
            event.timestamp.isoformat() if event.timestamp else None, event.original_timestamp, event.time_basis,
            event.source, event.event_type, event.item, event.evidence_id, event.analysis_id,
            json.dumps(event.details, ensure_ascii=False),
        ))
    return stream.getvalue().encode("utf-8-sig")
