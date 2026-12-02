from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.records import Analysis, Case, CustodyEvent, Evidence
from app.services.custody import CHAIN_LIMITS, check_chain
from app.services.timeline import stored_result, timeline_page, timestamp_of

EVIDENCE_LIMIT = 150
RUN_LIMIT = 300
SECTION_LIMIT = 35
TIMELINE_LIMIT = 100
LEDGER_LIMIT = 100

LABELS = {
    "file": "File analysis", "windows": "Windows analysis", "usb": "USB analysis",
    "browser": "Browser analysis", "disk": "Disk image analysis", "memory": "Memory analysis", "yara": "YARA scans",
}


@dataclass
class ReportTable:
    headers: tuple[str, ...]
    rows: list[tuple[str, ...]]
    widths: tuple[float, ...]


@dataclass
class ReportSection:
    title: str
    paragraphs: list[str] = field(default_factory=list)
    tables: list[ReportTable] = field(default_factory=list)


@dataclass
class ReportData:
    id: str
    case_number: str
    case_name: str
    created_at: datetime
    actor: str
    cover_summary: str
    sections: list[ReportSection]


def text(value, maximum=600):
    if value is None or value == "":
        return "Unavailable"
    cleaned = "".join(char if char in "\n\t" or (char.isprintable() and not 0xd800 <= ord(char) <= 0xdfff)
                      else " " for char in str(value))
    return cleaned if len(cleaned) <= maximum else cleaned[:maximum - 1] + "…"


def date_text(value):
    if value is None:
        return "Unavailable"
    precision = "microseconds" if value.microsecond else "seconds"
    return value.astimezone(UTC).isoformat(sep=" ", timespec=precision).removesuffix("+00:00") + "Z"


def counted(count, item):
    return f"{count} {item}{'' if count == 1 else 's'}"


def table(headers, rows: Iterable, widths):
    return ReportTable(tuple(headers), [tuple(text(cell) for cell in row) for row in rows], tuple(widths))


def method_text(modules):
    instruments = {
        "file": "FORENSICFLOW file inspection and metadata extraction",
        "hash": "Streamed cryptographic hash calculation",
        "verification": "SHA-256 comparison against the acquisition hash",
        "windows": "Registry and Windows artifact parsers",
        "usb": "Registry USB and USBSTOR analysis",
        "browser": "Offline browser profile artifact parsing",
        "disk": "pytsk3 file-system inspection and E01 container parsing where applicable",
        "memory": "Offline Volatility 3 Windows analysis",
        "yara": "YARA scanning using supplied rules",
    }
    return [method for name, method in instruments.items() if name in modules]


def analysis_section(title, runs, names):
    if not runs:
        return ReportSection(title, ["No analysis runs were recorded in this section."])
    summary = table(("Run", "Evidence and result", "Completed UTC"), (
        (analysis.name, f"{names.get(analysis.evidence_id, 'Case or live host')} / {analysis.status}"
         + (f" / {analysis.error}" if analysis.error else ""), date_text(analysis.finished_at))
        for analysis in runs[:SECTION_LIMIT]
    ), (.30, .43, .27))
    artifact_rows = []
    omitted = False
    for analysis in runs:
        result = stored_result(analysis.result)
        entries = result.get("rows")
        if isinstance(entries, list):
            for item in entries:
                if not isinstance(item, dict):
                    continue
                if len(artifact_rows) >= SECTION_LIMIT:
                    omitted = True
                    break
                values = item.get("details")
                values = "\n".join(f"{key} = {text(value, 120)}" for key, value in list(values.items())[:6]) if isinstance(values, dict) else ""
                raw_time = item.get("timestamp")
                source_time = timestamp_of(raw_time)
                if not source_time and raw_time:
                    values += f"\nUnresolved time = {text(raw_time, 100)}"
                artifact_rows.append((item.get("kind"), item.get("item"), date_text(source_time), values or "Unavailable"))
        elif analysis.module == "file" and result:
            if len(artifact_rows) >= SECTION_LIMIT:
                omitted = True
                continue
            artifact_rows.append(("File inspection", result.get("filename"), None,
                                  f"{result.get('signature', 'Unknown')} / {result.get('mime', 'Unknown')}"
                                  + (" / " + " ".join(result["alerts"]) if isinstance(result.get("alerts"), list) else "")))
    notes = []
    if omitted or len(runs) > SECTION_LIMIT:
        notes.append(f"The section shows up to {SECTION_LIMIT} runs and {SECTION_LIMIT} findings. The case workspace contains the stored run results.")
    tables = [summary]
    if artifact_rows:
        tables.append(table(("Type", "Item", "Source time UTC", "Recorded details"), artifact_rows, (.19, .25, .22, .34)))
    return ReportSection(title, notes, tables)


def build_report(session: Session, case: Case, request, report_id: str, created_at: datetime) -> ReportData:
    evidence_count = session.scalar(select(func.count()).select_from(Evidence).where(Evidence.case_id == case.id))
    run_count = session.scalar(select(func.count()).select_from(Analysis).where(Analysis.case_id == case.id))
    evidence = session.scalars(select(Evidence).where(Evidence.case_id == case.id)
                               .order_by(Evidence.acquired_at, Evidence.id).limit(EVIDENCE_LIMIT)).all()
    runs = session.scalars(select(Analysis).where(Analysis.case_id == case.id)
                           .order_by(Analysis.created_at.desc(), Analysis.id).limit(RUN_LIMIT)).all()
    names = {item.id: item.name for item in evidence}
    timeline = timeline_page(session, case.id, limit=TIMELINE_LIMIT)
    grouped = {module: [analysis for analysis in runs if analysis.module == module] for module in LABELS}
    case_details = (
        ("Case number", case.number), ("Case ID", case.id), ("Investigator", case.investigator),
        ("Investigation date", case.investigation_date), ("Status", case.status), ("Priority", case.priority),
        ("Description", text(case.description, 600)), ("Case notes", text(case.notes, 600)),
    )
    sections = [
        ReportSection("Case details", tables=[table(("Field", "Recorded value"), case_details, (.29, .71))]),
        ReportSection("Scope", [text(request.scope, 2000) if request.scope else
                               "This report summarizes evidence and stored analyses for the selected case."]),
        ReportSection("Methods", method_text({run.module for run in runs}) or ["No analysis methods have been recorded for this case."]),
    ]
    if evidence:
        sections.append(ReportSection("Evidence inventory", [
            f"The case contains {counted(evidence_count, 'evidence record')}. This inventory includes {len(evidence)}."
        ], [table(("Evidence", "Source and size", "Acquired UTC"), (
            (f"{item.name}\n{item.id}", f"{item.kind}\n{item.original_path}\n{item.size_bytes:,} bytes\n"
             f"{item.acquisition_method} / {item.investigator}", date_text(item.acquired_at))
            for item in evidence
        ), (.32, .42, .26))]))
    else:
        sections.append(ReportSection("Evidence inventory", ["No evidence was entered for this case."]))

    hashes = [(item.name, f"Acquisition SHA-256 {item.sha256}\nAcquisition MD5 {item.md5}", item.integrity) for item in evidence]
    hash_runs = [item for item in runs if item.module in {"hash", "verification"}]
    for analysis in hash_runs[:SECTION_LIMIT]:
        result = stored_result(analysis.result)
        if analysis.module == "verification":
            value = f"Expected SHA-256 {text(result.get('expected'))}\nObserved SHA-256 {text(result.get('observed'))}"
        else:
            digests = result.get("hashes")
            value = "\n".join(f"{key.upper()} {digest}" for key, digest in digests.items()) if isinstance(digests, dict) else text(analysis.error)
        hashes.append((names.get(analysis.evidence_id, analysis.name), value, result.get("status") or analysis.status))
    sections.append(ReportSection("Hash and integrity results", [
        "SHA-256 is used for acquisition integrity. The MD5 entry is retained as a legacy digest.",
        *([f"The table includes the latest {SECTION_LIMIT} hash and verification runs in scope."] if len(hash_runs) > SECTION_LIMIT else []),
    ], [table(("Evidence", "Digest or comparison", "Status"), hashes, (.21, .62, .17))] if hashes else []))
    for module in ("file", "windows", "usb", "browser"):
        sections.append(analysis_section(LABELS[module], grouped[module], names))

    timeline_notes = [f"The report includes {len(timeline.rows)} of {timeline.total} available timeline rows.", *timeline.warnings]
    timeline_notes.append("Timestamps are shown in UTC where the source time and offset were established.")
    sections.append(ReportSection("Timeline", timeline_notes, [table(
        ("Time UTC", "Source and type", "Item and time basis"),
        ((date_text(event.timestamp), f"{event.source}\n{event.event_type}", f"{event.item}\n{event.time_basis}")
         for event in timeline.rows), (.28, .26, .46)
    )] if timeline.rows else []))
    totals = {status: sum(analysis.status == status for analysis in runs) for status in ("completed", "failed", "pending", "running")}
    findings = [f"The case has {counted(run_count, 'stored analysis run')}. This report includes the latest {len(runs)}."]
    if runs:
        findings.append("Included run status counts are " + ", ".join(f"{value} {key}" for key, value in totals.items()) + ".")
    if any(item.integrity in {"modified", "verification_failed"} for item in evidence):
        findings.append("The inventory includes evidence with a modified working copy or an unsuccessful verification.")
    sections.extend([
        ReportSection("Findings", findings),
        ReportSection("Technical assessment", [text(request.assessment, 2000) if request.assessment else "No analyst assessment was supplied."]),
        ReportSection("Conclusion", [text(request.conclusion, 2000) if request.conclusion else "No analyst conclusion was supplied."]),
        ReportSection("Appendices", ["The following sections provide advanced run summaries and the custody ledger."]),
    ])
    for module in ("disk", "memory", "yara"):
        if grouped[module]:
            sections.append(analysis_section(LABELS[module], grouped[module], names))

    chain_tables = []
    if evidence:
        status_rows = []
        for item in evidence:
            chain = check_chain(session, item.id)
            status_rows.append((item.name, f"{chain.status} / {chain.count} entries", chain.head))
        chain_tables.append(table(("Evidence", "Chain check", "Current chain head"), status_rows, (.24, .18, .58)))
        events = session.scalars(select(CustodyEvent).join(Evidence, Evidence.id == CustodyEvent.evidence_id)
                                 .where(Evidence.case_id == case.id)
                                 .order_by(CustodyEvent.occurred_at.desc(), CustodyEvent.id).limit(LEDGER_LIMIT)).all()
        if events:
            chain_tables.append(table(("Entry and operator", "Recorded action", "Hash chain"), (
                (f"{names.get(event.evidence_id, event.evidence_id)} #{event.sequence}\n{event.actor}\n{date_text(event.occurred_at)}",
                 f"{event.operation} / {event.outcome}\n{event.description}",
                 f"Entry {event.digest}\nPrevious {text(event.previous_digest)}\n"
                 f"Prior SHA-256 {text(event.prior_sha256)}\nObserved SHA-256 {text(event.observed_sha256)}")
                for event in events
            ), (.28, .29, .43)))
    sections.append(ReportSection("Chain of custody", [
        CHAIN_LIMITS, f"The ledger includes up to the latest {LEDGER_LIMIT} recorded operations."
    ], chain_tables))
    return ReportData(
        id=report_id, case_name=case.name, case_number=case.number, actor=request.actor, created_at=created_at,
        cover_summary=f"This report records the case inventory, stored analyses and integrity findings. "
                      f"The case currently contains {counted(evidence_count, 'evidence record')} and {counted(run_count, 'analysis run')}.",
        sections=sections,
    )
