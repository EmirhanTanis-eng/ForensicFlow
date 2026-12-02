import hashlib
import hmac
import json
from datetime import UTC
from urllib.parse import unquote

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.records import Analysis, CustodyEvent, Evidence, new_id, utc_now
from app.schemas.review import ChainStatus
from app.schemas.workspace import AnalysisRecord

UNKNOWN_ACTOR = "Unspecified local operator"
CHAIN_LIMITS = (
    "Hash verification checks consistency against the stored chain. It cannot establish identity, "
    "legal validity, or detect a consistent rewrite or truncation without an independently retained checkpoint."
)
SIGNED_FIELDS = ("id", "evidence_id", "analysis_id", "sequence", "actor", "operation", "description",
                 "outcome", "prior_sha256", "observed_sha256", "previous_digest")


def declared_operator(raw: str | None):
    if not raw or len(raw) > 2000:
        return UNKNOWN_ACTOR
    try:
        decoded = unquote(raw, errors="strict").strip()
    except UnicodeError:
        return UNKNOWN_ACTOR
    return decoded if 0 < len(decoded) <= 150 and decoded.isprintable() else UNKNOWN_ACTOR


def event_digest(event: CustodyEvent):
    fields = {key: getattr(event, key) for key in SIGNED_FIELDS}
    fields["occurred_at"] = event.occurred_at.astimezone(UTC).isoformat(timespec="microseconds")
    fields["schema"] = "FORENSICFLOW custody v1"
    content = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(content).hexdigest()


def new_event(evidence, previous, **fields):
    event = CustodyEvent(
        id=new_id(), evidence_id=evidence.id, sequence=previous.sequence + 1 if previous else 1,
        previous_digest=previous.digest if previous else None, occurred_at=utc_now(), **fields,
    )
    event.digest = event_digest(event)
    return event


def append_event(session, evidence, *, actor, operation, description, outcome, analysis_id=None,
                 prior_sha256=None, observed_sha256=None):
    # Callers acquire the SQLite write lock before reading the chain head.
    latest = session.scalar(select(CustodyEvent).where(CustodyEvent.evidence_id == evidence.id)
                            .order_by(CustodyEvent.sequence.desc()).limit(1))
    if latest is None and operation != "acquired":
        latest = new_event(evidence, None, actor="FORENSICFLOW", operation="legacy_enrolled",
                           description="Existing evidence enrolled using its stored acquisition hash.",
                           outcome="recorded", observed_sha256=evidence.sha256)
        session.add(latest)
    event = new_event(evidence, latest, actor=actor, operation=operation, description=description,
                      outcome=outcome, analysis_id=analysis_id, prior_sha256=prior_sha256,
                      observed_sha256=observed_sha256)
    session.add(event)
    return event


def record_analysis_custody(session: Session, analysis: Analysis | AnalysisRecord, evidence: list[Evidence], actor: str,
                            *, observed_sha256=None, outcome=None):
    if not evidence:
        return
    session.flush()
    operation = "verification" if analysis.module == "verification" else "analysis"
    for item in evidence:
        append_event(session, item, actor=actor, operation=operation, description=analysis.name,
                     outcome=outcome or analysis.status, analysis_id=analysis.id,
                     prior_sha256=item.sha256, observed_sha256=observed_sha256)


def check_chain(session: Session, evidence_id: str) -> ChainStatus:
    query = select(CustodyEvent).where(CustodyEvent.evidence_id == evidence_id)
    previous = None
    count = 0
    for count, event in enumerate(session.scalars(query.order_by(CustodyEvent.sequence).execution_options(yield_per=200)), 1):
        if (event.sequence != count or event.previous_digest != previous or not event.digest.isascii()
                or not hmac.compare_digest(event_digest(event), event.digest)):
            head = session.scalar(select(CustodyEvent.digest).where(CustodyEvent.evidence_id == evidence_id)
                                  .order_by(CustodyEvent.sequence.desc()).limit(1))
            total = session.scalar(select(func.count()).select_from(CustodyEvent)
                                   .where(CustodyEvent.evidence_id == evidence_id))
            return ChainStatus(status="invalid", count=total, head=head, problem_sequence=event.sequence)
        previous = event.digest
    return ChainStatus(status="valid" if count else "empty", count=count, head=previous)
