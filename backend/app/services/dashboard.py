import importlib.util
import platform
import shutil
from datetime import UTC, datetime, time, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, load_only

from app.models.records import Activity, Analysis, Case, Evidence, utc_now
from app.schemas.dashboard import Counts, Dashboard, DayCount, Integrity, ToolStatus


def dashboard_snapshot(session: Session, days: int) -> Dashboard:
    evidence_counts = dict(session.execute(
        select(Evidence.integrity, func.count()).group_by(Evidence.integrity)
    ).all())
    analysis_counts = dict(session.execute(
        select(Analysis.status, func.count()).group_by(Analysis.status)
    ).all())
    integrity = Integrity(**{
        status: evidence_counts.get(status, 0) for status in Integrity.model_fields
    })
    counts = Counts(
        total_cases=session.scalar(select(func.count()).select_from(Case)) or 0,
        total_evidence=sum(evidence_counts.values()),
        completed_analyses=analysis_counts.get("completed", 0),
        pending_analyses=analysis_counts.get("pending", 0),
        verified_evidence=integrity.verified,
        unverified_evidence=integrity.unverified,
    )

    today = utc_now().date()
    first_day = today - timedelta(days=days - 1)
    start = datetime.combine(first_day, time.min, UTC)
    end = datetime.combine(today + timedelta(days=1), time.min, UTC)
    day = func.date(Analysis.finished_at)
    daily_counts = dict(session.execute(
        select(day, func.count())
        .where(Analysis.status == "completed", Analysis.finished_at >= start, Analysis.finished_at < end)
        .group_by(day)
    ).all())
    dates = (first_day + timedelta(days=offset) for offset in range(days))

    return Dashboard(
        counts=counts,
        integrity=integrity,
        analysis_activity=[DayCount(date=date, count=daily_counts.get(date.isoformat(), 0)) for date in dates],
        cases=session.scalars(select(Case).order_by(Case.created_at.desc(), Case.id).limit(5)).all(),
        evidence=session.scalars(select(Evidence).order_by(Evidence.acquired_at.desc(), Evidence.id).limit(5)).all(),
        analyses=session.scalars(
            select(Analysis).options(load_only(Analysis.id, Analysis.name, Analysis.module,
                                               Analysis.status, Analysis.created_at, raiseload=True))
            .order_by(Analysis.created_at.desc(), Analysis.id).limit(5)
        ).all(),
        activity=session.scalars(select(Activity).order_by(Activity.occurred_at.desc(), Activity.id).limit(5)).all(),
    )


def local_tools() -> list[ToolStatus]:
    tools = {
        "The Sleuth Kit": all(shutil.which(name) for name in ("mmls", "fsstat", "fls")),
        "Pytsk3": importlib.util.find_spec("pytsk3") is not None,
        "ExifTool": bool(shutil.which("exiftool")),
        "YARA": importlib.util.find_spec("yara") is not None or bool(shutil.which("yara")),
        "Volatility 3": importlib.util.find_spec("volatility3") is not None or bool(shutil.which("vol")),
        "Plaso": bool(shutil.which("log2timeline") or shutil.which("log2timeline.py")),
    }
    return [ToolStatus(name=name, available=available) for name, available in tools.items()]


def system_platform() -> str:
    return platform.system() or "Unknown"
