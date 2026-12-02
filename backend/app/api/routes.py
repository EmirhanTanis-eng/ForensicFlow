import logging
from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import select, text, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.records import Activity
from app.schemas.dashboard import ActivityPage, Dashboard, Health
from app.services.dashboard import dashboard_snapshot, local_tools, system_platform

router = APIRouter(prefix="/api")
logger = logging.getLogger("forensicflow")


def get_session(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


DatabaseSession = Annotated[Session, Depends(get_session)]


@router.get("/dashboard", response_model=Dashboard)
def dashboard(session: DatabaseSession, days: Annotated[int, Query(ge=7, le=90)] = 7):
    return dashboard_snapshot(session, days)


@router.get("/activity", response_model=ActivityPage)
def activity(session: DatabaseSession, limit: Annotated[int, Query(ge=1, le=100)] = 25,
             before: Annotated[str | None, Query(min_length=1, max_length=36)] = None):
    query = select(Activity)
    if before is not None:
        cursor = session.get(Activity, before)
        if cursor is None:
            raise HTTPException(404, "That activity page is no longer available.")
        query = query.where(tuple_(Activity.occurred_at, Activity.id) < (cursor.occurred_at, cursor.id))
    rows = session.scalars(query.order_by(Activity.occurred_at.desc(), Activity.id.desc()).limit(limit + 1)).all()
    return {"rows": rows[:limit], "next_before": rows[limit - 1].id if len(rows) > limit else None}


@router.get("/health", response_model=Health)
def health(response: Response, session: DatabaseSession):
    database = "available"
    try:
        session.execute(text("SELECT 1 FROM cases LIMIT 1"))
    except SQLAlchemyError:
        logger.error("Dashboard database health check failed")
        database = "unavailable"
        response.status_code = 503
    return Health(database=database, platform=system_platform(), tools=local_tools())
