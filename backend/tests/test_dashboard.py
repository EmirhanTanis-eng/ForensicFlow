from datetime import UTC, date, datetime, time, timedelta, timezone
from hashlib import md5, sha256

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.main import create_app
from app.models.records import Activity, Analysis, Case, Evidence, utc_now


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path)) as opened:
        assert opened.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        yield opened


def add_case(session, **overrides):
    values = dict(name="Test case", number="FF-TEST-1", investigator="Test examiner", investigation_date=date(2025, 1, 1))
    case = Case(**(values | overrides))
    session.add(case)
    session.flush()
    return case


def add_evidence(session, case_id, payload, **overrides):
    values = dict(
        name="Test evidence", kind="file", original_path="original.txt", working_path="copy.txt",
        case_id=case_id, size_bytes=len(payload), sha256=sha256(payload).hexdigest(),
        md5=md5(payload, usedforsecurity=False).hexdigest(), acquisition_method="Copy",
        investigator="Test examiner",
    )
    evidence = Evidence(**(values | overrides))
    session.add(evidence)
    session.flush()
    return evidence


def test_empty_database_returns_zero_counts(client):
    response = client.get("/api/dashboard")
    assert response.status_code == 200
    result = response.json()
    assert len(result["counts"]) == 6
    assert len(result["integrity"]) == 4
    assert set(result["counts"].values()) == {0}
    assert set(result["integrity"].values()) == {0}
    assert all(result[key] == [] for key in ("cases", "evidence", "analyses"))
    assert [row["action"] for row in result["activity"]] == ["Signed in"]
    assert len(result["analysis_activity"]) == 7
    assert all(day["count"] == 0 for day in result["analysis_activity"])


def test_activity_paging_keeps_order_with_equal_dates_and_new_rows(client):
    engine = client.app.state.engine
    date_of_events = utc_now() + timedelta(minutes=10)
    with Session(engine) as database, database.begin():
        for index in range(30):
            database.add(Activity(id=f"qa-{index:02}", action="Generated activity", outcome="success",
                                  occurred_at=date_of_events))
    first = client.get("/api/activity").json()
    assert len(first["rows"]) == 25
    assert first["rows"][0]["id"] == "qa-29"
    assert first["next_before"] == "qa-05"
    with Session(engine) as database, database.begin():
        database.add(Activity(action="New activity", outcome="success", occurred_at=date_of_events + timedelta(seconds=1)))
    second = client.get("/api/activity", params={"before": first["next_before"]}).json()
    assert [row["id"] for row in second["rows"][:5]] == [f"qa-{index:02}" for index in range(4, -1, -1)]
    assert second["rows"][-1]["action"] == "Signed in"
    assert second["next_before"] is None
    assert client.get("/api/activity", params={"before": "missing"}).status_code == 404
    assert client.get("/api/activity", params={"limit": 101}).status_code == 422


def test_dashboard_uses_persisted_records_and_utc(client, tmp_path):
    source = tmp_path / "original.txt"
    source.write_bytes(b"synthetic evidence")
    today = utc_now().date()
    recent = datetime.combine(today, time(3, 15), UTC)
    older = recent - timedelta(days=10)
    offset_timestamp = recent.astimezone(timezone(timedelta(hours=-5)))
    with Session(client.app.state.engine) as session, session.begin():
        case = add_case(session, created_at=offset_timestamp)
        for status in ("verified", "unverified", "modified", "verification_failed"):
            add_evidence(session, case.id, source.read_bytes(), name=status, integrity=status)
        for name, status, finished in (
            ("recent", "completed", offset_timestamp),
            ("older", "completed", older),
            ("queued", "pending", None),
            ("failed", "failed", recent),
        ):
            session.add(Analysis(case_id=case.id, name=name, module="test", status=status, finished_at=finished))
        session.add(Activity(case_id=case.id, action="Case recorded", outcome="success"))

    dashboard = client.get("/api/dashboard?days=7").json()
    assert dashboard["counts"] == {
        "total_cases": 1, "total_evidence": 4, "completed_analyses": 2,
        "pending_analyses": 1, "verified_evidence": 1, "unverified_evidence": 1,
    }
    assert set(dashboard["integrity"].values()) == {1}
    assert dashboard["analysis_activity"][-1] == {"date": today.isoformat(), "count": 1}
    assert sum(point["count"] for point in dashboard["analysis_activity"]) == 1
    monthly = client.get("/api/dashboard?days=30").json()
    assert len(monthly["analysis_activity"]) == 30
    assert sum(point["count"] for point in monthly["analysis_activity"]) == 2
    assert dashboard["cases"][0]["created_at"] == recent.isoformat().replace("+00:00", "Z")
    assert dashboard["activity"][0]["action"] == "Case recorded"
    assert source.read_bytes() == b"synthetic evidence"


@pytest.mark.parametrize("days", [6, 91, "bad"])
def test_invalid_period(client, days):
    assert client.get(f"/api/dashboard?days={days}").status_code == 422


def test_missing_tools_do_not_fail_health(client, monkeypatch):
    monkeypatch.setattr("app.services.dashboard.shutil.which", lambda _: None)
    monkeypatch.setattr("app.services.dashboard.importlib.util.find_spec", lambda _: None)
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["api"] == payload["database"] == "available"
    assert len(payload["tools"]) == 6
    assert all(not tool["available"] for tool in payload["tools"])


def test_database_failure_returns_controlled_response(client):
    with client.app.state.engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE cases")
    health = client.get("/api/health")
    assert health.status_code == 503
    assert health.json()["database"] == "unavailable"
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 503
    assert dashboard.json() == {"detail": "Database is unavailable."}


def test_case_deletion_preserves_linked_evidence(client):
    with Session(client.app.state.engine) as session:
        case = add_case(session)
        add_evidence(session, case.id, b"synthetic evidence")
        session.commit()

        session.delete(case)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        assert session.scalar(select(Evidence)).name == "Test evidence"
        assert session.scalar(select(Case)).number == "FF-TEST-1"
