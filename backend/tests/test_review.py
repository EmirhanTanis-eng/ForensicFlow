import csv
import hashlib
import io
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.parse import quote
from zipfile import ZipFile

import pytest
from pypdf import PdfReader
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.session import sqlite_engine
from app.main import create_app
from app.models.records import Analysis, Base, Case, Evidence
from app.services.evidence_storage import evidence_paths

from test_workspace import acquire, case_id, client


def test_acquisition_verification_and_manual_chain(client, case_id):
    evidence = acquire(client, case_id, b"forensic fixture", investigator="Acquisition examiner")
    evidence_id = evidence["id"]
    root = f"/api/evidence/{evidence_id}"
    response = client.post(root + "/verify", headers={"X-ForensicFlow-Operator": quote("Şule Işık")})
    assert response.json()["status"] == "verified"

    transfer = client.post(root + "/custody", json={
        "actor": "Test examiner", "operation": "transferred", "description": "Working copy handed to Examiner B",
    })
    assert transfer.status_code == 201, transfer.text
    head = client.get(root + "/custody/verify").json()
    entries = client.get(root + "/custody", params={"limit": 2}).json()
    first = client.get(root + "/custody", params={"before": entries["rows"][-1]["sequence"]}).json()
    assert entries["has_more"] is True and first["has_more"] is False
    manual, verification = entries["rows"]
    acquisition = first["rows"][0]
    assert (manual["sequence"], verification["sequence"], acquisition["sequence"]) == (3, 2, 1)
    assert manual["previous_digest"] == verification["digest"]
    assert verification["previous_digest"] == acquisition["digest"]
    assert verification["actor"] == "Şule Işık"
    assert verification["prior_sha256"] == verification["observed_sha256"] == evidence["sha256"]
    assert verification["analysis_id"]
    assert acquisition["actor"] == "Acquisition examiner"
    assert head == {"status": "valid", "count": 3, "head": manual["digest"], "problem_sequence": None}


def test_custody_rejects_sql_writes_and_detects_modified_chain(client, case_id, tmp_path):
    record = acquire(client, case_id, b"source data")
    evidence_id = record["id"]
    working = evidence_paths(tmp_path, evidence_id)[1]
    working.write_bytes(b"changed")
    client.post(f"/api/evidence/{evidence_id}/verify")
    history = client.get(f"/api/evidence/{evidence_id}/custody").json()
    assert history["rows"][0]["outcome"] == "modified"
    assert history["rows"][0]["observed_sha256"] == hashlib.sha256(b"changed").hexdigest()
    engine = client.app.state.engine
    for query in (
        "UPDATE custody_events SET description = 'different' WHERE sequence = 1",
        "DELETE FROM custody_events WHERE sequence = 1",
        "INSERT OR REPLACE INTO custody_events SELECT * FROM custody_events WHERE sequence = 1",
    ):
        with pytest.raises(IntegrityError, match="append-only"), engine.begin() as connection:
            connection.exec_driver_sql(query)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER custody_no_update")
        connection.exec_driver_sql("UPDATE custody_events SET description = 'synthetic corruption' WHERE sequence = 1")
    verified = client.get(f"/api/evidence/{evidence_id}/custody/verify").json()
    assert verified["status"] == "invalid"
    assert verified["problem_sequence"] == 1


def test_old_evidence_is_enrolled_with_current_timestamp(client, case_id):
    with Session(client.app.state.engine) as session, session.begin():
        evidence = Evidence(case_id=case_id, name="Old evidence", kind="file", original_path="old",
                            working_path="work", acquired_at=datetime(2024, 1, 1, tzinfo=UTC), size_bytes=1,
                            sha256="a" * 64, md5="b" * 32, acquisition_method="Copy", investigator="Previous operator")
        session.add(evidence)
        session.flush()
        evidence_id = evidence.id
    url = f"/api/evidence/{evidence_id}/custody"
    assert client.get(url + "/verify").json()["status"] == "empty"
    response = client.post(url, json={"actor": "New examiner", "description": "Entered storage", "operation": "stored"})
    assert response.json()["sequence"] == 2
    history = client.get(url).json()["rows"]
    assert history[1]["operation"] == "legacy_enrolled"
    assert history[1]["occurred_at"] > "2024-01-02"
    assert history[1]["observed_sha256"] == "a" * 64
    assert client.get(url + "/verify").json()["status"] == "valid"


def test_version_one_database_upgrades_without_rewriting_existing_evidence(tmp_path):
    from fastapi.testclient import TestClient
    from datetime import date

    path = tmp_path / "forensicflow.sqlite3"
    engine = sqlite_engine(path)
    Base.metadata.create_all(engine, tables=[table for table in Base.metadata.sorted_tables
                                             if table.name not in {"custody_events", "case_reports"}])
    with Session(engine) as session, session.begin():
        row = Case(number="FF-OLD-1", name="Existing case", investigator="Previous examiner", investigation_date=date(2024, 1, 1))
        session.add(row)
        session.flush()
        item = Evidence(case_id=row.id, name="Existing source", kind="file", original_path="original",
                        working_path="copy", size_bytes=24, sha256="a" * 64, md5="b" * 32,
                        acquisition_method="Copy", investigator="Previous examiner")
        session.add(item)
        session.flush()
        old_case, old_evidence = row.id, item.id
        session.connection().exec_driver_sql("PRAGMA user_version = 1")
    engine.dispose()

    with TestClient(create_app(tmp_path)) as upgraded:
        assert upgraded.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert upgraded.get(f"/api/cases/{old_case}/evidence").json()[0]["sha256"] == "a" * 64
        assert upgraded.get(f"/api/evidence/{old_evidence}/custody/verify").json()["status"] == "empty"
        assert upgraded.get(f"/api/cases/{old_case}/reports").json() == []


def test_version_two_adds_indexes_and_keeps_existing_custody(client, case_id, tmp_path):
    from fastapi.testclient import TestClient

    record = acquire(client, case_id, b"synthetic migration evidence")
    url = f"/api/evidence/{record['id']}/custody/verify"
    original = client.get(url).json()
    with client.app.state.engine.begin() as connection:
        connection.exec_driver_sql("DROP INDEX ix_analyses_case_recent")
        connection.exec_driver_sql("DROP INDEX ix_analyses_status_finished")
        connection.exec_driver_sql("PRAGMA user_version = 2")
    with TestClient(create_app(tmp_path)) as upgraded:
        assert upgraded.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        assert upgraded.get(url).json() == original
        with upgraded.app.state.engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA user_version").scalar_one() == 3
            indexes = {row[1] for row in connection.exec_driver_sql("PRAGMA index_list('analyses')")}
            assert {"ix_analyses_case_recent", "ix_analyses_status_finished"} <= indexes


def test_concurrent_custody_appends_form_one_chain(client, case_id):
    evidence = acquire(client, case_id, b"shared test specimen")
    url = f"/api/evidence/{evidence['id']}/custody"

    def add_note(index):
        return client.post(url, json={"actor": "Examiner", "operation": "note", "description": f"Note {index}"})

    with ThreadPoolExecutor(max_workers=4) as queue:
        responses = list(queue.map(add_note, range(8)))
    assert all(response.status_code == 201 for response in responses)
    assert sorted(response.json()["sequence"] for response in responses) == list(range(2, 10))
    state = client.get(url + "/verify").json()
    assert (state["status"], state["count"]) == ("valid", 9)


def insert_run(client, case_id, evidence_id, module, result):
    with Session(client.app.state.engine) as session, session.begin():
        now = datetime(2025, 1, 1, tzinfo=UTC)
        session.add(Analysis(case_id=case_id, evidence_id=evidence_id, name=f"Fixture {module}", module=module,
                             status="completed", finished_at=now, result=json.dumps(result)))


def test_timeline_keeps_original_offset_and_undated_sources_separate(client, case_id):
    record = acquire(client, case_id, b"fixture")
    insert_run(client, case_id, record["id"], "windows", {"kind": "evtx", "rows": [
        {"kind": "Event log", "item": "=HYPERLINK(1)", "timestamp": "2026-01-21T03:30:00+03:00",
         "time_label": "Event creation", "details": {"original_timestamp": "2026-01-21T03:30:00+03:00"}},
        {"kind": "Event log", "item": "Time ambiguous", "timestamp": "2026-01-21T12:00:00", "details": {}},
    ]})
    insert_run(client, case_id, record["id"], "windows", {"kind": "prefetch", "rows": [
        {"kind": "Execution", "item": "program.exe", "timestamp": "2026-01-21T00:15:00Z", "details": {}},
    ]})
    url = f"/api/cases/{case_id}/timeline"
    result = client.get(url).json()
    assert result["total"] == 4
    assert [row["source"] for row in result["rows"]] == ["File metadata", "Prefetch", "Windows events", "Windows events"]
    second_page = client.get(url, params={"offset": 2, "limit": 2}).json()
    assert second_page["rows"] == result["rows"][2:]
    assert second_page["total"] == result["total"]
    assert second_page["sources"] == result["sources"]
    assert result["rows"][2]["timestamp"] == "2026-01-21T00:30:00Z"
    assert result["rows"][2]["original_timestamp"] == "2026-01-21T03:30:00+03:00"
    assert result["rows"][3]["timestamp"] is None
    subset = client.get(url, params={
        "first": "2026-01-21T00:25:00Z", "source": "Windows events", "event_type": "Event log",
    }).json()
    assert subset["total"] == 1 and subset["rows"][0]["item"] == "=HYPERLINK(1)"
    assert client.get(url, params={"first": "2026-01-20T00:00:00"}).status_code == 422
    assert client.get(url, params={"first": "2027-01-01T00:00:00Z", "last": "2025-01-01T00:00:00Z"}).status_code == 422
    exported = client.get(url + ".csv", params={"source": "Windows events"})
    rows = list(csv.DictReader(io.StringIO(exported.content.decode("utf-8-sig"))))
    assert rows[0]["item"] == "'=HYPERLINK(1)"
    assert rows[1]["timestamp_utc"] == ""


@pytest.mark.parametrize("format", ("pdf", "docx"))
def test_report_formats_persist_true_evidence_and_hash(client, case_id, format):
    evidence = acquire(client, case_id, b"forensic report byte fixture", name="İnceleme delili")
    client.post(f"/api/evidence/{evidence['id']}/verify")
    url = f"/api/cases/{case_id}/reports"
    response = client.post(url, json={
        "actor": "Şule Işık", "format": format, "scope": "Scope from analyst", "conclusion": "Analyst conclusion",
    })
    assert response.status_code == 201, response.text
    report = response.json()
    assert client.get(url).json() == [report]
    download = client.get(url + "/" + report["id"])
    assert download.status_code == 200
    assert download.headers["content-disposition"].endswith("." + format)
    assert hashlib.sha256(download.content).hexdigest() == report["sha256"]
    assert len(download.content) == report["size_bytes"]
    if format == "pdf":
        pdf = PdfReader(io.BytesIO(download.content))
        assert len(pdf.pages) >= 2
        content = "\n".join(page.extract_text() for page in pdf.pages)
    else:
        with ZipFile(io.BytesIO(download.content)) as archive:
            content = archive.read("word/document.xml").decode()
            assert 'w:instr="PAGE"' in archive.read("word/footer1.xml").decode()
            assert "word/media/image1.png" in archive.namelist()
    assert "FORENSICFLOW" in content
    assert "Şule Işık" in content
    assert "İnceleme delili" in content
    assert "Analyst conclusion" in content
    assert evidence["sha256"] in "".join(content.split())
    assert client.get("/api/dashboard").json()["activity"][0]["action"] == "Case report generated"


def test_report_blocks_other_cases_and_refuses_mismatched_blob(client, case_id):
    url = f"/api/cases/{case_id}/reports"
    report = client.post(url, json={"actor": "Examiner", "format": "docx"}).json()
    assert client.get(f"/api/cases/another/reports/{report['id']}").status_code == 404
    assert client.delete(f"/api/cases/{case_id}").status_code == 409
    with client.app.state.engine.begin() as connection:
        connection.exec_driver_sql("UPDATE case_reports SET content = X'00' WHERE id = ?", (report["id"],))
    assert client.get(url + "/" + report["id"]).status_code == 409
