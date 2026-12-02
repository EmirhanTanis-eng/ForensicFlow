import json
from hashlib import md5, sha1, sha256, sha512
from io import BytesIO
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.database.session import sqlite_engine
from app.main import create_app
from app.models.records import Base
from app.services.evidence_storage import evidence_paths


CASE = {
    "name": "Synthetic investigation",
    "number": "FF-TEST-01",
    "investigator": "Test examiner",
    "investigation_date": "2026-01-20",
    "priority": "high",
    "status": "open",
}
METADATA = {
    "name": "Acquired item",
    "filename": "sample.txt",
    "source_path": "collection/sample.txt",
    "kind": "file",
    "investigator": "Test examiner",
    "source_modified_at": "2026-01-20T09:00:00+03:00",
}


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path)) as opened:
        assert opened.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        yield opened


@pytest.fixture
def case_id(client):
    response = client.post("/api/cases", json=CASE)
    assert response.status_code == 201
    return response.json()["id"]


def upload(client, case_id, payload, **overrides):
    headers = {
        "Content-Type": "application/octet-stream",
        "X-Evidence-Metadata": quote(json.dumps(METADATA | overrides), safe=""),
    }
    return client.post(f"/api/cases/{case_id}/evidence", content=payload, headers=headers)


def acquire(client, case_id, payload, **overrides):
    response = upload(client, case_id, payload, **overrides)
    assert response.status_code == 201, response.text
    return response.json()


def test_case_crud_search_and_activity(client, case_id):
    assert client.post("/api/cases", json=CASE).status_code == 409
    updated = CASE | {"name": "Updated investigation", "status": "in_progress", "notes": "Session notes"}
    response = client.put(f"/api/cases/{case_id}", json=updated)
    assert response.status_code == 200
    assert response.json()["notes"] == "Session notes"
    cases = client.get("/api/cases", params={"q": "updated", "status": "in_progress", "priority": "high"}).json()
    assert [item["id"] for item in cases] == [case_id]
    assert client.get("/api/cases", params={"q": "%", "status": "in_progress"}).json() == []
    detail = client.get(f"/api/cases/{case_id}").json()
    assert [row["action"] for row in detail["activity"]] == ["Case updated", "Case created"]
    assert client.delete(f"/api/cases/{case_id}").status_code == 204
    assert client.get(f"/api/cases/{case_id}").status_code == 404
    assert client.get("/api/dashboard").json()["activity"][0]["action"] == "Case deleted"


def test_acquisition_preserves_original_and_blocks_case_deletion(client, case_id, tmp_path):
    original = tmp_path / "original.txt"
    payload = b"generated file for custody testing\n"
    original.write_bytes(payload)
    before = original.stat()
    record = acquire(client, case_id, original.read_bytes(), source_path=str(original))
    acquired, working = evidence_paths(tmp_path, record["id"])
    assert record["sha256"] == sha256(payload).hexdigest()
    assert record["md5"] == md5(payload, usedforsecurity=False).hexdigest()
    assert record["size_bytes"] == len(payload)
    assert record["source_modified_at"] == "2026-01-20T06:00:00Z"
    assert original.read_bytes() == acquired.read_bytes() == working.read_bytes() == payload
    assert original.stat().st_mtime_ns == before.st_mtime_ns
    assert client.delete(f"/api/cases/{case_id}").status_code == 409
    listed = client.get(f"/api/cases/{case_id}/evidence").json()
    assert listed == [record]
    assert client.get(f"/api/cases/{case_id}").json()["evidence"][0]["id"] == record["id"]


def test_acquisition_rejects_oversize_chunked_upload_and_traversal(client, case_id, tmp_path):
    client.app.state.upload_limit = 8
    assert upload(client, case_id, b"x" * 9).status_code == 413
    assert upload(client, case_id, iter([b"12345678", b"9"])).status_code == 413
    assert upload(client, case_id, b"abc", filename="../sample.txt").status_code == 422
    assert not any((tmp_path / "evidence").glob("*/*"))
    assert client.get(f"/api/cases/{case_id}/evidence").json() == []


def test_acquisition_does_not_follow_source_path(client, case_id, tmp_path):
    record = acquire(client, case_id, b"marker", source_path="../../outside.txt", kind="folder_file")
    assert record["original_path"] == "../../outside.txt"
    assert not (tmp_path / "outside.txt").exists()
    assert evidence_paths(tmp_path, record["id"])[1].read_bytes() == b"marker"


def test_remote_browser_origin_cannot_write(client):
    response = client.post("/api/cases", json=CASE, headers={"Origin": "https://remote.example"})
    assert response.status_code == 403
    response = client.post("/api/cases", json=CASE, headers={"Origin": "http://testserver"})
    assert response.status_code == 201


def test_working_copy_hard_link_is_rejected(client, case_id, tmp_path):
    record = acquire(client, case_id, b"initial content")
    _, working = evidence_paths(tmp_path, record["id"])
    (tmp_path / "alias").hardlink_to(working)
    verification = client.post(f"/api/evidence/{record['id']}/verify").json()
    assert verification["status"] == "verification_failed"
    assert verification["observed"] is None


def test_hash_batch_compare_and_history(client, case_id):
    payloads = (b"first payload", b"second payload")
    ids = [acquire(client, case_id, payload)["id"] for payload in payloads]
    hash_functions = {"md5": md5, "sha1": sha1, "sha256": sha256, "sha512": sha512}
    response = client.post("/api/hash", json={"evidence_ids": ids, "algorithms": list(hash_functions)})
    assert response.status_code == 200
    results = response.json()
    for record, payload in zip(results, payloads, strict=True):
        assert record["status"] == "completed"
        assert record["result"]["hashes"] == {name: fn(payload, usedforsecurity=False).hexdigest() for name, fn in hash_functions.items()}
        assert client.get(f"/api/analyses/{record['id']}").json() == record
    default = client.post("/api/hash", json={"evidence_ids": [ids[0]]}).json()[0]
    assert set(default["result"]["hashes"]) == {"sha256"}
    value = default["result"]["hashes"]["sha256"]
    assert client.post("/api/hash/compare", json={"expected": value, "observed": value.upper()}).json() == {"match": True}
    assert client.post("/api/hash/compare", json={"expected": value, "observed": "0" * 64}).json() == {"match": False}
    assert client.post("/api/hash/compare", json={"expected": "wrong", "observed": value}).status_code == 422
    assert client.post("/api/hash", json={"evidence_ids": [ids[0], ids[0]]}).status_code == 422
    history = client.get(f"/api/cases/{case_id}/analyses", params={"module": "hash", "limit": 2}).json()
    assert len(history) == 2
    assert history[0]["id"] == default["id"]
    assert len(client.get(f"/api/cases/{case_id}").json()["analyses"]) == 3


def test_verification_reports_matching_modified_and_missing_copies(client, case_id, tmp_path):
    text = b"initial content"
    record = acquire(client, case_id, text)
    url = f"/api/evidence/{record['id']}/verify"
    acquired, working = evidence_paths(tmp_path, record["id"])
    found = client.post(url).json()
    assert found == {"status": "verified", "evidence_id": record["id"], "expected": record["sha256"], "observed": record["sha256"]}
    working.write_bytes(b"changed content")
    assert client.post(url).json()["status"] == "modified"
    assert acquired.read_bytes() == text
    working.unlink()
    missing = client.post(url).json()
    assert missing["status"] == "verification_failed"
    assert missing["observed"] is None
    dashboard = client.get("/api/dashboard").json()
    assert dashboard["integrity"]["verification_failed"] == 1
    assert dashboard["counts"]["completed_analyses"] == 2


def test_file_inspection_signature_mismatch_strings_and_utc(client, case_id):
    payload = b"%PDF-1.7\nVisible text\n" + "Wide sample".encode("utf-16-le")
    evidence = acquire(client, case_id, payload, filename="document.exe")
    response = client.post(f"/api/evidence/{evidence['id']}/inspect")
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["signature"] == "PDF"
    assert result["mime"] == "application/pdf"
    assert len(result["alerts"]) == 2
    assert result["integrity_match"] is True
    assert result["size_bytes"] == len(payload)
    assert result["timestamps"]["source_modified_at"] == "2026-01-20T06:00:00+00:00"
    assert result["timestamps"]["copy_modified_at"].endswith("+00:00")
    assert any(hit["text"] == "Visible text" for hit in result["strings"])
    assert any(hit["text"] == "Wide sample" for hit in result["strings"])


def test_file_inspection_extracts_jpeg_exif(client, case_id):
    image = Image.new("RGB", (16, 8))
    exif = image.getexif()
    exif[271] = "Test camera"
    data = BytesIO()
    image.save(data, format="JPEG", exif=exif)
    record = acquire(client, case_id, data.getvalue(), filename="image.jpg")
    result = client.post(f"/api/evidence/{record['id']}/inspect").json()["result"]
    assert result["signature"] == "JPEG"
    assert result["metadata"]["width"] == 16
    assert result["metadata"]["exif"]["Make"] == "Test camera"
    assert result["exif_status"] == "available"


def test_phase_one_database_is_upgraded_in_place(tmp_path):
    engine = sqlite_engine(tmp_path / "forensicflow.sqlite3")
    legacy_tables = [table for table in Base.metadata.sorted_tables
                     if table.name not in {"evidence_sources", "custody_events", "case_reports"}]
    Base.metadata.create_all(engine, tables=legacy_tables)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO cases (id,name,number,description,investigation_date,investigator,status,priority,notes,created_at) "
            "VALUES ('previous','Legacy case','FF-LEGACY','','2026-01-01','Test','open','normal','','2026-01-01 00:00:00')"
        )
    engine.dispose()
    for _ in range(2):
        with TestClient(create_app(tmp_path)) as opened:
            assert opened.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
            assert opened.get("/api/cases").json()[0]["id"] == "previous"
            with opened.app.state.engine.connect() as connection:
                assert connection.exec_driver_sql("PRAGMA user_version").scalar_one() == 3
                assert connection.exec_driver_sql("SELECT COUNT(*) FROM evidence_sources").scalar_one() == 0
