from fastapi.testclient import TestClient

from app.api.auth import COOKIE
from app.main import create_app


def test_cookie_protects_reads_and_writes_and_is_revoked(tmp_path, monkeypatch):
    monkeypatch.delenv("FORENSICFLOW_ADMIN_PASSWORD", raising=False)
    with TestClient(create_app(tmp_path)) as client:
        assert client.get("/api/auth/session").json() == {"authenticated": False, "username": None}
        assert client.get("/api/cases").status_code == 401
        assert client.get("/api/activity").status_code == 401
        assert client.post("/api/cases", json={}).status_code == 401
        assert client.post("/api/auth/login", json={"username": "admin", "password": "bad"}).status_code == 401
        login = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
        assert login.status_code == 200
        token = login.cookies[COOKIE]
        assert token != "admin"
        assert "HttpOnly" in login.headers["set-cookie"] and "samesite=strict" in login.headers["set-cookie"].lower()
        assert client.get("/api/cases").status_code == 200
        assert client.post("/api/auth/logout", headers={"Origin": "http://localhost:9999"}).status_code == 403
        assert client.post("/api/auth/logout").status_code == 204
        assert client.post("/api/auth/logout").status_code == 401
        assert client.get("/api/cases", headers={"Cookie": f"{COOKIE}={token}"}).status_code == 401
        assert client.post("/api/auth/login", json={"username": "admin", "password": "admin"}).status_code == 200
        records = client.get("/api/activity").json()["rows"]
        assert [(row["action"], row["outcome"], row["case_id"]) for row in records] == [
            ("Signed in", "success", None), ("Signed out", "success", None),
            ("Signed in", "success", None), ("Sign-in rejected", "failed", None),
        ]
        assert all(token not in str(row) for row in records)


def test_password_override_and_attempt_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICFLOW_ADMIN_PASSWORD", "local-test-passphrase")
    with TestClient(create_app(tmp_path)) as client:
        login = "/api/auth/login"
        for _ in range(12):
            assert client.post(login, json={"username": "admin", "password": "admin"}).status_code == 401
        assert client.post(login, json={"username": "admin", "password": "local-test-passphrase"}).status_code == 429
    with TestClient(create_app(tmp_path)) as fresh:
        assert fresh.post(login, json={"username": "admin", "password": "local-test-passphrase"}).status_code == 200
