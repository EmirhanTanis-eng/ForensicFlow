"""Open the built app and exercise a case using generated evidence."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
from functools import partial
from http.cookiejar import CookieJar
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen

ROOT = Path(__file__).resolve().parents[1]


def expect(base, path, *, status=200, payload=None, headers=None, method=None, open_request=urlopen, timeout=15):
    request = Request(base + path, data=payload, headers=headers or {}, method=method)
    with open_request(request, timeout=timeout) as response:
        if response.status != status:
            raise RuntimeError(f"{path} returned {response.status}, expected {status}")
        body = response.read()
        if body and response.headers.get_content_type() == "application/json":
            return json.loads(body)
        return body


def post(send, path, fields, status=201):
    return send(path, status=status, payload=json.dumps(fields).encode(),
                  headers={"Content-Type": "application/json"})


def exercise(base):
    send = partial(expect, base, open_request=build_opener(HTTPCookieProcessor(CookieJar())).open)
    assert b"FORENSICFLOW" in send("/")
    assert not send("/api/auth/session")["authenticated"]
    assert post(send, "/api/auth/login", {
        "username": "admin", "password": os.environ.get("FORENSICFLOW_ADMIN_PASSWORD", "admin"),
    }, status=200)["authenticated"]
    assert send("/api/health")["database"] == "available"
    number = f"FF-SMOKE-{os.urandom(4).hex()}"
    case = post(send, "/api/cases", {
        "name": "Synthetic smoke case", "number": number, "investigator": "Demo examiner",
        "investigation_date": "2025-01-21", "priority": "normal", "status": "open",
    })
    case_url = "/api/cases/" + case["id"]
    payload = b"FORENSICFLOW generated smoke file\n"
    metadata = {
        "filename": "smoke-test.txt", "name": "Synthetic evidence", "kind": "file",
        "source_path": "synthetic/smoke-test.txt", "source_modified_at": "2025-01-20T15:00:00+03:00",
        "acquisition_method": "Smoke test upload", "investigator": "Demo examiner",
    }
    evidence = send(case_url + "/evidence", status=201, payload=payload, headers={
        "Content-Type": "application/octet-stream", "X-Evidence-Metadata": quote(json.dumps(metadata)),
    })
    evidence_url = "/api/evidence/" + evidence["id"]
    assert evidence["sha256"] == hashlib.sha256(payload).hexdigest()
    assert send(evidence_url + "/verify", method="POST")["status"] == "verified"
    assert send(evidence_url + "/custody/verify")["status"] == "valid"
    assert send(case_url + "/timeline")["rows"][0]["timestamp"] == "2025-01-20T12:00:00Z"
    assert b"Synthetic evidence" in send(case_url + "/timeline.csv")
    for fmt, signature in (("pdf", b"%PDF"), ("docx", b"PK")):
        reports_url = case_url + "/reports"
        report = post(send, reports_url, {"actor": "Demo examiner", "format": fmt})
        download = send(reports_url + "/" + report["id"])
        assert download.startswith(signature)
        assert hashlib.sha256(download).hexdigest() == report["sha256"]
    send("/api/auth/logout", method="POST", status=204)
    assert not send("/api/auth/session")["authenticated"]
    assert post(send, "/api/auth/login", {
        "username": "admin", "password": os.environ.get("FORENSICFLOW_ADMIN_PASSWORD", "admin"),
    }, status=200)["authenticated"]
    assert [row["action"] for row in send("/api/activity?limit=2")["rows"]] == ["Signed in", "Signed out"]
    send("/api/auth/logout", method="POST", status=204)
    print(f"Passed: {number}, sign-in, acquisition, verification, custody, UTC timeline, CSV, PDF, DOCX and sign-out.")


def start_and_test():
    with TemporaryDirectory(prefix="forensicflow-smoke-") as directory:
        environment = {
            **os.environ, "FORENSICFLOW_DATA_DIR": directory, "FORENSICFLOW_FRONTEND_DIR": str(ROOT / "frontend/dist"),
        }
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        args = [sys.executable, "-m", "uvicorn", "app.main:app", "--app-dir", "backend",
                "--host", "127.0.0.1", "--port", str(port), "--no-access-log"]
        with subprocess.Popen(args, cwd=ROOT, env=environment) as server:
            try:
                deadline = monotonic() + 30
                while True:
                    if server.poll() is not None:
                        raise RuntimeError(f"The server exited ({server.returncode})")
                    try:
                        expect(base, "/api/auth/session")
                        break
                    except HTTPError:
                        raise
                    except URLError:
                        if monotonic() >= deadline:
                            raise
                        sleep(0.25)
                exercise(base)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                if os.name == "nt":
                    for acquired in (Path(directory) / "evidence/acquired").glob("*"):
                        acquired.chmod(0o600)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Use a running local instance with a disposable database")
    options = parser.parse_args()
    if options.url:
        url = urlsplit(options.url)
        if (url.scheme != "http" or url.hostname not in {"127.0.0.1", "localhost"} or url.username is not None
                or url.path not in {"", "/"} or url.query or url.fragment):
            parser.error("--url must use a local loopback address")
        exercise(options.url.rstrip("/"))
    else:
        start_and_test()
