"""Verify offline Volatility analysis through the API with a local Windows capture."""

import argparse
import hashlib
import json
import os
import socket
import sys
from functools import partial
from http.cookiejar import CookieJar
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from urllib.parse import quote
from urllib.request import HTTPCookieProcessor, build_opener

import uvicorn

from smoke import ROOT, expect, post

sys.path.insert(0, str(ROOT / "backend"))

from app.main import create_app


def verify(origin, image, digest, size, storage):
    send = partial(expect, origin, open_request=build_opener(HTTPCookieProcessor(CookieJar())).open)
    post(send, "/api/auth/login", {"username": "admin", "password": os.environ.get("FORENSICFLOW_ADMIN_PASSWORD", "admin")},
         status=200)
    case = post(send, "/api/cases", {"name": "Offline memory integration test", "number": "FF-QA-MEM",
                                    "investigator": "Test examiner", "investigation_date": "2026-01-01"})
    url = f"/api/cases/{case['id']}"
    metadata = {"filename": image.name, "name": "Windows test capture", "source_path": image.name,
                "kind": "memory_image", "investigator": "Test examiner"}
    with image.open("rb") as source:
        evidence = send(url + "/evidence", payload=source, status=201, timeout=720, headers={
            "Content-Type": "application/octet-stream", "Content-Length": str(size),
            "X-Evidence-Metadata": quote(json.dumps(metadata)),
        })
    assert evidence["sha256"] == digest and evidence["size_bytes"] == size
    for plugin, expected_row in (("info", "Info"), ("pslist", "PsList")):
        result = send(url + "/advanced/memory", payload=json.dumps({
            "evidence_ids": [evidence["id"]], "plugin": plugin, "limit": 100,
        }).encode(), headers={"Content-Type": "application/json"}, timeout=480)
        if result["status"] != "completed":
            raise RuntimeError(f"{plugin}: {result['error']}")
        rows = result["result"]["rows"]
        assert rows[0]["details"]["sha256"] == digest
        findings = [row for row in rows if row["kind"] == expected_row]
        assert findings, f"{plugin} returned no findings"
        if plugin == "pslist":
            assert any(row["item"] == "System" and row["details"].get("field_PID") == "4" for row in findings)
        assert send("/api/analyses/" + result["id"]) == result
        print(f"{plugin}: {len(findings)} persisted records")
    assert send(f"/api/evidence/{evidence['id']}/custody/verify")["status"] == "valid"
    for directory in ("acquired", "working"):
        copy = storage / "evidence" / directory / evidence["id"]
        with copy.open("rb") as handle:
            assert hashlib.file_digest(handle, "sha256").hexdigest() == digest
    print(f"Verified SHA-256 {digest} across source, acquired and working copies.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("symbols", type=Path)
    args = parser.parse_args()
    image, symbols = args.image.resolve(), args.symbols.resolve()
    if not image.is_file() or not symbols.is_dir():
        parser.error("Supply a readable Windows capture and its offline symbol directory.")
    size = image.stat().st_size
    with image.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    os.environ["FORENSICFLOW_VOLATILITY_SYMBOLS"] = str(symbols)
    os.environ["FORENSICFLOW_MAX_UPLOAD_BYTES"] = str(size)
    with TemporaryDirectory(prefix="forensicflow-memory-") as temporary, socket.socket() as listener:
        storage = Path(temporary)
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_app(storage), access_log=False, log_level="warning"))
        worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = monotonic() + 15
            while not server.started:
                if not worker.is_alive() or monotonic() >= deadline:
                    raise RuntimeError("The test service did not start")
                sleep(0.1)
            verify(f"http://127.0.0.1:{listener.getsockname()[1]}", image, digest, size, storage)
        finally:
            server.should_exit = True
            worker.join(timeout=15)


if __name__ == "__main__":
    main()
