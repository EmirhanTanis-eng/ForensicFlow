import json
import os
import sqlite3
import struct
from xml.etree import ElementTree as ET

import pytest

from app.services.artifacts.browser import parse_browser
from app.services.artifacts.windows import CHANNELS, event_row, live_events
from app.services.evidence_storage import evidence_paths

from test_workspace import acquire, case_id, client


FILETIME = 133485408000000000
STAMP = "2024-01-01T00:00:00+00:00"


def run(client, case, module, kind, item=None, **options):
    payload = {"kind": kind, **options}
    if item is not None:
        payload["evidence_id"] = item["id"]
    response = client.post(f"/api/cases/{case}/artifacts/{module}", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


def test_chromium_profile_wal_and_cookie_metadata(client, case_id, tmp_path):
    folder = tmp_path / "sources"
    folder.mkdir()
    history = folder / "History"
    db = sqlite3.connect(history)
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.executescript("""
            CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, state INTEGER, received_bytes INTEGER);
            CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
            CREATE TABLE keyword_search_terms(url_id INTEGER, term TEXT);
            CREATE TABLE cookies(host_key TEXT, name TEXT, path TEXT, creation_utc INTEGER,
                                 expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, value TEXT);
        """)
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.execute("INSERT INTO urls VALUES (1,'https://example.test/find?q=report','Test history')")
        stamp = FILETIME // 10
        db.execute("INSERT INTO visits VALUES (2,1,?,1)", (stamp,))
        db.execute("INSERT INTO downloads VALUES (3,'report.txt',?,1,7)", (stamp,))
        db.execute("INSERT INTO downloads_url_chains VALUES (3,0,'https://example.test/report.txt')")
        db.execute("INSERT INTO keyword_search_terms VALUES (1,'report')")
        db.execute("INSERT INTO cookies VALUES ('example.test','session','/',?,?,1,1,'synthetic-cookie-secret')", (stamp, stamp + 10))
        db.commit()
        wal = folder / "History-wal"
        paths = "Microsoft/Edge/User Data/Profile 1/"
        original = history.read_bytes(), wal.read_bytes()
        main = acquire(client, case_id, original[0], filename="History", source_path=paths + "History")
        companion = acquire(client, case_id, original[1], filename="History-wal", source_path=paths + "History-wal")
        analyzed = run(client, case_id, "browser", "browser", main, wal_id=companion["id"])
        assert analyzed["status"] == "completed", analyzed
        result = analyzed["result"]
        assert result["browser"] == "Edge"
        assert result["profile"] == "Profile 1"
        assert result["input_evidence"] == [main["id"], companion["id"]]
        assert result["rows"][0]["timestamp"] == STAMP
        assert {row["kind"] for row in result["rows"]} == {"Visit", "Download", "Search term", "Cookie metadata"}
        assert "synthetic-cookie-secret" not in json.dumps(result)
        assert (history.read_bytes(), wal.read_bytes()) == original
        assert evidence_paths(tmp_path, main["id"])[1].read_bytes() == original[0]
        assert evidence_paths(tmp_path, companion["id"])[1].read_bytes() == original[1]
        assert not list(tmp_path.glob(".artifact-*"))
    finally:
        db.close()


def test_firefox_visits_downloads_bookmarks_and_search(tmp_path):
    source = tmp_path / "places.sqlite"
    with sqlite3.connect(source) as db:
        db.executescript("""
            CREATE TABLE moz_places(id INTEGER, url TEXT, title TEXT);
            CREATE TABLE moz_historyvisits(id INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
            CREATE TABLE moz_bookmarks(id INTEGER, fk INTEGER, type INTEGER, title TEXT, dateAdded INTEGER, lastModified INTEGER);
            INSERT INTO moz_places VALUES (1,'https://www.bing.com/search?q=case+notes','Search');
            INSERT INTO moz_places VALUES (2,'https://example.test/file.zip','Download');
            INSERT INTO moz_historyvisits VALUES (1,1,1704067200000000,1);
            INSERT INTO moz_historyvisits VALUES (2,2,1704067200000000,7);
            INSERT INTO moz_bookmarks VALUES (1,2,1,'Saved file',1704067200000000,1704067200000000);
        """)
    db.close()
    result = parse_browser(source, "places.sqlite", "Mozilla/Firefox/Profiles/test.default/places.sqlite", "auto", 10, False)
    assert (result["browser"], result["profile"]) == ("Firefox", "test.default")
    assert {row["kind"] for row in result["rows"]} == {"Visit", "Download", "Search URL term", "Bookmark"}
    assert next(row["item"] for row in result["rows"] if row["kind"] == "Search URL term") == "case notes"


def test_chromium_bookmarks(client, case_id):
    data = {"roots": {"other": {"name": "Other", "type": "folder", "children": [
        {"type": "url", "name": "Saved page", "url": "https://example.test", "date_added": str(FILETIME // 10)},
    ]}}}
    item = acquire(client, case_id, json.dumps(data).encode(), filename="Bookmarks")
    found = run(client, case_id, "browser", "browser", item, browser="chrome")["result"]
    assert found["rows"][0]["kind"] == "Bookmark"
    assert found["rows"][0]["timestamp"] == STAMP
    assert found["browser"] == "Chrome"


def hive_fixture(tree):
    # Generate the small allocated-cell subset needed by the test hive.
    base = bytearray(8192)
    base[:4] = b"regf"
    struct.pack_into("<II", base, 4, 1, 1)
    base[0x30:0x3c] = "SYSTEM".encode("utf-16-le")
    base[4096:4100] = b"hbin"
    struct.pack_into("<I", base, 4104, 4096)
    cursor = 32

    def cell(content):
        nonlocal cursor
        start = cursor
        size = (len(content) + 11) & ~7
        struct.pack_into("<i", base, 4096 + start, -size)
        base[4100 + start:4100 + start + len(content)] = content
        cursor += size
        return start

    def key(name, data, root=False):
        values, children = data
        label = name.encode("ascii")
        record = bytearray(76) + label
        record[:2] = b"nk"
        struct.pack_into("<HQ", record, 2, 0x2c if root else 0x20, FILETIME)
        struct.pack_into("<H", record, 0x48, len(label))
        offset = cell(record)
        values_offsets = []
        for field, value in values.items():
            label = field.encode("ascii")
            if isinstance(value, int):
                size, data_offset, kind = 0x80000004, value, 4
            elif isinstance(value, str):
                raw = (value + "\0").encode("utf-16-le")
                size, data_offset, kind = len(raw), cell(raw), 1
            else:
                size, data_offset, kind = len(value), cell(value), 3
            values_offsets.append(cell(struct.pack("<2sHIIIHH", b"vk", len(label), size, data_offset, kind, 1, 0) + label))
        values_at = cell(b"".join(struct.pack("<I", item) for item in values_offsets)) if values_offsets else 0
        subs = [key(child, branch) for child, branch in children.items()]
        subkeys_at = cell(struct.pack("<2sH", b"li", len(subs)) + b"".join(struct.pack("<I", item) for item in subs)) if subs else 0
        struct.pack_into("<I", base, 4100 + offset + 0x14, len(subs))
        struct.pack_into("<I", base, 4100 + offset + 0x1c, subkeys_at)
        struct.pack_into("<II", base, 4100 + offset + 0x24, len(values_offsets), values_at)
        return offset

    root = key("ROOT", tree, root=True)
    struct.pack_into("<II", base, 0x24, root, 4096)
    struct.pack_into("<i", base, 4096 + cursor, 4096 - cursor)
    return bytes(base)


def test_registry_and_usb_from_generated_hive(client, case_id):
    device = ({"FriendlyName": "Synthetic USB", "Class": "USB", "Capabilities": 16}, {
        "Properties": ({}, {"{83da6326-97a6-4088-9453-a1923f573b29}": ({}, {
            "0066": ({"": struct.pack("<Q", FILETIME)}, {})
        })})
    })
    system = ({}, {
        "Select": ({"Current": 1}, {}),
        "ControlSet001": ({}, {
            "Enum": ({}, {"USB": ({}, {"VID_1234&PID_ABCD": ({}, {"FFSERIAL": device})})}),
            "Control": ({}, {"ComputerName": ({}, {"ComputerName": ({"ComputerName": "SYNTHETIC-PC"}, {})})}),
        }),
    })
    item = acquire(client, case_id, hive_fixture(system), filename="SYSTEM")
    usb = run(client, case_id, "usb", "registry", item)
    assert usb["status"] == "completed", usb
    found = usb["result"]["rows"][0]["details"]
    assert (found["vendor_id"], found["product_id"], found["serial"]) == ("1234", "ABCD", "FFSERIAL")
    assert found["last_arrival"] == STAMP
    assert "first_installation" not in found
    windows = run(client, case_id, "windows", "registry", item)
    assert windows["result"]["rows"][0]["item"] == "SYNTHETIC-PC"


def test_prefetch_lnk_and_recycle_are_linked_to_case(client, case_id):
    pf = bytearray(304)
    struct.pack_into("<I4sII", pf, 0, 30, b"SCCA", 0, len(pf))
    executable = "NOTEPAD.EXE".encode("utf-16-le")
    pf[16:16 + len(executable)] = executable
    struct.pack_into("<I", pf, 84, 304)
    struct.pack_into("<Q", pf, 128, FILETIME)
    struct.pack_into("<I", pf, 208, 3)
    artifact = acquire(client, case_id, bytes(pf), filename="NOTEPAD.EXE-1234.pf")
    executions = run(client, case_id, "windows", "prefetch", artifact)["result"]["rows"]
    assert executions[0]["item"] == "NOTEPAD.EXE"
    assert executions[0]["details"]["execution_count"] == "3"
    assert executions[0]["timestamp"] == STAMP

    lnk = bytearray(76)
    struct.pack_into("<I16sI", lnk, 0, 76, bytes.fromhex("0114020000000000c000000000000046"), 136)
    struct.pack_into("<Q", lnk, 28, FILETIME)
    relative = r"..\test.txt"
    lnk += struct.pack("<H", len(relative)) + relative.encode("utf-16-le")
    artifact = acquire(client, case_id, bytes(lnk), filename="test.lnk")
    found = run(client, case_id, "windows", "lnk", artifact)["result"]["rows"]
    assert found[0]["item"] == relative
    assert found[0]["time_label"] == "Target creation"

    original = "C:\\deleted.txt\0"
    recycle = struct.pack("<QQQI", 2, 42, FILETIME, len(original)) + original.encode("utf-16-le")
    artifact = acquire(client, case_id, recycle, filename="$I2test")
    found = run(client, case_id, "windows", "recycle", artifact)["result"]["rows"]
    assert found[0]["details"]["size_bytes"] == "42"
    assert found[0]["item"] == original.rstrip("\0")
    assert len(client.get(f"/api/cases/{case_id}").json()["analyses"]) == 3


def test_event_xml_and_empty_evtx(client, case_id):
    sample = ET.fromstring("""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><Provider Name="Synthetic"/><EventID>42</EventID><Level>1</Level>
          <TimeCreated SystemTime="2024-01-01T03:00:00+03:00"/><Channel>Test</Channel></System>
          <EventData><Data Name="TargetUserName">Synthetic account</Data></EventData>
        </Event>
    """)
    parsed = event_row(sample)
    assert parsed["timestamp"] == STAMP
    assert parsed["details"]["level"] == "Critical"
    assert parsed["details"]["event_id"] == "42"
    assert parsed["details"]["TargetUserName"] == "Synthetic account"

    header = bytearray(4096)
    header[:8] = b"ElfFile\0"
    struct.pack_into("<HHHH", header, 36, 1, 3, 4096, 0)
    empty = acquire(client, case_id, bytes(header), filename="Test.evtx")
    analysis = run(client, case_id, "windows", "evtx", empty)
    assert analysis["status"] == "completed"
    assert analysis["result"]["rows"] == []


@pytest.mark.skipif(os.name != "nt", reason="The fixture uses the Windows compressor")
def test_compressed_prefetch_uses_native_decompression(client, case_id):
    import ctypes
    from ctypes import wintypes

    data = bytearray(296)
    struct.pack_into("<I4sII", data, 0, 31, b"SCCA", 0, len(data))
    executable = "TEST.EXE".encode("utf-16-le")
    data[16:16 + len(executable)] = executable
    struct.pack_into("<I", data, 84, 296)
    struct.pack_into("<Q", data, 128, FILETIME)
    struct.pack_into("<I", data, 200, 12)
    ntdll = ctypes.WinDLL("ntdll")
    workspace_size, fragment_size, actual = wintypes.ULONG(), wintypes.ULONG(), wintypes.ULONG()
    assert ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(workspace_size), ctypes.byref(fragment_size)) == 0
    buffer = ctypes.create_string_buffer(4096)
    workspace = ctypes.create_string_buffer(workspace_size.value)
    status = ntdll.RtlCompressBuffer(4, bytes(data), len(data), buffer, len(buffer), 4096, ctypes.byref(actual), workspace)
    assert status == 0
    payload = struct.pack("<4sI", b"MAM\x04", len(data)) + buffer.raw[:actual.value]
    item = acquire(client, case_id, payload, filename="TEST.EXE-1234.pf")
    record = run(client, case_id, "windows", "prefetch", item)
    assert record["status"] == "completed", record
    assert record["result"]["rows"][0]["details"]["execution_count"] == "12"


@pytest.mark.skipif(os.name != "nt", reason="Live event queries require Windows")
def test_live_event_query_uses_fixed_channel_and_parses_unicode(monkeypatch):
    def synthetic_query(args, **options):
        assert args[1:3] == ["qe", CHANNELS["system"]]
        assert "/c:3" in args
        assert "/uni:true" in args
        assert options["timeout"] == 15
        payload = '<Events><Event><System><EventID>42</EventID><Channel>System</Channel></System></Event></Events>'
        return type("Result", (), {"returncode": 0, "stdout": payload.encode("utf-16")})()

    monkeypatch.setattr("app.services.artifacts.windows.subprocess.run", synthetic_query)
    result = live_events("system", 3)
    assert result["rows"][0]["details"]["event_id"] == "42"


def test_artifacts_reject_modified_copy_and_cross_case_selection(client, case_id, tmp_path):
    artifact = acquire(client, case_id, b"abc", filename="broken.bin")
    assert client.post(f"/api/cases/{case_id}/artifacts/windows", json={"kind": "live_registry"}).status_code == 422
    assert client.post(f"/api/cases/{case_id}/artifacts/usb", json={"kind": "evtx", "evidence_id": artifact["id"]}).status_code == 422
    assert run(client, case_id, "windows", "evtx", artifact)["status"] == "failed"
    evidence_paths(tmp_path, artifact["id"])[1].write_bytes(b"abd")
    result = run(client, case_id, "windows", "registry", artifact)
    assert result["status"] == "failed"
    assert "differs" in result["error"]

    case = client.get(f"/api/cases/{case_id}").json()
    other = client.post("/api/cases", json=(case | {"number": "FF-TEST-OTHER"})).json()
    response = client.post(f"/api/cases/{other['id']}/artifacts/windows", json={"kind": "lnk", "evidence_id": artifact["id"]})
    assert response.status_code == 404
    assert client.get("/api/artifacts/capabilities").json()["live_windows"] == (os.name == "nt")
