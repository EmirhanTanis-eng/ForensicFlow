import struct
import sys
import zlib
from importlib.util import find_spec
from time import monotonic

import pytest

from app.services.artifacts.advanced_tools import volatility_command
from app.services.artifacts.disk import EWF_MAGIC
from app.services.artifacts.memory import PLUGINS, process_review, render_plugin, tool_output
from app.services.evidence_storage import evidence_paths

from test_workspace import acquire, case_id, client


def phase_four(client, case_id, module, evidence, **options):
    response = client.post(f"/api/cases/{case_id}/advanced/{module}", json={
        "evidence_ids": [item["id"] for item in evidence], **options,
    })
    assert response.status_code == 200, response.text
    return response.json()


def fat12_disk(partitioned=True):
    fat = bytearray(2880 * 512)
    fat[:3] = b"\xeb\x3c\x90"
    fat[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", fat, 11, 512, 1, 1, 2, 224, 2880, 0xF0, 9, 18, 2, 0, 0)
    fat[36] = 0
    fat[38] = 0x29
    fat[43:54] = b"TESTVOL    "
    fat[54:62] = b"FAT12   "
    fat[510:512] = b"\x55\xaa"
    for sector in (1, 10):
        fat[sector * 512:sector * 512 + 6] = b"\xf0\xff\xff\xff\x0f\x00"
    root = 19 * 512
    fat[root:root + 11] = b"HELLO   TXT"
    fat[root + 11] = 0x20
    struct.pack_into("<HHHI", fat, root + 22, 0, 0x5821, 2, 5)
    fat[root + 32:root + 43] = b"\xe5ELGONE TXT"
    fat[root + 43] = 0x20
    struct.pack_into("<7HI", fat, root + 32 + 14, 0x6000, 0x5821, 0x5821, 0, 0x6000, 0x5821, 3, 4)
    fat[33 * 512:33 * 512 + 5] = b"hello"
    if not partitioned:
        return bytes(fat)
    wrapper = bytearray(2048 * 512)
    wrapper[446 + 4] = 0x01
    struct.pack_into("<II", wrapper, 446 + 8, 2048, 2880)
    wrapper[510:512] = b"\x55\xaa"
    return bytes(wrapper) + fat


def ewf_fixture(image):
    chunks_size = 32768
    assert len(image) % chunks_size == 0
    chunks = [zlib.compress(image[start:start + chunks_size]) for start in range(0, len(image), chunks_size)]
    result = bytearray(struct.pack("<8sBHH", EWF_MAGIC, 1, 1, 0))

    def section(name, payload):
        size = 76 + len(payload)
        next_item = len(result) + size if name != b"done" else len(result)
        descriptor = struct.pack("<16sQQ40s", name, next_item, size, b"")
        result.extend(descriptor + struct.pack("<I", zlib.adler32(descriptor)) + payload)

    section(b"header", zlib.compress(b"1\nTest image\n"))
    section(b"volume", struct.pack("<5I20s45s5sI", 0, len(chunks), 64, 512, len(image) // 512, b"", b"", b"", 0))
    cursor = len(result) + 76
    offsets = []
    for chunk in chunks:
        offsets.append(cursor | 0x80000000)
        cursor += len(chunk)
    section(b"sectors", b"".join(chunks))
    table = struct.pack("<IIQII", len(chunks), 0, 0, 0, 0) + struct.pack(f"<{len(chunks)}I", *offsets)
    section(b"table", table)
    section(b"done", b"")
    return bytes(result)


@pytest.mark.skipif(find_spec("pytsk3") is None, reason="Optional disk engine is absent")
def test_raw_disk_partition_directory_deleted_and_integrity(client, case_id, tmp_path):
    raw = fat12_disk()
    disk = acquire(client, case_id, raw, filename="test.dd", kind="disk_image")
    result = phase_four(client, case_id, "disk", [disk])
    assert result["status"] == "completed", result
    rows = result["result"]["rows"]
    partition = next(item for item in rows if item["kind"] == "Partition")
    assert partition["details"]["offset_bytes"] == str(2048 * 512)
    assert any(item["kind"] == "File system" and "FAT12" in item["item"] for item in rows)
    assert any(item["kind"] == "File system entry" and item["item"].endswith("/HELLO.TXT") for item in rows)
    assert any(item["kind"] == "Deleted entry" and "ELGONE" in item["item"] for item in rows)
    assert next(item for item in rows if item["kind"] == "Verified input")["details"]["sha256"] == disk["sha256"]

    deleted = phase_four(client, case_id, "disk", [disk], offset_bytes=2048 * 512, entries="deleted")
    assert not any(item["kind"] == "File system entry" for item in deleted["result"]["rows"])
    assert evidence_paths(tmp_path, disk["id"])[1].read_bytes() == raw
    assert not list(tmp_path.glob(".media-analysis-*"))


@pytest.mark.skipif(find_spec("pytsk3") is None or find_spec("dissect.evidence") is None, reason="Optional E01 engine is absent")
def test_e01_container_file_listing(client, case_id):
    raw = fat12_disk(partitioned=False)
    disk = acquire(client, case_id, ewf_fixture(raw), filename="forensics.E01", kind="disk_image")
    result = phase_four(client, case_id, "disk", [disk])
    assert result["status"] == "completed", result
    assert result["result"]["rows"][0]["details"]["format"] == "E01"
    assert result["result"]["rows"][0]["details"]["media_size_bytes"] == str(len(raw))
    assert any(item["item"] == "/HELLO.TXT" for item in result["result"]["rows"])


@pytest.mark.skipif(find_spec("yara") is None, reason="Optional YARA engine is absent")
def test_yara_scan_multiple_rules_and_reports_empty_file_matches(client, case_id):
    sample = acquire(client, case_id, b"FORENSICFLOW marker", filename="hit.txt", kind="folder_file",
                     source_path="fixture/hit.txt")
    clean = acquire(client, case_id, b"unrelated", filename="clean.txt", kind="folder_file",
                    source_path="fixture/clean.txt")
    rule_one = acquire(client, case_id, b'rule sample : demo { strings: $marker = "FORENSICFLOW" condition: $marker }',
                       filename="rules-one.yar")
    rule_two = acquire(client, case_id, b'rule sample { condition: false }', filename="rules-two.yar")
    result = phase_four(client, case_id, "yara", [sample, clean], rule_ids=[rule_one["id"], rule_two["id"]])
    assert result["status"] == "completed", result
    rows = result["result"]["rows"]
    assert rows[0]["details"]["scanned_files"] == "2"
    assert rows[0]["details"]["matched_files"] == "1"
    matches = [item for item in rows if item["kind"] == "Rule match"]
    assert len(matches) == 1
    assert matches[0]["item"] == "sample"
    assert matches[0]["details"]["rule_source"] == "rules-one.yar"
    assert matches[0]["details"]["strings"] == "$marker"
    assert any(item["kind"] == "No match" and item["item"] == "clean.txt" for item in rows)
    assert client.get(f"/api/analyses/{result['id']}").json() == result


@pytest.mark.skipif(find_spec("yara") is None, reason="Optional YARA engine is absent")
def test_yara_rejects_external_includes(client, case_id):
    sample = acquire(client, case_id, b"sample", filename="sample.txt")
    rule = acquire(client, case_id, b'include "outside.yar"\nrule sample { condition: true }', filename="include.yar")
    result = phase_four(client, case_id, "yara", [sample], rule_ids=[rule["id"]])
    assert result["status"] == "failed"
    assert "compilation failed" in result["error"]


def test_unavailable_engine_and_duplicate_or_cross_case_evidence(client, case_id, monkeypatch):
    item = acquire(client, case_id, b"fixture", filename="capture.raw")
    monkeypatch.setattr("app.services.artifacts.advanced.advanced_capabilities", lambda: dict(disk=False))
    result = phase_four(client, case_id, "disk", [item])
    assert result["status"] == "failed"
    assert "pytsk3 is unavailable" in result["error"]
    response = client.post(f"/api/cases/{case_id}/advanced/disk", json={"evidence_ids": [item["id"], item["id"]]})
    assert response.status_code == 422
    case = client.get(f"/api/cases/{case_id}").json()
    other = client.post("/api/cases", json=case | {"number": "FF-OTHER-MEDIA"}).json()
    assert client.post(f"/api/cases/{other['id']}/advanced/disk", json={"evidence_ids": [item["id"]]}).status_code == 404


def test_changed_media_is_refused_before_parser(client, case_id, tmp_path, monkeypatch):
    item = acquire(client, case_id, b"fixture", filename="capture.raw")
    evidence_paths(tmp_path, item["id"])[1].write_bytes(b"changed")
    monkeypatch.setattr("app.services.artifacts.advanced.advanced_capabilities", lambda: dict(disk=True, ewf=True))
    result = phase_four(client, case_id, "disk", [item])
    assert result["status"] == "failed"
    assert "differs" in result["error"]


@pytest.mark.skipif(find_spec("volatility3") is None, reason="Optional Volatility engine is absent")
def test_volatility_plugins_and_invalid_capture(client, case_id, tmp_path):
    code, listing = tool_output([*volatility_command(sys.executable), "-h"], tmp_path, monotonic() + 30)
    assert code == 0, listing[:1800]
    for plugin in PLUGINS.values():
        assert plugin in listing
    item = acquire(client, case_id, bytes(65536), filename="empty-capture.raw", kind="memory_image")
    result = phase_four(client, case_id, "memory", [item], plugin="info")
    assert result["status"] == "failed"
    assert result["result"] is None
    assert "Volatility could not" in result["error"]


def test_memory_tree_and_review_are_based_on_plugin_records(tmp_path, monkeypatch):
    created = "2024-01-01T00:00:00+00:00"
    data = [{"PID": 4, "ImageFileName": "System", "__children": [
        {"PID": 15, "ImageFileName": "child.exe", "CreateTime": created},
    ]}]
    rows, limited = render_plugin(data, "pstree", 10)
    assert not limited
    assert rows[-1]["item"] == "child.exe"
    assert rows[-1]["timestamp"] == created
    assert rows[-1]["details"]["field_tree_depth"] == "1"

    def fixtures(command, directory, image, plugin, deadline):
        records = [{"PID": 4, "CreateTime": created}]
        if plugin == "psscan":
            records += [{"PID": 42, "CreateTime": created, "ImageFileName": "candidate.exe"},
                        {"PID": 99, "CreateTime": created, "ExitTime": created, "ImageFileName": "exit.exe"}]
        return records

    monkeypatch.setattr("app.services.artifacts.memory.plugin_json", fixtures)
    outputs = process_review([], tmp_path, "image.raw", monotonic() + 100, 10)
    assert [item["item"] for item in outputs] == ["candidate.exe"]
