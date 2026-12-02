import os
import struct
import subprocess
from collections import deque
from pathlib import Path
from xml.etree import ElementTree as ET

from app.services.artifacts.common import ArtifactError, filetime, normalized_time, row

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
CHANNELS = {"application": "Application", "security": "Security", "system": "System",
            "setup": "Setup", "forwarded": "ForwardedEvents"}
EVENT_FIELDS = {
    "TargetUserName", "TargetDomainName", "SubjectUserName", "SubjectDomainName",
    "LogonType", "IpAddress", "WorkstationName", "ProcessName", "ServiceName", "Status",
}
EVENT_LEVELS = {"0": "Log always", "1": "Critical", "2": "Error", "3": "Warning",
                "4": "Information", "5": "Verbose"}


def number(data, offset, fmt="I"):
    return struct.unpack_from("<" + fmt, data, offset)[0]


def terminated(data, offset, unicode=False):
    if not 0 < offset < len(data):
        return None
    if unicode:
        end = next((end for end in range(offset, len(data) - 1, 2)
                    if data[end:end + 2] == b"\0\0"), len(data))
        return data[offset:end].decode("utf-16-le", errors="replace")
    return data[offset:].partition(b"\0")[0].decode("cp1252", errors="replace")


def parse_lnk(path):
    if path.stat().st_size > 2 * 1024 * 1024:
        raise ArtifactError("The shortcut exceeds 2 MiB.")
    data = path.read_bytes()
    if len(data) < 76 or number(data, 0) != 76 or data[4:20] != LNK_CLSID:
        raise ArtifactError("The file does not contain a Windows shortcut header.")
    flags = number(data, 20)
    fields = {"target_size_low32": number(data, 52)}
    times = [(label, filetime(number(data, offset, "Q"))) for label, offset in (
        ("Target creation", 28), ("Target access", 36), ("Target modification", 44),
    )]
    cursor = 76
    if flags & 1:
        cursor += 2 + number(data, cursor, "H")
    if flags & 2:
        size = number(data, cursor)
        info = data[cursor:cursor + size]
        header = number(info, 4)
        if len(info) != size or not (28 <= header <= size):
            raise ArtifactError("The shortcut LinkInfo is incomplete.")
        info_flags = number(info, 8)
        local_offset = number(info, 16) if info_flags & 1 else 0
        suffix_offset = number(info, 24)
        local_wide = number(info, 28) if header >= 36 and info_flags & 1 else 0
        suffix_wide = number(info, 32) if header >= 36 else 0
        fields["local_base"] = terminated(info, local_wide, True) or terminated(info, local_offset)
        fields["common_suffix"] = terminated(info, suffix_wide, True) or terminated(info, suffix_offset)
        offset = number(info, 12) if info_flags & 1 else 0
        if 0 < offset <= size - 16:
            length = number(info, offset)
            volume = info[offset:offset + length]
            if 16 <= length == len(volume):
                label_offset = number(volume, 12)
                fields["volume_serial"] = f"{number(volume, 8):08X}"
                fields["drive_type"] = number(volume, 4)
                fields["volume_label"] = (terminated(volume, number(volume, 16), True)
                                          if label_offset == 20 and length >= 20 else terminated(volume, label_offset))
        offset = number(info, 20) if info_flags & 2 else 0
        if 0 < offset <= size - 20:
            length = number(info, offset)
            network = info[offset:offset + length]
            if 20 <= length == len(network):
                field = number(network, 8)
                wide = number(network, 20) if field > 20 and length >= 28 else 0
                fields["network_name"] = terminated(network, wide, True) or terminated(network, field)
        cursor += size
    for mask, label in ((4, "description"), (8, "relative_path"), (16, "working_directory"),
                        (32, "arguments"), (64, "icon_location")):
        if flags & mask:
            chars = number(data, cursor, "H")
            cursor += 2
            unicode = bool(flags & 128)
            size = chars * (2 if unicode else 1)
            if cursor + size > len(data):
                raise ArtifactError("The shortcut StringData is incomplete.")
            # Arguments can contain credentials. Skip the field without decoding it.
            if label != "arguments":
                fields[label] = data[cursor:cursor + size].decode("utf-16-le" if unicode else "cp1252", errors="replace")
            cursor += size
    if cursor > len(data):
        raise ArtifactError("The shortcut target ID list is incomplete.")
    base, suffix = fields.get("local_base") or fields.get("network_name"), fields.get("common_suffix")
    target = base
    if base and suffix and not base.casefold().endswith(suffix.casefold()):
        target = base.rstrip("\\") + "\\" + suffix.lstrip("\\")
    target = target or fields.get("relative_path") or suffix or fields.get("description") or "(target path unavailable)"
    rows = [row("Shortcut", target, at, label, **fields) for label, at in times if at]
    return {"rows": rows or [row("Shortcut", target, **fields)], "warnings": [
        "Shortcut timestamps describe the stored target. ID-list-only paths and extra data are not resolved."
    ]}


def recycle_entry(path):
    if path.stat().st_size > 65536:
        raise ArtifactError("The Recycle Bin index exceeds 64 KiB.")
    data = path.read_bytes()
    if len(data) < 24:
        raise ArtifactError("The Recycle Bin index is incomplete.")
    version, byte_count, deleted = struct.unpack_from("<QQQ", data)
    if version == 1:
        disk_path = terminated(data, 24, True)
    elif version == 2:
        count = number(data, 24)
        if not 0 < count <= (len(data) - 28) // 2:
            raise ArtifactError("The Recycle Bin path length is invalid.")
        disk_path = terminated(data[:28 + count * 2], 28, True)
    else:
        raise ArtifactError("This Recycle Bin index version is unsupported.")
    return {"rows": [row("Deleted item", disk_path, filetime(deleted), "Deletion time", size_bytes=byte_count,
                         original_path=disk_path, format_version=version)], "warnings": []}


def decompress_prefetch(payload, expected):
    if os.name != "nt":
        from dissect.util.compression import lzxpress_huffman
        # The Linux parser runs under the worker's address-space and CPU limits.
        return lzxpress_huffman.decompress(payload)

    import ctypes
    from ctypes import wintypes

    library = ctypes.WinDLL("ntdll")
    workspace_size, fragment_size, actual = wintypes.ULONG(), wintypes.ULONG(), wintypes.ULONG()
    get_size = library.RtlGetCompressionWorkSpaceSize
    get_size.argtypes = [wintypes.USHORT, ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(wintypes.ULONG)]
    if get_size(4, ctypes.byref(workspace_size), ctypes.byref(fragment_size)) != 0:
        raise ArtifactError("Windows could not initialize the Prefetch decompressor.")
    if not 0 < fragment_size.value <= 1024**2:
        raise ArtifactError("Windows returned an unexpected decompression workspace size.")
    workspace = ctypes.create_string_buffer(fragment_size.value)
    output = ctypes.create_string_buffer(expected)
    decompress = library.RtlDecompressBufferEx
    decompress.argtypes = [wintypes.USHORT, ctypes.c_void_p, wintypes.ULONG, ctypes.c_char_p,
                            wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p]
    if decompress(4, output, expected, payload, len(payload), ctypes.byref(actual), workspace) != 0:
        raise ArtifactError("Windows could not decompress this Prefetch file.")
    return output.raw[:actual.value]


def prefetch_data(path):
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ArtifactError("The Prefetch file exceeds 4 MiB.")
    data = path.read_bytes()
    if data[:4] == b"MAM\x04":
        expected = number(data, 4)
        if not 84 <= expected <= 4 * 1024 * 1024:
            raise ArtifactError("The Prefetch decompressed size is outside the allowed range.")
        data = decompress_prefetch(data[8:], expected)
        if len(data) != expected:
            raise ArtifactError("The compressed Prefetch file is incomplete.")
    if len(data) < 84 or data[4:8] != b"SCCA":
        raise ArtifactError("This is not a supported Windows Prefetch file.")
    return data


def parse_prefetch(path):
    data = prefetch_data(path)
    version = number(data, 0)
    if version not in {17, 23, 26, 30, 31}:
        raise ArtifactError("This Prefetch version is unsupported.")
    metrics = number(data, 84)
    v30_count = {296: 200, 304: 208}.get(metrics)
    fields = {17: (120, 1, 144), 23: (128, 1, 152), 26: (128, 8, 208),
              30: (128, 8, v30_count), 31: (128, 8, v30_count)}
    time_offset, time_count, run_offset = fields[version]
    executable = terminated(data[:76], 16, True)
    count = number(data, run_offset) if run_offset is not None else None
    observed = [filetime(number(data, time_offset + index * 8, "Q")) for index in range(time_count)]
    details = {"execution_count": count, "format_version": version, "prefetch_hash": f"{number(data, 76):08X}"}
    events = [row("Execution", executable, at, "Recorded run", **details) for at in observed if at]
    warnings = ["The run count layout could not be determined."] if run_offset is None else []
    return {"rows": events or [row("Prefetch program", executable, **details)], "warnings": warnings}


def event_row(event):
    system = event.find("{*}System")
    if system is None:
        return None
    provider = system.find("{*}Provider")
    stamp = system.find("{*}TimeCreated")
    security = system.find("{*}Security")
    event_id = system.findtext("{*}EventID")
    level = system.findtext("{*}Level")
    channel = system.findtext("{*}Channel")
    details = {
        "event_id": event_id, "level": EVENT_LEVELS.get(level, level), "channel": channel,
        "original_timestamp": stamp.get("SystemTime") if stamp is not None else None,
        "provider": provider.get("Name") if provider is not None else None,
        "computer": system.findtext("{*}Computer"), "record_id": system.findtext("{*}EventRecordID"),
        "user_sid": security.get("UserID") if security is not None else None,
    }
    for item in event.findall("{*}EventData/{*}Data"):
        if item.get("Name") in EVENT_FIELDS:
            details[item.get("Name")] = item.text
    return row("Event log", f"{channel or 'Event'} · {event_id or 'unknown ID'}",
               normalized_time(stamp.get("SystemTime")) if stamp is not None else None, "Event creation", **details)


def parse_evtx(path, limit):
    from Evtx.Evtx import Evtx
    with path.open("rb") as handle:
        header = handle.read(4096)
    if len(header) != 4096 or header[:8] != b"ElfFile\0" or number(header, 40, "H") != 4096:
        raise ArtifactError("The file does not contain a complete EVTX header.")
    events = deque(maxlen=limit)
    warnings = []
    expected_chunks = number(header, 42, "H")
    if path.stat().st_size < 4096 + expected_chunks * 65536:
        warnings.append("The file is shorter than its header declares. Records may be missing.")
    skipped = 0
    index = -1
    with Evtx(str(path)) as log:
        for index, record in enumerate(log.records()):
            if index >= 50000:
                warnings.append("The EVTX record scan reached 50,000 records.")
                break
            try:
                xml = record.xml()
                event = event_row(ET.fromstring(xml)) if "<!" not in xml else None
            except ET.ParseError:
                event = None
            if event:
                events.append(event)
            else:
                skipped += 1
    if skipped:
        warnings.append(f"{skipped} event records could not be decoded.")
    if index + 1 > limit:
        warnings.append(f"Showing up to {limit} records from the end of the scanned range.")
    return {"rows": list(reversed(events)), "warnings": warnings}


def live_events(channel, limit):
    if os.name != "nt":
        raise ArtifactError("Live event logs are available only on Windows.")
    utility = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
    try:
        output = subprocess.run([str(utility), "qe", CHANNELS[channel], "/rd:true", "/f:xml",
                                 f"/c:{limit}", "/e:Events", "/uni:true"],
                                capture_output=True, timeout=15, check=False,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        raise ArtifactError("The local Windows event log utility could not complete the query.") from None
    if output.returncode:
        raise ArtifactError("The Windows log is unavailable or the current account lacks read access.")
    binary = output.stdout
    raw = binary.decode("utf-16-le").lstrip("\ufeff") if binary.startswith(b"\xff\xfe") or b"\x00" in binary[:16] else binary
    if (b"<!" if isinstance(raw, bytes) else "<!") in raw:
        raise ArtifactError("The event log XML is unsupported.")
    root = ET.fromstring(raw) if raw.strip() else []
    return {"rows": [entry for event in root if (entry := event_row(event))],
            "warnings": [f"Live query requests the most recent {limit} records."]}
