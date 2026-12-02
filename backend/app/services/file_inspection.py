import mimetypes
import os
import re
import warnings
from datetime import UTC, datetime
from pathlib import Path

from PIL import ExifTags, Image, UnidentifiedImageError

from app.services.evidence_storage import stream_hash

HEADER_SIZE = 8192
STRINGS_SCAN_BYTES = 4 * 1024 * 1024
MAX_STRINGS = 150
SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "PNG", "image/png", (".png",)),
    (b"\xff\xd8\xff", "JPEG", "image/jpeg", (".jpg", ".jpeg", ".jpe")),
    (b"GIF87a", "GIF", "image/gif", (".gif",)),
    (b"GIF89a", "GIF", "image/gif", (".gif",)),
    (b"%PDF-", "PDF", "application/pdf", (".pdf",)),
    (b"PK\x03\x04", "ZIP container", "application/zip", (".zip", ".jar", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".apk")),
    (b"PK\x05\x06", "ZIP container", "application/zip", (".zip", ".jar")),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", "application/x-7z-compressed", (".7z",)),
    (b"\x1f\x8b\x08", "Gzip", "application/gzip", (".gz", ".tgz")),
    (b"SQLite format 3\x00", "SQLite", "application/vnd.sqlite3", (".sqlite", ".sqlite3", ".db")),
    (b"MZ", "DOS/Windows executable header", "application/x-msdownload", (".exe", ".dll", ".sys", ".scr", ".com")),
    (b"\x7fELF", "ELF", "application/x-elf", (".elf", ".so", ".bin", "")),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file", "application/x-ole-storage", (".doc", ".xls", ".ppt", ".msi", ".msg")),
)
RISKY_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk"}
ASCII_STRINGS = re.compile(rb"[ -~]{5,}")
WIDE_STRINGS = re.compile(rb"(?:[ -~]\x00){5,}")


def timestamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def identify(header: bytes):
    for prefix, name, mime, extensions in SIGNATURES:
        if header.startswith(prefix):
            return name, mime, extensions, True
    if header:
        try:
            text = header.decode("utf-8", errors="ignore")
            if text and len(text.encode("utf-8")) >= len(header) * .99:
                if sum(char.isprintable() or char in "\r\n\t" for char in text) / len(text) >= .98:
                    return "UTF-8 text", "text/plain", (), False
        except UnicodeError:
            pass
    return "Unknown", "application/octet-stream", (), False


def sample_strings(handle):
    handle.seek(0)
    sample = handle.read(STRINGS_SCAN_BYTES)
    hits = []
    for pattern, encoding in ((ASCII_STRINGS, "ascii"), (WIDE_STRINGS, "utf-16-le")):
        for match in pattern.finditer(sample):
            if len(hits) >= MAX_STRINGS:
                break
            raw = sample[match.start():min(match.end(), match.start() + (320 if encoding == "ascii" else 640))]
            hits.append({"offset": match.start(), "encoding": encoding, "text": raw.decode(encoding)})
    return sorted(hits, key=lambda hit: hit["offset"]), len(sample)


def image_metadata(handle, mime: str):
    if mime not in {"image/jpeg", "image/png", "image/gif"}:
        return {}, "not_applicable"
    handle.seek(0)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(handle, formats=("JPEG", "PNG", "GIF")) as image:
                metadata = {"width": image.width, "height": image.height, "mode": image.mode}
                tags = image.getexif()
                exif = {}
                for group in (tags, tags.get_ifd(ExifTags.IFD.Exif)):
                    for tag, value in group.items():
                        if len(exif) >= 50:
                            break
                        if isinstance(value, bytes):
                            continue
                        exif[ExifTags.TAGS.get(tag, str(tag))] = str(value)[:300]
                metadata["exif"] = exif
                return metadata, "available" if exif else "no_exif"
    except (Image.DecompressionBombError, Image.DecompressionBombWarning, UnidentifiedImageError, OSError, ValueError, OverflowError, SyntaxError, TypeError):
        return {}, "unreadable"


def inspect_file(handle, info: os.stat_result, filename: str, source_modified_at, deadline: float):
    extension = Path(filename).suffix.lower()
    header = handle.read(HEADER_SIZE)
    signature, mime, extensions, recognized = identify(header)
    alerts = []
    if recognized and extension not in extensions:
        alerts.append("File extension does not match the detected signature.")
    if extension in RISKY_EXTENSIONS:
        alerts.append("The extension can represent executable or script content.")
    strings, scanned = sample_strings(handle)
    metadata, exif_status = image_metadata(handle, mime)
    handle.seek(0)
    hashes = stream_hash(handle, ("md5", "sha1", "sha256", "sha512"), deadline)
    created = getattr(info, "st_birthtime", info.st_ctime if os.name == "nt" else None)
    return {
        "filename": filename,
        "extension": extension,
        "signature": signature,
        "signature_hex": header[:16].hex(" "),
        "mime": mime,
        "extension_mime": mimetypes.guess_type(filename)[0],
        "alerts": alerts,
        "size_bytes": info.st_size,
        "hashes": hashes,
        "timestamps": {
            "source_modified_at": source_modified_at.isoformat() if source_modified_at else None,
            "copy_created_at": timestamp(created) if created is not None else None,
            "copy_modified_at": timestamp(info.st_mtime),
            "copy_accessed_at_before_read": timestamp(info.st_atime),
        },
        "metadata": metadata,
        "exif_status": exif_status,
        "strings": strings,
        "strings_bytes_scanned": scanned,
        "strings_limit": MAX_STRINGS,
    }
