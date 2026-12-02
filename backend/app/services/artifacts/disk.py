import os
import struct
from contextlib import ExitStack
from pathlib import Path

from app.services.artifacts.common import ArtifactError, row, time_from

EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
MAX_READ_BYTES = 16 * 1024**2
MAX_DIRECTORIES = 2500
MAX_SCANNED_ENTRIES = 30000
MAX_DEPTH = 32
MAX_PARTITIONS = 8


def decode(value):
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value


def check_segments(handles, files):
    for index, (handle, item) in enumerate(zip(handles, files, strict=True), 1):
        header = handle.read(13)
        if len(header) != 13 or header[:8] != EWF_MAGIC or struct.unpack_from("<H", header, 9)[0] != index:
            raise ArtifactError("An E01 segment has an invalid signature or sequence number.")
        size = item["size_bytes"]
        offset = 13
        for _ in range(50000):
            if offset + 76 > size:
                raise ArtifactError("The E01 section table is truncated.")
            handle.seek(offset)
            descriptor = handle.read(76)
            section = descriptor[:16].rstrip(b"\0")
            following = struct.unpack_from("<Q", descriptor, 16)[0]
            if section in {b"done", b"next"}:
                if (section == b"done") != (index == len(files)):
                    raise ArtifactError("The selected E01 segment sequence is incomplete.")
                break
            if following < offset + 76 or following >= size:
                raise ArtifactError("An E01 section points outside its segment.")
            offset = following
        else:
            raise ArtifactError("The E01 section limit was reached.")
        handle.seek(0)


def filesystem_name(tsk, kind):
    for key in dir(tsk):
        if key.startswith("TSK_FS_TYPE_") and not key.endswith(("DETECT", "UNSUPP")) and getattr(tsk, key) == kind:
            return key.removeprefix("TSK_FS_TYPE_").replace("_", " ")
    return str(kind)


def partition_rows(tsk, image):
    try:
        volume = tsk.Volume_Info(image)
    except (OSError, RuntimeError):
        return [], None, []
    sector_size = volume.info.block_size
    if not sector_size:
        return [], None, []
    partitions = []
    rows = []
    for item in volume:
        if len(partitions) >= 500:
            return partitions, sector_size, rows
        if (not item.flags & tsk.TSK_VS_PART_FLAG_ALLOC
                or item.flags & tsk.TSK_VS_PART_FLAG_META
                or item.len <= 0 or item.start < 0):
            continue
        offset = item.start * sector_size
        length = item.len * sector_size
        if offset >= image.get_size() or offset + length > image.get_size():
            continue
        partitions.append(offset)
        rows.append(row("Partition", decode(item.desc) or f"Partition {item.addr}", partition_id=item.addr,
                        start_sector=item.start, sector_count=item.len, offset_bytes=offset, size_bytes=length))
    return partitions, sector_size, rows


def disk_entries(tsk, fs, offset, job, remaining, has_utc_times):
    rows = []
    directories = [("/", fs.open_dir(path="/"), 0)]
    visited = {fs.info.root_inum}
    scanned = 0
    while directories:
        prefix, directory, depth = directories.pop()
        for entry in directory:
            scanned += 1
            if scanned > MAX_SCANNED_ENTRIES:
                return rows, True
            info = entry.info
            if info.name is None:
                continue
            name = decode(info.name.name)
            if not name or name in {".", ".."}:
                continue
            path = prefix + name
            flags = info.name.flags
            deleted = bool(flags & tsk.TSK_FS_NAME_FLAG_UNALLOC)
            scope = job["entries"]
            meta = info.meta
            can_list = (scope == "all" or (scope == "deleted" and deleted) or
                        (scope == "allocated" and bool(flags & tsk.TSK_FS_NAME_FLAG_ALLOC)))
            if can_list:
                metadata_allocated = bool(meta.flags & tsk.TSK_FS_META_FLAG_ALLOC) if meta else None
                retained = None if deleted and metadata_allocated else meta
                modified = time_from(retained.mtime * 1_000_000) if has_utc_times and retained and retained.mtime else None
                rows.append(row("Deleted entry" if deleted else "File system entry", path, modified, "Modified",
                                inode=info.name.meta_addr, size_bytes=retained.size if retained else None,
                                entry_type=decode(info.name.type), partition_offset=offset,
                                created=time_from(retained.crtime * 1_000_000) if has_utc_times and retained and retained.crtime else None,
                                accessed=time_from(retained.atime * 1_000_000) if has_utc_times and retained and retained.atime else None,
                                metadata_allocated=metadata_allocated))
                if len(rows) >= remaining:
                    return rows, True
            if (job["recursive"] and not deleted and meta is not None and depth < MAX_DEPTH
                    and len(visited) < MAX_DIRECTORIES and meta.addr not in visited
                    and meta.type == tsk.TSK_FS_META_TYPE_DIR and bool(meta.flags & tsk.TSK_FS_META_FLAG_ALLOC)):
                visited.add(meta.addr)
                try:
                    directories.append((path + "/", entry.as_directory(), depth + 1))
                except (OSError, RuntimeError):
                    continue
    return rows, len(visited) >= MAX_DIRECTORIES


def inspect_disk(job):
    import pytsk3 as tsk

    class StreamImage(tsk.Img_Info):
        def __init__(self, stream, size):
            self.stream = stream
            self.size = size
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def read(self, offset, size):
            if offset < 0 or size < 0 or size > MAX_READ_BYTES:
                raise OSError("Disk read exceeds the bounded reader limits.")
            self.stream.seek(offset)
            return self.stream.read(size)

        def get_size(self):
            return self.size

        def close(self):
            pass  # ExitStack owns the underlying read-only file handles.

    files = job["files"]
    warnings = []
    with ExitStack() as stack:
        handles = [stack.enter_context(Path(item["path"]).open("rb")) for item in files]
        if job["format"] == "ewf":
            from dissect.evidence.ewf import EWF, EWFError
            check_segments(handles, files)
            try:
                container = EWF(handles)
                stream = stack.enter_context(container.open())
                size = container.size
            except (EWFError, OSError, ValueError, OverflowError, IndexError, struct.error):
                raise ArtifactError("The E01 container could not be opened. Check the segment sequence.") from None
        else:
            stream = handles[0]
            size = files[0]["size_bytes"]
            if stream.read(8) == EWF_MAGIC:
                raise ArtifactError("Select E01 format for this disk container.")
        if size < 512 or size > 1024**4:
            raise ArtifactError("The image size is outside the supported disk range.")
        image = StreamImage(stream, size)
        partitions, sector_size, partitions_report = partition_rows(tsk, image)
        rows = [row("Disk image", files[0]["filename"], format="E01" if job["format"] == "ewf" else "RAW/DD",
                    media_size_bytes=size, container_size_bytes=sum(item["size_bytes"] for item in files),
                    sector_size=sector_size)]
        rows.extend(row("Verified input", item["filename"], evidence_id=item["evidence_id"], sha256=item["sha256"],
                        size_bytes=item["size_bytes"]) for item in files)
        rows.extend(partitions_report)
        focus = job["offset_bytes"]
        if focus is not None and focus >= size:
            raise ArtifactError("The selected offset is beyond the end of the image.")
        offsets = [focus] if focus is not None else (partitions[:MAX_PARTITIONS] or [0])
        if focus is None and len(partitions) > MAX_PARTITIONS:
            warnings.append(f"File systems were checked on the first {MAX_PARTITIONS} partitions. Use an offset for other partitions.")
        remaining = job["limit"]
        found = 0
        for offset in offsets:
            try:
                fs = tsk.FS_Info(image, offset=offset)
            except (OSError, RuntimeError):
                warnings.append(f"No supported file system could be opened at byte offset {offset}.")
                continue
            found += 1
            fs_name = filesystem_name(tsk, fs.info.ftype)
            has_utc_times = "FAT" not in fs_name
            if not has_utc_times:
                warnings.append(f"FAT timestamps at byte offset {offset} were omitted because the source timezone was not established.")
            rows.append(row("File system", fs_name, partition_offset=offset,
                            block_size=fs.info.block_size, block_count=fs.info.block_count, root_inode=fs.info.root_inum))
            if not remaining:
                continue
            try:
                entries, limited = disk_entries(tsk, fs, offset, job, remaining, has_utc_times)
            except (OSError, RuntimeError):
                warnings.append(f"Directory records could not be fully read at byte offset {offset}.")
                continue
            rows.extend(entries)
            remaining -= len(entries)
            if limited:
                warnings.append(f"Directory listing reached a scan or output limit at byte offset {offset}.")
        if not found and not partitions:
            raise ArtifactError("The image contains no partition layout or supported file system at the selected offset.")
        if job["entries"] != "allocated":
            warnings.append("Deleted names are directory records. Their surviving metadata may be missing or reused.")
    return {"rows": rows, "warnings": warnings}
