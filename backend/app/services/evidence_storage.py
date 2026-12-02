import hashlib
import os
import stat
from contextlib import ExitStack, contextmanager
from pathlib import Path
from time import monotonic
from typing import BinaryIO
from uuid import UUID

from app.models.records import new_id

CHUNK_SIZE = 1024 * 1024
DEFAULT_MAX_BYTES = 1024 * 1024 * 1024
HASH_TIMEOUT = 120
DEFAULT_ALGORITHMS = ("sha256", "md5")


class EvidenceUnavailable(OSError):
    pass


class UploadLimitExceeded(ValueError):
    pass


def digesters(algorithms=DEFAULT_ALGORITHMS):
    return {name: hashlib.new(name, usedforsecurity=name not in {"md5", "sha1"}) for name in algorithms}


def same_file(before: os.stat_result, after: os.stat_result) -> bool:
    return (before.st_dev, before.st_ino, before.st_nlink, before.st_size, before.st_mtime_ns) == (
        after.st_dev, after.st_ino, after.st_nlink, after.st_size, after.st_mtime_ns
    )


def stream_hash(source: BinaryIO, algorithms, deadline: float | None = None) -> dict[str, str]:
    deadline = monotonic() + HASH_TIMEOUT if deadline is None else deadline
    if monotonic() > deadline:
        raise EvidenceUnavailable("The analysis time limit was reached")
    hashes = digesters(algorithms)
    for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
        if monotonic() > deadline:
            raise EvidenceUnavailable("The analysis time limit was reached")
        for value in hashes.values():
            value.update(chunk)
    if monotonic() > deadline:
        raise EvidenceUnavailable("The analysis time limit was reached")
    return {name: value.hexdigest() for name, value in hashes.items()}


def evidence_paths(storage: Path, evidence_id: str) -> tuple[Path, Path]:
    canonical_id = str(UUID(evidence_id))
    if evidence_id != canonical_id:
        raise EvidenceUnavailable("Invalid evidence identifier")
    root = storage / "evidence"
    return root / "acquired" / canonical_id, root / "working" / canonical_id


def internal_directory(root: Path, folder: Path) -> None:
    if not folder.resolve().is_relative_to(root.resolve()) or folder.resolve() != folder.absolute():
        raise EvidenceUnavailable("The evidence storage directory is unsafe")


class AcquisitionWriter:
    def __init__(self, storage: Path, limit: int):
        self.evidence_id = new_id()
        self.limit = limit
        self.size = 0
        self.hashes = digesters()
        self.paths = evidence_paths(storage, self.evidence_id)
        self.storage = storage
        self.created: list[Path] = []
        self.files: list[BinaryIO] = []
        self.stack = ExitStack()
        self.committed = False

    def open(self) -> None:
        for path in self.paths:
            internal_directory(self.storage, path.parent)
            path.parent.mkdir(parents=True, exist_ok=True)
            internal_directory(self.storage, path.parent)
            handle = self.stack.enter_context(path.open("xb"))
            self.created.append(path)
            self.files.append(handle)

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.limit:
            raise UploadLimitExceeded("The upload exceeds the configured size limit")
        for handle in self.files:
            handle.write(chunk)
        for value in self.hashes.values():
            value.update(chunk)

    def finish(self) -> dict[str, str]:
        for handle in self.files:
            handle.flush()
            os.fsync(handle.fileno())
        self.stack.close()
        acquired, _ = self.paths
        acquired.chmod(stat.S_IREAD)
        return {name: value.hexdigest() for name, value in self.hashes.items()}

    def close(self) -> None:
        try:
            self.stack.close()
        finally:
            if not self.committed:
                for path in self.created:
                    if os.name == "nt":
                        path.chmod(stat.S_IREAD | stat.S_IWRITE)
                    path.unlink(missing_ok=True)


@contextmanager
def working_file(storage: Path, evidence_id: str):
    _, path = evidence_paths(storage, evidence_id)
    internal_directory(storage, path.parent)
    observed = path.lstat()
    reparse_point = getattr(observed, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1 or reparse_point:
        raise EvidenceUnavailable("The working copy is not a regular file")
    with path.open("rb") as handle:
        before = os.fstat(handle.fileno())
        if not same_file(observed, before):
            raise EvidenceUnavailable("The working copy changed during opening")
        yield handle, observed
        after, current = os.fstat(handle.fileno()), path.lstat()
        # On Windows the path and descriptor APIs can report different ctime semantics.
        if (not same_file(before, after) or not same_file(observed, current)
                or before.st_ctime_ns != after.st_ctime_ns or observed.st_ctime_ns != current.st_ctime_ns):
            raise EvidenceUnavailable("The working copy changed during reading")
