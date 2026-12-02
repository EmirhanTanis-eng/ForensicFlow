from datetime import UTC, datetime, timedelta

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class ArtifactError(Exception):
    """An artifact could not be safely interpreted."""


def time_from(value, scale=1, epoch=UNIX_EPOCH):
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return (epoch + timedelta(microseconds=value // scale)).isoformat()
    except OverflowError:
        return None


def filetime(value):
    return time_from(value, 10, FILETIME_EPOCH)


def normalized_time(value):
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return stamp.astimezone(UTC).isoformat() if stamp.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def text(value):
    if isinstance(value, str):
        return value[:2048]
    if isinstance(value, (int, float, bool)):
        return str(value)
    return None


def row(kind, item, timestamp=None, time_label=None, **details):
    return {
        "kind": kind,
        "item": text(item) or "(unnamed)",
        "timestamp": timestamp,
        "time_label": time_label,
        "details": {key: text(value) for key, value in details.items() if value is not None},
    }
