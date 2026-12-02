import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path, PurePosixPath
from time import monotonic
from urllib.parse import parse_qs, urlsplit

from app.services.artifacts.common import ArtifactError, FILETIME_EPOCH, row, time_from

CHROMIUM_EPOCH = FILETIME_EPOCH
SQLITE_MAGIC = b"SQLite format 3\0"


def profile_from_path(source):
    parts = PurePosixPath(source.replace("\\", "/")).parts
    lower = [part.casefold() for part in parts]
    for marker, product in (("chrome", "Chrome"), ("edge", "Edge"), ("chromium", "Chromium")):
        if marker in lower and "user data" in lower:
            index = lower.index("user data")
            return product, parts[index + 1] if index + 1 < len(parts) - 1 else None
    if "profiles" in lower and "firefox" in lower:
        index = lower.index("profiles")
        return "Firefox", parts[index + 1] if index + 1 < len(parts) - 1 else None
    if len(parts) > 1:
        parent = parts[-3] if len(parts) > 2 and lower[-2] == "network" else parts[-2]
        if re.fullmatch(r"(?:Default|Profile [0-9]+|Guest Profile)", parent, re.I):
            return None, parent
        if re.fullmatch(r"[a-z0-9]{8}\.default(?:-[a-z]+)?", parent, re.I):
            return "Firefox", parent
    return None, None


def configured_table(db, table):
    return db.execute(
        "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ? AND upper(sql) LIKE 'CREATE TABLE%'",
        (table,),
    ).fetchone() is not None


def query(db, sql, limit, warnings, category):
    try:
        values = db.execute(sql, (limit + 1,)).fetchall()
    except sqlite3.DatabaseError as problem:
        if getattr(problem, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise ArtifactError("The browser database query exceeded the time limit.") from None
        warnings.append(f"{category} could not be read from this schema.")
        return []
    if len(values) > limit:
        warnings.append(f"{category} reached the {limit}-record limit.")
    return values[:limit]


def chromium_rows(db, limit, warnings):
    rows = []
    if configured_table(db, "urls") and configured_table(db, "visits"):
        for url, title, stamp, visit_id, transition in query(db, """
            SELECT substr(u.url,1,2048), substr(u.title,1,300), v.visit_time, v.id, v.transition
            FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time DESC, v.id DESC LIMIT ?
        """, limit, warnings, "Visits"):
            rows.append(row("Visit", url, time_from(stamp, epoch=CHROMIUM_EPOCH), "Visit time",
                            title=title, visit_id=visit_id, transition=transition, url=url))

    if configured_table(db, "downloads"):
        url_expression = "NULL"
        if configured_table(db, "downloads_url_chains"):
            url_expression = "(SELECT substr(c.url,1,2048) FROM downloads_url_chains c WHERE c.id=d.id ORDER BY c.chain_index DESC LIMIT 1)"
        for target, stamp, url, state, size in query(db, f"""
            SELECT substr(d.target_path,1,1024), d.start_time, {url_expression}, d.state, d.received_bytes
            FROM downloads d ORDER BY d.start_time DESC, d.id DESC LIMIT ?
        """, limit, warnings, "Downloads"):
            rows.append(row("Download", target or url, time_from(stamp, epoch=CHROMIUM_EPOCH), "Download start",
                            target=target, url=url, state=state, received_bytes=size))

    if configured_table(db, "keyword_search_terms") and configured_table(db, "urls"):
        for term, url in query(db, """
            SELECT substr(t.term,1,500), substr(u.url,1,2048)
            FROM keyword_search_terms t JOIN urls u ON t.url_id=u.id ORDER BY t.url_id DESC LIMIT ?
        """, limit, warnings, "Search terms"):
            rows.append(row("Search term", term, url=url, source="Chromium keyword_search_terms"))
    if configured_table(db, "cookies"):
        for host, name, path, created, expires, secure, http_only in query(db, """
            SELECT substr(host_key,1,300), substr(name,1,300), substr(path,1,300), creation_utc,
                   expires_utc, is_secure, is_httponly FROM cookies ORDER BY creation_utc DESC LIMIT ?
        """, limit, warnings, "Cookie metadata"):
            rows.append(row("Cookie metadata", f"{host} / {name}", time_from(created, epoch=CHROMIUM_EPOCH),
                            "Cookie creation", host=host, name=name, path=path,
                            expires=time_from(expires, epoch=CHROMIUM_EPOCH), secure=secure, http_only=http_only))
    return rows


def firefox_search(url):
    if not url:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"}:
        return None
    known = {
        "www.google.com": "/search", "www.bing.com": "/search", "duckduckgo.com": "/",
    }
    if known.get(parsed.hostname) == parsed.path:
        return (parse_qs(parsed.query).get("q") or [None])[0]
    return None


def firefox_rows(db, limit, warnings):
    rows = []
    if configured_table(db, "moz_places") and configured_table(db, "moz_historyvisits"):
        for kind, order in (("Visit", "!="), ("Download", "=")):
            for url, title, stamp, visit_id in query(db, f"""
                SELECT substr(p.url,1,2048), substr(p.title,1,300), v.visit_date, v.id
                FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id
                WHERE v.visit_type {order} 7 ORDER BY v.visit_date DESC, v.id DESC LIMIT ?
            """, limit, warnings, kind):
                at = time_from(stamp)
                rows.append(row(kind, url, at, "Visit time" if kind == "Visit" else "Download visit",
                                title=title, visit_id=visit_id, url=url))
                term = firefox_search(url) if kind == "Visit" else None
                if term:
                    rows.append(row("Search URL term", term, at, "Visit time", url=url,
                                    source="Query parameter of a recognized search URL"))
    if configured_table(db, "moz_places") and configured_table(db, "moz_bookmarks"):
        for url, title, date_added, modified in query(db, """
            SELECT substr(p.url,1,2048), substr(b.title,1,300), b.dateAdded, b.lastModified
            FROM moz_bookmarks b JOIN moz_places p ON p.id=b.fk
            WHERE b.type=1 ORDER BY b.dateAdded DESC, b.id DESC LIMIT ?
        """, limit, warnings, "Bookmarks"):
            rows.append(row("Bookmark", title or url, time_from(date_added), "Bookmark created",
                            url=url, last_modified=time_from(modified)))
    if configured_table(db, "moz_cookies"):
        for host, name, path, created, expires, secure, http_only in query(db, """
            SELECT substr(host,1,300), substr(name,1,300), substr(path,1,300), creationTime,
                   expiry, isSecure, isHttpOnly FROM moz_cookies ORDER BY creationTime DESC LIMIT ?
        """, limit, warnings, "Cookie metadata"):
            expiry = time_from(expires * 1000000) if isinstance(expires, int) else None
            rows.append(row("Cookie metadata", f"{host} / {name}", time_from(created), "Cookie creation",
                            host=host, name=name, path=path, expires=expiry, secure=secure, http_only=http_only))
    return rows


def bookmark_rows(path, limit, warnings):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("roots"), dict):
        raise ArtifactError("The JSON file is not a Chromium Bookmarks artifact.")
    todo = [(key, value) for key, value in data["roots"].items()]
    rows = []
    inspected = 0
    while todo and len(rows) < limit and inspected < 20000:
        folder, node = todo.pop()
        inspected += 1
        if not isinstance(node, dict):
            continue
        if node.get("type") == "url":
            stamp = node.get("date_added")
            at = time_from(int(stamp), epoch=CHROMIUM_EPOCH) if isinstance(stamp, str) and len(stamp) < 22 and stamp.isascii() and stamp.isdecimal() else None
            rows.append(row("Bookmark", node.get("name") or node.get("url"), at, "Bookmark created",
                            url=node.get("url"), folder=folder))
        if isinstance(node.get("children"), list):
            label = node.get("name")
            nested = f"{folder}/{label[:200]}" if isinstance(label, str) and label else folder
            todo.extend((nested[:1024], child) for child in reversed(node["children"][:20000]))
    if todo:
        warnings.append("Bookmark traversal reached the record or node limit.")
    return rows


def parse_browser(path: Path, filename: str, source_path: str, hint: str, limit: int, has_wal: bool):
    detected, profile = profile_from_path(source_path)
    warnings = []
    with path.open("rb") as file:
        magic = file.read(16)
    if has_wal and magic != SQLITE_MAGIC:
        raise ArtifactError("A WAL companion can only be used with a browser SQLite database.")
    if magic == SQLITE_MAGIC:
        if not has_wal:
            warnings.append("No WAL companion was supplied. Uncheckpointed records may be absent.")
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            deadline = monotonic() + 10
            db.set_progress_handler(lambda: int(monotonic() > deadline), 1000)
            if any(configured_table(db, name) for name in ("moz_places", "moz_cookies")):
                browser = "Firefox"
                rows = firefox_rows(db, limit, warnings)
            elif any(configured_table(db, name) for name in ("urls", "downloads", "cookies")):
                browser = detected if detected in {"Chrome", "Edge", "Chromium"} else "Chromium"
                rows = chromium_rows(db, limit, warnings)
            else:
                raise ArtifactError("No supported browser tables were found.")
    elif filename.casefold() in {"bookmarks", "bookmarks.json"} or magic.lstrip().startswith(b"{"):
        if path.stat().st_size > 16 * 1024 * 1024:
            raise ArtifactError("The browser bookmarks file exceeds 16 MiB.")
        browser = detected if detected in {"Chrome", "Edge", "Chromium"} else "Chromium"
        rows = bookmark_rows(path, limit, warnings)
    else:
        raise ArtifactError("Select a Chromium History, Cookies or Bookmarks file, or a Firefox Places or Cookies database.")
    if hint != "auto":
        expected = {"chrome": "Chrome", "edge": "Edge", "firefox": "Firefox"}[hint]
        if browser != expected and not (browser == "Chromium" and expected in {"Chrome", "Edge"}):
            warnings.append(f"Browser selection was {expected}. The artifact identifies {browser}.")
        elif browser == "Chromium":
            browser = expected
    elif browser == "Chromium":
        warnings.append("Chrome and Edge share this schema. Browser identity is unavailable without profile provenance.")
    return {"rows": rows, "warnings": warnings, "browser": browser, "profile": profile}
