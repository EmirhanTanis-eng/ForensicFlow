import json
import os
import sys
from pathlib import Path

from app.services.artifacts.browser import parse_browser
from app.services.artifacts.common import ArtifactError
from app.services.artifacts.registry import live_registry, offline_registry
from app.services.artifacts.windows import live_events, parse_evtx, parse_lnk, parse_prefetch, recycle_entry


def analyze(job):
    kind = job["kind"]
    if kind == "disk":
        from app.services.artifacts.disk import inspect_disk
        return inspect_disk(job)
    if kind == "memory":
        from app.services.artifacts.memory import inspect_memory
        return inspect_memory(job)
    if kind == "yara":
        from app.services.artifacts.yara_scan import scan_yara
        return scan_yara(job)
    kind, limit, module = job["kind"], job["limit"], job["module"]
    if kind == "live_registry":
        return live_registry(module, limit)
    if kind == "live_events":
        return live_events(job["channel"], limit)
    path = Path(job["path"])
    if kind == "browser":
        return parse_browser(path, job["filename"], job["source"], job["browser"], limit, job["wal"])
    if kind == "registry":
        return offline_registry(path, job["hive"], module, limit)
    if kind == "evtx":
        return parse_evtx(path, limit)
    return {"prefetch": parse_prefetch, "lnk": parse_lnk, "recycle": recycle_entry}[kind](path)


def main():
    job = json.load(sys.stdin)
    if os.name == "posix":
        import resource
        advanced = job["kind"] in {"disk", "memory", "yara"}
        memory_limit = (2048 if advanced else 512) * 1024**2
        resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
        resource.setrlimit(resource.RLIMIT_CPU, (110, 120) if advanced else (25, 30))
    try:
        result = analyze(job)
        print(json.dumps({"data": result}, ensure_ascii=True))
    except ArtifactError as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True))
    except ImportError:
        requirements = "requirements-analysis.txt" if job["kind"] in {"disk", "memory", "yara"} else "requirements.txt"
        print(json.dumps({"error": f"The required parser is missing. Install backend/{requirements}."}))
    except Exception:
        # Third-party parse errors can contain paths or excerpts from the evidence.
        print(json.dumps({"error": "The artifact could not be decoded by the selected parser."}))


if __name__ == "__main__":
    main()
