import json
import os
import subprocess
import sys
from collections import deque
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import monotonic

from app.services.artifacts.advanced_tools import configured_symbols, volatility_command
from app.services.artifacts.common import ArtifactError, normalized_time, row

PLUGINS = {
    "info": "windows.info.Info",
    "pslist": "windows.pslist.PsList",
    "pstree": "windows.pstree.PsTree",
    "psscan": "windows.psscan.PsScan",
    "netscan": "windows.netscan.NetScan",
    "netstat": "windows.netstat.NetStat",
    "modules": "windows.modules.Modules",
    "dlllist": "windows.dlllist.DllList",
    "cmdline": "windows.cmdline.CmdLine",
    "cmdscan": "windows.cmdscan.CmdScan",
}

OUTPUT_LIMIT = 8 * 1024**2


def tool_output(command, directory, deadline):
    # Volatility uses these locations before reading its CLI configuration.
    environment = dict(os.environ, APPDATA=str(directory), XDG_CONFIG_HOME=str(directory),
                       XDG_CACHE_HOME=str(directory), PYTHONIOENCODING="utf-8")
    with subprocess.Popen(command, cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as process:
        messages = Queue(maxsize=2)

        def read_output():
            try:
                while not process.stdout.closed:
                    chunk = process.stdout.read1(65536)
                    messages.put(chunk)
                    if not chunk:
                        break
            except (OSError, ValueError):
                messages.put(b"")

        reader = Thread(target=read_output, daemon=True)
        reader.start()
        buffer = bytearray()
        try:
            while True:
                chunk = messages.get(timeout=max(.01, deadline - monotonic()))
                if not chunk:
                    break
                buffer.extend(chunk)
                if len(buffer) > OUTPUT_LIMIT:
                    raise ArtifactError("Volatility output exceeded its size limit. Choose a narrower plugin.")
                if monotonic() > deadline:
                    raise ArtifactError("Volatility exceeded its analysis time limit.")
            process.wait(timeout=max(.01, deadline - monotonic()))
            return process.returncode, buffer.decode("utf-8", errors="replace")
        except (Empty, subprocess.TimeoutExpired):
            raise ArtifactError("Volatility exceeded its analysis time limit.") from None
        finally:
            if process.poll() is None:
                process.kill()


def plugin_json(command, directory, image, plugin, deadline):
    cache = directory / "cache"
    cache.mkdir(exist_ok=True)
    arguments = [*command, "--offline", "--cache-path", str(cache), "-q", "-r", "json", "-f", image]
    if symbols := configured_symbols():
        arguments.extend(["-s", str(symbols)])
    code, output = tool_output([*arguments, PLUGINS[plugin]], directory, deadline)
    try:
        # Volatility can print a framework banner before the JSON array.
        start = output.find("\n[")
        clean = output[start + 1:] if start >= 0 else output
        data, _ = json.JSONDecoder().raw_decode(clean.lstrip())
    except (ValueError, RecursionError):
        data = None
    if code or not isinstance(data, list):
        if "unsatisfied requirement" in output.casefold() or "symbol_table_name" in output.casefold():
            raise ArtifactError("Volatility could not identify a supported Windows memory layer or its offline symbols. Check the image and FORENSICFLOW_VOLATILITY_SYMBOLS.")
        raise ArtifactError("Volatility could not complete this plugin for the selected image.")
    return data


def nodes(data):
    pending = deque((record, 0) for record in data)
    while pending:
        record, depth = pending.popleft()
        if not isinstance(record, dict):
            continue
        yield record, depth
        children = record.get("__children")
        if isinstance(children, list):
            pending.extendleft((child, depth + 1) for child in reversed(children))


def render_plugin(data, plugin, limit):
    rows = []
    for record, depth in nodes(data):
        if len(rows) >= limit:
            return rows, True
        details = {str(key)[:100]: value for key, value in record.items()
                   if not str(key).startswith("__") and isinstance(value, (str, int, float, bool))}
        if plugin == "pstree":
            details["tree_depth"] = depth
        stamp = details.get("CreateTime") or details.get("Created") or details.get("LoadTime")
        timestamp = normalized_time(stamp.replace(" UTC", "+00:00")) if isinstance(stamp, str) else None
        title = next((details[key] for key in ("Variable", "ImageFileName", "Name", "Owner", "Process", "PID")
                      if key in details and details[key] != ""), PLUGINS[plugin])
        rows.append(row(PLUGINS[plugin].rsplit(".", 1)[-1], title, timestamp, "Recorded timestamp",
                        **{"field_" + key: value for key, value in details.items()}))
    return rows, False


def process_review(command, directory, image, deadline, limit):
    listed = list(nodes(plugin_json(command, directory, image, "pslist", min(deadline, monotonic() + 50))))
    scanned = list(nodes(plugin_json(command, directory, image, "psscan", deadline)))
    enrolled = {(item.get("PID"), item.get("CreateTime")) for item, _ in listed if item.get("PID") is not None}
    rows = []
    for item, _ in scanned:
        pid, created = item.get("PID"), item.get("CreateTime")
        if pid is None or not created or item.get("ExitTime") not in {None, "", "N/A", "Not applicable"}:
            continue
        if (pid, created) not in enrolled:
            rows.append(row("Process review candidate", item.get("ImageFileName") or str(pid),
                            normalized_time(str(created).replace(" UTC", "+00:00")), "Process creation",
                            pid=pid, reason="Pool scan record absent from the active list",
                            created_raw=created))
            if len(rows) >= limit:
                break
    return rows


def inspect_memory(job):
    command = volatility_command(sys.executable)
    if command is None:
        raise ArtifactError("Volatility 3 is unavailable. Install backend/requirements-analysis.txt.")
    directory = Path(job["temporary"])
    file = job["files"][0]
    plugin = job["plugin"]
    deadline = monotonic() + 115
    warnings = ["Volatility was run offline. Results depend on image coverage, Windows support and available symbols."]
    if plugin == "process_review":
        rows = process_review(command, directory, file["path"], deadline, job["limit"])
        warnings.append("A candidate can be a remnant or acquisition artifact. Review it with other evidence.")
    else:
        records = plugin_json(command, directory, file["path"], plugin, deadline)
        rows, limited = render_plugin(records, plugin, job["limit"])
        if limited:
            warnings.append("Displayed records reached the output limit.")
    summary = row("Memory image", file["filename"], plugin=plugin, sha256=file["sha256"], size_bytes=file["size_bytes"])
    return {"rows": [summary, *rows], "warnings": warnings}
