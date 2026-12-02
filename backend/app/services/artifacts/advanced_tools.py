from importlib.util import find_spec
import os
from pathlib import Path
import shutil


def volatility_command(python):
    if find_spec("volatility3") is not None:
        return [python, "-I", "-c", "import sys; sys.argv[0] = 'vol'; from volatility3.cli import main; main()"]
    executable = shutil.which("vol") or shutil.which("volatility3")
    return [executable] if executable else None


def advanced_capabilities():
    return {
        "disk": find_spec("pytsk3") is not None,
        "ewf": find_spec("dissect.evidence") is not None if find_spec("dissect") is not None else False,
        "memory": find_spec("volatility3") is not None or bool(shutil.which("vol") or shutil.which("volatility3")),
        "yara": find_spec("yara") is not None,
        "memory_symbols": configured_symbols() is not None,
    }


def configured_symbols():
    path = os.environ.get("FORENSICFLOW_VOLATILITY_SYMBOLS")
    return Path(path).expanduser().resolve() if path and Path(path).expanduser().is_dir() else None
