import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]


def data_directory() -> Path:
    return Path(os.environ.get("FORENSICFLOW_DATA_DIR", PROJECT_ROOT / "data")).expanduser().resolve()
