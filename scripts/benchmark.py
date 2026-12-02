"""Measure repeatable workloads using generated records and bytes."""

import argparse
import json
import sys
import tracemalloc
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from sqlalchemy import insert
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.database.schema import initialize_schema
from app.database.session import sqlite_engine
from app.models.records import Analysis, Case, new_id
from app.services.dashboard import dashboard_snapshot
from app.services.evidence_storage import AcquisitionWriter, CHUNK_SIZE, stream_hash
from app.services.timeline import timeline_page


def measure(operation, repeats=5):
    samples = []
    for _ in range(repeats):
        start = perf_counter()
        operation()
        samples.append(perf_counter() - start)
    tracemalloc.start()
    try:
        operation()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {"median_ms": round(median(samples) * 1000, 2), "python_peak_mib": round(peak / 1024**2, 2)}


def seed(engine):
    case_id = new_id()
    start = datetime.now(UTC) - timedelta(days=2)
    payload = json.dumps({
        "kind": "evtx",
        "rows": [{"kind": "Event log", "item": f"Synthetic event {i}", "timestamp": start.isoformat(),
                  "details": {"log": "Synthetic fixture", "event_id": i}} for i in range(38)],
    })
    big_result = json.dumps({"sample": "x" * (2 * 1024**2)})
    with Session(engine) as session, session.begin():
        session.add(Case(id=case_id, number="FF-BENCH", name="Synthetic performance case",
                         investigation_date=date.today(), investigator="Benchmark"))
        session.flush()
        session.execute(insert(Analysis), [
            {"case_id": case_id, "name": "Synthetic source", "module": "windows", "status": "completed",
             "created_at": start + timedelta(seconds=i), "finished_at": start + timedelta(seconds=i),
             "result": payload if i >= 5500 else None}
            for i in range(6000)
        ])
        session.execute(insert(Analysis), [
            {"case_id": case_id, "name": "Synthetic analysis payload", "module": "yara", "status": "completed",
             "created_at": start + timedelta(seconds=6000 + i), "finished_at": start + timedelta(seconds=6000 + i),
             "result": big_result}
            for i in range(5)
        ])
    return case_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file-mib", type=int, default=128, choices=range(1, 513), metavar="1..512")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="forensicflow-benchmark-") as temporary:
        storage = Path(temporary)
        engine = sqlite_engine(storage / "benchmark.sqlite3")
        try:
            initialize_schema(engine)
            case_id = seed(engine)

            def dashboard():
                with Session(engine) as session:
                    assert dashboard_snapshot(session, 7).counts.completed_analyses == 6005

            def timeline():
                with Session(engine) as session:
                    result = timeline_page(session, case_id, limit=50)
                    assert result.total == 19000 and len(result.rows) == 50

            chunk = b"F" * CHUNK_SIZE

            def acquisition_and_verification():
                writer = AcquisitionWriter(storage, args.file_mib * CHUNK_SIZE)
                try:
                    writer.open()
                    for _ in range(args.file_mib):
                        writer.write(chunk)
                    acquired = writer.finish()
                    with writer.paths[1].open("rb") as source:
                        assert acquired == stream_hash(source, ("sha256", "md5"))
                finally:
                    writer.close()

            results = {
                "dashboard_6005_analyses": measure(dashboard),
                "timeline_19000_events": measure(timeline),
                f"acquisition_and_verification_{args.file_mib}_mib": measure(acquisition_and_verification, repeats=3),
            }
            print(json.dumps(results, indent=2))
        finally:
            engine.dispose()


if __name__ == "__main__":
    main()
