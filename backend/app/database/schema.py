from sqlalchemy.engine import Engine

from app.models.records import Analysis, Base

SCHEMA_VERSION = 3


def initialize_schema(engine: Engine) -> None:
    with engine.begin() as connection:
        # Acquire the SQLite write lock before inspecting or updating the schema version.
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
        if version > SCHEMA_VERSION:
            raise RuntimeError("The database was created by a newer FORENSICFLOW version")
        if version < 2:
            Base.metadata.create_all(connection)
            for action in ("UPDATE", "DELETE"):
                connection.exec_driver_sql(
                    f"CREATE TRIGGER IF NOT EXISTS custody_no_{action.lower()} "
                    f"BEFORE {action} ON custody_events BEGIN "
                    "SELECT RAISE(ABORT, 'Custody records are append-only'); END"
                )
            connection.exec_driver_sql(
                "CREATE TRIGGER IF NOT EXISTS custody_no_replace BEFORE INSERT ON custody_events "
                "WHEN EXISTS (SELECT 1 FROM custody_events WHERE id = NEW.id OR "
                "(evidence_id = NEW.evidence_id AND sequence = NEW.sequence)) BEGIN "
                "SELECT RAISE(ABORT, 'Custody records are append-only'); END"
            )
        if version < 3:
            for index in Analysis.__table__.indexes:
                if index.name in {"ix_analyses_case_recent", "ix_analyses_status_finished"}:
                    index.create(connection, checkfirst=True)
            connection.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION}")
