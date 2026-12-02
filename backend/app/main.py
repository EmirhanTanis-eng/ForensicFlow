import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.routes import router
from app.api.auth import COOKIE, PUBLIC_API, Sessions, router as auth_router
from app.api.artifacts import router as artifacts_router
from app.api.advanced import router as advanced_router
from app.api.review import router as review_router
from app.api.workspace import router as workspace_router
from app.core.config import data_directory
from app.database.schema import initialize_schema
from app.database.session import sqlite_engine
from app.services.evidence_storage import DEFAULT_MAX_BYTES

logger = logging.getLogger("uvicorn.error").getChild("forensicflow")


def create_app(storage: Path | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI):
        directory = storage.resolve() if storage is not None else data_directory()
        directory.mkdir(parents=True, exist_ok=True)
        upload_limit = int(os.environ.get("FORENSICFLOW_MAX_UPLOAD_BYTES", DEFAULT_MAX_BYTES))
        if not 1 <= upload_limit <= 1024**4:
            raise ValueError("FORENSICFLOW_MAX_UPLOAD_BYTES must be between 1 byte and 1 TiB")
        application.state.sessions = Sessions()
        engine = sqlite_engine(directory / "forensicflow.sqlite3")
        application.state.engine = engine
        application.state.storage = directory
        application.state.upload_limit = upload_limit
        application.state.upload_slots = asyncio.Semaphore(2)
        application.state.analysis_slots = BoundedSemaphore(2)
        try:
            initialize_schema(engine)
            logger.info("FORENSICFLOW database initialized")
            yield
        finally:
            engine.dispose()

    application = FastAPI(title="FORENSICFLOW", version="0.6.0", lifespan=lifespan)
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    application.include_router(auth_router)
    application.include_router(router)
    application.include_router(workspace_router)
    application.include_router(artifacts_router)
    application.include_router(advanced_router)
    application.include_router(review_router)

    if frontend := os.environ.get("FORENSICFLOW_FRONTEND_DIR"):
        frontend_dir = Path(frontend).resolve()
        if not (frontend_dir / "index.html").is_file():
            raise RuntimeError("Build the frontend before starting the launcher.")

        @application.get("/api/launcher", include_in_schema=False)
        def launcher_status():
            return {"instance": os.environ.get("FORENSICFLOW_LAUNCHER_ID"), "pid": os.getpid(), "login": True}

        application.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")

    @application.middleware("http")
    async def local_writes(request: Request, call_next):
        path = request.url.path.rstrip("/")
        api = path.startswith("/api/")
        origin = request.headers.get("origin")
        if request.method in {"POST", "PUT", "DELETE"} and origin is not None:
            try:
                source = urlsplit(origin)
                allowed = source.scheme == request.url.scheme and source.netloc == request.url.netloc
            except ValueError:
                allowed = False
            if not allowed:
                return JSONResponse(status_code=403, content={"detail": "Only local browser origins can change this workspace."})
        if api and path not in PUBLIC_API and not request.app.state.sessions.active(request.cookies.get(COOKIE)):
            return JSONResponse(status_code=401, content={"detail": "Sign in to continue."},
                                headers={"Cache-Control": "no-store"})
        response = await call_next(request)
        if api:
            response.headers["Cache-Control"] = "no-store"
        return response

    @application.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _error: SQLAlchemyError):
        logger.error("FORENSICFLOW database operation failed")
        return JSONResponse(status_code=503, content={"detail": "Database is unavailable."})

    return application


app = create_app()
