import hmac
import os
import secrets
from collections import deque
from threading import Lock
from time import monotonic

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import DatabaseSession
from app.services.investigations import log_activity

COOKIE = "forensicflow_session"
SESSION_SECONDS = 8 * 60 * 60
MAX_SESSIONS = 32
PUBLIC_API = {"/api/auth/session", "/api/auth/login", "/api/launcher"}
router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class Sessions:
    def __init__(self):
        password = os.environ.get("FORENSICFLOW_ADMIN_PASSWORD", "admin")
        if not 1 <= len(password) <= 256:
            raise ValueError("FORENSICFLOW_ADMIN_PASSWORD must have 1 to 256 characters")
        self.password = password.encode("utf-8")
        self.tokens: dict[str, float] = {}
        self.failures: deque[float] = deque()
        self.lock = Lock()

    def active(self, token: str | None) -> bool:
        if not token:
            return False
        with self.lock:
            return self.tokens.get(token, 0) > monotonic()

    def revoke(self, token: str | None) -> bool:
        with self.lock:
            expires = self.tokens.pop(token, None) if token else None
            return expires is not None and expires > monotonic()

    def login(self, payload: Credentials, previous: str | None) -> str:
        now = monotonic()
        username_matches = hmac.compare_digest(payload.username.encode("utf-8"), b"admin")
        password_matches = hmac.compare_digest(payload.password.encode("utf-8"), self.password)
        with self.lock:
            while self.failures and self.failures[0] <= now - 60:
                self.failures.popleft()
            if len(self.failures) >= 12:
                raise HTTPException(429, "Too many sign-in attempts. Try again in a minute.", headers={"Retry-After": "60"})
            if not (username_matches and password_matches):
                self.failures.append(now)
                raise HTTPException(401, "Incorrect username or password.")
            self.tokens = {token: expires for token, expires in self.tokens.items()
                           if expires > now and token != previous}
            if len(self.tokens) >= MAX_SESSIONS:
                self.tokens.pop(next(iter(self.tokens)))
            token = secrets.token_urlsafe(32)
            self.tokens[token] = now + SESSION_SECONDS
            return token


@router.get("/session")
def session(request: Request):
    active = request.app.state.sessions.active(request.cookies.get(COOKIE))
    return {"authenticated": active, "username": "admin" if active else None}


@router.post("/login")
def login(payload: Credentials, request: Request, response: Response, database: DatabaseSession):
    sessions = request.app.state.sessions
    try:
        token = sessions.login(payload, request.cookies.get(COOKIE))
    except HTTPException as error:
        if error.status_code == 401:
            with database.begin():
                log_activity(database, "Sign-in rejected", "failed", None)
        raise
    try:
        with database.begin():
            log_activity(database, "Signed in", "success", None)
    except SQLAlchemyError:
        sessions.revoke(token)
        raise
    response.set_cookie(COOKIE, token, path="/api", max_age=SESSION_SECONDS, httponly=True,
                        samesite="strict", secure=request.url.scheme == "https")
    return {"authenticated": True, "username": "admin"}


@router.post("/logout", status_code=204, response_class=Response)
def logout(request: Request, response: Response, database: DatabaseSession):
    if request.app.state.sessions.revoke(request.cookies.get(COOKIE)):
        with database.begin():
            log_activity(database, "Signed out", "success", None)
    response.delete_cookie(COOKIE, path="/api", httponly=True, samesite="strict",
                           secure=request.url.scheme == "https")
