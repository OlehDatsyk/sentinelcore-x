"""FastAPI application: middleware, error handling, routers and static frontend serving."""
from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from . import __version__
from .config import get_settings
from .database import SessionLocal
from .routers import ai, auth, dashboard, events, incidents, integrations, intel, logs, reports, workspace
from .security import client_ip, enforce_rate_limit
from .services import worker
from .services.seed import ensure_demo_account, refresh_demo_timelines

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("sentinelcore")
settings = get_settings()

API_PREFIX = "/api/v1"
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; "
       "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
CSRF_EXEMPT = {f"{API_PREFIX}/ingest/events"}  # token-authenticated, sends no cookie


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if settings.environment != "test":
        recovered = worker.recover_interrupted_uploads()
        if recovered:
            logger.warning("Marked %d interrupted uploads as failed.", recovered)
        ensure_demo_account()
        refresh_demo_timelines()
        worker.run_maintenance()
        worker.start_maintenance()
    yield
    worker.shutdown()


is_production = settings.environment == "production"
app = FastAPI(title="SentinelCore AI API", version=__version__, lifespan=lifespan,
              docs_url=None if is_production else "/api/docs", redoc_url=None, openapi_url=None if is_production else "/api/openapi.json")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    request_id = uuid.uuid4().hex[:12]
    path = request.url.path
    try:
        if path.startswith("/api/"):
            enforce_rate_limit(f"global:{client_ip(request)}", 1200, 60)
            # A custom header cannot be sent cross-site without a CORS preflight, which is
            # refused for unknown origins. Together with SameSite cookies this blocks CSRF.
            if request.method not in SAFE_METHODS and path not in CSRF_EXEMPT and request.headers.get("x-sentinelcore-client") != "web":
                return JSONResponse({"detail": "Missing required client header."}, status_code=403)
            limit = settings.max_upload_bytes + 1024 * 1024 if path.endswith("/logs/uploads") else 2 * 1024 * 1024
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > limit:
                return JSONResponse({"detail": "The request body is too large."}, status_code=413)
        response = await call_next(request)
    except HTTPException as exc:
        response = JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
    except Exception:  # noqa: BLE001 - details go to the log, never to the client
        logger.exception("Unhandled error request_id=%s path=%s", request_id, path)
        response = JSONResponse({"detail": "An internal error occurred.", "request_id": request_id}, status_code=500)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if not path.startswith("/api/docs"):  # Swagger UI loads from a CDN, and is off in production
        response.headers["Content-Security-Policy"] = CSP
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.add_middleware(
    CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Content-Type", "X-SentinelCore-Client"], max_age=600,
)


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Report which field failed without echoing the submitted value, which may be a password."""
    errors = []
    for error in exc.errors():
        location = [str(part) for part in error.get("loc", []) if part != "body"]
        errors.append({"field": ".".join(location), "message": str(error.get("msg", "Invalid value")).removeprefix("Value error, ")})
    first = errors[0] if errors else {"field": "", "message": "Invalid request."}
    detail = f"{first['field']}: {first['message']}" if first["field"] else first["message"]
    return JSONResponse({"detail": detail, "errors": errors}, status_code=422)


@app.get("/healthz", tags=["system"])
def healthz() -> JSONResponse:
    """Unauthenticated probe for load balancers. It reveals only up or down."""
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        return JSONResponse({"status": "ok"})
    except SQLAlchemyError:
        return JSONResponse({"status": "unavailable"}, status_code=503)
    finally:
        db.close()


for module in (auth, workspace, dashboard, events, logs, incidents, intel, ai, reports, integrations):
    app.include_router(module.router, prefix=API_PREFIX)


@app.api_route(API_PREFIX + "/{_rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def unknown_api_route(_rest: str) -> JSONResponse:
    return JSONResponse({"detail": "Not found."}, status_code=404)


dist = settings.frontend_dist
if (dist / "index.html").is_file():
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{_path:path}", include_in_schema=False)
    def spa(_path: str) -> FileResponse:
        """Serve index.html for client-side routes. Only one fixed file is ever returned here."""
        if _path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found.")
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-cache"})
