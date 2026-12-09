import json
import logging
from datetime import UTC, datetime

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.ingestion import router as ingestion_router
from app.api.lifecycle import router as lifecycle_router
from app.api.projects import router as projects_router
from app.api.scanning import router as scanning_router
from app.api.routes import router as auth_router
from app.core.config import get_settings
from app.middleware import RequestBodyLimitMiddleware

settings = get_settings()


class JsonLogFormatter(logging.Formatter):
    """Format container logs as one JSON document per line."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, separators=(",", ":"), ensure_ascii=False)


handler = logging.StreamHandler()
handler.setFormatter(JsonLogFormatter())
logging.basicConfig(
    level=settings.log_level.upper(),
    handlers=[handler],
    force=True,
)

app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Software supply chain risk intelligence platform",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.parsed_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type"],
)
app.add_middleware(
    RequestBodyLimitMiddleware,
    max_bytes=settings.max_upload_bytes + 1024 * 1024,
)
app.include_router(health_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(projects_router, prefix="/api/v1")
app.include_router(ingestion_router, prefix="/api/v1")
app.include_router(lifecycle_router, prefix="/api/v1")
app.include_router(scanning_router, prefix="/api/v1")
