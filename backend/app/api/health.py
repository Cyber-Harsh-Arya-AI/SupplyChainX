from fastapi import APIRouter

router = APIRouter()


@router.get("/health", tags=["health"])
async def health() -> dict[str, str]:
    """Process liveness endpoint; Compose separately checks Postgres and Redis."""
    return {"status": "ok", "service": "api"}
