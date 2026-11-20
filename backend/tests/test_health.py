import asyncio

import httpx

from app.main import app


def test_health_endpoint_reports_api_liveness() -> None:
    async def make_request() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.get("/api/v1/health")

    response = asyncio.run(make_request())
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "api"}
