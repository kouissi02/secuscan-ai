from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_db
from app.api.v1.routes import scans as scan_routes
from app.db.base import Base
from app.main import app


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest_asyncio.fixture
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_register_login_and_me(client: AsyncClient) -> None:
    email = f"analyst-{uuid4().hex}@example.com"
    password = "CorrectHorseBatteryStaple42"

    register_response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "Security Analyst",
        },
    )
    assert register_response.status_code == 201
    assert register_response.json()["email"] == email

    duplicate_response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "Security Analyst",
        },
    )
    assert duplicate_response.status_code == 409

    login_response = await client.post(
        "/api/v1/auth/login",
        data={"username": email, "password": password},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert login_response.status_code == 200
    token = login_response.json()["access_token"]
    assert token

    me_response = await client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_response.status_code == 200
    assert me_response.json()["email"] == email


@pytest.mark.asyncio
async def test_login_rejects_bad_password(client: AsyncClient) -> None:
    email = f"analyst-{uuid4().hex}@example.com"

    await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "CorrectHorseBatteryStaple42",
            "full_name": "Security Analyst",
        },
    )

    login_response = await client.post(
        "/api/v1/auth/login",
        data={"username": email, "password": "incorrect-password"},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert login_response.status_code == 401


@pytest.mark.asyncio
async def test_run_safe_scan_persists_and_returns_results(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    email = f"analyst-{uuid4().hex}@example.com"
    password = "CorrectHorseBatteryStaple42"
    expected_results = {
        "target": {"url": "https://example.com"},
        "scan_type": "safe_passive",
        "modules": [{"module": "headers", "status": "completed"}],
        "summary": {"findings_count": 0, "highest_severity": "info"},
    }

    async def fake_safe_scan(target: str) -> dict:
        assert target == "https://example.com"
        return expected_results

    monkeypatch.setattr(scan_routes, "run_safe_passive_scan", fake_safe_scan)

    await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "Security Analyst",
        },
    )
    login_response = await client.post(
        "/api/v1/auth/login",
        data={"username": email, "password": password},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    token = login_response.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    create_response = await client.post(
        "/api/v1/scans",
        json={"name": "Passive scan", "target": "https://example.com"},
        headers=headers,
    )
    assert create_response.status_code == 201
    scan_id = create_response.json()["id"]

    run_response = await client.post(f"/api/v1/scans/{scan_id}/run-safe", headers=headers)
    assert run_response.status_code == 200
    run_body = run_response.json()
    assert run_body["results"] == expected_results
    assert run_body["scan"]["status"] == "completed"
    assert run_body["scan"]["results"] == expected_results

    get_response = await client.get(f"/api/v1/scans/{scan_id}", headers=headers)
    assert get_response.status_code == 200
    assert get_response.json()["results"] == expected_results

    list_response = await client.get("/api/v1/scans", headers=headers)
    assert list_response.status_code == 200
    assert list_response.json()[0]["results"] == expected_results

    pdf_response = await client.get(f"/api/v1/scans/{scan_id}/report.pdf", headers=headers)
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"
    assert pdf_response.content.startswith(b"%PDF")

    schedule_response = await client.post(
        "/api/v1/scans/schedules",
        json={
            "name": "Weekly passive review",
            "target": "https://example.com",
            "frequency": "weekly",
        },
        headers=headers,
    )
    assert schedule_response.status_code == 201
    assert schedule_response.json()["frequency"] == "weekly"

    schedules_response = await client.get("/api/v1/scans/schedules", headers=headers)
    assert schedules_response.status_code == 200
    assert schedules_response.json()[0]["target"] == "https://example.com"
