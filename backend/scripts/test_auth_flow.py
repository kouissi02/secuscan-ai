from __future__ import annotations

import asyncio
import os
from uuid import uuid4

import httpx


API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000")


def _raise_for_status(response: httpx.Response, step: str) -> None:
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(
            f"Auth smoke test failed during {step}: "
            f"status={response.status_code} body={response.text}"
        ) from exc


async def main() -> None:
    email = f"auth-check-{uuid4().hex}@example.com"
    password = "CorrectHorseBatteryStaple42"

    async with httpx.AsyncClient(base_url=f"{API_BASE_URL}/api/v1", timeout=15) as client:
        register = await client.post(
            "/auth/register",
            json={
                "email": email,
                "password": password,
                "full_name": "Auth Check",
            },
        )
        _raise_for_status(register, "register")

        login = await client.post(
            "/auth/login",
            data={"username": email, "password": password},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        _raise_for_status(login, "login")

        token = login.json()["access_token"]
        me = await client.get("/users/me", headers={"Authorization": f"Bearer {token}"})
        _raise_for_status(me, "users/me")

    print(f"Auth flow passed for {email}")


if __name__ == "__main__":
    asyncio.run(main())
