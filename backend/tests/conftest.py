from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TEST_ROOT = Path(tempfile.mkdtemp(prefix="autosec-test-"))
os.environ.setdefault("AUTOSEC_DATABASE_URL", f"sqlite+aiosqlite:///{_TEST_ROOT / 'test.db'}")
os.environ.setdefault("AUTOSEC_WORK_ROOT", str(_TEST_ROOT))
os.environ.setdefault("AUTOSEC_PROJECT_ROOT", str(_TEST_ROOT / "projects"))
os.environ.setdefault("AUTOSEC_SANDBOX_ROOT", str(_TEST_ROOT / "sandboxes"))
os.environ.setdefault("AUTOSEC_ARTIFACT_ROOT", str(_TEST_ROOT / "artifacts"))
os.environ.setdefault("AUTOSEC_EXECUTION_MODE", "local")
os.environ.setdefault("AUTOSEC_SANDBOX_MODE", "local")
os.environ.setdefault("AUTOSEC_LLM_ENABLED", "false")

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402


@pytest.fixture(scope="session")
def test_root() -> Path:
    return _TEST_ROOT


@pytest_asyncio.fixture
async def client():
    from autosec.db import init_db
    from autosec.main import app

    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


@pytest_asyncio.fixture
async def engineer_token(client: AsyncClient) -> str:
    response = await client.post(
        "/api/v1/auth/login", json={"username": "engineer", "password": "engineer123"}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest_asyncio.fixture
async def admin_token(client: AsyncClient) -> str:
    response = await client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "admin123"}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


@pytest.fixture
def auth_headers(engineer_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {engineer_token}"}
