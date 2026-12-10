from __future__ import annotations

import io
import zipfile

import pytest
from httpx import AsyncClient

from autosec.api import projects as projects_module


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.asyncio
async def test_login_and_me(client: AsyncClient):
    response = await client.post(
        "/api/v1/auth/login", json={"username": "engineer", "password": "engineer123"}
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["user"]["role"] == "security_engineer"
    me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {payload['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["username"] == "engineer"


@pytest.mark.asyncio
async def test_login_rejects_bad_password(client: AsyncClient):
    response = await client.post(
        "/api/v1/auth/login", json={"username": "engineer", "password": "wrong"}
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_protected_route_requires_token(client: AsyncClient):
    response = await client.get("/api/v1/dashboard/stats")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_dashboard_stats(client: AsyncClient, auth_headers):
    response = await client.get("/api/v1/dashboard/stats", headers=auth_headers)
    assert response.status_code == 200
    payload = response.json()
    assert "project_count" in payload
    assert "risk_distribution" in payload
    assert "category_severity" in payload


@pytest.mark.asyncio
async def test_create_project_and_read_file(client: AsyncClient, auth_headers, monkeypatch):
    monkeypatch.setattr(projects_module, "submit_assessment", lambda _task_id: "local")
    archive = _zip(
        {
            "demo/package.json": b'{"name":"demo","dependencies":{"express":"^4.0.0"}}',
            "demo/server.js": b"const app = require('express')();\napp.listen(3000);\n",
        }
    )
    response = await client.post(
        "/api/v1/projects",
        headers=auth_headers,
        data={"name": "演示工程", "source_type": "archive"},
        files={"file": ("demo.zip", archive, "application/zip")},
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    project_id = payload["project_id"]
    task_id = payload["task_id"]

    listing = await client.get("/api/v1/projects", headers=auth_headers)
    assert listing.status_code == 200
    assert listing.json()["total"] >= 1

    file_response = await client.get(
        f"/api/v1/projects/{project_id}/file",
        headers=auth_headers,
        params={"path": "server.js"},
    )
    assert file_response.status_code == 200
    assert "express" in file_response.json()["content"]

    trajectory = await client.get(
        f"/api/v1/projects/{project_id}/file",
        headers=auth_headers,
        params={"path": "../../etc/passwd"},
    )
    assert trajectory.status_code == 400

    archive_response = await client.get(
        f"/api/v1/projects/{project_id}/archive", headers=auth_headers
    )
    assert archive_response.status_code == 200
    assert archive_response.content[:2] == b"PK"

    detail = await client.get(f"/api/v1/tasks/{task_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["task"]["status"] == "created"


@pytest.mark.asyncio
async def test_developer_cannot_create_project(client: AsyncClient):
    login = await client.post(
        "/api/v1/auth/login", json={"username": "developer", "password": "dev123"}
    )
    token = login.json()["access_token"]
    archive = _zip({"a/server.js": b"app.listen(3000)"})
    response = await client.post(
        "/api/v1/projects",
        headers={"Authorization": f"Bearer {token}"},
        data={"name": "nope", "source_type": "archive"},
        files={"file": ("a.zip", archive, "application/zip")},
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_system_config_rbac(client: AsyncClient, auth_headers, admin_token):
    denied = await client.get("/api/v1/system/configs", headers=auth_headers)
    assert denied.status_code == 403
    allowed = await client.get(
        "/api/v1/system/configs", headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert allowed.status_code == 200
    updated = await client.put(
        "/api/v1/system/configs",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"task_timeout_sec": 1200},
    )
    assert updated.status_code == 200
    assert updated.json()["task_timeout_sec"] == 1200


@pytest.mark.asyncio
async def test_stop_task(client: AsyncClient, auth_headers, monkeypatch):
    monkeypatch.setattr(projects_module, "submit_assessment", lambda _task_id: "local")
    archive = _zip({"b/server.js": b"app.listen(3000)"})
    created = await client.post(
        "/api/v1/projects",
        headers=auth_headers,
        data={"name": "停止测试", "source_type": "archive"},
        files={"file": ("b.zip", archive, "application/zip")},
    )
    task_id = created.json()["task_id"]
    stopped = await client.post(f"/api/v1/tasks/{task_id}/stop", headers=auth_headers)
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"
