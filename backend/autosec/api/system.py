"""系统配置（仅管理员）。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.deps import get_db, require_roles
from autosec.models import SystemConfig
from autosec.schemas import SystemConfigOut, SystemConfigUpdate

router = APIRouter(prefix="/system", tags=["system"])


async def _get_config(session: AsyncSession) -> SystemConfig:
    config = (
        await session.execute(select(SystemConfig).order_by(SystemConfig.id).limit(1))
    ).scalar_one_or_none()
    if config is None:
        config = SystemConfig(
            sandbox_images={"default": "dataagent-sandbox:latest"},
            task_timeout_sec=900,
            max_concurrent_tasks=3,
            llm_provider_config={},
        )
        session.add(config)
        await session.commit()
    return config


@router.get("/configs", response_model=SystemConfigOut)
async def get_configs(
    session: AsyncSession = Depends(get_db),
    _admin=Depends(require_roles("admin")),
) -> SystemConfigOut:
    return SystemConfigOut.model_validate(await _get_config(session))


@router.put("/configs", response_model=SystemConfigOut)
async def update_configs(
    payload: SystemConfigUpdate,
    session: AsyncSession = Depends(get_db),
    _admin=Depends(require_roles("admin")),
) -> SystemConfigOut:
    config = await _get_config(session)
    updates = payload.model_dump(exclude_none=True)
    for key, value in updates.items():
        setattr(config, key, value)
    await session.commit()
    await session.refresh(config)
    return SystemConfigOut.model_validate(config)
