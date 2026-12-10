"""AutoSec-Agent FastAPI 入口。"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from autosec.api import auth, dashboard, projects, reports, system, tasks
from autosec.config import BASE_DIR, settings
from autosec.db import dispose_db, init_db
from autosec.services.runner import recover_orphan_tasks
from autosec.services.task_logs import bus, log_writer

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await bus.start()
    log_writer.start()
    if settings.execution_mode == "local":
        recovered = await recover_orphan_tasks()
        if recovered:
            logger.warning("启动时回收 %d 个中断任务并标记为 failed", recovered)
    logger.info(
        "AutoSec-Agent 启动：db=%s sandbox_mode=%s execution_mode=%s llm=%s",
        settings.database_url.split("://", 1)[0],
        settings.sandbox_mode,
        settings.execution_mode,
        "enabled" if settings.llm_available else "offline-fallback",
    )
    yield
    await log_writer.stop()
    await bus.close()
    await dispose_db()


app = FastAPI(
    title="AutoSec-Agent API",
    version="1.0.0",
    description="自动化安全评估系统：多智能体协同 + 安全沙箱 + 无损 PoC 验证",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

for router in (
    auth.router,
    dashboard.router,
    projects.router,
    tasks.router,
    reports.router,
    system.router,
):
    app.include_router(router, prefix=settings.api_prefix)


@app.get(f"{settings.api_prefix}/health", tags=["system"])
async def health() -> dict:
    return {
        "status": "ok",
        "app": settings.app_name,
        "sandbox_mode": settings.sandbox_mode,
        "execution_mode": settings.execution_mode,
        "llm": settings.llm_available,
    }


# ---- 单机演示：如已构建前端，直接由 FastAPI 托管 SPA ----
_DIST = BASE_DIR / "frontend" / "dist"
if _DIST.is_dir():
    app.mount("/assets", StaticFiles(directory=_DIST / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str):
        if full_path.startswith(settings.api_prefix.lstrip("/")):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        candidate = (_DIST / full_path).resolve()
        if candidate.is_file() and _DIST.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(_DIST / "index.html")


if __name__ == "__main__":
    import uvicorn

    # 用法：cd backend && python -m autosec.main
    uvicorn.run(
        "autosec.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.reload,
        workers=settings.workers,
    )
