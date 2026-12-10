"""项目启动入口。

用法（推荐）：
    cd backend
    .venv/bin/python main.py

等价的 uvicorn CLI：
    .venv/bin/uvicorn autosec.main:app --host 127.0.0.1 --port 8000

配置来自 `backend/.env` 或环境变量：
    AUTOSEC_HOST / AUTOSEC_PORT / AUTOSEC_RELOAD / AUTOSEC_WORKERS
"""

from __future__ import annotations

import uvicorn

from autosec.config import settings


def main() -> None:
    uvicorn.run(
        "autosec.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.reload,
        workers=settings.workers if not settings.reload else 1,
        log_level="debug" if settings.debug else "info",
    )


if __name__ == "__main__":
    main()
