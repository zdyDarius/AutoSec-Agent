FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY autosec ./autosec
COPY sql ./sql
RUN pip install .

RUN mkdir -p /app/var/projects /app/var/sandboxes /app/var/artifacts
EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --retries=5 \
  CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

CMD ["uvicorn", "autosec.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
