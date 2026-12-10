PY := backend/.venv/bin/python
PIP := backend/.venv/bin/pip
UV := uv

.PHONY: install install-backend install-frontend dev-backend dev-frontend worker build test demo compose-up compose-down

install: install-backend install-frontend

install-backend:
	cd backend && $(UV) venv --python 3.13 .venv
	cd backend && $(UV) pip install -e ".[test]"

install-frontend:
	cd frontend && npm install

dev-backend:
	cd backend && .venv/bin/python main.py

worker:
	cd backend && .venv/bin/celery -A autosec.worker.celery_app worker --loglevel=INFO --concurrency=2

dev-frontend:
	cd frontend && npm run dev

build:
	cd frontend && npm run build

test:
	cd backend && .venv/bin/pytest -q

demo:
	$(PY) scripts/run_demo.py

compose-up:
	cd deploy && docker compose up -d --build

compose-down:
	cd deploy && docker compose down
