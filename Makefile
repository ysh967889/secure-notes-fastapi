.PHONY: install test lint format build up down smoke security-local migrate bootstrap-admin

PY ?= python3
IMAGE ?= secure-note-vault:local
BASE_URL ?= http://127.0.0.1:8000

install:
	$(PY) -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt

test:
	pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85

lint:
	ruff check . && ruff format --check .

format:
	ruff format . && ruff check . --fix

build:
	docker build -t $(IMAGE) .

up:
	docker compose up --build -d

down:
	docker compose down

migrate:
	alembic upgrade head

bootstrap-admin:
	$(PY) scripts/bootstrap_admin.py

smoke:
	./scripts/smoke_test.sh $(BASE_URL)

# Local equivalents of the CI security gates (needs: gitleaks, semgrep, trivy, docker).
security-local: build
	gitleaks detect --source . --config .gitleaks.toml --redact -v
	semgrep scan --config p/python --config p/owasp-top-ten --config p/dockerfile --error --metrics=off
	trivy image --severity CRITICAL,HIGH --ignore-unfixed --vuln-type os,library --exit-code 1 $(IMAGE)
	trivy config --severity CRITICAL,HIGH --exit-code 1 .
