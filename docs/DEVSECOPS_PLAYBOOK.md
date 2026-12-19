# DevSecOps Playbook

## 1. Local verification (MacBook Air + OrbStack, zsh)

```bash
cd secure-note-vault-devsecops
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
ruff check . && ruff format --check .
pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85

cp .env.example .env
sed -i '' "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 32)|" .env   # set POSTGRES_PASSWORD too
docker compose up --build -d                  # migrations run automatically at start
docker compose exec api alembic upgrade head  # (idempotent) explicit migration
docker compose exec api python scripts/bootstrap_admin.py
./scripts/smoke_test.sh http://127.0.0.1:8000

# Local security gates (brew install gitleaks trivy; pipx install semgrep)
gitleaks detect --source . --config .gitleaks.toml --redact -v
semgrep scan --config p/python --config p/owasp-top-ten --config p/dockerfile --error --metrics=off
trivy image --severity CRITICAL,HIGH --ignore-unfixed --vuln-type os,library secure-note-vault:local
trivy config --severity CRITICAL,HIGH .
docker compose down
```

## 2. Supabase Session pooler + Render checklist

1. Supabase: New project → **Connect** → *Session pooler* → copy URI (`postgres.<PROJECT-REF>` user, port 5432).
2. Append `?sslmode=require`. The app converts `postgres://` / `postgresql://` to `postgresql+psycopg://` itself.
3. Render: New → Web Service → connect GitHub repo → Runtime **Docker** → Instance **Free**.
4. Env vars: `DATABASE_URL`, `JWT_SECRET` (`openssl rand -hex 32`), `CORS_ORIGINS`, `ENVIRONMENT=production`, `ENABLE_DOCS=true`.
5. Settings → **Auto-Deploy: Off**. Copy *Deploy Hook* URL.
6. GitHub → Settings → Secrets and variables → Actions → new secret `RENDER_DEPLOY_HOOK_URL`.
7. GitHub → Settings → Environments → `production` (optional: required reviewers). The deploy job targets it.
8. Branch protection on `main`: require the 4 checks (`Lint & Test`, `Secret scan (Gitleaks)`, `SAST (Semgrep CE)`, `Docker build & Trivy`).
9. After first deploy: Render Shell → `ADMIN_EMAIL=... ADMIN_PASSWORD=... python scripts/bootstrap_admin.py`, then `./scripts/smoke_test.sh https://<service>.onrender.com`.

## 3. Proof-shot demo (2 PRs)

### PR #1 - intentional failures (branch `demo/insecure`)

**a) Fake secret (Gitleaks)** - `app/demo_secret.py`:

```python
GITHUB_TOKEN = "ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d"  # FAKE demo value, not a real token
```
Matches the GitHub PAT pattern but is randomly generated and invalid. (If GitHub push protection objects,
swap it for any other fake high-entropy provider-pattern string.)

**b) Semgrep finding** - `app/demo_eval.py`:

```python
def calculate(expression: str):
    return eval(expression)  # intentionally unsafe: user-controlled eval
```

**c) Vulnerable dependency (Trivy)** - append to `requirements.txt`:

```
urllib3==1.26.4
```
(pure-Python wheel with known fixed HIGH CVEs, so `ignore-unfixed` still reports it).

Push the branch and open a PR to `main`. Expected: Gitleaks and Semgrep jobs fail, `docker-build-and-trivy`
is skipped (it `needs` them) and `deploy-render` never runs. Screenshot the PR checks list ->
`docs/images/pr1-failing-gates.png`.
To capture the **Trivy** failure on its own, first push a commit with only the `urllib3` pin (scans pass, Trivy fails),
then add the secret and `eval` commits. Locally: `trivy image ...` shows the same finding.

### PR #2 - fix

```bash
git rm app/demo_secret.py app/demo_eval.py
sed -i '' '/^urllib3==1.26.4$/d' requirements.txt
git commit -am "fix: remove demo secret, eval and vulnerable dependency" && git push
```
Merge once all 4 gates are green; the push-to-`main` run triggers Render. Screenshot the green run including the
`Deploy to Render` job -> `docs/images/pr2-all-green.png`.

**Attach to README:** (1) PR #1 red checks / blocked merge, (2) PR #2 all-green run including the Render deploy job.
The demo token is fake and invalid; if you ever commit a real secret, rotate it immediately (removing it from
git history is not enough).

## 4. Resume bullets (BCA Cloud & DevOps intern)

- Engineered a FastAPI/PostgreSQL note-vault API with JWT auth, Argon2id hashing and admin/viewer RBAC, enforcing IDOR/BOLA protections verified by [N] automated tests at [X]% coverage.
- Built a gated GitHub Actions DevSecOps pipeline (Ruff, pytest, Gitleaks, Semgrep, Trivy) that blocked [N] seeded secret/SAST/CVE findings before deployment to Render.
- Hardened delivery with a multi-stage non-root Docker image (UID 10001, [N] HIGH/CRITICAL CVEs remaining) and Prometheus `/metrics` observability on a Supabase-backed free-tier stack.
