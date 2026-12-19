# secure-note-vault-devsecops

A **Team Note Vault REST API** built to show end-to-end secure engineering: strict JWT authentication,
role-based access control (`admin` / `viewer`), IDOR/BOLA prevention, 98 automated tests (≥85% coverage gate),
a hardened non-root multi-stage Docker image, and a **gated DevSecOps pipeline**
(Ruff → pytest → Gitleaks → Semgrep → Trivy → deploy to Render).

Aligned with **Linux Foundation LFEL1004** themes: least privilege, RBAC, token hygiene, IDOR/BOLA prevention.

![CI](https://github.com/ysh967889/secure-notes-fastapi/actions/workflows/devsecops.yml/badge.svg)

## Contents

1. [Architecture](#architecture)
2. [Stack](#stack)
3. [API](#api)
4. [Security controls](#security-controls)
5. [CI/CD gates](#cicd-gates)
6. [Commands guide](#commands-guide) (setup, run, test, deploy, errors)
7. [Proof shots](#proof-shots)
8. [Design notes and known limits](#design-notes-and-known-limits)

## Architecture

```mermaid
flowchart LR
    Dev[Developer] -->|PR / push| GH[GitHub Actions]
    subgraph Gates[Security gates - all must pass]
        L[Ruff + pytest<br/>cov >= 85%]
        S[Gitleaks<br/>secrets]
        M[Semgrep CE<br/>SAST]
        T[Docker build + Trivy<br/>image + config]
    end
    GH --> L & S & M
    L & S & M --> T
    T -->|main only| D[Render Deploy Hook]
    D --> R[Render Free Web Service<br/>FastAPI + Uvicorn, non-root]
    R -->|Session pooler, sslmode=require| P[(Supabase PostgreSQL)]
    Client[API client] -->|Bearer JWT| R
    Prom[Prometheus] -.->|scrape /metrics| R
```

## Stack

FastAPI · SQLAlchemy 2.0 · psycopg 3 · Alembic · PyJWT (HS256 allowlist) · pwdlib (Argon2id) ·
pydantic-settings · prometheus-client · pytest · Ruff · Docker (multi-stage) · GitHub Actions · Gitleaks · Semgrep · Trivy

## API

| Method & path | Access | Notes |
|---|---|---|
| `POST /api/v1/auth/register` | Public | Always `viewer`; client `role` ignored (mass-assignment protection). `409` on duplicate e-mail (case-insensitive) |
| `POST /api/v1/auth/login` | Public | Form fields `username` (e-mail) + `password`. Generic `401` + `WWW-Authenticate: Bearer`; rate limited (`429`) |
| `GET /api/v1/auth/me` | Authenticated | Current profile |
| `GET /api/v1/notes` | Authenticated | viewer: own + team-shared; admin: all. `limit` 1-100, `offset` ≥ 0 |
| `POST /api/v1/notes` | Authenticated | Owner = caller. Only admin may set `is_team_shared` (viewer → `403`) |
| `GET /api/v1/notes/{id}` | Owner / shared / admin | Other users' private note → **`404`** (existence not leaked) |
| `PATCH`/`DELETE /api/v1/notes/{id}` | Owner / admin | Foreign private → `404`; visible-but-not-owned shared note → `403` |
| `GET /api/v1/admin/users` | admin | viewer `403`, anonymous `401` |
| `PATCH /api/v1/admin/users/{id}/role` | admin | Self-demotion → `400` |
| `GET /api/v1/admin/audit-logs` | admin | Who did what, when (no bodies/PII) |
| `GET /live` · `GET /health` · `GET /metrics` | Public | Liveness (no DB) · `SELECT 1` (`503` if down) · Prometheus |

**Dhyan dene wali baat:** sirf admin hi note ko `is_team_shared: true` kar sakta hai. Viewer ye karega toh `403` milega.
Isliye Ram (viewer) ka team-shared note banane wala test (Test 9) admin token se karo.

## Security controls

| Control | Implementation |
|---|---|
| Password storage | Argon2id via `pwdlib.PasswordHash.recommended()`; no `passlib`/`python-jose` |
| User-enumeration resistance | Identical `401` body/headers; Argon2 verify against `DUMMY_HASH` when e-mail unknown |
| JWT hygiene | Explicit `algorithms=["HS256"]`; required `sub, role, iat, exp, jti, iss`; issuer check; `alg=none` rejected; 30 min TTL |
| Fresh authorization | Role and `is_active` are re-read from the DB each request; the token's `role` claim is never trusted |
| RBAC | `require_role()` dependency; denied attempts audited |
| IDOR / BOLA | Every note lookup passes through one ownership/visibility check; `owner_id` never read from the body |
| Mass assignment | Register ignores `role`; note schemas use `extra="forbid"` |
| Injection | SQLAlchemy 2.0 `select()` only (parameterized); tests store `' OR '1'='1'; DROP TABLE` literally |
| Error hygiene | 422 responses strip echoed `input`; generic 500; no stack traces |
| Headers | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP `default-src 'none'`, `no-store` on `/auth/*`, HSTS in production |
| Brute force | In-memory per-IP login limiter (single process); real client IP via `--proxy-headers` |
| Config | Fail-fast: `JWT_SECRET` ≥ 32 chars outside `test`; placeholder values rejected; CORS never `*` |
| Container | Multi-stage, non-root UID 10001, root-owned read-only code, no `curl`, stdlib healthcheck, compose: `read_only`, `cap_drop: ALL`, `no-new-privileges` |
| Supply chain | Gitleaks, Semgrep, Trivy (image + config), Dependabot monthly, least-privilege workflow, Trivy action pinned (`v0.36.0`) |

### Metrics hygiene

`/metrics` is public on a public URL. Labels are only `method`, **route template** (e.g. `/api/v1/notes/{note_id}`,
unknown paths collapse to `unmatched`) and `status` - never tokens, e-mails, IDs or note content (covered by tests).
Set `ENABLE_METRICS=false` to remove the endpoint entirely, or restrict it at your proxy/network layer.

## CI/CD gates

`lint-and-test` ∥ `secret-scan` ∥ `sast-semgrep` → `docker-build-and-trivy` → `deploy-render` (push to `main` only).
A failure in any gate blocks the deploy job.

---

# Commands Guide

Neeche project chalane, test karne aur deploy karne ki saari commands hain, order mein.

**Zaroori rules**

- Saari commands **project folder ke andar** chalao.
- Code blocks mein `#` comment lines nahi hain, taaki zsh error na de. Ek block ek baar mein paste kar sakte ho.
- Password hamesha **single quotes** mein likho.
- Real passwords aur secrets kabhi chat ya GitHub par paste mat karna.

---

## 1. Project folder mein jao

```
cd ~/Downloads/secure-note-vault-devsecops
ls -a
```

`.env.example`, `docker-compose.yml`, `Dockerfile`, `app`, `scripts` dikhne chahiye.

---

## 2. Roz start aur stop

Start:

```
open -a OrbStack
until docker info >/dev/null 2>&1; do sleep 2; done; echo "docker ready"
docker compose up -d
docker compose ps
```

`api` aur `db` running/healthy hone par browser mein kholo: http://localhost:8000/docs

Stop (data bacha rehta hai):

```
docker compose down
```

Stop aur local database ka data delete:

```
docker compose down -v
```

Logs dekhna:

```
docker compose logs --tail=50 api
docker compose logs -f api
```

`Ctrl+C` se logs se bahar aao.

---

## 3. Pehli baar setup (.env banana)

```
cp .env.example .env
DBPASS=$(openssl rand -hex 16)
JWT=$(openssl rand -hex 32)
sed -i '' "s|^JWT_SECRET=.*|JWT_SECRET=${JWT}|" .env
sed -i '' "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${DBPASS}|" .env
sed -i '' "s|^DATABASE_URL=.*|DATABASE_URL=postgresql+psycopg://notevault:${DBPASS}@localhost:5432/notevault|" .env
grep -E "^(JWT_SECRET|POSTGRES_PASSWORD)=" .env
```

Phir build karke chalao:

```
docker compose up --build -d
docker compose ps
```

Pehli build mein 1-3 minute lagte hain.

---

## 4. Admin user banana

Apna email aur password (12+ characters) shell mein set karo:

```
export ADMIN_EMAIL='your-email@example.com'
export ADMIN_PASSWORD='YourLongPassword2026'
```

Admin banao:

```
docker compose exec -e ADMIN_EMAIL="$ADMIN_EMAIL" -e ADMIN_PASSWORD="$ADMIN_PASSWORD" api python scripts/bootstrap_admin.py
```

- `Admin user created.` matlab ban gaya.
- `Admin already exists` matlab pehle se hai, theek hai.
- `Existing user promoted to active admin (password unchanged)` matlab email pehle register ho chuka tha, purana password chalega.

Check karo user bana ya nahi:

```
docker compose exec db psql -U notevault -d notevault -c "select email, role, is_active from users;"
```

Tables dekhna:

```
docker compose exec db psql -U notevault -d notevault -c "\dt"
```

`users`, `notes`, `audit_logs` dikhni chahiye.

Local user delete karke dobara banana (sirf local DB par):

```
docker compose exec db psql -U notevault -d notevault -c "delete from users where email='your-email@example.com';"
```

Phir upar wali admin-banane ki command dobara chalao.

---

## 5. Swagger mein login (browser)

1. http://localhost:8000/docs kholo.
2. **Authorize** dabao. Pehle se login ho toh **Logout** karo.
3. `username` = admin email, `password` = admin password.
4. `client_id` aur `client_secret` khaali chhodo.
5. **Authorize**, phir **Close**.
6. `GET /api/v1/auth/me` > Try it out > Execute. `"role": "admin"` aana chahiye.

Swagger ek samay par ek hi user ka token rakhta hai. User badalna ho toh pehle Logout.

Login par 10 attempts/minute ki limit hai. Unauthorized aaye toh ek minute ruko.

| Endpoint | Kaam |
|---|---|
| `POST /auth/register` | Naya user (hamesha viewer banta hai) |
| `POST /auth/login` | Token lena |
| `GET /auth/me` | Apna role dekhna |
| `POST /notes` | Note banana |
| `GET /notes` | Apne aur team-shared notes |
| `GET /notes/{id}` | Ek note padhna |
| `PATCH /notes/{id}` | Note edit |
| `DELETE /notes/{id}` | Note delete |
| `GET /admin/users` | Saare users (sirf admin) |
| `PATCH /admin/users/{id}/role` | Role badalna (sirf admin) |
| `GET /admin/audit-logs` | Action history (sirf admin) |
| `GET /live`, `GET /health` | Server aur DB check |

---

## 6. Terminal se testing (curl)

### 6.1 Tokens lo

Admin token:

```
ADMIN_TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login -d "username=$ADMIN_EMAIL" -d "password=$ADMIN_PASSWORD" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
echo ${#ADMIN_TOKEN}
```

Lamba number (100+) aaye toh token mil gaya.

### 6.2 Do normal users banao (Ram aur Sita)

```
curl -s -X POST http://localhost:8000/api/v1/auth/register -H 'Content-Type: application/json' -d '{"email":"ram@example.com","password":"RamPassword2026!"}'
curl -s -X POST http://localhost:8000/api/v1/auth/register -H 'Content-Type: application/json' -d '{"email":"sita@example.com","password":"SitaPassword2026!"}'
```

Dono ke tokens:

```
RAM_TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login -d 'username=ram@example.com' -d 'password=RamPassword2026!' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
SITA_TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login -d 'username=sita@example.com' -d 'password=SitaPassword2026!' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
```

### 6.3 Ram ka private note

```
NOTE_ID=$(curl -s -X POST http://localhost:8000/api/v1/notes -H "Authorization: Bearer $RAM_TOKEN" -H 'Content-Type: application/json' -d '{"title":"Ram private","content":"secret","is_team_shared":false}' | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
echo $NOTE_ID
```

---

## 7. Security tests

Har test ka expected code diya hai. Wahi aaye toh PASS.

**Test 1: Token ke bina access. Expected `401`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/notes
```

**Test 2: IDOR. Sita, Ram ka private note padhe. Expected `404`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/notes/$NOTE_ID -H "Authorization: Bearer $SITA_TOKEN"
```

**Test 3: Ram apna note padhe. Expected `200`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/notes/$NOTE_ID -H "Authorization: Bearer $RAM_TOKEN"
```

**Test 4: Viewer admin route na khol sake. Expected `403`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/admin/users -H "Authorization: Bearer $RAM_TOKEN"
```

**Test 5: Admin wahi route khol sake. Expected `200`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/admin/users -H "Authorization: Bearer $ADMIN_TOKEN"
```

**Test 6: Mass assignment. Expected response mein `"role":"viewer"`**

```
curl -s -X POST http://localhost:8000/api/v1/auth/register -H 'Content-Type: application/json' -d '{"email":"hacker@example.com","password":"HackerPass2026!","role":"admin"}'
```

**Test 7: Fake token. Expected `401`**

```
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/v1/auth/me -H "Authorization: Bearer abc.def.ghi"
```

**Test 8: Galat email aur galat password par same jawab. Expected dono `401`, same message**

```
curl -s -w " %{http_code}\n" -X POST http://localhost:8000/api/v1/auth/login -d 'username=nahi-hai@example.com' -d 'password=GalatPassword123'
curl -s -w " %{http_code}\n" -X POST http://localhost:8000/api/v1/auth/login -d 'username=ram@example.com' -d 'password=GalatPassword123'
```

**Test 9: Team-shared note (admin banata hai, Sita padhti hai). Expected `read: 200` aur `edit: 403`**

```
SHARED_ID=$(curl -s -X POST http://localhost:8000/api/v1/notes -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{"title":"Team meeting","content":"Friday 5pm","is_team_shared":true}' | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
curl -s -o /dev/null -w "read: %{http_code}\n" http://localhost:8000/api/v1/notes/$SHARED_ID -H "Authorization: Bearer $SITA_TOKEN"
curl -s -o /dev/null -w "edit: %{http_code}\n" -X PATCH http://localhost:8000/api/v1/notes/$SHARED_ID -H "Authorization: Bearer $SITA_TOKEN" -H 'Content-Type: application/json' -d '{"title":"hacked"}'
```

**Test 10: Audit logs. Register, login aur note actions dikhne chahiye**

```
curl -s http://localhost:8000/api/v1/admin/audit-logs -H "Authorization: Bearer $ADMIN_TOKEN"
```

**Test 11: Role badalna (admin). Pehle users ki list, phir role update**

```
curl -s http://localhost:8000/api/v1/admin/users -H "Authorization: Bearer $ADMIN_TOKEN"
```

Ram ki `id` copy karke:

```
curl -s -X PATCH http://localhost:8000/api/v1/admin/users/RAM_USER_ID/role -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{"role":"admin"}'
```

`RAM_USER_ID` ki jagah asli id daalo. Demo ke baad wapas `{"role":"viewer"}` kar dena.

**Test 12: Health aur metrics**

```
curl -s http://localhost:8000/live
curl -s http://localhost:8000/health
curl -s http://localhost:8000/metrics | head -20
```

---

## 8. Saare security tests ek script mein

Ye block ek file banata hai jo upar ke tests ek saath chalakar PASS/FAIL dikhati hai:

```
cat > security_demo.sh << 'EOF'
#!/usr/bin/env bash
BASE=http://localhost:8000/api/v1
PASS=0
FAIL=0

tok() {
  curl -s -X POST "$BASE/auth/login" -d "username=$1" -d "password=$2" | python3 -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))"
}
code() {
  curl -s -o /dev/null -w "%{http_code}" "$@"
}
check() {
  if [ "$2" = "$3" ]; then echo "PASS  $1 ($2)"; PASS=$((PASS+1)); else echo "FAIL  $1 (expected $3, got $2)"; FAIL=$((FAIL+1)); fi
}

curl -s -o /dev/null -X POST "$BASE/auth/register" -H 'Content-Type: application/json' -d '{"email":"ram@example.com","password":"RamPassword2026!"}'
curl -s -o /dev/null -X POST "$BASE/auth/register" -H 'Content-Type: application/json' -d '{"email":"sita@example.com","password":"SitaPassword2026!"}'

RAM=$(tok ram@example.com 'RamPassword2026!')
SITA=$(tok sita@example.com 'SitaPassword2026!')
ADMIN=$(tok "$ADMIN_EMAIL" "$ADMIN_PASSWORD")

NOTE=$(curl -s -X POST "$BASE/notes" -H "Authorization: Bearer $RAM" -H 'Content-Type: application/json' -d '{"title":"Ram private","content":"secret","is_team_shared":false}' | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
SHARED=$(curl -s -X POST "$BASE/notes" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"title":"Team","content":"shared","is_team_shared":true}' | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
check "Viewer cannot create team-shared note" "$(code -X POST $BASE/notes -H "Authorization: Bearer $RAM" -H 'Content-Type: application/json' -d '{"title":"x","content":"y","is_team_shared":true}')" 403

check "No token blocked" "$(code $BASE/notes)" 401
check "Fake token blocked" "$(code $BASE/auth/me -H 'Authorization: Bearer abc.def.ghi')" 401
check "IDOR: Sita cannot read Ram private note" "$(code $BASE/notes/$NOTE -H "Authorization: Bearer $SITA")" 404
check "Owner can read own note" "$(code $BASE/notes/$NOTE -H "Authorization: Bearer $RAM")" 200
check "Viewer blocked from admin route" "$(code $BASE/admin/users -H "Authorization: Bearer $RAM")" 403
check "Admin can open admin route" "$(code $BASE/admin/users -H "Authorization: Bearer $ADMIN")" 200
check "Team note readable by others" "$(code $BASE/notes/$SHARED -H "Authorization: Bearer $SITA")" 200
check "Team note not editable by others" "$(code -X PATCH $BASE/notes/$SHARED -H "Authorization: Bearer $SITA" -H 'Content-Type: application/json' -d '{"title":"hacked"}')" 403

ROLE=$(curl -s -X POST "$BASE/auth/register" -H 'Content-Type: application/json' -d '{"email":"hacker@example.com","password":"HackerPass2026!","role":"admin"}' | python3 -c "import sys,json; print(json.load(sys.stdin).get('role',''))")
check "Mass assignment ignored (role)" "$ROLE" viewer

echo "Result: $PASS passed, $FAIL failed"
EOF
chmod +x security_demo.sh
./security_demo.sh
```

Isse pehle `ADMIN_EMAIL` aur `ADMIN_PASSWORD` shell mein export hone chahiye (Section 4). Login par 10/minute limit hai, isliye script baar-baar mat chalao.

---

## 9. Automated tests (Python)

Ek baar setup:

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Lint aur tests:

```
ruff check . && ruff format --check .
pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85
```

Output ke tests ki ginti aur coverage % apne resume mein `[N]` aur `[X]%` ki jagah likho.

Smoke test (chalte hue server par):

```
chmod +x scripts/smoke_test.sh
./scripts/smoke_test.sh http://127.0.0.1:8000
```

Last line `Result: ... passed, 0 failed` aani chahiye.

---

## 10. Local security scans (optional)

```
brew install gitleaks trivy
pipx install semgrep
git init
git add .
git commit -m "init"
make security-local
```

Alag-alag:

```
gitleaks detect --source . --config .gitleaks.toml --redact -v
semgrep scan --config p/python --config p/owasp-top-ten --config p/dockerfile --error --metrics=off
trivy image --severity CRITICAL,HIGH --ignore-unfixed --vuln-type os,library secure-note-vault:local
trivy config --severity CRITICAL,HIGH .
```

---

## 11. GitHub par push

GitHub par khaali public repo `secure-note-vault-devsecops` banao (README ya .gitignore add mat karo), phir:

```
git init
git add .
git status --short | grep -c "\.env$"
```

Last command `0` dikhaye toh `.env` push nahi hogi. Phir:

```
git commit -m "feat: secure note vault"
git branch -M main
git remote add origin https://github.com/ysh967889/secure-notes-fastapi.git
git push -u origin main
```

Repo ke **Actions** tab mein pipeline chalegi. Deploy job tab tak fail hoga jab tak Render secret set na ho. Ye normal hai.

---

## 12. Production (optional): Supabase + Render

1. **Supabase:** naya project (`note-vault`), password sirf letters aur numbers ka. Connect > Session pooler (port 5432) se URI copy karo. `[YOUR-PASSWORD]` replace karo aur end mein `?sslmode=require` jodo.
2. **Render:** New > Web Service > repo choose karo > Language Docker > Free plan. Environment Variables:

| Key | Value |
|---|---|
| `DATABASE_URL` | Supabase wala URL |
| `JWT_SECRET` | naya `openssl rand -hex 32` |
| `ENVIRONMENT` | `production` |
| `ENABLE_DOCS` | `true` |

3. Render Settings: Health Check Path `/live`, Auto-Deploy **Off**, Deploy Hook URL copy karo.
4. GitHub repo > Settings > Secrets and variables > Actions > secret `RENDER_DEPLOY_HOOK_URL` mein wo URL daalo.

Production mein admin banana (Mac se, venv ke andar):

```
source .venv/bin/activate
export DATABASE_URL='postgresql://postgres.PROJECT-REF:PASSWORD@aws-X-REGION.pooler.supabase.com:5432/postgres?sslmode=require'
export JWT_SECRET=$(openssl rand -hex 32)
export ENVIRONMENT=production
export ADMIN_EMAIL='your-email@example.com'
export ADMIN_PASSWORD='YourLongPassword2026'
python scripts/bootstrap_admin.py
```

Production check:

```
./scripts/smoke_test.sh https://YOUR-SERVICE.onrender.com
```

Render free tier idle hone par so jaata hai, pehli request ~1 minute le sakti hai.

---

## 13. Common errors aur fix

| Error | Matlab | Fix |
|---|---|---|
| `zsh: command not found: #` | Comment line paste hui | Comment lines hata do |
| `docker.sock: no such file` | OrbStack band hai | `open -a OrbStack`, phir ready hone tak ruko |
| `no configuration file provided` | Galat folder mein ho | `cd ~/Downloads/secure-note-vault-devsecops` |
| `ADMIN_PASSWORD must be at least 12 characters` | Password chhota ya container purani value par | Section 4 ki `-e` wali command use karo |
| Swagger `Unauthorized` | Admin bana nahi ya password galat | Section 4, phir Section 5 |
| Login `429` ya baar-baar 401 | 10/minute limit | Ek minute ruko |
| DB password badalne ke baad DB error | Purana volume | `docker compose down -v` phir `docker compose up --build -d` |
| App start nahi hoti | `JWT_SECRET` 32 characters se chhota ya placeholder | `.env` mein 64-char secret rakho (Section 3) |
| Supabase URL kaam nahi karta | Password mein `@` ya `#` | `@` = `%40`, `#` = `%23`, ya simple password rakho |

---

## 14. Interview ke liye yaad rakho

- **401:** aap kaun ho, pata nahi (token nahi ya galat).
- **403:** pehchane gaye, par permission nahi.
- **404 on private note:** doosre ko note ka existence hi nahi pata chalta.
- **Role DB se kyun:** token ke claim par bharosa nahi, database sach ka source hai.
- **Register mein role ignore:** mass-assignment se bachav.
- **Galat email aur galat password par same 401:** user enumeration se bachav.
- **Pipeline:** Gitleaks (secrets), Semgrep (unsafe code), Trivy (vulnerable libraries/image). Teeno pass hone par hi deploy.

---

## Proof shots

Screenshots `docs/images/` folder mein daalo (folder na ho toh bana lo) aur resume/README mein dikhao.

| Failing PR (blocked) | Passing PR (deployed) |
|---|---|
| `![failing pipeline](docs/images/pr1-failing-gates.png)` | `![passing pipeline](docs/images/pr2-all-green.png)` |
| *Gitleaks + Semgrep + Trivy red, Render deploy skipped* | *All 4 gates green, Render deploy succeeded* |

Step-by-step instructions: [docs/DEVSECOPS_PLAYBOOK.md](docs/DEVSECOPS_PLAYBOOK.md).

## Design notes and known limits

- The rate limiter is per-process memory (correct for one free-tier instance; use Redis if you scale out).
- JWTs are stateless: logout/revocation is not implemented (30 min TTL + DB-checked `is_active`/role limit exposure).
- No user-delete endpoint by design; deactivate via the database.
- Free tier notes: 512 MB RAM, so a single Uvicorn worker and a small connection pool; the service spins down after 15 min idle (~1 min wake-up).
