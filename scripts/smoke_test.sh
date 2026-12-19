#!/usr/bin/env bash
# Smoke test for a running instance. Usage:
#   scripts/smoke_test.sh                              # http://127.0.0.1:8000
#   scripts/smoke_test.sh https://your-app.onrender.com
# Requires: curl, python3. (Render free tier may need ~1 min to wake up; we retry /live.)
set -euo pipefail

BASE_URL="${1:-${BASE_URL:-http://127.0.0.1:8000}}"
BASE_URL="${BASE_URL%/}"
RUN_ID="$(date +%s)-$RANDOM"
EMAIL="smoke-${RUN_ID}@example.com"
PASSWORD="smoke-$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
PASS=0; FAIL=0
TMP="$(mktemp)"; trap 'rm -f "$TMP"' EXIT

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
json() { python3 -c "import sys,json; print(json.load(sys.stdin)$1)"; }

# status <expected> <description> <curl args...>   (body saved in $TMP)
status() {
  local expected="$1" desc="$2"; shift 2
  local code
  code="$(curl -sS -o "$TMP" -w '%{http_code}' "$@")" || code="000"
  if [ "$code" = "$expected" ]; then ok "$desc ($code)"; else bad "$desc (expected $expected, got $code)"; fi
}

echo "Smoke testing $BASE_URL"

# Wait for the service (handles Render cold start).
for i in $(seq 1 30); do
  if curl -fsS -o /dev/null --max-time 10 "$BASE_URL/live"; then break; fi
  [ "$i" = 30 ] && { echo "Service did not become ready"; exit 1; }
  sleep 3
done

status 200 "GET /live"    "$BASE_URL/live"
status 200 "GET /health"  "$BASE_URL/health"
status 200 "GET /metrics" "$BASE_URL/metrics"
grep -q "http_requests_total" "$TMP" && ok "metrics expose http_requests_total" || bad "metrics missing http_requests_total"

status 201 "register viewer" -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\",\"role\":\"admin\"}"
[ "$(json "['role']" < "$TMP")" = "viewer" ] && ok "mass-assignment blocked (role=viewer)" || bad "role was not viewer!"

status 200 "login" -X POST "$BASE_URL/api/v1/auth/login" \
  --data-urlencode "username=$EMAIL" --data-urlencode "password=$PASSWORD"
TOKEN="$(json "['access_token']" < "$TMP")"
AUTH=(-H "Authorization: Bearer $TOKEN")

status 401 "login with wrong password" -X POST "$BASE_URL/api/v1/auth/login" \
  --data-urlencode "username=$EMAIL" --data-urlencode "password=definitely-wrong-pass"
status 200 "GET /auth/me" "${AUTH[@]}" "$BASE_URL/api/v1/auth/me"
status 401 "GET /auth/me without token" "$BASE_URL/api/v1/auth/me"

status 201 "create note" -X POST "$BASE_URL/api/v1/notes" "${AUTH[@]}" \
  -H 'Content-Type: application/json' -d '{"title":"smoke note","content":"hello"}'
NOTE_ID="$(json "['id']" < "$TMP")"
status 403 "viewer cannot create shared note" -X POST "$BASE_URL/api/v1/notes" "${AUTH[@]}" \
  -H 'Content-Type: application/json' -d '{"title":"x","is_team_shared":true}'
status 403 "viewer forbidden on /admin/users" "${AUTH[@]}" "$BASE_URL/api/v1/admin/users"
status 401 "unauthenticated /admin/audit-logs" "$BASE_URL/api/v1/admin/audit-logs"

# Cleanup
status 204 "cleanup: delete note" -X DELETE "${AUTH[@]}" "$BASE_URL/api/v1/notes/$NOTE_ID"
echo "  NOTE  smoke user $EMAIL remains (no user-delete endpoint by design); remove via SQL if desired."

# Container hardening check (only when the local compose stack is running).
if command -v docker >/dev/null 2>&1 && [ -n "$(docker compose ps -q api 2>/dev/null || true)" ]; then
  [ "$(docker compose exec -T api id -u)" = "10001" ] && ok "container runs as non-root (uid 10001)" || bad "container is NOT uid 10001"
fi

echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
