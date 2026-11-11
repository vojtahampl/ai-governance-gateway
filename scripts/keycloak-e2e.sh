#!/usr/bin/env bash
# Keycloak e2e proof (POZ-02/POZ-03, AK-03): the gateway's SSO layer works
# against a NON-Entra OIDC IdP, and the configurable claim path is what makes
# it work — not an accident.
#
# What it proves, end to end over real HTTP:
#   1. a Keycloak user WITH realm role gateway_admin reaches an admin endpoint
#      (200) when SSO_ROLES_CLAIM=realm_access.roles,
#   2. a user WITHOUT the role gets 403 (role check, not auth theatre),
#   3. CONTROL RUN: with the Entra-shaped default (SSO_ROLES_CLAIM=roles) the
#      SAME admin token gets 403 — i.e. the claim configuration is load-bearing.
#
# Writes the transcript to docs/idp/keycloak-e2e-proof.md (committed as the
# documented evidence for the IdP matrix).
#
# Usage: ./scripts/keycloak-e2e.sh        (needs docker; ~2 min)
set -euo pipefail

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  cat <<'HELP'
keycloak-e2e.sh — measured proof that the SSO layer works against Keycloak

Spins up a throwaway stack (Keycloak + postgres + redis + two gateway
builds), obtains real tokens via password grant and asserts:
  200  admin role via SSO_ROLES_CLAIM=realm_access.roles
  403  user without the role
  403  CONTROL: same admin token against the Entra-shaped default
Writes the transcript to docs/idp/keycloak-e2e-proof.md.

Usage: ./scripts/keycloak-e2e.sh      (no arguments; needs docker; ~2 min)
HELP
  exit 0
fi
if [ $# -gt 0 ]; then
  echo "unknown argument: $1 (only --help is accepted)" >&2
  exit 2
fi

cd "$(dirname "$0")/.."

NET=gw-kc-e2e
KC=gw-kc-e2e-keycloak
PG=gw-kc-e2e-pg
RD=gw-kc-e2e-redis
GW=gw-kc-e2e-gateway
GW2=gw-kc-e2e-gateway-entrashape
IMG=gw-kc-e2e:local
PROOF=docs/idp/keycloak-e2e-proof.md

cleanup() {
  docker rm -f "$KC" "$PG" "$RD" "$GW" "$GW2" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create "$NET" >/dev/null

echo "==> postgres + redis"
docker run -d --name "$PG" --network "$NET" \
  -e POSTGRES_USER=gw -e POSTGRES_PASSWORD=gw -e POSTGRES_DB=gw \
  postgres:16-alpine >/dev/null
docker run -d --name "$RD" --network "$NET" redis:7-alpine >/dev/null

echo "==> keycloak (import realm gateway-e2e)"
docker run -d --name "$KC" --network "$NET" \
  -v "$PWD/tests/e2e/keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:26.0 start-dev --import-realm >/dev/null

echo "==> gateway image (fresh from this tree)"
docker build -q -t "$IMG" . >/dev/null

gw_env_common=(
  -e DATABASE_URL=postgresql+asyncpg://gw:gw@$PG:5432/gw
  -e REDIS_URL=redis://$RD:6379/0
  -e ENVIRONMENT=development
  -e SECRET_KEY=e2e-secret-key-not-production-0001
  -e ADMIN_JWT_SECRET=e2e-admin-jwt-secret-not-prod-01
  -e CONFIG_ENCRYPTION_KEY=e2e-config-enc-key-not-prod-001
  -e AUDIT_HMAC_KEY=e2e-audit-hmac-key-not-prod-0001
  -e METRICS_TOKEN=e2e-metrics-token
  -e TRUSTED_PROXY_IPS=0.0.0.0/0
  -e SSO_ISSUER=http://$KC:8080/realms/gateway-e2e
  -e SSO_JWKS_URL=http://$KC:8080/realms/gateway-e2e/protocol/openid-connect/certs
  -e SSO_AUDIENCE=gateway-e2e
  -e GATEWAY_ADMIN_EMAILS=
)
# TRUSTED_PROXY_IPS=0.0.0.0/0 is for THIS throwaway network only: the test
# client IS the "proxy". Never a production value (the /32 rule stands).
# GATEWAY_ADMIN_EMAILS is EMPTY on purpose: if the admin endpoint opens, the
# role came from the Keycloak token, nowhere else.

curl_net() { docker run --rm --network "$NET" curlimages/curl:8.10.1 -sS "$@"; }

wait_http_200() { # $1=container $2=url
  for i in $(seq 1 60); do
    code=$(curl_net -o /dev/null -w '%{http_code}' "$2" 2>/dev/null || true)
    [ "$code" = "200" ] && return 0
    if ! docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null | grep -q true; then
      echo "FAIL: container $1 died:" >&2
      docker logs "$1" 2>&1 | tail -25 >&2
      return 1
    fi
    sleep 2
  done
  echo "FAIL: $1 not healthy in time" >&2
  docker logs "$1" 2>&1 | tail -25 >&2
  return 1
}

# The two gateways start SEQUENTIALLY on purpose: both entrypoints run
# `alembic upgrade head` against the same database, and a concurrent first
# migration is a race that kills one of them.
echo "==> gateway #1: SSO_ROLES_CLAIM=realm_access.roles (Keycloak shape)"
docker run -d --name "$GW" --network "$NET" "${gw_env_common[@]}" \
  -e SSO_ROLES_CLAIM=realm_access.roles "$IMG" \
  uvicorn app.main:app --host 0.0.0.0 --port 8000 >/dev/null
wait_http_200 "$GW" "http://$GW:8000/health"

echo "==> gateway #2 (control): SSO_ROLES_CLAIM=roles (Entra default)"
docker run -d --name "$GW2" --network "$NET" "${gw_env_common[@]}" \
  -e SSO_ROLES_CLAIM=roles "$IMG" \
  uvicorn app.main:app --host 0.0.0.0 --port 8000 >/dev/null
wait_http_200 "$GW2" "http://$GW2:8000/health"

echo "==> waiting for keycloak + gateways"
kc_ready=0
for i in $(seq 1 90); do
  if curl_net -f -o /dev/null "http://$KC:8080/realms/gateway-e2e/.well-known/openid-configuration" 2>/dev/null; then
    kc_ready=1; break
  fi
  if ! docker inspect -f '{{.State.Running}}' "$KC" 2>/dev/null | grep -q true; then
    echo "FAIL: keycloak container died during startup:" >&2
    docker logs "$KC" 2>&1 | tail -20 >&2
    exit 1
  fi
  sleep 2
done
[ "$kc_ready" = "1" ] || { echo "FAIL: keycloak not ready in time"; docker logs "$KC" 2>&1 | tail -20 >&2; exit 1; }

token_for() { # $1=user $2=password -> access_token
  curl_net -d grant_type=password -d client_id=gateway-e2e \
    -d "username=$1" -d "password=$2" \
    "http://$KC:8080/realms/gateway-e2e/protocol/openid-connect/token" \
    | docker run --rm -i --network none ghcr.io/jqlang/jq:1.7.1 -r .access_token
}

echo "==> tokens via password grant"
ADMIN_TOKEN=$(token_for e2e-admin e2e-admin-password)
USER_TOKEN=$(token_for e2e-user e2e-user-password)
[ -n "$ADMIN_TOKEN" ] && [ "$ADMIN_TOKEN" != "null" ] || { echo "FAIL: no admin token"; exit 1; }

probe() { # $1=gateway host $2=token $3=email -> http code
  curl_net -o /dev/null -w '%{http_code}' \
    -H "X-Auth-Request-Email: $3" \
    -H "Authorization: Bearer $2" \
    "http://$1:8000/v1/admin/agent-registrations"
}

C1=$(probe "$GW"  "$ADMIN_TOKEN" e2e-admin@example.com)
C2=$(probe "$GW"  "$USER_TOKEN"  e2e-user@example.com)
C3=$(probe "$GW2" "$ADMIN_TOKEN" e2e-admin@example.com)

echo "assert 1 (keycloak shape, admin role)  -> $C1 (expect 200)"
echo "assert 2 (keycloak shape, no role)     -> $C2 (expect 403)"
echo "assert 3 (entra shape, same token)     -> $C3 (expect 403 — claim path is load-bearing)"

FAIL=0
[ "$C1" = "200" ] || FAIL=1
[ "$C2" = "403" ] || FAIL=1
[ "$C3" = "403" ] || FAIL=1

KC_VERSION=$(docker exec "$KC" /opt/keycloak/bin/kc.sh --version 2>/dev/null | head -1 || echo "Keycloak 26.0")
GIT_SHA=$(git rev-parse --short HEAD)

mkdir -p docs/idp
cat > "$PROOF" <<EOF
# Keycloak e2e proof — generic OIDC is supported, measured

Generated by \`scripts/keycloak-e2e.sh\` — re-run it to regenerate; do not
edit by hand. Gateway commit: \`$GIT_SHA\`. IdP: $KC_VERSION (start-dev,
realm import from \`tests/e2e/keycloak/realm.json\`).

Setup: real HTTP end to end — Keycloak issues an access token via password
grant (user \`e2e-admin\` carries realm role \`gateway_admin\` in
\`realm_access.roles\`, audience mapper adds \`gateway-e2e\`), the gateway
verifies it against Keycloak's JWKS (\`SSO_JWKS_URL\`, RS256) and extracts
roles through the configurable claim path. \`GATEWAY_ADMIN_EMAILS\` is empty:
any admin access below is attributable to the token alone.

| # | Gateway claim config | Token | Expected | Measured |
|---|---|---|---|---|
| 1 | \`SSO_ROLES_CLAIM=realm_access.roles\` | user WITH realm role | 200 | **$C1** |
| 2 | \`SSO_ROLES_CLAIM=realm_access.roles\` | user WITHOUT role | 403 | **$C2** |
| 3 | \`SSO_ROLES_CLAIM=roles\` (Entra default) | same admin token as #1 | 403 | **$C3** |

Reading: #1 proves the pass, #2 proves it is a role check (not auth
theatre), #3 proves the claim path CONFIGURATION is what makes Keycloak
work — the same token against the Entra-shaped default is correctly
rejected, so the pass in #1 is not an accident of permissive parsing.
EOF

if [ "$FAIL" = "0" ]; then
  echo "==> PASS — proof written to $PROOF"
else
  echo "==> FAIL — see codes above (proof file still written with measured values)" >&2
  exit 1
fi
