#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECRETS_DIR="$ROOT_DIR/infra/secrets"
ENV_FILE="$ROOT_DIR/infra/.env"

if [[ -e "$ENV_FILE" || -e "$SECRETS_DIR" ]]; then
  echo "Refusing to overwrite existing infra/.env or infra/secrets; back them up or remove them deliberately first." >&2
  exit 1
fi

command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }
umask 077
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

cleanup_on_error() {
  status=$?
  if [[ $status -ne 0 ]]; then
    rm -f "$ENV_FILE"
    rm -rf "$SECRETS_DIR"
  fi
  exit "$status"
}
trap cleanup_on_error EXIT

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
  -keyout "$SECRETS_DIR/ca.key" \
  -out "$SECRETS_DIR/ca.crt" \
  -subj "/CN=nabdbot-local-postgres-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -newkey rsa:2048 -nodes -sha256 \
  -keyout "$SECRETS_DIR/server.key" \
  -out "$SECRETS_DIR/server.csr" \
  -subj "/CN=postgres"
printf '%s\n' \
  'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:postgres,DNS:localhost,IP:127.0.0.1' \
  > "$SECRETS_DIR/server.ext"
openssl x509 -req -sha256 -days 825 \
  -in "$SECRETS_DIR/server.csr" \
  -CA "$SECRETS_DIR/ca.crt" \
  -CAkey "$SECRETS_DIR/ca.key" \
  -CAcreateserial \
  -out "$SECRETS_DIR/server.crt" \
  -extfile "$SECRETS_DIR/server.ext"
rm -f "$SECRETS_DIR/server.csr" "$SECRETS_DIR/server.ext" "$SECRETS_DIR/ca.srl"
chmod 600 "$SECRETS_DIR/ca.key" "$SECRETS_DIR/server.key"
chmod 644 "$SECRETS_DIR/ca.crt" "$SECRETS_DIR/server.crt"

bootstrap_password="$(openssl rand -hex 32)"
app_password="$(openssl rand -hex 32)"
admin_password="$(openssl rand -hex 32)"
worker_password="$(openssl rand -hex 32)"
jwt_secret="$(openssl rand -hex 48)"
security_floor_private_key="$(openssl genpkey -algorithm Ed25519 -out "$SECRETS_DIR/security-floor-ed25519.pem" 2>/dev/null && openssl pkey -in "$SECRETS_DIR/security-floor-ed25519.pem" -outform DER 2>/dev/null | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=\n')"
rm -f "$SECRETS_DIR/security-floor-ed25519.pem"

cat > "$ENV_FILE" <<EOF
POSTGRES_DB=nabdbot
POSTGRES_BOOTSTRAP_USER=nabdbot_bootstrap
POSTGRES_BOOTSTRAP_PASSWORD=$bootstrap_password
NABDBOT_APP_DB_PASSWORD=$app_password
NABDBOT_ADMIN_DB_PASSWORD=$admin_password
NABDBOT_WORKER_DB_PASSWORD=$worker_password
NABDBOT_DATABASE_URL=postgresql://nabdbot_app_login:$app_password@postgres:5432/nabdbot?sslmode=verify-full&sslrootcert=/run/postgres-ca/ca.crt
NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL=postgresql://nabdbot_admin_login:$admin_password@postgres:5432/nabdbot?sslmode=verify-full&sslrootcert=/run/postgres-ca/ca.crt
NABDBOT_WORKER_DATABASE_URL=postgresql://nabdbot_worker_login:$worker_password@postgres:5432/nabdbot?sslmode=verify-full&sslrootcert=/run/postgres-ca/ca.crt
NABDBOT_ENV=production
NABDBOT_EGRESS_PROXY_URL=http://egress-proxy-backend:3128
NABDBOT_WORKER_EGRESS_PROXY_URL=http://egress-proxy-worker:3129
NOMASK_API_KEY=local-smoke-placeholder-not-a-provider-credential
NOMASK_MODEL=solar-mini-4-5
NOMASK_BASE_URL=https://api.nomask.ai/v1
NABDBOT_OIDC_CLIENT_ID=local-smoke-placeholder.apps.googleusercontent.com
NABDBOT_OIDC_CLIENT_SECRET=local-smoke-placeholder-not-a-client-secret
NABDBOT_OIDC_REDIRECT_URIS=https://localhost/replace-with-registered-redirect-uri
NABDBOT_OIDC_ISSUER=https://accounts.google.com
NABDBOT_OIDC_JWKS_URI=https://www.googleapis.com/oauth2/v3/certs
NABDBOT_OIDC_AUTHORIZATION_URI=https://accounts.google.com/o/oauth2/v2/auth
NABDBOT_OIDC_TOKEN_URI=https://oauth2.googleapis.com/token
NABDBOT_JWT_SECRET=$jwt_secret
NABDBOT_JWT_ISSUER=nabdbot-api
NABDBOT_JWT_AUDIENCE=nabdbot-client
NABDBOT_SECURITY_FLOOR_PRIVATE_KEY=$security_floor_private_key
NABDBOT_SECURITY_FLOOR_KEY_ID=local-generated-only
NABDBOT_SECURITY_FLOOR_MIN_VERSION_CODE=1
NABDBOT_SECURITY_FLOOR_TTL_SECONDS=86400
NABDBOT_TIMINGS_PATH=/srv/nabdbot/config/timings.json
NABDBOT_WORKER_ID=compose-worker-1
NABDBOT_WORKER_POLL_SECONDS=1.0
NABDBOT_WORKER_BATCH_SIZE=25
NABDBOT_WORKER_LEASE_SECONDS=60
NABDBOT_WORKER_CONNECT_TIMEOUT=5
PUBLIC_HOST=localhost
ACME_EMAIL=local-smoke@example.invalid
HTTP_PORT=8080
HTTPS_PORT=8443
EOF
chmod 600 "$ENV_FILE"
trap - EXIT
printf 'Created local-only environment and PostgreSQL TLS material. Do not use these values for production.\n'
