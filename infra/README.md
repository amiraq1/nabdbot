# Production infrastructure stack

**Release status: NO-GO.** Do not deploy the production stack until both [ADR-007](../docs/adr/ADR-007-cloud-host-sizing.md) and [ADR-008](../docs/adr/ADR-008-free-ai-providers.md) are closed and Compose runtime evidence confirms the egress boundary. The proxy topology and application wiring are implemented, but runtime isolation and Docker embedded-DNS behavior remain unverified until the runtime smoke checks pass.

This setup uses [Docker Compose](./docker-compose.yml), digest-pinned application and service images, a Caddy HTTPS reverse proxy, a TLS-only PostgreSQL connection, isolated service networks, and dedicated runtime login principals. All secrets in examples are placeholders. The included generator creates local-only smoke-test values and must never be used to provision production credentials.

## Network layout and current Release No-Go

- `db_internal` is `internal: true` and contains only `postgres`, `migrate`, `backend`, and `worker`. PostgreSQL has no published host port.
- `edge_net` is `internal: true` and contains only `proxy` and `backend`. The reverse proxy is the only service publishing host ports.
- `public_net` contains only `proxy`.
- `backend_egress` and `worker_egress` are separate `internal: true` networks. Backend and worker each share only their own egress network with the proxy; each listener is bound to its network address and has its own policy.
- `egress_net` is an ordinary bridge attached only to `egress-proxy`. Neither PostgreSQL nor the reverse proxy can reach it, and backend/worker have no external route through their own network memberships.

The backend and worker use explicit proxy URLs with `trust_env=False` and no direct fallback. The proxy accepts CONNECT to HTTPS port 443 only, does not terminate TLS, validates all DNS A/AAAA answers against the shared SSRF policy, then connects to a validated numeric IP. Backend CONNECT requests are allowlisted to Google OIDC/JWKS, `api.nomask.ai`, and `api.cloudflare.com`; the worker policy remains separate and permits public HTTPS only. Worker `web_fetch` rejects plain HTTP and non-443 ports.

## Google sign-in client configuration

Create exactly two Google Cloud OAuth clients for sign-in only (`openid email profile`): one **Web application** client and one **Android** client. Set the Web client's public ID as `GOOGLE_WEB_CLIENT_ID` in this backend environment and pass the same value to Android builds as `-PgoogleWebClientId=...` or environment variable `GOOGLE_WEB_CLIENT_ID`; it is both the `GetGoogleIdOption.serverClientId` and the exact backend ID-token audience. Bind the Android client to package `com.amnabd.nabdbot` and the SHA-1 fingerprint of the signing certificate used for the app. This Credential Manager ID-token flow needs no OAuth client secret, authorization-code exchange, or redirect URI.

Cloudflare Workers AI is an explicit backend provider option, not an automatic fallback. Select it with `NABDBOT_MODEL_PROVIDER=cloudflare` and provide `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, and `CLOUDFLARE_MODEL_ID`; inject the token through the secret manager or `CLOUDFLARE_API_TOKEN_FILE`. The only permitted Cloudflare egress is TLS to `api.cloudflare.com:443` through the backend CONNECT listener. The quota registry row remains disabled until an explicit policy review; adding these variables does not enable the model or change ADR-007/008 or the Release NO-GO. See [Cloudflare's REST API](https://developers.cloudflare.com/workers-ai/get-started/rest-api/) and [OpenAI-compatible endpoint](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/).

**Release evidence is still open.** The local environment used for this implementation has no Docker Engine, so Compose direct-route failures, allowed/forbidden runtime traffic, and Docker embedded-DNS behavior have not been observed here. CI includes those runtime probes; until their results are available, do not describe the egress gap as closed. Release remains NO-GO pending runtime evidence and ADR-007/ADR-008.

Caddy terminates public HTTPS and proxies only to `backend:8000`; it enforces a 64 KB request-body limit and standard response headers. Caddy obtains production certificates automatically for a publicly resolvable `PUBLIC_HOST`; `PUBLIC_HOST=localhost` uses Caddy's local development CA for the smoke test. Do not expose the internal Caddy CA as a production trust chain.

## Database identities and TLS

The authoritative authorization roles are the names in the live code and migrations: `nabdbot_owner`, `nabdbot_app`, `nabdbot_worker`, `nabdbot_audit`, and `nabdbot_admin`. Earlier PRD conceptual names map as follows: `db_owner` → `nabdbot_owner`, `app_user` → `nabdbot_app`, and `admin_role` → `nabdbot_admin`.

The migration-defined role groups are `NOLOGIN`. The provisioning script creates non-privileged, `NOINHERIT` login principals and grants each only its matching role:

| Login principal | Role assumed by live code | Use |
| --- | --- | --- |
| `nabdbot_app_login` | `nabdbot_app` | Backend primary `NABDBOT_DATABASE_URL` only |
| `nabdbot_admin_login` | `nabdbot_admin` | Separate backend `NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL` only, for security-floor publishing/rotation |
| `nabdbot_worker_login` | `nabdbot_worker` | Worker `NABDBOT_WORKER_DATABASE_URL` only |
| `nabdbot_bootstrap` | PostgreSQL bootstrap superuser | Initialization and explicit migrations/role provisioning only; never a runtime identity |

Backend app and admin DSNs are separate. Neither backend runtime nor worker uses `postgres`, `nabdbot_bootstrap`, or `nabdbot_owner` credentials. The backend's admin DSN is not used for ordinary application queries. Moving floor publishing into a standalone ops job remains an optional future hardening step; it is not a requirement for this PR.

Compose DSNs require `sslmode=verify-full` and the mounted CA. The generated local PostgreSQL leaf certificate includes `DNS:postgres` so service-name verification succeeds. Production certificates and CA material must be issued and rotated by the deployment's secret/certificate manager; keep the CA private key outside the repository and container image. PostgreSQL uses TLS 1.2 or newer.

## Local validation setup

Docker Engine and the Compose plugin are prerequisites; this repository does not install them. From the repository root:

```bash
bash infra/scripts/generate_local_secrets.sh
# Review infra/.env and replace placeholders only with real production-managed values for a real deployment.
docker compose --env-file infra/.env -f infra/docker-compose.yml config

docker compose --env-file infra/.env -f infra/docker-compose.yml up -d postgres
# Run migrations and provision runtime login roles as an explicit ops action.
docker compose --profile ops --env-file infra/.env -f infra/docker-compose.yml run --rm migrate
# Then start the runtime and public proxy.
docker compose --env-file infra/.env -f infra/docker-compose.yml up -d --build backend worker egress-proxy proxy
```

The generated local environment uses random local database/JWT/signing keys, a locally generated PostgreSQL CA and server certificate, placeholder OIDC/provider values, `PUBLIC_HOST=localhost`, and ports 8080/8443. It is for local smoke tests only. To remove the local stack and its database volume, run `docker compose --env-file infra/.env -f infra/docker-compose.yml down --volumes`; then deliberately remove `infra/.env` and `infra/secrets/` if they remain.

`infra/.env.example` is a placeholder-only template. Do not copy it directly into a production deployment without replacing every placeholder and using production secret/certificate management. Do not commit `infra/.env`, `infra/secrets/`, database dumps, signing keys, certificates, or credentials.

## Deployment and migration procedure

1. Close ADR-007 and ADR-008, obtain passing Compose runtime evidence for direct-route denial and proxy policy enforcement, and confirm the Release No-Go gates have been signed off.
2. Select a supported host size and backup/restore target. Configure DNS for `PUBLIC_HOST`, allow inbound TCP 80/443 only to the proxy, and do not publish PostgreSQL or application ports.
3. Provision production values in a secret manager: bootstrap password, three runtime role passwords, OIDC client settings/redirect allowlist, credential for the explicitly selected model provider (NoMask API key or Cloudflare API token and account/model IDs), high-entropy JWT secret, Ed25519 security-floor private key/key ID/minimum version, PostgreSQL CA/server certificate, and ACME contact. Never place production values in Git or image layers.
4. Populate the deployment's environment file/secret injection and mount the PostgreSQL CA, server certificate, and key at the paths expected by Compose. Ensure the leaf certificate SAN covers `postgres` inside the Compose network.
5. Review `docker compose config`; pull/build the intended images and record their digests. The base images are pinned by immutable digests in the Compose/Dockerfile definitions.
6. Start PostgreSQL and wait for its health check. Run the migration job explicitly with `--profile ops`; on first application it applies `0001_roles.sql`, provisions the three matching NOINHERIT login principals, then applies the remaining migrations in lexical order. Later runs skip recorded migrations and still refresh the role login principals. The migration/bootstrap credentials are not passed to the runtime services.
7. Start backend, worker, and proxy. Verify backend and database health, HTTPS certificate/domain, `/healthz`, and authenticated API behavior. Confirm the runtime role/TLS checks pass before opening traffic.
8. Monitor PostgreSQL TLS, proxy certificate renewal, application logs, disk/backup status, failed login events, and proxy-denied egress attempts. Keep the Release No-Go in place until the runtime egress tests and both ADRs are closed.

Each migration filename is recorded in the bootstrap-owned `public.nabdbot_schema_migrations` table in the same transaction as its SQL, so a repeat run does not replay non-idempotent migrations. The `0001_roles.sql` login-principal provisioner runs on every invocation to refresh credentials and grants. Migrations that make incompatible data changes still require a reviewed backup and forward/rollback plan before execution. CI runs the migration job twice against its ephemeral PostgreSQL instance to exercise repeatability.

## Credential and certificate rotation

- Use the external secret manager as the production source of truth; do not run the local generator to rotate production values.
- Rotate `nabdbot_app_login`, `nabdbot_admin_login`, and `nabdbot_worker_login` passwords independently. Update the matching DSN and secret value, restart/roll the corresponding service, and verify it reconnects and assumes only its intended role. Do not give the backend admin password to the worker or use the bootstrap credential as a runtime credential.
- Rotate `nabdbot_bootstrap` separately under controlled maintenance. Restrict access to the migration/operations path and do not inject that password into backend or worker containers.
- Rotate the security-floor signing key via the approved key lifecycle: publish the new key ID/public-key trust first, validate clients, then update the signing secret and retire the previous key only after the overlap window. Never write the private key to the repo, image, logs, or command-line arguments.
- For PostgreSQL CA/server certificate rotation, deploy a CA bundle trusted by clients, issue a replacement certificate with `DNS:postgres`, reload/restart PostgreSQL under a change window, verify `sslmode=verify-full` from app/admin/worker sessions, then retire the prior CA.
- Caddy manages public HTTPS certificates for the configured host. Preserve its persistent `caddy_data` volume and alert on renewal failures/expiry.

## Backup, restore, and rollback

Before production use, configure scheduled encrypted PostgreSQL backups or managed snapshots outside this repository, retention/immutability, off-host copies, and periodic restore drills. PostgreSQL volumes are persistent Docker volumes, not a backup. Encrypt dumps before they leave the trusted host and verify restore integrity in an isolated environment.

For a manual custom-format dump, direct output to an encrypted backup target outside the checkout and do not use the app/worker DSNs:

```bash
umask 077
mkdir -p /secure/backup-target
# Use an approved backup identity and verified TLS DSN in production.
pg_dump --format=custom --no-owner --dbname="$BACKUP_DATABASE_URL" \
  --file="/secure/backup-target/nabdbot-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Before a schema migration, capture and verify a recoverable point-in-time backup. On a failed application release, roll backend/worker images and configuration back to the last known-good digests while keeping the current schema if it is backward compatible. Do not attempt automatic down-migrations. If data/schema rollback is required, restore the approved backup to a separate database, validate it, and perform a controlled cutover after incident approval. Preserve logs and the backup manifest for recovery review.

## CI gates and image provenance

CI performs structural policy checks, Python lint, shell syntax checks, Compose configuration validation, backend/worker/egress-proxy image builds and scans, an ephemeral TLS-enabled PostgreSQL smoke deployment, two migration runs, proxy HTTPS health/404 checks, exact runtime role/TLS session checks, and egress runtime probes for direct-route denial, allowed/forbidden proxy traffic, and asserted external-name DNS resolution from the internal service networks. Those probe results become runtime evidence only when CI actually runs and passes. Trivy filesystem and image scans use the immutable `aquasecurity/trivy-action` commit for v0.35.0 and explicitly select Trivy v0.69.3. The [upstream incident notice](https://github.com/aquasecurity/trivy/discussions/10425) identified v0.69.4 and v0.69.5-v0.69.6 as affected and v0.69.3 or earlier as not affected; the [v0.35.0 release metadata](https://api.github.com/repos/aquasecurity/trivy-action/releases/tags/0.35.0) records the immutable release and its Trivy v0.69.3 update.

Pinned upstream image-index digests were checked against the official [Python](https://hub.docker.com/v2/repositories/library/python/tags/3.12-slim), [PostgreSQL](https://hub.docker.com/v2/repositories/library/postgres/tags/16-alpine), and [Caddy](https://hub.docker.com/v2/repositories/library/caddy/tags/2) Docker Hub tag metadata. Image rebuilds should be reviewed as supply-chain updates, not automatic floating-tag changes.

The backend and worker image entrypoint also supports `<VARIABLE>_FILE` for mounted secrets: provide the matching file-path variable, mount the file read-only into the container, and leave the direct value empty. The loader reads the file without printing its value and replaces the placeholder environment variable before starting Python. Keep file-backed secret paths in the deployment's Compose override/secret manager configuration; do not commit secret files.
The generator refuses to overwrite an existing `infra/.env` or `infra/secrets/`; preserve or remove existing files deliberately before regenerating. The CI smoke runner has the same guard and cleans up only the local files it created.
PostgreSQL's mounted `pg_hba.conf` rejects every non-TLS TCP connection and permits TLS TCP sessions only with SCRAM-SHA-256 authentication; local Unix-socket connections are retained for the official image's initialization and health check.
