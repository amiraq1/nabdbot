"""Structural policy checks for the deployable infrastructure boundary."""

from __future__ import annotations

from pathlib import Path
import re

import yaml


ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "infra" / "docker-compose.yml"
README_PATH = ROOT / "infra" / "README.md"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"


def _compose() -> dict:
    return yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))


def test_internal_and_public_network_membership_is_exact() -> None:
    compose = _compose()
    services = compose["services"]
    assert compose["networks"]["db_internal"]["internal"] is True
    assert compose["networks"]["edge_net"]["internal"] is True
    assert set(compose["networks"]) == {
        "db_internal",
        "edge_net",
        "public_net",
        "egress_net",
        "backend_egress",
        "worker_egress",
    }
    assert compose["networks"]["backend_egress"]["internal"] is True
    assert compose["networks"]["worker_egress"]["internal"] is True
    expected_members = {
        "db_internal": {"postgres", "migrate", "backend", "worker"},
        "edge_net": {"proxy", "backend"},
        "public_net": {"proxy"},
        "egress_net": {"egress-proxy"},
        "backend_egress": {"backend", "egress-proxy"},
        "worker_egress": {"worker", "egress-proxy"},
    }
    actual_members = {
        network: {
            service_name
            for service_name, definition in services.items()
            if network in definition.get("networks", [])
        }
        for network in expected_members
    }
    assert actual_members == expected_members


def test_no_database_port_is_published_and_only_proxy_has_host_ports() -> None:
    services = _compose()["services"]
    assert "ports" not in services["postgres"]
    assert "ports" not in services["backend"]
    assert "ports" not in services["worker"]
    assert "ports" not in services["egress-proxy"]
    assert set(services["proxy"]["ports"]) == {"${HTTP_PORT:-80}:80", "${HTTPS_PORT:-443}:443"}


def test_egress_proxy_has_distinct_listeners_and_hardened_digest_pinned_image() -> None:
    services = _compose()["services"]
    backend = services["backend"]
    worker = services["worker"]
    egress = services["egress-proxy"]
    assert backend["environment"]["NABDBOT_EGRESS_PROXY_URL"].endswith(
        "http://egress-proxy-backend:3128}"
    )
    assert worker["environment"]["NABDBOT_WORKER_EGRESS_PROXY_URL"].endswith(
        "http://egress-proxy-worker:3129}"
    )
    assert "egress_net" not in backend["networks"]
    assert "egress_net" not in worker["networks"]
    assert egress["networks"]["backend_egress"]["ipv4_address"] == "172.29.240.2"
    assert egress["networks"]["worker_egress"]["ipv4_address"] == "172.29.241.2"
    assert egress["networks"]["backend_egress"]["aliases"] == ["egress-proxy-backend"]
    assert egress["networks"]["worker_egress"]["aliases"] == ["egress-proxy-worker"]
    assert egress["read_only"] is True
    assert "ALL" in egress["cap_drop"]
    assert "no-new-privileges:true" in egress["security_opt"]
    assert egress["pids_limit"] == 64
    assert egress["mem_limit"] == "128m"
    assert "healthcheck" in egress
    proxy_source = (ROOT / "backend" / "app" / "egress" / "proxy_server.py").read_text(
        encoding="utf-8"
    )
    tunnel_workers = int(re.search(r"^MAX_TUNNEL_WORKERS = (\d+)$", proxy_source, re.MULTILINE)[1])
    dns_workers = int(re.search(r"^MAX_DNS_WORKERS = (\d+)$", proxy_source, re.MULTILINE)[1])
    assert 2 * tunnel_workers + 2 * dns_workers + 4 < egress["pids_limit"]
    dockerfile = (ROOT / "infra" / "docker" / "Dockerfile.egress").read_text(encoding="utf-8")
    assert "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert 'CMD ["python", "-m", "app.egress.proxy_server"]' in dockerfile


def test_cloudflare_provider_environment_is_backend_only_and_file_secret_capable() -> None:
    services = _compose()["services"]
    backend_env = services["backend"]["environment"]
    worker_env = services["worker"]["environment"]
    assert backend_env["NABDBOT_MODEL_PROVIDER"] == "${NABDBOT_MODEL_PROVIDER:-}"
    assert backend_env["CLOUDFLARE_ACCOUNT_ID"] == "${CLOUDFLARE_ACCOUNT_ID:-}"
    assert backend_env["CLOUDFLARE_API_TOKEN"] == "${CLOUDFLARE_API_TOKEN:-}"
    assert backend_env["CLOUDFLARE_API_TOKEN_FILE"] == "${CLOUDFLARE_API_TOKEN_FILE:-}"
    assert backend_env["CLOUDFLARE_MODEL_ID"] == "${CLOUDFLARE_MODEL_ID:-}"
    assert not any(key.startswith("CLOUDFLARE_") for key in worker_env)

    example = (ROOT / "infra" / ".env.example").read_text(encoding="utf-8")
    assert "CLOUDFLARE_API_TOKEN=" in example
    assert "CLOUDFLARE_API_TOKEN_FILE=" in example
    proxy_source = (ROOT / "backend" / "app" / "egress" / "proxy_server.py").read_text(
        encoding="utf-8"
    )
    assert '"api.cloudflare.com"' in proxy_source
    assert 'allowed_ports=frozenset({443})' in proxy_source
    assert 'WORKER_POLICY = ServicePolicy("worker", None)' in proxy_source


def test_database_urls_are_tls_verified_and_role_specific() -> None:
    services = _compose()["services"]
    backend_env = services["backend"]["environment"]
    worker_env = services["worker"]["environment"]
    example = (ROOT / "infra" / ".env.example").read_text(encoding="utf-8")
    generator = (ROOT / "infra" / "scripts" / "generate_local_secrets.sh").read_text(encoding="utf-8")
    expected_dsn_users = {
        "NABDBOT_DATABASE_URL": "nabdbot_app_login",
        "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL": "nabdbot_admin_login",
        "NABDBOT_WORKER_DATABASE_URL": "nabdbot_worker_login",
    }
    for text in (example, generator):
        dsn_lines = {
            line.split("=", 1)[0]: line.split("=", 1)[1]
            for line in text.splitlines()
            if line.split("=", 1)[0] in expected_dsn_users
        }
        assert set(dsn_lines) == set(expected_dsn_users)
        for variable, username in expected_dsn_users.items():
            assert dsn_lines[variable].startswith(f"postgresql://{username}:")
            assert "sslmode=verify-full&sslrootcert=/run/postgres-ca/ca.crt" in dsn_lines[variable]
            assert "nabdbot_owner" not in dsn_lines[variable]
            assert "postgresql://postgres@" not in dsn_lines[variable]
    backend_dsn_keys = {key for key in backend_env if "DATABASE_URL" in key}
    worker_dsn_keys = {key for key in worker_env if "DATABASE_URL" in key}
    assert backend_dsn_keys == {
        "NABDBOT_DATABASE_URL",
        "NABDBOT_DATABASE_URL_FILE",
        "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL",
        "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL_FILE",
    }
    assert worker_dsn_keys == {"NABDBOT_WORKER_DATABASE_URL", "NABDBOT_WORKER_DATABASE_URL_FILE"}
    assert "NABDBOT_DATABASE_URL_FILE" in backend_env
    assert "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL_FILE" in backend_env
    assert "NABDBOT_WORKER_DATABASE_URL_FILE" in worker_env


def test_runtime_services_use_no_owner_or_bootstrap_credentials() -> None:
    services = _compose()["services"]
    backend_values = "\n".join(str(value) for value in services["backend"]["environment"].values())
    worker_values = "\n".join(str(value) for value in services["worker"]["environment"].values())
    combined = f"{backend_values}\n{worker_values}"
    assert "nabdbot_bootstrap" not in combined
    assert "nabdbot_owner" not in combined
    assert "postgresql://postgres@" not in combined
    assert "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL" in backend_values
    assert "NABDBOT_WORKER_DATABASE_URL" in worker_values


def test_runtime_images_are_hardened_for_read_only_non_root_execution() -> None:
    for name in ("Dockerfile.backend", "Dockerfile.worker"):
        dockerfile = (ROOT / "infra" / "docker" / name).read_text(encoding="utf-8")
        assert "USER 10001" in dockerfile
        assert "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14" in dockerfile
        assert "requirements.txt" in dockerfile
    worker_dockerfile = (ROOT / "infra" / "docker" / "Dockerfile.worker").read_text(
        encoding="utf-8"
    )
    worker_ignore = (
        ROOT / "infra" / "docker" / "Dockerfile.worker.dockerignore"
    ).read_text(encoding="utf-8")
    worker_smoke = (ROOT / "infra" / "scripts" / "ci_smoke_test.sh").read_text(
        encoding="utf-8"
    )
    assert "COPY --chown=10001:10001 --chmod=0444 config/timings.json /srv/nabdbot/config/timings.json" in worker_dockerfile
    assert "RUN chmod 0555 /srv/nabdbot/config" in worker_dockerfile
    assert "os.access(directory, os.X_OK, effective_ids=True)" in worker_smoke
    assert "OBSERVED worker_policy_directory=" in worker_smoke
    assert "!config/" in worker_ignore
    assert "!config/timings.json" in worker_ignore
    services = _compose()["services"]
    for service in ("backend", "worker"):
        assert services[service]["read_only"] is True
        assert "ALL" in services[service]["cap_drop"]
        assert "no-new-privileges:true" in services[service]["security_opt"]
        assert any("/tmp" in mount for mount in services[service]["tmpfs"])
    assert "healthcheck" in services["backend"] or "HEALTHCHECK" in (
        ROOT / "infra" / "docker" / "Dockerfile.backend"
    ).read_text(encoding="utf-8")


def test_dockerfile_specific_ignores_protect_root_build_contexts() -> None:
    for name in (
        "Dockerfile.backend.dockerignore",
        "Dockerfile.worker.dockerignore",
        "Dockerfile.egress.dockerignore",
    ):
        ignore = (ROOT / "infra" / "docker" / name).read_text(encoding="utf-8")
        assert ".env" in ignore
        assert "secrets" in ignore
        assert "android" in ignore
        assert "worker" in ignore or "backend" in ignore
        assert "**/tests/**" in ignore
        assert "**/__pycache__/**" in ignore


def test_postgres_is_digest_pinned_tls_enabled_and_migrations_are_ops_only() -> None:
    compose = _compose()
    services = compose["services"]
    postgres = services["postgres"]
    assert "postgres:16-alpine@sha256:" in postgres["image"]
    assert "config_file=/etc/postgresql/postgresql.conf" in " ".join(postgres["entrypoint"])
    assert "./postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" in postgres["volumes"]
    assert compose["volumes"]["caddy_config"] is None
    postgres_config = (ROOT / "infra" / "postgres" / "postgresql.conf").read_text(encoding="utf-8")
    assert "listen_addresses = '*'" in postgres_config
    assert "ssl = on" in postgres_config
    assert "ssl_min_protocol_version = 'TLSv1.2'" in postgres_config
    assert "hba_file = '/etc/postgresql/pg_hba.conf'" in postgres_config
    hba = (ROOT / "infra" / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
    assert "hostnossl all all all reject" in hba
    assert "hostssl all all all scram-sha-256" in hba
    assert "ops" in services["migrate"]["profiles"]
    migration_env = services["migrate"]["environment"]
    migration_dsn = migration_env["MIGRATION_DATABASE_URL"]
    assert "${POSTGRES_BOOTSTRAP_USER:-nabdbot_bootstrap}@postgres" in migration_dsn
    assert "POSTGRES_BOOTSTRAP_PASSWORD" not in migration_dsn
    assert "POSTGRES_BOOTSTRAP_PASSWORD" in migration_env
    migration_script = (ROOT / "infra" / "scripts" / "apply_migrations.sh").read_text(encoding="utf-8")
    assert 'export PGPASSWORD="$POSTGRES_BOOTSTRAP_PASSWORD"' in migration_script
    assert '--set="app_password=' not in migration_script


def test_runtime_role_membership_sql_only_grants_each_service_its_one_role() -> None:
    sql = (ROOT / "infra" / "scripts" / "provision_runtime_roles.sql").read_text(encoding="utf-8")
    assert "GRANT nabdbot_app TO nabdbot_app_login" in sql
    assert "GRANT nabdbot_admin TO nabdbot_admin_login" in sql
    assert "GRANT nabdbot_worker TO nabdbot_worker_login" in sql
    assert "REVOKE nabdbot_owner" in sql
    for login in ("nabdbot_app_login", "nabdbot_admin_login", "nabdbot_worker_login"):
        assert f"{login} WITH LOGIN NOINHERIT" in sql
    for variable, environment_variable in (
        ("app_password", "NABDBOT_APP_DB_PASSWORD"),
        ("admin_password", "NABDBOT_ADMIN_DB_PASSWORD"),
        ("worker_password", "NABDBOT_WORKER_DB_PASSWORD"),
    ):
        getter = f"\\getenv {variable} {environment_variable}"
        assert sql.index(getter) < sql.index(f":'{variable}'")
    assert "NOBYPASSRLS" in sql and "NOSUPERUSER" in sql and "NOCREATEROLE" in sql
    checker = (ROOT / "infra" / "scripts" / "check_runtime_roles.py").read_text(encoding="utf-8")
    for role in ("nabdbot_app", "nabdbot_admin", "nabdbot_worker", "nabdbot_audit", "nabdbot_owner"):
        assert f"pg_has_role(session_user, '{role}', 'member')" in checker
    assert "memberships != {role}" in checker
    assert 'conn.execute("SELECT set_config(\'role\', %s, true)", (role,))' in checker
    assert 'conn.execute(f"SET LOCAL ROLE' not in checker
    assert "ALLOWED_RUNTIME_ROLES" in checker


def test_migration_runner_tracks_applied_files_and_repeats_role_provisioning() -> None:
    script = (ROOT / "infra" / "scripts" / "apply_migrations.sh").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS public.nabdbot_schema_migrations" in script
    assert "*[!a-zA-Z0-9_.-]*" in script
    assert "WHERE migration_name = '$migration_name'" in script
    assert "VALUES ('$migration_name')" in script
    assert "INSERT INTO public.nabdbot_schema_migrations" in script
    assert "Skipping already-applied migration" in script
    assert "sed -e '/^BEGIN;$/d' -e '/^COMMIT;$/d'" in script
    assert 'if [ "$migration_name" = "0001_roles.sql" ]; then' in script
    assert '--file="$PROVISION_SQL"' in script


def test_egress_runtime_evidence_stays_a_release_no_go() -> None:
    readme = README_PATH.read_text(encoding="utf-8").lower()
    assert "release no-go" in readme
    assert "adr-007" in readme
    assert "adr-008" in readme
    assert "runtime isolation" in readme
    assert "unverified" in readme
    assert "egress gap is closed" not in readme


def test_release_stays_no_go_pending_adrs() -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    assert "ADR-007" in readme
    assert "ADR-008" in readme
    assert "NO-GO" in readme


def test_ci_scanner_is_sha_pinned_to_the_incident_cleared_release() -> None:
    ci = CI_PATH.read_text(encoding="utf-8")
    assert "aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1" in ci
    assert "version: \"v0.69.3\"" in ci
    assert "aquasecurity/trivy-action@v" not in ci


def test_operational_scripts_are_present_and_smoke_runner_runs_migrations_twice() -> None:
    assert (ROOT / "infra" / "scripts" / "generate_local_secrets.sh").is_file()
    assert (ROOT / "infra" / "scripts" / "apply_migrations.sh").is_file()
    assert (ROOT / "infra" / "scripts" / "ci_egress_runtime_probe.py").is_file()
    smoke = (ROOT / "infra" / "scripts" / "ci_smoke_test.sh").read_text(encoding="utf-8")
    assert smoke.count('"${COMPOSE[@]}" run --rm migrate') == 2
    assert "check_runtime_roles.py" in smoke
    assert "backend python -" in smoke
    assert "NABDBOT_DATABASE_URL NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL" in smoke
    assert "--entrypoint python worker - NABDBOT_WORKER_DATABASE_URL" in smoke
    assert 'logs --no-color --tail=120 postgres migrate backend worker egress-proxy proxy' in smoke
    assert 'NABDBOT_EGRESS_SERVICE=backend backend python -' in smoke
    assert 'NABDBOT_EGRESS_SERVICE=worker worker python -' in smoke
    assert "worker_policy_loaded=true" in smoke
    assert "load_egress_policy()" in smoke
    assert "mode={mode:04o}" in smoke
    assert "ci_egress_runtime_probe.py" in smoke
    assert "https://localhost:8443/healthz" in smoke
    assert "infra-smoke-not-found" in smoke
    assert "ci_worker_cycle_probe.py" in smoke
    assert "worker_stability_start" in smoke
    assert '[ "$worker_stability_duration" -lt 60 ]' in smoke
    assert "docker inspect" in smoke
    egress_probe = (ROOT / "infra" / "scripts" / "ci_egress_runtime_probe.py").read_text(
        encoding="utf-8"
    )
    assert 'client.fetch(allowed_url, method="HEAD")' in egress_probe


def test_worker_set_privilege_migration_preserves_membership_and_execute_grants() -> None:
    migration = (
        ROOT / "backend" / "db" / "migrations" / "0014_worker_login_set_privileges.sql"
    ).read_text(encoding="utf-8")
    assert "pg_has_role(session_user, ''nabdbot_worker'', ''USAGE'')" in migration
    assert "pg_has_role(session_user, ''nabdbot_worker'', ''SET'')" in migration
    assert "v_updated <> 6" in migration
    assert "outbox_worker_discovery_owner_select" in migration
    assert "TO nabdbot_owner" in migration
    assert re.search(r"(?m)^\s*GRANT\b", migration, re.IGNORECASE) is None
    assert re.search(r"(?m)^\s*REVOKE\b", migration, re.IGNORECASE) is None
