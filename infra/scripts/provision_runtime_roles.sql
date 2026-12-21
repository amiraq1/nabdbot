\set ON_ERROR_STOP on

-- These login principals are distinct from the migration-owned NOLOGIN roles.
-- Their passwords arrive only from the ignored local env file or production secret store.
SELECT format(
  'CREATE ROLE nabdbot_app_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'nabdbot_app_login')
\gexec
SELECT format(
  'ALTER ROLE nabdbot_app_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'app_password'
)
\gexec
REVOKE nabdbot_owner, nabdbot_worker, nabdbot_audit, nabdbot_admin FROM nabdbot_app_login;
GRANT nabdbot_app TO nabdbot_app_login;

SELECT format(
  'CREATE ROLE nabdbot_admin_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'admin_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'nabdbot_admin_login')
\gexec
SELECT format(
  'ALTER ROLE nabdbot_admin_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'admin_password'
)
\gexec
REVOKE nabdbot_owner, nabdbot_app, nabdbot_worker, nabdbot_audit FROM nabdbot_admin_login;
GRANT nabdbot_admin TO nabdbot_admin_login;

SELECT format(
  'CREATE ROLE nabdbot_worker_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'worker_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'nabdbot_worker_login')
\gexec
SELECT format(
  'ALTER ROLE nabdbot_worker_login WITH LOGIN NOINHERIT PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
  :'worker_password'
)
\gexec
REVOKE nabdbot_owner, nabdbot_app, nabdbot_audit, nabdbot_admin FROM nabdbot_worker_login;
GRANT nabdbot_worker TO nabdbot_worker_login;

\getenv app_password NABDBOT_APP_DB_PASSWORD
\getenv admin_password NABDBOT_ADMIN_DB_PASSWORD
\getenv worker_password NABDBOT_WORKER_DB_PASSWORD
