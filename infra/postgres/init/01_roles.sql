-- AgentShield PostgreSQL role & database bootstrap (local development & CI).
-- Separates the schema migration role from the restricted runtime application role
-- so the runtime role cannot UPDATE or DELETE rows in audit_logs.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_migrator') THEN
        CREATE ROLE agentshield_migrator LOGIN PASSWORD 'agentshield_local_migrator_dev';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_app') THEN
        CREATE ROLE agentshield_app LOGIN PASSWORD 'agentshield_local_app_dev';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
        CREATE ROLE agentshield_readonly LOGIN PASSWORD 'agentshield_local_readonly_dev';
    END IF;
END
$$;

-- Development database privileges
ALTER DATABASE agentshield OWNER TO agentshield_migrator;
GRANT CONNECT ON DATABASE agentshield TO agentshield_app;
GRANT CONNECT ON DATABASE agentshield TO agentshield_readonly;

\connect agentshield
ALTER SCHEMA public OWNER TO agentshield_migrator;
GRANT USAGE ON SCHEMA public TO agentshield_app;
GRANT USAGE ON SCHEMA public TO agentshield_readonly;

-- Isolated test database for pytest runs (keeps dev data untouched)
\connect postgres
SELECT 'CREATE DATABASE agentshield_test OWNER agentshield_migrator'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'agentshield_test')\gexec

GRANT CONNECT ON DATABASE agentshield_test TO agentshield_app;
GRANT CONNECT ON DATABASE agentshield_test TO agentshield_readonly;

\connect agentshield_test
ALTER SCHEMA public OWNER TO agentshield_migrator;
GRANT USAGE ON SCHEMA public TO agentshield_app;
GRANT USAGE ON SCHEMA public TO agentshield_readonly;
