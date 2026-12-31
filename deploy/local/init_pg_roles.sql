-- Provision least-privilege PostgreSQL roles for local/staging Docker Compose.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_api') THEN
        CREATE ROLE harness_api LOGIN PASSWORD 'local_api_password';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_worker') THEN
        CREATE ROLE harness_worker LOGIN PASSWORD 'local_worker_password';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_metrics') THEN
        CREATE ROLE harness_metrics LOGIN PASSWORD 'local_metrics_password';
    END IF;
END
$$;
