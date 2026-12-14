-- +goose Up
SET lock_timeout = '5s';
SET statement_timeout = '60s';

-- OAuth 2.1 Authorization Server tables for delegated third-party clients (MCP).
-- All tables live in the identity schema introduced by migration 024.
CREATE TABLE IF NOT EXISTS identity.oauth_clients (
    client_id text PRIMARY KEY,
    name text NOT NULL,
    redirect_uris text[] NOT NULL,
    client_secret_hash text,
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS identity.oauth_connections (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES tenancy.organizations(id) ON DELETE CASCADE,
    client_id text NOT NULL,
    client_name text NOT NULL,
    resource text NOT NULL DEFAULT '',
    scopes text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at timestamptz,
    revoked_by uuid REFERENCES identity.users(id) ON DELETE SET NULL,
    revoked_reason text NOT NULL DEFAULT ''
);

-- squawk-ignore require-concurrent-index-creation, prefer-robust-stmts -- table created in this transaction
CREATE INDEX oauth_connections_user_org_idx
    ON identity.oauth_connections (user_id, org_id, created_at DESC);

-- squawk-ignore require-concurrent-index-creation, prefer-robust-stmts -- table created in this transaction
CREATE INDEX oauth_connections_org_active_idx
    ON identity.oauth_connections (org_id, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS identity.oauth_codes (
    id uuid PRIMARY KEY,
    code_hash text NOT NULL UNIQUE,
    connection_id uuid NOT NULL REFERENCES identity.oauth_connections(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES tenancy.organizations(id) ON DELETE CASCADE,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    resource text NOT NULL,
    scopes text[] NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL CHECK (code_challenge_method = 'S256'),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- squawk-ignore prefer-robust-stmts -- ADD COLUMN without a default is catalog-only inside goose tx
ALTER TABLE identity.refresh_tokens ADD COLUMN oauth_connection_id uuid;

-- squawk-ignore prefer-robust-stmts -- NOT VALID defers table scan to VALIDATE CONSTRAINT; goose runs inside one transaction
ALTER TABLE identity.refresh_tokens ADD CONSTRAINT refresh_tokens_oauth_connection_fkey FOREIGN KEY (oauth_connection_id) REFERENCES identity.oauth_connections(id) ON DELETE CASCADE NOT VALID;

-- squawk-ignore prefer-robust-stmts -- validates constraint added above in same goose tx
ALTER TABLE identity.refresh_tokens VALIDATE CONSTRAINT refresh_tokens_oauth_connection_fkey;

-- squawk-ignore require-concurrent-index-creation, prefer-robust-stmts -- goose runs inside one transaction
CREATE INDEX refresh_tokens_oauth_connection_live_idx
    ON identity.refresh_tokens (oauth_connection_id)
    WHERE revoked_at IS NULL AND oauth_connection_id IS NOT NULL;

-- +goose Down
SET lock_timeout = '5s';
SET statement_timeout = '60s';

-- squawk-ignore require-concurrent-index-deletion -- goose runs inside one transaction
DROP INDEX IF EXISTS identity.refresh_tokens_oauth_connection_live_idx;
-- squawk-ignore ban-drop-constraint -- rollback of FK added by this migration
ALTER TABLE identity.refresh_tokens DROP CONSTRAINT IF EXISTS refresh_tokens_oauth_connection_fkey;
-- squawk-ignore ban-drop-column -- rollback of column added by this migration
ALTER TABLE identity.refresh_tokens DROP COLUMN IF EXISTS oauth_connection_id;
-- squawk-ignore ban-drop-table -- rollback drops table created by this migration
DROP TABLE IF EXISTS identity.oauth_codes;
-- squawk-ignore ban-drop-table -- rollback drops table created by this migration
DROP TABLE IF EXISTS identity.oauth_connections;
-- squawk-ignore ban-drop-table -- rollback drops table created by this migration
DROP TABLE IF EXISTS identity.oauth_clients;
