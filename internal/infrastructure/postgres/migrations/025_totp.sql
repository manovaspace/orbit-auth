-- +goose Up
SET lock_timeout = '5s';
SET statement_timeout = '60s';

-- squawk-ignore prefer-robust-stmts -- new tables in identity schema; goose runs this file in one transaction
CREATE TABLE identity.totp_credentials (
    user_id UUID PRIMARY KEY REFERENCES identity.users(id) ON DELETE CASCADE,
    secret_ciphertext BYTEA NOT NULL,
    enabled_at TIMESTAMPTZ,
    last_used_step BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- squawk-ignore prefer-robust-stmts -- new tables in identity schema; goose runs this file in one transaction
CREATE TABLE identity.totp_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES identity.users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- squawk-ignore require-concurrent-index-creation, prefer-robust-stmts -- new empty table created in this transaction
CREATE INDEX totp_recovery_codes_unused_idx ON identity.totp_recovery_codes (user_id) WHERE used_at IS NULL;

-- +goose Down
SET lock_timeout = '5s';
SET statement_timeout = '60s';

DROP TABLE IF EXISTS identity.totp_recovery_codes;
DROP TABLE IF EXISTS identity.totp_credentials;
