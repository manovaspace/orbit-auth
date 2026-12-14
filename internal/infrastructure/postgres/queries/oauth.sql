-- name: FindOAuthClient :one
SELECT client_id, name, redirect_uris, client_secret_hash
FROM identity.oauth_clients
WHERE client_id = sqlc.arg('client_id')
  AND active = true;

-- name: InsertOAuthConnection :exec
INSERT INTO identity.oauth_connections (
    id, user_id, org_id, client_id, client_name, resource, scopes, created_at
) VALUES (
    sqlc.arg('id')::uuid,
    sqlc.arg('user_id')::uuid,
    sqlc.arg('org_id')::uuid,
    sqlc.arg('client_id'),
    sqlc.arg('client_name'),
    sqlc.arg('resource'),
    sqlc.arg('scopes')::text[],
    sqlc.arg('created_at')
);

-- name: InsertOAuthCode :exec
INSERT INTO identity.oauth_codes (
    id, code_hash, connection_id, user_id, org_id, client_id,
    redirect_uri, resource, scopes, code_challenge, code_challenge_method, expires_at
) VALUES (
    sqlc.arg('id')::uuid,
    sqlc.arg('code_hash'),
    sqlc.arg('connection_id')::uuid,
    sqlc.arg('user_id')::uuid,
    sqlc.arg('org_id')::uuid,
    sqlc.arg('client_id'),
    sqlc.arg('redirect_uri'),
    sqlc.arg('resource'),
    sqlc.arg('scopes')::text[],
    sqlc.arg('code_challenge'),
    sqlc.arg('code_challenge_method'),
    sqlc.arg('expires_at')
);

-- name: ConsumeOAuthCode :one
UPDATE identity.oauth_codes
SET consumed_at = NOW()
WHERE code_hash = sqlc.arg('code_hash')
  AND consumed_at IS NULL
  AND expires_at > NOW()
RETURNING id, code_hash, connection_id, user_id, org_id, client_id,
          redirect_uri, resource, scopes, code_challenge, code_challenge_method,
          expires_at, consumed_at;

-- name: GetOAuthConnection :one
SELECT id, user_id, org_id, client_id, client_name, resource, scopes,
       created_at, last_used_at, revoked_at, revoked_by, revoked_reason
FROM identity.oauth_connections
WHERE id = sqlc.arg('id')::uuid;

-- name: ListOAuthConnectionsByOrg :many
SELECT id, user_id, org_id, client_id, client_name, resource, scopes,
       created_at, last_used_at, revoked_at, revoked_by, revoked_reason
FROM identity.oauth_connections
WHERE org_id = sqlc.arg('org_id')::uuid
  AND (sqlc.narg('user_id')::uuid IS NULL OR user_id = sqlc.narg('user_id')::uuid)
  AND revoked_at IS NULL
ORDER BY created_at DESC;

-- name: RevokeOAuthConnection :execrows
UPDATE identity.oauth_connections
SET revoked_at = NOW(),
    revoked_by = sqlc.narg('revoked_by')::uuid,
    revoked_reason = sqlc.arg('revoked_reason')
WHERE id = sqlc.arg('id')::uuid
  AND org_id = sqlc.arg('org_id')::uuid
  AND revoked_at IS NULL;

-- name: RevokeOAuthConnectionByID :execrows
UPDATE identity.oauth_connections
SET revoked_at = NOW(),
    revoked_reason = sqlc.arg('revoked_reason')
WHERE id = sqlc.arg('id')::uuid
  AND revoked_at IS NULL;

-- name: RevokeOAuthConnectionRefreshTokens :execrows
UPDATE identity.refresh_tokens
SET revoked_at = NOW()
WHERE oauth_connection_id = sqlc.arg('connection_id')::uuid
  AND revoked_at IS NULL;

-- name: RevokeUserOAuthConnections :execrows
UPDATE identity.oauth_connections
SET revoked_at = NOW(),
    revoked_reason = 'user_disabled'
WHERE user_id = sqlc.arg('user_id')::uuid
  AND revoked_at IS NULL;

-- name: RevokeOrgUserOAuthConnections :execrows
UPDATE identity.oauth_connections
SET revoked_at = NOW(),
    revoked_reason = 'membership_revoked'
WHERE user_id = sqlc.arg('user_id')::uuid
  AND org_id = sqlc.arg('org_id')::uuid
  AND revoked_at IS NULL;

-- name: TouchOAuthConnectionUsed :exec
UPDATE identity.oauth_connections
SET last_used_at = sqlc.arg('last_used_at')
WHERE id = sqlc.arg('id')::uuid
  AND revoked_at IS NULL;

-- name: StoreOAuthRefreshToken :exec
INSERT INTO identity.refresh_tokens (id, user_id, org_id, token_hash, expires_at, family_id, oauth_connection_id)
VALUES (
    sqlc.arg('id')::uuid,
    sqlc.arg('user_id')::uuid,
    sqlc.narg('org_id')::uuid,
    sqlc.arg('token_hash'),
    sqlc.arg('expires_at'),
    COALESCE(sqlc.narg('family_id')::uuid, sqlc.arg('id')::uuid),
    sqlc.arg('oauth_connection_id')::uuid
);

-- name: ConsumeOAuthRefreshToken :one
UPDATE identity.refresh_tokens rt
SET revoked_at = NOW(),
    rotated_at = NOW()
FROM identity.oauth_connections oc
WHERE rt.token_hash = sqlc.arg('token_hash')
  AND rt.revoked_at IS NULL
  AND rt.expires_at > NOW()
  AND rt.oauth_connection_id = oc.id
  AND oc.revoked_at IS NULL
RETURNING rt.user_id::text AS user_id,
          COALESCE(rt.org_id::text, '')::text AS org_id,
          rt.family_id::text AS family_id,
          oc.id::text AS connection_id;

-- name: GetOAuthConnectionByFamily :one
SELECT DISTINCT oauth_connection_id
FROM identity.refresh_tokens
WHERE family_id = sqlc.arg('family_id')::uuid
  AND oauth_connection_id IS NOT NULL
LIMIT 1;
