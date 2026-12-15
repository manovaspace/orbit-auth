-- name: GetTOTPCredential :one
SELECT user_id, secret_ciphertext, enabled_at, last_used_step, created_at, updated_at
FROM identity.totp_credentials
WHERE user_id = $1;

-- name: UpsertPendingTOTPCredential :exec
INSERT INTO identity.totp_credentials (user_id, secret_ciphertext, enabled_at, last_used_step, created_at, updated_at)
VALUES ($1, $2, NULL, NULL, $3, $3)
ON CONFLICT (user_id) DO UPDATE
SET secret_ciphertext = EXCLUDED.secret_ciphertext,
    enabled_at = NULL,
    last_used_step = NULL,
    updated_at = EXCLUDED.updated_at;

-- name: EnableTOTPCredential :exec
UPDATE identity.totp_credentials
SET enabled_at = $2,
    last_used_step = $3,
    updated_at = $2
WHERE user_id = $1;

-- name: UpdateTOTPLastUsedStep :execrows
UPDATE identity.totp_credentials
SET last_used_step = $2,
    updated_at = $3
WHERE user_id = $1
  AND enabled_at IS NOT NULL
  AND (last_used_step IS NULL OR last_used_step < $2);

-- name: DeleteTOTPCredential :exec
DELETE FROM identity.totp_credentials
WHERE user_id = $1;

-- name: InsertTOTPRecoveryCode :exec
INSERT INTO identity.totp_recovery_codes (id, user_id, code_hash, created_at)
VALUES ($1, $2, $3, $4);

-- name: DeleteTOTPRecoveryCodes :exec
DELETE FROM identity.totp_recovery_codes
WHERE user_id = $1;

-- name: ConsumeTOTPRecoveryCode :execrows
UPDATE identity.totp_recovery_codes
SET used_at = $3
WHERE user_id = $1
  AND code_hash = $2
  AND used_at IS NULL;
