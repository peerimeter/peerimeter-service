-- +goose Up
ALTER TABLE cli_credentials
    ADD COLUMN previous_token_hash text,
    ADD COLUMN previous_token_expires_at timestamptz,
    ADD COLUMN rotation_id text;

CREATE INDEX cli_credentials_previous_token_idx
    ON cli_credentials (previous_token_hash)
    WHERE revoked_at IS NULL AND previous_token_hash IS NOT NULL;

-- +goose Down
DROP INDEX cli_credentials_previous_token_idx;
ALTER TABLE cli_credentials
    DROP COLUMN rotation_id,
    DROP COLUMN previous_token_expires_at,
    DROP COLUMN previous_token_hash;
