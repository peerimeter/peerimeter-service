-- +goose Up
CREATE TABLE cli_authorizations (
    id text PRIMARY KEY,
    device_id text NOT NULL,
    callback_uri text NOT NULL,
    state text NOT NULL,
    code_challenge text NOT NULL,
    status text NOT NULL DEFAULT 'pending',
    expires_at timestamptz NOT NULL,
    approved_user text,
    device_name text,
    network_ids jsonb,
    code_hash text UNIQUE,
    code_expires_at timestamptz,
    consumed_at timestamptz
);

CREATE TABLE cli_credentials (
    id text PRIMARY KEY,
    device_id text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    username text NOT NULL,
    device_name text NOT NULL,
    network_ids jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz
);

ALTER TABLE cli_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE cli_credentials ENABLE ROW LEVEL SECURITY;

CREATE INDEX cli_credentials_active_idx ON cli_credentials (token_hash) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX cli_credentials_active_device_idx ON cli_credentials (username, device_id) WHERE revoked_at IS NULL;
CREATE INDEX cli_authorizations_expires_at_idx ON cli_authorizations (expires_at);

-- +goose Down
DROP TABLE cli_credentials;
DROP TABLE cli_authorizations;
