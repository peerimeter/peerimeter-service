-- +goose Up
CREATE TABLE agent_update_jobs (
    id text PRIMARY KEY,
    network_id text NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    node_id text NOT NULL,
    release_tag text NOT NULL,
    os text NOT NULL,
    arch text NOT NULL,
    artifact_sha256 text NOT NULL,
    state text NOT NULL,
    requested_by text NOT NULL,
    queued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed_at timestamptz,
    updated_at timestamptz NOT NULL,
    error text,
    result_version text,
    attempt integer NOT NULL DEFAULT 1,
    FOREIGN KEY (network_id, node_id) REFERENCES registrations(network_id, node_id) ON DELETE CASCADE
);

CREATE INDEX agent_update_jobs_network_queued_idx ON agent_update_jobs (network_id, queued_at DESC);
CREATE INDEX agent_update_jobs_claim_idx ON agent_update_jobs (network_id, node_id, state, queued_at);
CREATE UNIQUE INDEX agent_update_jobs_one_active_node_idx ON agent_update_jobs (network_id, node_id)
    WHERE state IN ('queued', 'waiting_for_agent', 'downloading', 'verifying', 'installing', 'restarting');

CREATE TABLE agent_update_job_audit (
    id bigserial PRIMARY KEY,
    job_id text NOT NULL,
    network_id text NOT NULL,
    node_id text NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    release_tag text NOT NULL,
    occurred_at timestamptz NOT NULL
);
CREATE INDEX agent_update_job_audit_network_idx ON agent_update_job_audit (network_id, occurred_at DESC);

CREATE TABLE agent_update_proof_nonces (
    network_id text NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    node_id text NOT NULL,
    nonce text NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (network_id, node_id, nonce),
    FOREIGN KEY (network_id, node_id) REFERENCES registrations(network_id, node_id) ON DELETE CASCADE
);
CREATE INDEX agent_update_proof_nonces_created_idx ON agent_update_proof_nonces (created_at);

ALTER TABLE agent_update_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_update_job_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_update_proof_nonces ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE agent_update_job_audit;
DROP TABLE agent_update_proof_nonces;
DROP TABLE agent_update_jobs;
