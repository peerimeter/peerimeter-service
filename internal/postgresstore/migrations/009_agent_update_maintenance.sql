-- +goose Up
ALTER TABLE agent_update_jobs
    ADD COLUMN protection_mode text NOT NULL DEFAULT 'none',
    ADD COLUMN bastion_node_id text,
    ADD COLUMN maintenance_last_handshake_at timestamptz,
    ADD COLUMN main_last_handshake_at timestamptz;

DROP INDEX agent_update_jobs_one_active_node_idx;
CREATE UNIQUE INDEX agent_update_jobs_one_active_node_idx ON agent_update_jobs (network_id, node_id)
    WHERE state IN (
        'queued',
        'waiting_for_agent',
        'maintenance_starting',
        'awaiting_maintenance_handshake',
        'downloading',
        'verifying',
        'installing',
        'restarting',
        'awaiting_main_handshake',
        'maintenance_retained'
    );

-- +goose Down
DROP INDEX agent_update_jobs_one_active_node_idx;
CREATE UNIQUE INDEX agent_update_jobs_one_active_node_idx ON agent_update_jobs (network_id, node_id)
    WHERE state IN ('queued', 'waiting_for_agent', 'downloading', 'verifying', 'installing', 'restarting');

ALTER TABLE agent_update_jobs
    DROP COLUMN main_last_handshake_at,
    DROP COLUMN maintenance_last_handshake_at,
    DROP COLUMN bastion_node_id,
    DROP COLUMN protection_mode;
