-- +goose Up
DROP INDEX agent_update_jobs_one_active_node_idx;
CREATE UNIQUE INDEX agent_update_jobs_one_active_node_idx ON agent_update_jobs (network_id, node_id)
    WHERE state IN (
        'queued',
        'waiting_for_agent',
        'maintenance_starting',
        'awaiting_maintenance_handshake',
        'awaiting_maintenance_ssh',
        'downloading',
        'verifying',
        'installing',
        'restarting',
        'awaiting_main_handshake',
        'awaiting_main_ssh',
        'maintenance_retained'
    );

-- +goose Down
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
