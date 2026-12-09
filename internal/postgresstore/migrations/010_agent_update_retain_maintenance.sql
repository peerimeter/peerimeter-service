-- +goose Up
ALTER TABLE agent_update_jobs
    ADD COLUMN retain_maintenance_on_success boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE agent_update_jobs
    DROP COLUMN retain_maintenance_on_success;
