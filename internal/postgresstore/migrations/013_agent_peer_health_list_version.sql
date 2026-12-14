-- +goose Up
ALTER TABLE peer_health_reports ADD COLUMN peer_list_version bigint NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE peer_health_reports DROP COLUMN peer_list_version;
