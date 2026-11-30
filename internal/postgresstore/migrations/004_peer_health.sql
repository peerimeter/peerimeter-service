-- +goose Up
CREATE TABLE peer_health_reports (
    network_id text NOT NULL,
    node_id text NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    document jsonb NOT NULL,
    PRIMARY KEY (network_id, node_id),
    FOREIGN KEY (network_id, node_id) REFERENCES registrations(network_id, node_id) ON DELETE CASCADE
);
CREATE INDEX peer_health_reports_by_network_receipt ON peer_health_reports (network_id, received_at);
ALTER TABLE peer_health_reports ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE peer_health_reports;
