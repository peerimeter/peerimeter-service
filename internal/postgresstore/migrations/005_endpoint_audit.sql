-- +goose Up
CREATE TABLE endpoint_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network_id text NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    node_id text NOT NULL,
    peer_low text NOT NULL,
    peer_high text NOT NULL,
    origin text NOT NULL,
    producer text NOT NULL,
    event_id text NOT NULL,
    received_at timestamptz NOT NULL,
    document jsonb NOT NULL,
    UNIQUE (network_id, origin, producer, event_id)
);
CREATE INDEX endpoint_audit_node ON endpoint_audit (network_id, node_id, received_at, id);
CREATE INDEX endpoint_audit_pair ON endpoint_audit (network_id, peer_low, peer_high, received_at, id);
CREATE INDEX endpoint_audit_receipt ON endpoint_audit (network_id, received_at);
CREATE INDEX endpoint_audit_expiry ON endpoint_audit (received_at);
ALTER TABLE endpoint_audit ENABLE ROW LEVEL SECURITY;

-- +goose Down
DROP TABLE endpoint_audit;
