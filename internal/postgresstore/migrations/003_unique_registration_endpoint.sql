-- +goose Up
CREATE UNIQUE INDEX registrations_network_public_endpoint_unique
    ON registrations (network_id, (document ->> 'public_endpoint'))
    WHERE COALESCE(document ->> 'public_endpoint', '') <> '';

-- +goose Down
DROP INDEX registrations_network_public_endpoint_unique;
