-- +goose Up
ALTER TABLE networks ADD COLUMN peer_list_version bigint NOT NULL DEFAULT 1;
ALTER TABLE peer_health_reports ADD COLUMN peer_list_version bigint NOT NULL DEFAULT 1;

-- +goose StatementBegin
CREATE FUNCTION bump_network_peer_list_version() RETURNS trigger AS $$
DECLARE
    affected_network_id text;
BEGIN
    IF TG_OP = 'UPDATE' AND
       jsonb_build_object(
           'version', OLD.document->'version',
           'node_id', OLD.document->'node_id',
           'public_key', OLD.document->'public_key',
           'registered_at', OLD.document->'registered_at',
           'tunnel_address', OLD.document->'tunnel_address',
           'listen_port', OLD.document->'listen_port',
           'local_addresses', OLD.document->'local_addresses',
           'primary_interface', OLD.document->'primary_interface',
           'public_endpoint', OLD.document->'public_endpoint',
           'endpoint_candidate', OLD.document->'endpoint_candidate',
           'maintenance_endpoint', OLD.document->'maintenance_endpoint'
       ) IS NOT DISTINCT FROM jsonb_build_object(
           'version', NEW.document->'version',
           'node_id', NEW.document->'node_id',
           'public_key', NEW.document->'public_key',
           'registered_at', NEW.document->'registered_at',
           'tunnel_address', NEW.document->'tunnel_address',
           'listen_port', NEW.document->'listen_port',
           'local_addresses', NEW.document->'local_addresses',
           'primary_interface', NEW.document->'primary_interface',
           'public_endpoint', NEW.document->'public_endpoint',
           'endpoint_candidate', NEW.document->'endpoint_candidate',
           'maintenance_endpoint', NEW.document->'maintenance_endpoint'
       ) THEN
        RETURN NEW;
    END IF;

    IF TG_OP = 'DELETE' THEN
        affected_network_id := OLD.network_id;
    ELSE
        affected_network_id := NEW.network_id;
    END IF;
    UPDATE networks SET peer_list_version = peer_list_version + 1 WHERE id = affected_network_id;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER registrations_peer_list_version
AFTER INSERT OR UPDATE OR DELETE ON registrations
FOR EACH ROW EXECUTE FUNCTION bump_network_peer_list_version();

-- +goose Down
DROP TRIGGER registrations_peer_list_version ON registrations;
DROP FUNCTION bump_network_peer_list_version();
ALTER TABLE networks DROP COLUMN peer_list_version;
ALTER TABLE peer_health_reports DROP COLUMN peer_list_version;
