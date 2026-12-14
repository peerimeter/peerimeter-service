package postgresstore

import (
	"context"
	"encoding/json"
	"time"

	"gorm.io/gorm"

	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

func (s *Store) PutPeerHealth(ctx context.Context, networkID string, report peerhealth.Received) error {
	document, err := json.Marshal(report)
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		lockKey := networkID + ":" + report.NodeID
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 96320))", lockKey).Error; err != nil {
			return err
		}
		var current struct {
			ObservedAt      time.Time
			ReceivedAt      time.Time
			Document        []byte
			PeerListVersion int64
		}
		result := tx.Raw(`
			SELECT observed_at, received_at, document, peer_list_version
			FROM peer_health_reports
			WHERE network_id = ? AND node_id = ?
			FOR UPDATE`, networkID, report.NodeID).Scan(&current)
		if result.Error != nil {
			return result.Error
		}
		version := int64(1)
		if result.RowsAffected > 0 {
			if !current.ObservedAt.Before(report.ObservedAt) || !current.ReceivedAt.Before(report.ReceivedAt.Add(-2*time.Second)) {
				return nil
			}
			var previous peerhealth.Received
			if err := json.Unmarshal(current.Document, &previous); err != nil {
				return err
			}
			registrations, err := s.agentPeerHealthRegistrations(ctx, tx, networkID, agentPeerHealthNodeIDs(previous, report))
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			previousRevision := agentPeerHealthListRevision(now, report.NodeID, previous, registrations)
			nextRevision := agentPeerHealthListRevision(now, report.NodeID, report, registrations)
			version = current.PeerListVersion
			if previousRevision != nextRevision {
				version++
			}
		}
		return tx.Exec(`
			INSERT INTO peer_health_reports (network_id, node_id, observed_at, received_at, document, peer_list_version)
			VALUES (?, ?, ?, ?, CAST(? AS jsonb), ?)
			ON CONFLICT (network_id, node_id) DO UPDATE
			SET observed_at = EXCLUDED.observed_at, received_at = EXCLUDED.received_at,
			    document = EXCLUDED.document, peer_list_version = EXCLUDED.peer_list_version
			WHERE peer_health_reports.observed_at < EXCLUDED.observed_at
			  AND peer_health_reports.received_at < EXCLUDED.received_at - interval '2 seconds'
		`, networkID, report.NodeID, report.ObservedAt, report.ReceivedAt, string(document), version).Error
	})
}

func (s *Store) ListPeerHealth(ctx context.Context, networkID string, since time.Time) ([]peerhealth.Received, error) {
	return s.listPeerHealth(ctx, networkID, "", since)
}

func (s *Store) ListPeerHealthForNode(ctx context.Context, networkID, nodeID string, since time.Time) ([]peerhealth.Received, error) {
	return s.listPeerHealth(ctx, networkID, nodeID, since)
}

func (s *Store) listPeerHealth(ctx context.Context, networkID, nodeID string, since time.Time) ([]peerhealth.Received, error) {
	query := s.db.WithContext(ctx).Raw("SELECT document FROM peer_health_reports WHERE network_id = ? AND received_at >= ?", networkID, since)
	if nodeID != "" {
		query = s.db.WithContext(ctx).Raw("SELECT document FROM peer_health_reports WHERE network_id = ? AND node_id = ? AND received_at >= ?", networkID, nodeID, since)
	}
	rows, err := query.Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []peerhealth.Received
	for rows.Next() {
		var data []byte
		var report peerhealth.Received
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &report); err != nil {
			return nil, err
		}
		result = append(result, report)
	}
	return result, rows.Err()
}
