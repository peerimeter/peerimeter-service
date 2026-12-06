package postgresstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type auditRow struct {
	NetworkID  string
	NodeID     string
	PeerLow    string
	PeerHigh   string
	Origin     string
	Producer   string
	EventID    string
	ReceivedAt time.Time
	Document   datatypes.JSON
}

func (s *Store) PruneEndpointAudit(ctx context.Context, before time.Time, maxRows int) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := lockEndpointAuditPruning(tx); err != nil {
			return err
		}
		if err := tx.Exec("DELETE FROM endpoint_audit WHERE received_at < ?", before).Error; err != nil {
			return err
		}
		return trimEndpointAudit(tx, maxRows)
	})
}

func lockEndpointAuditPruning(tx *gorm.DB) error {
	return tx.Exec("SELECT pg_advisory_xact_lock(96317, 0)").Error
}

func trimEndpointAudit(tx *gorm.DB, maxRows int) error {
	if maxRows < 1 {
		return errors.New("endpoint audit max rows must be greater than zero")
	}
	return tx.Exec(`
		DELETE FROM endpoint_audit
		WHERE id < (
			SELECT id
			FROM endpoint_audit
			ORDER BY id DESC
			OFFSET ? LIMIT 1
		)
	`, maxRows-1).Error
}

func (s *Store) PreviouslyVerified(ctx context.Context, network, node string, since time.Time) ([]endpointaudit.Event, error) {
	rows, err := s.db.WithContext(ctx).Raw(`
		SELECT DISTINCT ON (document->>'peer_node_id') document
		FROM endpoint_audit
		WHERE network_id = ? AND node_id = ? AND received_at >= ?
		  AND origin = 'agent' AND document->>'kind' = 'peer_verification_reported'
		  AND document->>'result' = 'verified'
		ORDER BY document->>'peer_node_id', id DESC
	`, network, node, since).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []endpointaudit.Event
	for rows.Next() {
		var raw []byte
		var event endpointaudit.Event
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *Store) PreviouslyUnverified(ctx context.Context, network, node string, since time.Time, filter endpointaudit.RecoveryFilter) ([]endpointaudit.Event, error) {
	peerFilters, err := json.Marshal(filter.Peers)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.WithContext(ctx).Raw(`
		SELECT DISTINCT ON (failed.document->>'peer_node_id') failed.document
		FROM endpoint_audit failed
		WHERE failed.network_id = ? AND failed.node_id = ? AND failed.received_at >= ?
		  AND failed.origin = 'agent' AND failed.document->>'kind' = 'peer_verification_reported'
		  AND failed.document->>'result' = 'unverified' AND failed.document->>'endpoint' <> ''
		  AND COALESCE(failed.document->>'attempt_id', '') <> ''
		  AND COALESCE(failed.document->>'previous_attempt_id', '') = ''
		  AND failed.document->>'node_key_id' = ?
		  AND EXISTS (
			SELECT 1 FROM jsonb_each(?::jsonb) AS current_peer(peer_id, revisions)
			WHERE current_peer.peer_id = failed.document->>'peer_node_id'
			  AND current_peer.revisions->>'peer_key_id' = failed.document->>'peer_key_id'
			  AND current_peer.revisions->>'endpoint_revision' = COALESCE(failed.document->>'endpoint_revision', '')
			  AND current_peer.revisions->>'peer_endpoint_revision' = COALESCE(failed.document->>'peer_endpoint_revision', '')
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM endpoint_audit issued
			WHERE issued.network_id = failed.network_id AND issued.node_id = failed.node_id
			  AND issued.origin = 'agent' AND issued.document->>'kind' = 'attempt_retry_requested'
			  AND issued.document->>'attempt_id' = failed.document->>'attempt_id'
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM endpoint_audit retry
			WHERE retry.network_id = failed.network_id AND retry.node_id = failed.node_id
			  AND retry.origin = 'agent' AND retry.document->>'kind' = 'attempt_retry_requested'
			  AND retry.document->>'previous_attempt_id' = failed.document->>'attempt_id'
		  )
		ORDER BY failed.document->>'peer_node_id', failed.id DESC
	`, network, node, since, filter.NodeKeyID, string(peerFilters)).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []endpointaudit.Event
	for rows.Next() {
		var raw []byte
		var event endpointaudit.Event
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *Store) AppendAudit(ctx context.Context, networkID string, events []endpointaudit.Event) error {
	if len(events) == 0 {
		return nil
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return appendAudit(tx, networkID, events)
	})
}

func appendAudit(tx *gorm.DB, networkID string, events []endpointaudit.Event) error {
	// Serializing each network's append preserves visibility order for cursors.
	if err := tx.Exec("SELECT id FROM networks WHERE id = ? FOR KEY SHARE", networkID).Error; err != nil {
		return err
	}
	if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 96317))", networkID).Error; err != nil {
		return err
	}
	now := time.Now().UTC()
	agentEvents := 0
	for _, event := range events {
		if event.Origin == "agent" {
			agentEvents++
		}
	}
	if agentEvents > 0 {
		var recent int
		if err := tx.Raw("SELECT count(*) FROM endpoint_audit WHERE network_id = ? AND origin = 'agent' AND received_at >= ?", networkID, now.Add(-time.Minute)).Scan(&recent).Error; err != nil {
			return err
		}
		if recent+agentEvents > endpointaudit.MaxAgentEventsPerMinute {
			return endpointaudit.ErrRateLimited
		}
	}
	if err := tx.Exec("DELETE FROM endpoint_audit WHERE network_id = ? AND received_at < ?", networkID, now.Add(-endpointaudit.Retention)).Error; err != nil {
		return err
	}
	rows := make([]auditRow, 0, len(events))
	for _, event := range events {
		event.ReceivedAt = now
		document, err := json.Marshal(event)
		if err != nil {
			return err
		}
		low, high := endpointaudit.Pair(event.NodeID, event.PeerID)
		rows = append(rows, auditRow{
			NetworkID: networkID, NodeID: event.NodeID, PeerLow: low, PeerHigh: high, Origin: event.Origin,
			Producer: event.Producer(), EventID: event.EventID, ReceivedAt: now, Document: datatypes.JSON(document),
		})
	}
	return tx.Table("endpoint_audit").Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
}

func (s *Store) QueryAudit(ctx context.Context, query endpointaudit.Query) (endpointaudit.Page, error) {
	db := s.db.WithContext(ctx)
	if query.Until == 0 {
		if err := db.Raw("SELECT COALESCE(MAX(id), 0) FROM endpoint_audit WHERE network_id = ?", query.NetworkID).Scan(&query.Until).Error; err != nil {
			return endpointaudit.Page{}, err
		}
	}
	selectRows := db.Table("endpoint_audit").Select("id, document").
		Where("network_id = ? AND received_at >= ? AND received_at < ? AND id <= ?", query.NetworkID, query.From, query.To, query.Until)
	if query.Descending {
		if query.Before > 0 {
			selectRows = selectRows.Where("id < ?", query.Before)
		}
	} else {
		selectRows = selectRows.Where("id > ?", query.After)
	}
	if query.NodeID == "" && query.PeerID == "" {
		// A management query without a node ID returns the complete network audit.
	} else if query.PeerID == "" {
		selectRows = selectRows.Where("node_id = ?", query.NodeID)
	} else {
		low, high := endpointaudit.Pair(query.NodeID, query.PeerID)
		selectRows = selectRows.Where("peer_low = ? AND peer_high = ?", low, high)
	}
	order := "id"
	if query.Descending {
		order = "id DESC"
	}
	rows, err := selectRows.Order(order).Limit(query.Limit + 1).Rows()
	if err != nil {
		return endpointaudit.Page{}, err
	}
	defer rows.Close()
	page := endpointaudit.Page{Version: 1, Events: []endpointaudit.Event{}, NextAfter: query.After, NextBefore: query.Before, Until: query.Until}
	for rows.Next() {
		if len(page.Events) == query.Limit {
			page.More = true
			break
		}
		var id int64
		var data []byte
		var event endpointaudit.Event
		if err := rows.Scan(&id, &data); err != nil {
			return endpointaudit.Page{}, err
		}
		if err := json.Unmarshal(data, &event); err != nil {
			return endpointaudit.Page{}, err
		}
		event.ID = id
		page.Events = append(page.Events, event)
		if query.Descending {
			page.NextBefore = id
		} else {
			page.NextAfter = id
		}
	}
	return page, rows.Err()
}
