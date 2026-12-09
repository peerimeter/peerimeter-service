package postgresstore

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type agentUpdateJobRow struct {
	ID                         string `gorm:"primaryKey"`
	NetworkID                  string
	NodeID                     string
	ReleaseTag                 string
	OS                         string
	Arch                       string
	ArtifactSHA                string `gorm:"column:artifact_sha256"`
	State                      string
	ProtectionMode             string
	RetainMaintenanceOnSuccess bool
	BastionNodeID              *string
	RequestedBy                string
	QueuedAt                   time.Time
	ExpiresAt                  time.Time
	ClaimedAt                  *time.Time
	UpdatedAt                  time.Time
	MaintenanceLastHandshake   *time.Time `gorm:"column:maintenance_last_handshake_at"`
	MainLastHandshake          *time.Time `gorm:"column:main_last_handshake_at"`
	Error                      *string
	ResultVersion              *string
	Attempt                    int
}

func (agentUpdateJobRow) TableName() string { return "agent_update_jobs" }

type agentUpdateAuditRow struct {
	JobID      string
	NetworkID  string
	NodeID     string
	Actor      string
	Action     string
	ReleaseTag string
	OccurredAt time.Time
}

func (agentUpdateAuditRow) TableName() string { return "agent_update_job_audit" }

func (s *Store) CreateAgentUpdateJobs(ctx context.Context, jobs []agentupdate.Job) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		lockOrder := append([]agentupdate.Job(nil), jobs...)
		sort.Slice(lockOrder, func(i, j int) bool {
			if lockOrder[i].NetworkID != lockOrder[j].NetworkID {
				return lockOrder[i].NetworkID < lockOrder[j].NetworkID
			}
			return lockOrder[i].NodeID < lockOrder[j].NodeID
		})
		for _, job := range lockOrder {
			if err := lockAgentUpdateNode(tx, job.NetworkID, job.NodeID); err != nil {
				return err
			}
		}
		for _, job := range jobs {
			if err := expireAgentUpdateJobs(tx, "network_id = ? AND node_id = ?", []any{job.NetworkID, job.NodeID}, job.QueuedAt); err != nil {
				return err
			}
			protectionMode := job.ProtectionMode
			if protectionMode == "" {
				protectionMode = agentupdate.ProtectionModeNone
			}
			var bastionNodeID *string
			if job.BastionNodeID != "" {
				v := job.BastionNodeID
				bastionNodeID = &v
			}
			row := agentUpdateJobRow{
				ID: job.ID, NetworkID: job.NetworkID, NodeID: job.NodeID, ReleaseTag: job.ReleaseTag,
				OS: job.OS, Arch: job.Arch, ArtifactSHA: job.ArtifactSHA, State: job.State,
				ProtectionMode: protectionMode, RetainMaintenanceOnSuccess: job.RetainMaintenanceOnSuccess, BastionNodeID: bastionNodeID,
				RequestedBy: job.RequestedBy, QueuedAt: job.QueuedAt, ExpiresAt: job.ExpiresAt,
				UpdatedAt: job.UpdatedAt, Attempt: 1,
			}
			if err := tx.Create(&row).Error; err != nil {
				if isUniqueViolation(err) {
					return agentupdate.ErrConflict
				}
				return err
			}
			if err := appendAgentUpdateAudit(tx, job, job.RequestedBy, "queued", job.QueuedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListAgentUpdateJobs(ctx context.Context, networkID string, limit int) ([]agentupdate.Job, error) {
	var rows []agentUpdateJobRow
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := expireAgentUpdateJobs(tx, "network_id = ?", []any{networkID}, time.Now().UTC()); err != nil {
			return err
		}
		return tx.Where("network_id = ?", networkID).Order("queued_at DESC").Limit(limit).Find(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	jobs := make([]agentupdate.Job, 0, len(rows))
	for _, row := range rows {
		jobs = append(jobs, row.job())
	}
	return jobs, nil
}

func (s *Store) GetAgentUpdateJob(ctx context.Context, networkID, jobID string) (agentupdate.Job, error) {
	var row agentUpdateJobRow
	if err := s.db.WithContext(ctx).Where("network_id = ? AND id = ?", networkID, jobID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return agentupdate.Job{}, agentupdate.ErrNotFound
		}
		return agentupdate.Job{}, err
	}
	return row.job(), nil
}

func (s *Store) ClaimAgentUpdateJob(ctx context.Context, networkID, nodeID string, now time.Time) (agentupdate.Job, error) {
	var claimed agentUpdateJobRow
	found := false
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := expireAgentUpdateJobs(tx, "network_id = ? AND node_id = ?", []any{networkID, nodeID}, now); err != nil {
			return err
		}
		var candidate agentUpdateJobRow
		err := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).
			Where("network_id = ? AND node_id = ? AND state IN ('queued', 'waiting_for_agent') AND expires_at > ?", networkID, nodeID, now).
			Order("queued_at ASC").First(&candidate).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// A prior claim may have committed even if its response was lost.
			if err := tx.Where("network_id = ? AND node_id = ? AND state = 'downloading'", networkID, nodeID).Order("claimed_at DESC").First(&candidate).Error; errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			} else if err != nil {
				return err
			}
			claimed, found = candidate, true
			return appendAgentUpdateAudit(tx, candidate.job(), candidate.NodeID, "claim_recovered", now)
		}
		if err != nil {
			return err
		}
		claimedAt := now
		if err := tx.Model(&agentUpdateJobRow{}).Where("id = ?", candidate.ID).
			Updates(map[string]any{"state": "downloading", "claimed_at": claimedAt, "updated_at": now}).Error; err != nil {
			return err
		}
		candidate.State, candidate.ClaimedAt, candidate.UpdatedAt = "downloading", &claimedAt, now
		claimed = candidate
		found = true
		return appendAgentUpdateAudit(tx, candidate.job(), candidate.NodeID, "claimed", now)
	})
	if err != nil {
		return agentupdate.Job{}, err
	}
	if !found {
		return agentupdate.Job{}, agentupdate.ErrNotFound
	}
	return claimed.job(), nil
}

func expireAgentUpdateJobs(tx *gorm.DB, scope string, args []any, now time.Time) error {
	var expired []agentUpdateJobRow
	queryArgs := append([]any{now}, args...)
	queryArgs = append(queryArgs, now)
	if err := tx.Raw("UPDATE agent_update_jobs SET state = 'expired', updated_at = ? WHERE "+scope+" AND state IN ('queued', 'waiting_for_agent') AND expires_at <= ? RETURNING *", queryArgs...).Scan(&expired).Error; err != nil {
		return err
	}
	for _, row := range expired {
		if err := appendAgentUpdateAudit(tx, row.job(), "system", "expired", now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateAgentUpdateJob(ctx context.Context, networkID, nodeID, jobID string, attempt int, state, safeError, resultVersion string, now time.Time) (agentupdate.Job, error) {
	return s.UpdateAgentUpdateJobWithHandshakes(ctx, networkID, nodeID, jobID, attempt, state, safeError, resultVersion, nil, nil, now)
}

func (s *Store) UpdateAgentUpdateJobWithHandshakes(ctx context.Context, networkID, nodeID, jobID string, attempt int, state, safeError, resultVersion string, maintenanceHandshake, mainHandshake *time.Time, now time.Time) (agentupdate.Job, error) {
	var updated agentUpdateJobRow
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current agentUpdateJobRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND network_id = ? AND node_id = ?", jobID, networkID, nodeID).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return agentupdate.ErrNotFound
			}
			return err
		}
		if current.Attempt != attempt {
			return agentupdate.ErrConflict
		}
		if state == "succeeded" && resultVersion != current.ReleaseTag {
			return agentupdate.ErrConflict
		}
		if current.State == state {
			currentError, currentResultVersion := "", ""
			if current.Error != nil {
				currentError = *current.Error
			}
			if current.ResultVersion != nil {
				currentResultVersion = *current.ResultVersion
			}
			if currentError != safeError || (resultVersion != "" && currentResultVersion != resultVersion) {
				return agentupdate.ErrConflict
			}
			tsUpdates := map[string]any{}
			if maintenanceHandshake != nil {
				ts := maintenanceHandshake.UTC()
				if current.MaintenanceLastHandshake == nil || ts.After(*current.MaintenanceLastHandshake) {
					tsUpdates["maintenance_last_handshake_at"] = ts
					current.MaintenanceLastHandshake = &ts
				}
			}
			if mainHandshake != nil {
				ts := mainHandshake.UTC()
				if current.MainLastHandshake == nil || ts.After(*current.MainLastHandshake) {
					tsUpdates["main_last_handshake_at"] = ts
					current.MainLastHandshake = &ts
				}
			}
			if len(tsUpdates) > 0 {
				tsUpdates["updated_at"] = now
				if err := tx.Model(&agentUpdateJobRow{}).Where("id = ?", current.ID).Updates(tsUpdates).Error; err != nil {
					return err
				}
				current.UpdatedAt = now
			}
			updated = current
			return nil
		}
		if !validJobTransition(current.State, state) {
			return agentupdate.ErrConflict
		}
		updates := map[string]any{"state": state, "updated_at": now}
		if safeError == "" {
			updates["error"] = nil
		} else {
			updates["error"] = safeError
		}
		if resultVersion != "" {
			updates["result_version"] = resultVersion
		}
		if maintenanceHandshake != nil {
			ts := maintenanceHandshake.UTC()
			if current.MaintenanceLastHandshake == nil || ts.After(*current.MaintenanceLastHandshake) {
				updates["maintenance_last_handshake_at"] = ts
				current.MaintenanceLastHandshake = &ts
			}
		}
		if mainHandshake != nil {
			ts := mainHandshake.UTC()
			if current.MainLastHandshake == nil || ts.After(*current.MainLastHandshake) {
				updates["main_last_handshake_at"] = ts
				current.MainLastHandshake = &ts
			}
		}
		if err := tx.Model(&agentUpdateJobRow{}).Where("id = ?", current.ID).Updates(updates).Error; err != nil {
			return err
		}
		current.State, current.UpdatedAt = state, now
		if safeError == "" {
			current.Error = nil
		} else {
			current.Error = &safeError
		}
		if resultVersion != "" {
			current.ResultVersion = &resultVersion
		}
		updated = current
		return appendAgentUpdateAudit(tx, current.job(), nodeID, state, now)
	})
	if err != nil {
		return agentupdate.Job{}, err
	}
	return updated.job(), nil
}

func (s *Store) RetryAgentUpdateJob(ctx context.Context, networkID, jobID, actor string, now time.Time, expiresAt time.Time) (agentupdate.Job, error) {
	var retried agentUpdateJobRow
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current agentUpdateJobRow
		if err := tx.Where("id = ? AND network_id = ?", jobID, networkID).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return agentupdate.ErrNotFound
			}
			return err
		}
		if err := lockAgentUpdateNode(tx, current.NetworkID, current.NodeID); err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND network_id = ? AND node_id = ?", jobID, networkID, current.NodeID).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return agentupdate.ErrNotFound
			}
			return err
		}
		if current.State != "failed" && current.State != "expired" && current.State != "rolled_back" && current.State != "released" {
			return agentupdate.ErrConflict
		}
		var newer int64
		if err := tx.Model(&agentUpdateJobRow{}).Where("network_id = ? AND node_id = ? AND id <> ? AND queued_at >= ?", current.NetworkID, current.NodeID, current.ID, current.QueuedAt).Count(&newer).Error; err != nil {
			return err
		}
		if newer > 0 {
			return agentupdate.ErrConflict
		}
		if err := tx.Model(&agentUpdateJobRow{}).Where("id = ?", current.ID).Updates(map[string]any{
			"state": "queued", "requested_by": actor, "queued_at": now, "expires_at": expiresAt,
			"updated_at": now, "claimed_at": nil, "error": nil, "result_version": nil,
			"maintenance_last_handshake_at": nil, "main_last_handshake_at": nil,
			"attempt": gorm.Expr("attempt + 1"),
		}).Error; err != nil {
			return err
		}
		current.State, current.RequestedBy, current.QueuedAt, current.ExpiresAt, current.UpdatedAt = "queued", actor, now, expiresAt, now
		current.ClaimedAt, current.Error, current.ResultVersion, current.Attempt = nil, nil, nil, current.Attempt+1
		current.MaintenanceLastHandshake, current.MainLastHandshake = nil, nil
		retried = current
		return appendAgentUpdateAudit(tx, current.job(), actor, "retried", now)
	})
	if err != nil {
		if isUniqueViolation(err) {
			return agentupdate.Job{}, agentupdate.ErrConflict
		}
		return agentupdate.Job{}, err
	}
	return retried.job(), nil
}

// ReleaseAgentUpdateMaintenance releases a retained maintenance tunnel after operator intervention.
func (s *Store) ReleaseAgentUpdateMaintenance(ctx context.Context, networkID, jobID, actor string, now time.Time) (agentupdate.Job, error) {
	var released agentUpdateJobRow
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current agentUpdateJobRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND network_id = ?", jobID, networkID).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return agentupdate.ErrNotFound
			}
			return err
		}
		if current.State != "maintenance_retained" {
			return agentupdate.ErrConflict
		}
		if err := tx.Model(&agentUpdateJobRow{}).Where("id = ?", current.ID).Updates(map[string]any{
			"state":      "released",
			"updated_at": now,
		}).Error; err != nil {
			return err
		}
		current.State, current.UpdatedAt = "released", now
		released = current
		return appendAgentUpdateAudit(tx, current.job(), actor, "maintenance_released", now)
	})
	if err != nil {
		return agentupdate.Job{}, err
	}
	return released.job(), nil
}

func (s *Store) ConsumeAgentUpdateProofNonce(ctx context.Context, networkID, nodeID, nonce string, now time.Time) (bool, error) {
	var inserted int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("DELETE FROM agent_update_proof_nonces WHERE created_at < ?", now.Add(-5*time.Minute)).Error; err != nil {
			return err
		}
		result := tx.Exec("INSERT INTO agent_update_proof_nonces (network_id, node_id, nonce, created_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", networkID, nodeID, nonce, now)
		inserted = result.RowsAffected
		return result.Error
	})
	return inserted == 1, err
}

func appendAgentUpdateAudit(tx *gorm.DB, job agentupdate.Job, actor, action string, now time.Time) error {
	return tx.Create(&agentUpdateAuditRow{JobID: job.ID, NetworkID: job.NetworkID, NodeID: job.NodeID, Actor: actor, Action: action, ReleaseTag: job.ReleaseTag, OccurredAt: now}).Error
}

func isUniqueViolation(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == "23505"
}

func validJobTransition(current, next string) bool {
	transitions := map[string][]string{
		"downloading":                    {"maintenance_starting", "verifying", "failed"},
		"maintenance_starting":           {"awaiting_maintenance_handshake", "awaiting_maintenance_ssh", "failed", "maintenance_retained"},
		"awaiting_maintenance_handshake": {"verifying", "downloading", "failed", "maintenance_retained"},
		"awaiting_maintenance_ssh":       {"verifying", "downloading", "failed", "maintenance_retained"},
		"verifying":                      {"installing", "failed", "maintenance_retained"},
		"installing":                     {"restarting", "awaiting_main_handshake", "awaiting_main_ssh", "succeeded", "failed", "rolled_back", "maintenance_retained"},
		"restarting":                     {"awaiting_main_handshake", "awaiting_main_ssh", "succeeded", "failed", "rolled_back", "maintenance_retained"},
		"awaiting_main_handshake":        {"succeeded", "maintenance_retained", "failed", "rolled_back"},
		"awaiting_main_ssh":              {"succeeded", "maintenance_retained", "failed", "rolled_back"},
	}
	for _, allowed := range transitions[current] {
		if allowed == next {
			return true
		}
	}
	return false
}

func (row agentUpdateJobRow) job() agentupdate.Job {
	job := agentupdate.Job{
		ID: row.ID, Version: agentupdate.APIVersion, NetworkID: row.NetworkID, NodeID: row.NodeID,
		ReleaseTag: row.ReleaseTag, OS: row.OS, Arch: row.Arch, ArtifactSHA: row.ArtifactSHA,
		State: row.State, ProtectionMode: row.ProtectionMode, RetainMaintenanceOnSuccess: row.RetainMaintenanceOnSuccess, RequestedBy: row.RequestedBy, QueuedAt: row.QueuedAt,
		ExpiresAt: row.ExpiresAt, ClaimedAt: row.ClaimedAt, UpdatedAt: row.UpdatedAt,
		MaintenanceLastHandshake: row.MaintenanceLastHandshake, MainLastHandshake: row.MainLastHandshake,
		Attempt: row.Attempt,
	}
	if row.BastionNodeID != nil {
		job.BastionNodeID = *row.BastionNodeID
	}
	if row.Error != nil {
		job.Error = *row.Error
	}
	if row.ResultVersion != nil {
		job.ResultVersion = *row.ResultVersion
	}
	return job
}

func lockAgentUpdateNode(tx *gorm.DB, networkID, nodeID string) error {
	var registration registrationRow
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("network_id", "node_id").
		Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&registration).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return agentupdate.ErrNotFound
	}
	return err
}
