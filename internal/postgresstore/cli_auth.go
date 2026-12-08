package postgresstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/cliauth"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type cliAuthorizationRow struct {
	ID            string `gorm:"primaryKey"`
	DeviceID      string
	CallbackURI   string
	State         string
	CodeChallenge string
	Status        string
	ExpiresAt     time.Time
	ApprovedUser  string
	DeviceName    string
	NetworkIDs    datatypes.JSON
	CodeHash      string
	CodeExpiresAt *time.Time
	ConsumedAt    *time.Time
}

func (cliAuthorizationRow) TableName() string { return "cli_authorizations" }

type cliCredentialRow struct {
	ID                     string `gorm:"primaryKey"`
	DeviceID               string
	TokenHash              string
	PreviousTokenHash      string
	PreviousTokenExpiresAt *time.Time
	RotationID             string
	Username               string
	DeviceName             string
	NetworkIDs             datatypes.JSON
	CreatedAt              time.Time
	LastUsedAt             *time.Time
	RevokedAt              *time.Time
}

func (cliCredentialRow) TableName() string { return "cli_credentials" }

func (s *Store) CreateCLIAuthorization(ctx context.Context, request cliauth.Request) error {
	if err := s.db.WithContext(ctx).Where("expires_at < ?", time.Now().Add(-24*time.Hour)).Delete(&cliAuthorizationRow{}).Error; err != nil {
		return err
	}
	return s.db.WithContext(ctx).Omit("CodeHash").Create(&cliAuthorizationRow{
		ID: request.ID, DeviceID: request.DeviceID, CallbackURI: request.CallbackURI, State: request.State,
		CodeChallenge: request.CodeChallenge, Status: request.Status, ExpiresAt: request.ExpiresAt,
		DeviceName: request.DeviceName,
	}).Error
}

func (s *Store) GetCLIAuthorization(ctx context.Context, id string) (cliauth.Request, error) {
	var row cliAuthorizationRow
	if err := s.db.WithContext(ctx).First(&row, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return cliauth.Request{}, cliauth.ErrNotFound
		}
		return cliauth.Request{}, err
	}
	var networkIDs []string
	if len(row.NetworkIDs) > 0 {
		if err := json.Unmarshal(row.NetworkIDs, &networkIDs); err != nil {
			return cliauth.Request{}, err
		}
	}
	request := cliauth.Request{
		ID: row.ID, DeviceID: row.DeviceID, CallbackURI: row.CallbackURI, State: row.State, CodeChallenge: row.CodeChallenge,
		DeviceName: row.DeviceName, Status: row.Status, ExpiresAt: row.ExpiresAt,
		Username: row.ApprovedUser, NetworkIDs: networkIDs, CodeHash: row.CodeHash,
	}
	if row.CodeExpiresAt != nil {
		request.CodeExpiresAt = *row.CodeExpiresAt
	}
	return request, nil
}

func (s *Store) ApproveCLIAuthorization(ctx context.Context, id, username, deviceName string, networkIDs []string, codeHash string, codeExpiresAt time.Time) error {
	encoded, err := json.Marshal(networkIDs)
	if err != nil {
		return err
	}
	result := s.db.WithContext(ctx).Model(&cliAuthorizationRow{}).
		Where("id = ? AND status = 'pending' AND expires_at > ?", id, time.Now()).
		Updates(map[string]any{"status": "approved", "approved_user": username, "device_name": deviceName, "network_ids": datatypes.JSON(encoded), "code_hash": codeHash, "code_expires_at": codeExpiresAt})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return cliauth.ErrNotFound
	}
	return nil
}

func (s *Store) DenyCLIAuthorization(ctx context.Context, id string, now time.Time) error {
	result := s.db.WithContext(ctx).Model(&cliAuthorizationRow{}).
		Where("id = ? AND status = 'pending' AND expires_at > ?", id, now).
		Update("status", "denied")
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return cliauth.ErrNotFound
	}
	return nil
}

func (s *Store) ExchangeCLIAuthCode(ctx context.Context, codeHash, challenge, callbackURI, credentialID, tokenHash string, now time.Time) (cliauth.Credential, error) {
	var credential cliauth.Credential
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var authorization cliAuthorizationRow
		if err := tx.Where("code_hash = ? AND code_challenge = ? AND callback_uri = ? AND status = 'approved' AND code_expires_at > ? AND consumed_at IS NULL", codeHash, challenge, callbackURI, now).First(&authorization).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return cliauth.ErrNotFound
			}
			return err
		}
		consumed := tx.Model(&cliAuthorizationRow{}).
			Where("id = ? AND consumed_at IS NULL AND code_expires_at > ?", authorization.ID, now).
			Update("consumed_at", now)
		if consumed.Error != nil {
			return consumed.Error
		}
		if consumed.RowsAffected != 1 {
			return cliauth.ErrNotFound
		}
		var networkIDs []string
		if err := json.Unmarshal(authorization.NetworkIDs, &networkIDs); err != nil || len(networkIDs) == 0 {
			return errors.New("approved CLI authorization has invalid network scope")
		}
		encoded, err := json.Marshal(networkIDs)
		if err != nil {
			return err
		}
		lockKey, err := cliCredentialLockKey(authorization.ApprovedUser, authorization.DeviceID)
		if err != nil {
			return err
		}
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", lockKey).Error; err != nil {
			return err
		}
		var row cliCredentialRow
		replacedTokenHash := ""
		lookupErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("username = ? AND device_id = ? AND revoked_at IS NULL", authorization.ApprovedUser, authorization.DeviceID).First(&row).Error
		switch {
		case lookupErr == nil:
			replacedTokenHash = row.TokenHash
			if err := tx.Model(&row).Updates(map[string]any{
				"token_hash": tokenHash, "device_name": authorization.DeviceName,
				"previous_token_hash": nil, "previous_token_expires_at": nil, "rotation_id": nil,
				"network_ids": datatypes.JSON(encoded), "last_used_at": nil,
			}).Error; err != nil {
				return err
			}
			row.TokenHash, row.DeviceName, row.NetworkIDs, row.LastUsedAt = tokenHash, authorization.DeviceName, datatypes.JSON(encoded), nil
		case errors.Is(lookupErr, gorm.ErrRecordNotFound):
			if err := tx.Exec("SELECT pg_advisory_xact_lock(96319, 1)").Error; err != nil {
				return err
			}
			var activeCredentials int64
			if err := tx.Model(&cliCredentialRow{}).Where("revoked_at IS NULL").Count(&activeCredentials).Error; err != nil {
				return err
			}
			if activeCredentials >= cliauth.MaxActiveCredentials {
				return cliauth.ErrCredentialLimit
			}
			row = cliCredentialRow{
				ID: credentialID, DeviceID: authorization.DeviceID, TokenHash: tokenHash, Username: authorization.ApprovedUser,
				DeviceName: authorization.DeviceName, NetworkIDs: datatypes.JSON(encoded), CreatedAt: now,
			}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
		default:
			return lookupErr
		}
		credential = cliauth.Credential{ID: row.ID, Username: row.Username, Name: row.DeviceName, NetworkIDs: networkIDs, CreatedAt: row.CreatedAt, ReplacedTokenHash: replacedTokenHash}
		return nil
	})
	return credential, err
}

func cliCredentialLockKey(username, deviceID string) (string, error) {
	key, err := json.Marshal([]string{username, deviceID})
	return string(key), err
}

func (s *Store) RotateCLICredential(ctx context.Context, currentHash, replacementHash, rotationID, networkID string, now time.Time) (cliauth.Credential, error) {
	var result cliauth.Credential
	scope, err := json.Marshal([]string{networkID})
	if err != nil {
		return result, err
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row cliCredentialRow
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("revoked_at IS NULL AND network_ids @> ?::jsonb AND (token_hash = ? OR previous_token_hash = ?)", string(scope), currentHash, currentHash).
			First(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return cliauth.ErrNotFound
		}
		if err != nil {
			return err
		}
		if row.TokenHash == replacementHash {
			if row.RotationID != rotationID || row.PreviousTokenHash != currentHash {
				return cliauth.ErrNotFound
			}
		} else {
			if row.TokenHash != currentHash {
				return cliauth.ErrNotFound
			}
			expiresAt := now.Add(cliauth.CredentialRotationGrace)
			replacedHash := row.PreviousTokenHash
			if err := tx.Model(&row).Updates(map[string]any{
				"token_hash": replacementHash, "previous_token_hash": currentHash,
				"previous_token_expires_at": expiresAt, "rotation_id": rotationID, "last_used_at": now,
			}).Error; err != nil {
				return err
			}
			row.TokenHash, row.PreviousTokenHash, row.PreviousTokenExpiresAt, row.RotationID = replacementHash, currentHash, &expiresAt, rotationID
			var networkIDs []string
			if err := json.Unmarshal(row.NetworkIDs, &networkIDs); err != nil {
				return err
			}
			result = cliauth.Credential{ID: row.ID, Username: row.Username, Name: row.DeviceName, NetworkIDs: networkIDs, CreatedAt: row.CreatedAt, ReplacedTokenHash: replacedHash, PreviousTokenExpiresAt: expiresAt}
			return nil
		}
		var networkIDs []string
		if err := json.Unmarshal(row.NetworkIDs, &networkIDs); err != nil {
			return err
		}
		result = cliauth.Credential{ID: row.ID, Username: row.Username, Name: row.DeviceName, NetworkIDs: networkIDs, CreatedAt: row.CreatedAt}
		if row.PreviousTokenExpiresAt != nil {
			result.PreviousTokenExpiresAt = *row.PreviousTokenExpiresAt
		}
		return nil
	})
	return result, err
}

func (s *Store) ListCLICredentials(ctx context.Context, username string) ([]cliauth.Credential, error) {
	var rows []cliCredentialRow
	query := s.db.WithContext(ctx).Order("created_at DESC")
	if username != "" {
		query = query.Where("username = ?", username)
	}
	if err := query.Find(&rows).Error; err != nil {
		return nil, err
	}
	result := make([]cliauth.Credential, 0, len(rows))
	for _, row := range rows {
		var networkIDs []string
		if err := json.Unmarshal(row.NetworkIDs, &networkIDs); err != nil {
			return nil, err
		}
		result = append(result, cliauth.Credential{ID: row.ID, Username: row.Username, Name: row.DeviceName, NetworkIDs: networkIDs, CreatedAt: row.CreatedAt, LastUsedAt: row.LastUsedAt, RevokedAt: row.RevokedAt})
	}
	return result, nil
}

func (s *Store) RevokeCLICredential(ctx context.Context, id, username string, now time.Time) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var identity cliCredentialRow
		identityQuery := tx.Select("device_id").Where("id = ?", id)
		if username != "" {
			identityQuery = identityQuery.Where("username = ?", username)
		}
		if err := identityQuery.First(&identity).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return cliauth.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 96318))", "cli-credential-revoke:"+identity.DeviceID).Error; err != nil {
			return err
		}
		var credential cliCredentialRow
		query := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND revoked_at IS NULL", id)
		if username != "" {
			query = query.Where("username = ?", username)
		}
		if err := query.First(&credential).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return cliauth.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := tx.Model(&cliCredentialRow{}).Where("id = ?", id).Update("revoked_at", now).Error; err != nil {
			return err
		}
		var networkIDs []string
		if err := json.Unmarshal(credential.NetworkIDs, &networkIDs); err != nil {
			return err
		}
		if len(networkIDs) == 0 {
			return nil
		}
		var canceled []agentUpdateJobRow
		if err := tx.Raw(`UPDATE agent_update_jobs AS jobs
			SET state = 'failed', error = 'credential_revoked', updated_at = ?
			FROM registrations
			WHERE registrations.network_id = jobs.network_id AND registrations.node_id = jobs.node_id
			AND registrations.document ->> 'cli_device_id' = ?
			AND registrations.document ->> 'auth_type' = 'cli_credential'
			AND jobs.network_id IN ?
			AND NOT EXISTS (
				SELECT 1 FROM cli_credentials active
				WHERE active.device_id = registrations.document ->> 'cli_device_id'
				AND active.revoked_at IS NULL
				AND active.network_ids @> jsonb_build_array(jobs.network_id)
			)
			AND jobs.state IN ('queued', 'waiting_for_agent', 'downloading', 'verifying', 'installing', 'restarting')
			RETURNING jobs.*`, now, credential.DeviceID, networkIDs).Scan(&canceled).Error; err != nil {
			return err
		}
		for _, row := range canceled {
			if err := appendAgentUpdateAudit(tx, row.job(), "system", "credential_revoked", now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) AuthenticateCLICredential(ctx context.Context, tokenHash, networkID string, now time.Time) (bool, error) {
	scope, err := json.Marshal([]string{networkID})
	if err != nil {
		return false, err
	}
	var credential cliCredentialRow
	err = s.db.WithContext(ctx).
		Select("id").
		Where("(token_hash = ? OR (previous_token_hash = ? AND previous_token_expires_at > ?)) AND revoked_at IS NULL AND network_ids @> ?::jsonb", tokenHash, tokenHash, now, string(scope)).
		First(&credential).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.db.WithContext(ctx).Model(&cliCredentialRow{}).
		Where("id = ? AND (token_hash = ? OR (previous_token_hash = ? AND previous_token_expires_at > ?)) AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at < ?)", credential.ID, tokenHash, tokenHash, now, now.Add(-time.Minute)).
		Update("last_used_at", now).Error; err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) ActiveCLICredentialTokenHashes(ctx context.Context, limit int) ([]cliauth.CredentialTokenHash, error) {
	if limit <= 0 {
		return []cliauth.CredentialTokenHash{}, nil
	}
	var rows []cliCredentialRow
	err := s.db.WithContext(ctx).Where("revoked_at IS NULL").Order("created_at DESC").Limit(limit).Find(&rows).Error
	if err != nil {
		return nil, err
	}
	now := time.Now()
	hashes := make([]cliauth.CredentialTokenHash, 0, min(limit, len(rows)*2))
	for _, row := range rows {
		if len(hashes) == limit {
			break
		}
		hashes = append(hashes, cliauth.CredentialTokenHash{Hash: row.TokenHash})
		if row.PreviousTokenHash != "" && row.PreviousTokenExpiresAt != nil && now.Before(*row.PreviousTokenExpiresAt) && len(hashes) < limit {
			hashes = append(hashes, cliauth.CredentialTokenHash{Hash: row.PreviousTokenHash, ExpiresAt: *row.PreviousTokenExpiresAt})
		}
	}
	return hashes, nil
}

func (s *Store) CLICredentialTokenHash(ctx context.Context, id string) (string, error) {
	var tokenHash string
	err := s.db.WithContext(ctx).Model(&cliCredentialRow{}).
		Where("id = ? AND revoked_at IS NULL", id).Pluck("token_hash", &tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", cliauth.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if tokenHash == "" {
		return "", cliauth.ErrNotFound
	}
	return tokenHash, nil
}

func (s *Store) ResolveCLICredential(ctx context.Context, tokenHash, networkID string, now time.Time) (string, bool, error) {
	scope, err := json.Marshal([]string{networkID})
	if err != nil {
		return "", false, err
	}
	var credential cliCredentialRow
	err = s.db.WithContext(ctx).
		Select("id", "device_id").
		Where("(token_hash = ? OR (previous_token_hash = ? AND previous_token_expires_at > ?)) AND revoked_at IS NULL AND network_ids @> ?::jsonb", tokenHash, tokenHash, now, string(scope)).
		First(&credential).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if err := s.db.WithContext(ctx).Model(&cliCredentialRow{}).
		Where("id = ? AND (token_hash = ? OR (previous_token_hash = ? AND previous_token_expires_at > ?)) AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at < ?)", credential.ID, tokenHash, tokenHash, now, now.Add(-time.Minute)).
		Update("last_used_at", now).Error; err != nil {
		return "", false, err
	}
	return credential.DeviceID, true, nil
}

func (s *Store) HasActiveCLIDeviceCredential(ctx context.Context, networkID, deviceID string) (bool, error) {
	scope, err := json.Marshal([]string{networkID})
	if err != nil {
		return false, err
	}
	var count int64
	err = s.db.WithContext(ctx).Model(&cliCredentialRow{}).
		Where("device_id = ? AND revoked_at IS NULL AND network_ids @> ?::jsonb", deviceID, string(scope)).
		Count(&count).Error
	return count > 0, err
}

func (s *Store) ActiveCLIDeviceIDs(ctx context.Context, networkID string) (map[string]bool, error) {
	scope, err := json.Marshal([]string{networkID})
	if err != nil {
		return nil, err
	}
	var rows []struct {
		DeviceID string
	}
	if err := s.db.WithContext(ctx).Model(&cliCredentialRow{}).Distinct("device_id").
		Where("revoked_at IS NULL AND network_ids @> ?::jsonb", string(scope)).Find(&rows).Error; err != nil {
		return nil, err
	}
	active := make(map[string]bool, len(rows))
	for _, row := range rows {
		active[row.DeviceID] = true
	}
	return active, nil
}
