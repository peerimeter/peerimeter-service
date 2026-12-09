// Package agentupdate contains the versioned remote-update API and storage models.
package agentupdate

import (
	"errors"
	"time"
)

const APIVersion = 1

const (
	ProtectionModeNone              = "none"
	ProtectionModeMaintenanceTunnel = "maintenance_tunnel"
	ProtectionModeMaintenanceSSH    = "maintenance_ssh"
)

var (
	ErrNotFound = errors.New("agent update job not found")
	ErrConflict = errors.New("agent update job conflicts with active state")
)

type Asset struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type Release struct {
	Tag         string    `json:"tag"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

type Catalog struct {
	Version   int       `json:"version"`
	LatestTag string    `json:"latest_tag,omitempty"`
	FetchedAt time.Time `json:"fetched_at,omitzero"`
	Stale     bool      `json:"stale"`
	Available bool      `json:"available"`
	Releases  []Release `json:"releases"`
	Error     string    `json:"error,omitempty"`
}

type Job struct {
	ID                         string     `json:"id"`
	Version                    int        `json:"version"`
	NetworkID                  string     `json:"network_id"`
	NodeID                     string     `json:"node_id"`
	ReleaseTag                 string     `json:"release_tag"`
	OS                         string     `json:"os"`
	Arch                       string     `json:"arch"`
	ArtifactSHA                string     `json:"artifact_sha256"`
	State                      string     `json:"state"`
	ProtectionMode             string     `json:"protection_mode,omitempty"`
	RetainMaintenanceOnSuccess bool       `json:"retain_maintenance_on_success,omitempty"`
	BastionNodeID              string     `json:"bastion_node_id,omitempty"`
	RequestedBy                string     `json:"requested_by"`
	QueuedAt                   time.Time  `json:"queued_at"`
	ExpiresAt                  time.Time  `json:"expires_at"`
	ClaimedAt                  *time.Time `json:"claimed_at,omitempty"`
	UpdatedAt                  time.Time  `json:"updated_at"`
	MaintenanceLastHandshake   *time.Time `json:"maintenance_last_handshake_at,omitempty"`
	MainLastHandshake          *time.Time `json:"main_last_handshake_at,omitempty"`
	Error                      string     `json:"safe_error,omitempty"`
	ResultVersion              string     `json:"result_version,omitempty"`
	Attempt                    int        `json:"attempt"`
}

type CreateJobsRequest struct {
	Version                    int      `json:"version"`
	ReleaseTag                 string   `json:"release_tag"`
	NodeIDs                    []string `json:"node_ids"`
	ProtectionMode             string   `json:"protection_mode,omitempty"`
	RetainMaintenanceOnSuccess bool     `json:"retain_maintenance_on_success,omitempty"`
}

type AgentProof struct {
	Version                  int        `json:"version"`
	OccurredAt               time.Time  `json:"occurred_at"`
	Nonce                    string     `json:"nonce"`
	State                    string     `json:"state,omitempty"`
	Error                    string     `json:"error,omitempty"`
	ResultVersion            string     `json:"result_version,omitempty"`
	Attempt                  int        `json:"attempt,omitempty"`
	MaintenanceLastHandshake *time.Time `json:"maintenance_last_handshake_at,omitempty"`
	MainLastHandshake        *time.Time `json:"main_last_handshake_at,omitempty"`
	Signature                string     `json:"signature"`
}
