package cliauth

import (
	"errors"
	"time"
)

const MaxActiveCredentials = 65536
const CredentialRotationGrace = 5 * time.Minute

var (
	ErrNotFound        = errors.New("CLI authorization resource not found")
	ErrCredentialLimit = errors.New("maximum active CLI credentials reached")
)

type Request struct {
	ID            string
	DeviceID      string
	CallbackURI   string
	State         string
	CodeChallenge string
	DeviceName    string
	Status        string
	ExpiresAt     time.Time
	Username      string
	NetworkIDs    []string
	CodeHash      string
	CodeExpiresAt time.Time
}

type Credential struct {
	ID                     string
	Username               string
	Name                   string
	NetworkIDs             []string
	CreatedAt              time.Time
	LastUsedAt             *time.Time
	RevokedAt              *time.Time
	TokenHash              string
	ReplacedTokenHash      string
	PreviousTokenExpiresAt time.Time
}

type CredentialTokenHash struct {
	Hash      string
	ExpiresAt time.Time
}
