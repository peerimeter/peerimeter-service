package cliauth

import (
	"errors"
	"time"
)

var ErrNotFound = errors.New("CLI authorization resource not found")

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
	ID         string
	Username   string
	Name       string
	NetworkIDs []string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	TokenHash  string
}
