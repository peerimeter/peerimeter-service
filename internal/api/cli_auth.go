package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/cliauth"
	"github.com/peerimeter/peerimeter-service/internal/networking"
)

const (
	cliAuthorizationLifetime  = 5 * time.Minute
	cliCodeLifetime           = 60 * time.Second
	cliQRCodeLifetime         = 5 * time.Minute
	cliQRCodeCallbackURI      = "urn:peerimeter:qr-code"
	cliAuthModeBrowser        = "browser"
	cliAuthModeQRCode         = "qr_code"
	cliCredentialPrefix       = "pmcli_"
	cliExchangeWindowLength   = time.Minute
	cliExchangeAttemptLimit   = 12
	cliCredentialLookupLimit  = 600 // Per-credential budget bounds repeated unauthenticated database lookups without sharing a NAT-wide bucket.
	cliExchangeMaxIPEntries   = 4096
	cliCredentialKnownLimit   = 2 * cliauth.MaxActiveCredentials
	cliCredentialRestoreRetry = 5 * time.Second
	cliExchangeOverflowKey    = "__cli_auth_rate_limit_overflow__"
	cliCredentialNetworkLimit = 64
)

var pkceValuePattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var cliCredentialRotationIDPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)
var cliCredentialTokenPattern = regexp.MustCompile(`^pmcli_(?:[A-Za-z0-9_-]{43}|[a-fA-F0-9]{64})$`)
var cliQRCodePattern = regexp.MustCompile(`^[0-9]{8}$`)

type cliExchangeWindow struct {
	startedAt time.Time
	attempts  int
}

func (a *API) cliAuthStore(w http.ResponseWriter) (CLIAuthStore, bool) {
	store, ok := a.store.(CLIAuthStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "CLI authorization requires PostgreSQL storage")
		return nil, false
	}
	return store, true
}

func (a *API) createCLIAuthorization(w http.ResponseWriter, r *http.Request) {
	if !a.allowCLIAuthAttempt(a.clientAddress(r), time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many CLI authorization requests")
		return
	}
	if a.dashboardURL == "" {
		writeError(w, http.StatusServiceUnavailable, "dashboard URL is not configured for browser authorization")
		return
	}
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	var input struct {
		DeviceID      string `json:"device_id"`
		CallbackURI   string `json:"callback_uri"`
		State         string `json:"state"`
		CodeChallenge string `json:"code_challenge"`
		DeviceName    string `json:"device_name"`
		AuthMode      string `json:"auth_mode,omitempty"`
	}
	if !decodeCLIJSON(w, r, &input) {
		return
	}
	isQRMode := input.AuthMode == cliAuthModeQRCode || (input.AuthMode == "" && input.CallbackURI == cliQRCodeCallbackURI)
	if input.AuthMode != "" && input.AuthMode != cliAuthModeBrowser && input.AuthMode != cliAuthModeQRCode {
		writeValidationError(w, http.StatusBadRequest, "CLI authorization request is invalid", validationIssue{code: "invalid_auth_mode", field: "auth_mode"})
		return
	}
	if isQRMode {
		input.CallbackURI = cliQRCodeCallbackURI
	}
	if !pkceValuePattern.MatchString(input.DeviceID) || (!isQRMode && !validLoopbackCallback(input.CallbackURI)) || !pkceValuePattern.MatchString(input.State) || !pkceValuePattern.MatchString(input.CodeChallenge) {
		writeValidationError(w, http.StatusBadRequest, "CLI authorization request is invalid", validationIssue{code: "invalid_cli_authorization"})
		return
	}
	if input.DeviceName == "" {
		input.DeviceName = "Peerimeter CLI"
	}
	if len(input.DeviceName) > 128 || strings.TrimSpace(input.DeviceName) != input.DeviceName || strings.ContainsAny(input.DeviceName, "\r\n\x00") {
		writeValidationError(w, http.StatusBadRequest, "CLI authorization request is invalid", validationIssue{code: "invalid_device_name", field: "device_name"})
		return
	}
	id, err := randomToken()
	if err != nil {
		a.logger.ErrorContext(r.Context(), "create CLI authorization", "error", err)
		writeError(w, http.StatusInternalServerError, "could not start CLI authorization")
		return
	}
	request := cliauth.Request{ID: id, DeviceID: input.DeviceID, CallbackURI: input.CallbackURI, State: input.State, CodeChallenge: input.CodeChallenge, DeviceName: input.DeviceName, Status: "pending", ExpiresAt: time.Now().Add(cliAuthorizationLifetime)}
	if err := store.CreateCLIAuthorization(r.Context(), request); err != nil {
		a.logger.ErrorContext(r.Context(), "persist CLI authorization", "error", err)
		writeError(w, http.StatusInternalServerError, "could not start CLI authorization")
		return
	}
	query := url.Values{"cli_request": {id}}
	writeJSON(w, http.StatusCreated, map[string]string{"request_id": id, "authorization_url": a.dashboardURL + "/?" + query.Encode()})
}

func (a *API) getCLIAuthorization(w http.ResponseWriter, r *http.Request) {
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	request, err := store.GetCLIAuthorization(r.Context(), chi.URLParam(r, "requestID"))
	if err != nil {
		if !errors.Is(err, cliauth.ErrNotFound) {
			a.logger.ErrorContext(r.Context(), "read CLI authorization", "error", err)
			writeError(w, http.StatusInternalServerError, "could not load CLI authorization")
			return
		}
		writeError(w, http.StatusNotFound, "CLI authorization request expired or unavailable")
		return
	}
	if time.Now().After(request.ExpiresAt) || request.Status != "pending" {
		writeError(w, http.StatusNotFound, "CLI authorization request expired or unavailable")
		return
	}
	networks, err := a.store.ListNetworks(r.Context())
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list networks for CLI authorization", "error", err)
		writeError(w, http.StatusInternalServerError, "could not load available networks")
		return
	}
	items := make([]map[string]string, 0, len(networks))
	for id, raw := range networks {
		var network struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
			CIDR string `json:"cidr"`
		}
		if json.Unmarshal(raw, &network) == nil && network.Kind != "maintenance" {
			items = append(items, map[string]string{"id": id, "name": network.Name, "cidr": network.CIDR})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		leftName := strings.ToLower(items[i]["name"])
		rightName := strings.ToLower(items[j]["name"])
		if leftName == rightName {
			return items[i]["id"] < items[j]["id"]
		}
		return leftName < rightName
	})
	authMode := cliAuthModeBrowser
	if request.CallbackURI == cliQRCodeCallbackURI {
		authMode = cliAuthModeQRCode
	}
	writeJSON(w, http.StatusOK, map[string]any{"request_id": request.ID, "status": request.Status, "device_name": request.DeviceName, "auth_mode": authMode, "networks": items})
}

func (a *API) approveCLIAuthorization(w http.ResponseWriter, r *http.Request) {
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	var input struct {
		DeviceName string   `json:"device_name"`
		NetworkIDs []string `json:"network_ids"`
	}
	if !decodeCLIJSON(w, r, &input) {
		return
	}
	if strings.TrimSpace(input.DeviceName) == "" || len(input.DeviceName) > 128 || strings.ContainsAny(input.DeviceName, "\r\n\x00") || len(input.NetworkIDs) == 0 || len(input.NetworkIDs) > cliCredentialNetworkLimit {
		writeValidationError(w, http.StatusBadRequest, "CLI credential approval is invalid", validationIssue{code: "invalid_cli_approval"})
		return
	}
	available, err := a.store.ListNetworks(r.Context())
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list networks for CLI approval", "error", err)
		writeError(w, http.StatusInternalServerError, "could not load available networks")
		return
	}
	seen := make(map[string]bool, len(input.NetworkIDs))
	for _, id := range input.NetworkIDs {
		if !networking.ValidID(id) || seen[id] || available[id] == nil || isMaintenanceNetwork(available[id]) {
			writeValidationError(w, http.StatusBadRequest, "CLI credential approval is invalid", validationIssue{code: "invalid_network_selection", field: "network_ids"})
			return
		}
		seen[id] = true
	}
	requestID := chi.URLParam(r, "requestID")
	request, err := store.GetCLIAuthorization(r.Context(), requestID)
	if err != nil {
		if !errors.Is(err, cliauth.ErrNotFound) {
			a.logger.ErrorContext(r.Context(), "read CLI authorization for approval", "error", err)
			writeError(w, http.StatusInternalServerError, "could not load CLI authorization")
			return
		}
		writeError(w, http.StatusGone, "CLI authorization request expired or unavailable")
		return
	}
	if request.Status != "pending" || time.Now().After(request.ExpiresAt) {
		writeError(w, http.StatusGone, "CLI authorization request expired or unavailable")
		return
	}
	username := a.managementUsername(r)
	if username == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if request.CallbackURI == cliQRCodeCallbackURI {
		code, err := randomEightDigitCode()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "could not approve CLI authorization")
			return
		}
		expiresAt := time.Now().Add(cliQRCodeLifetime)
		codeHash := hashCLISecret(requestID + ":" + code)
		if err := store.ApproveCLIAuthorization(r.Context(), requestID, username, input.DeviceName, input.NetworkIDs, codeHash, expiresAt); err != nil {
			if errors.Is(err, cliauth.ErrNotFound) {
				writeError(w, http.StatusGone, "CLI authorization request expired or already used")
			} else {
				a.logger.ErrorContext(r.Context(), "approve CLI QR authorization", "error", err)
				writeError(w, http.StatusInternalServerError, "could not approve CLI authorization")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"auth_mode":  cliAuthModeQRCode,
			"code":       code,
			"expires_at": expiresAt.UTC().Format(time.RFC3339),
		})
		return
	}
	code, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not approve CLI authorization")
		return
	}
	codeHash := hashCLISecret(code)
	if err := store.ApproveCLIAuthorization(r.Context(), requestID, username, input.DeviceName, input.NetworkIDs, codeHash, time.Now().Add(cliCodeLifetime)); err != nil {
		if errors.Is(err, cliauth.ErrNotFound) {
			writeError(w, http.StatusGone, "CLI authorization request expired or already used")
		} else {
			a.logger.ErrorContext(r.Context(), "approve CLI authorization", "error", err)
			writeError(w, http.StatusInternalServerError, "could not approve CLI authorization")
		}
		return
	}
	callback, err := url.Parse(request.CallbackURI)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not complete CLI authorization")
		return
	}
	query := callback.Query()
	query.Set("code", code)
	query.Set("state", request.State)
	callback.RawQuery = query.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"callback_url": callback.String()})
}

func (a *API) denyCLIAuthorization(w http.ResponseWriter, r *http.Request) {
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	request, err := store.GetCLIAuthorization(r.Context(), chi.URLParam(r, "requestID"))
	if err != nil {
		if !errors.Is(err, cliauth.ErrNotFound) {
			a.logger.ErrorContext(r.Context(), "read CLI authorization for denial", "error", err)
			writeError(w, http.StatusInternalServerError, "could not load CLI authorization")
			return
		}
		writeError(w, http.StatusGone, "CLI authorization request expired or already used")
		return
	}
	if request.Status != "pending" || time.Now().After(request.ExpiresAt) {
		writeError(w, http.StatusGone, "CLI authorization request expired or already used")
		return
	}
	if err := store.DenyCLIAuthorization(r.Context(), request.ID, time.Now()); err != nil {
		if errors.Is(err, cliauth.ErrNotFound) {
			writeError(w, http.StatusGone, "CLI authorization request expired or already used")
		} else {
			a.logger.ErrorContext(r.Context(), "deny CLI authorization", "error", err)
			writeError(w, http.StatusInternalServerError, "could not deny CLI authorization")
		}
		return
	}
	if request.CallbackURI == cliQRCodeCallbackURI {
		writeJSON(w, http.StatusOK, map[string]string{"status": "denied", "auth_mode": cliAuthModeQRCode})
		return
	}
	callback, err := url.Parse(request.CallbackURI)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not complete CLI authorization")
		return
	}
	query := callback.Query()
	query.Set("error", "access_denied")
	query.Set("state", request.State)
	callback.RawQuery = query.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"callback_url": callback.String()})
}

func (a *API) exchangeCLIAuthCode(w http.ResponseWriter, r *http.Request) {
	if !a.allowCLIAuthAttempt(a.clientAddress(r), time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many CLI authorization code exchanges")
		return
	}
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	var input struct {
		RequestID   string `json:"request_id,omitempty"`
		Code        string `json:"code"`
		RedirectURI string `json:"redirect_uri"`
		Verifier    string `json:"code_verifier"`
	}
	if !decodeCLIJSON(w, r, &input) {
		return
	}
	isQRMode := input.RedirectURI == cliQRCodeCallbackURI
	if isQRMode {
		normalizedCode := normalizeCLIQRCode(input.Code)
		if !pkceValuePattern.MatchString(input.RequestID) || !cliQRCodePattern.MatchString(normalizedCode) || !pkceValuePattern.MatchString(input.Verifier) {
			writeError(w, http.StatusBadRequest, "CLI authorization code exchange is invalid")
			return
		}
		input.Code = normalizedCode
	} else if !validLoopbackCallback(input.RedirectURI) || !pkceValuePattern.MatchString(input.Verifier) || input.Code == "" || len(input.Code) > 256 {
		writeError(w, http.StatusBadRequest, "CLI authorization code exchange is invalid")
		return
	}
	secret, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not issue CLI credential")
		return
	}
	credentialID, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not issue CLI credential")
		return
	}
	challengeBytes := sha256.Sum256([]byte(input.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	codeHash := hashCLISecret(input.Code)
	if isQRMode {
		codeHash = hashCLISecret(input.RequestID + ":" + input.Code)
	}
	credential, err := store.ExchangeCLIAuthCode(r.Context(), codeHash, challenge, input.RedirectURI, credentialID, hashCLISecret(cliCredentialPrefix+secret), time.Now())
	if err != nil {
		if errors.Is(err, cliauth.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "CLI authorization code is invalid, expired, or already used")
		} else if errors.Is(err, cliauth.ErrCredentialLimit) {
			writeErrorCode(w, http.StatusConflict, "cli_credential_limit_reached", "the service has reached its active CLI credential limit")
		} else {
			a.logger.ErrorContext(r.Context(), "exchange CLI authorization code", "error", err)
			writeError(w, http.StatusInternalServerError, "could not issue CLI credential")
		}
		return
	}
	a.forgetCLICredentialHash(credential.ReplacedTokenHash)
	a.registerCLICredentialHash(hashCLISecret(cliCredentialPrefix+secret), time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"credential_id": credential.ID, "credential": cliCredentialPrefix + secret, "network_ids": credential.NetworkIDs})
}

func (a *API) rotateCLICredential(w http.ResponseWriter, r *http.Request) {
	if !a.allowCLIAuthAttempt(a.clientAddress(r), time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too many CLI credential rotation attempts")
		return
	}
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	provided, ok := bearerToken(r)
	if !ok || !cliCredentialTokenPattern.MatchString(provided) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var input struct {
		Version       int    `json:"version"`
		RotationID    string `json:"rotation_id"`
		NewCredential string `json:"new_credential"`
	}
	if !decodeCLIJSON(w, r, &input) {
		return
	}
	if input.Version != 1 || !cliCredentialRotationIDPattern.MatchString(input.RotationID) || !cliCredentialTokenPattern.MatchString(input.NewCredential) || input.NewCredential == provided {
		writeError(w, http.StatusBadRequest, "CLI credential rotation request is invalid")
		return
	}
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	now := time.Now()
	currentHash, replacementHash := hashCLISecret(provided), hashCLISecret(input.NewCredential)
	credential, err := store.RotateCLICredential(r.Context(), currentHash, replacementHash, input.RotationID, networkID, now)
	if errors.Is(err, cliauth.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "CLI credential is no longer active for this network")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "rotate CLI credential", "error", err)
		writeError(w, http.StatusInternalServerError, "could not rotate CLI credential")
		return
	}
	a.forgetCLICredentialHash(credential.ReplacedTokenHash)
	a.registerPreviousCLICredentialHash(currentHash, credential.PreviousTokenExpiresAt, now)
	a.registerCLICredentialHash(replacementHash, now)
	writeJSON(w, http.StatusOK, map[string]any{"version": 1, "credential_id": credential.ID, "network_ids": credential.NetworkIDs})
}

func (a *API) allowCLIAuthAttempt(remoteAddr string, now time.Time) bool {
	return a.allowCLIAttempt(a.cliExchangeIPs, rateLimitAddress(remoteAddr), now, cliExchangeAttemptLimit)
}

func (a *API) allowCLICredentialLookup(ctx context.Context, tokenHash, remoteAddr string, now time.Time) (bool, bool) {
	a.cliExchangeMu.Lock()
	expiresAt, known := a.cliKnownCredentialHashes[tokenHash]
	if known && !expiresAt.IsZero() && !now.Before(expiresAt) {
		delete(a.cliKnownCredentialHashes, tokenHash)
		delete(a.cliCredentialAuthKeys, tokenHash)
		known = false
	}
	if known {
		window, exists := a.cliCredentialAuthKeys[tokenHash]
		if !exists || now.Sub(window.startedAt) >= cliExchangeWindowLength {
			window = cliExchangeWindow{startedAt: now}
			if !exists && len(a.cliCredentialAuthKeys) >= cliCredentialKnownLimit {
				for key, entry := range a.cliCredentialAuthKeys {
					if now.Sub(entry.startedAt) >= cliExchangeWindowLength {
						delete(a.cliCredentialAuthKeys, key)
					}
				}
			}
		}
		if window.attempts >= cliCredentialLookupLimit {
			a.cliExchangeMu.Unlock()
			return true, false
		}
		if exists || len(a.cliCredentialAuthKeys) < cliCredentialKnownLimit {
			window.attempts++
			a.cliCredentialAuthKeys[tokenHash] = window
			a.cliExchangeMu.Unlock()
			return true, true
		}
		a.cliExchangeMu.Unlock()
		return true, a.allowCLIAttempt(a.cliCredentialLookupIPs, rateLimitAddress(remoteAddr), now, cliCredentialLookupLimit)
	}
	a.cliExchangeMu.Unlock()
	if a.allowCLIAttempt(a.cliCredentialLookupIPs, rateLimitAddress(remoteAddr), now, cliCredentialLookupLimit) {
		return false, true
	}
	a.restoreCLICredentialHashes(ctx)
	a.cliExchangeMu.Lock()
	_, restored := a.cliKnownCredentialHashes[tokenHash]
	a.cliExchangeMu.Unlock()
	if restored {
		return a.allowCLICredentialLookup(ctx, tokenHash, remoteAddr, now)
	}
	return false, false
}

func (a *API) rememberCLICredentialLookup(tokenHash string, now time.Time) {
	a.addCLICredentialHash(tokenHash, now, 1, time.Time{})
}

func (a *API) registerCLICredentialHash(tokenHash string, now time.Time) {
	a.addCLICredentialHash(tokenHash, now, 0, time.Time{})
}

func (a *API) registerPreviousCLICredentialHash(tokenHash string, expiresAt, now time.Time) {
	if !expiresAt.IsZero() && now.Before(expiresAt) {
		a.addCLICredentialHash(tokenHash, now, 0, expiresAt)
	}
}

func (a *API) addCLICredentialHash(tokenHash string, now time.Time, attempts int, expiresAt time.Time) {
	a.cliExchangeMu.Lock()
	defer a.cliExchangeMu.Unlock()
	if a.cliCredentialAuthKeys == nil {
		a.cliCredentialAuthKeys = make(map[string]cliExchangeWindow)
	}
	if a.cliKnownCredentialHashes == nil {
		a.cliKnownCredentialHashes = make(map[string]time.Time)
	}
	if _, exists := a.cliKnownCredentialHashes[tokenHash]; !exists && len(a.cliKnownCredentialHashes) >= cliCredentialKnownLimit {
		for key, expiration := range a.cliKnownCredentialHashes {
			if !expiration.IsZero() && !now.Before(expiration) {
				delete(a.cliKnownCredentialHashes, key)
				delete(a.cliCredentialAuthKeys, key)
			}
		}
		if len(a.cliKnownCredentialHashes) >= cliCredentialKnownLimit {
			return
		}
	}
	a.cliKnownCredentialHashes[tokenHash] = expiresAt
	window, exists := a.cliCredentialAuthKeys[tokenHash]
	if !exists && attempts == 0 {
		return
	}
	if !exists && len(a.cliCredentialAuthKeys) >= cliCredentialKnownLimit {
		for key, entry := range a.cliCredentialAuthKeys {
			if now.Sub(entry.startedAt) >= cliExchangeWindowLength {
				delete(a.cliCredentialAuthKeys, key)
			}
		}
		if len(a.cliCredentialAuthKeys) >= cliCredentialKnownLimit {
			return
		}
	}
	if !exists || now.Sub(window.startedAt) >= cliExchangeWindowLength {
		window = cliExchangeWindow{startedAt: now}
	}
	if exists || len(a.cliCredentialAuthKeys) < cliCredentialKnownLimit {
		window.attempts += attempts
		a.cliCredentialAuthKeys[tokenHash] = window
	}
}

func (a *API) restoreCLICredentialHashes(parent context.Context) {
	store, ok := a.store.(CLICredentialHashStore)
	if !ok {
		a.cliExchangeMu.Lock()
		a.cliCredentialHashesReady = true
		a.cliExchangeMu.Unlock()
		return
	}
	now := time.Now()
	a.cliExchangeMu.Lock()
	if a.cliCredentialHashesReady || now.Sub(a.cliCredentialRestoreAt) < cliCredentialRestoreRetry {
		a.cliExchangeMu.Unlock()
		return
	}
	a.cliCredentialRestoreAt = now
	a.cliExchangeMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	hashes, err := store.ActiveCLICredentialTokenHashes(ctx, cliCredentialKnownLimit)
	if err != nil {
		if a.logger != nil {
			a.logger.ErrorContext(ctx, "restore CLI credential lookup state", "error", err)
		}
		return
	}
	a.restoreCLICredentialHashBatch(hashes, now)
	a.cliExchangeMu.Lock()
	a.cliCredentialHashesReady = true
	a.cliExchangeMu.Unlock()
}

func (a *API) restoreCLICredentialHashBatch(hashes []cliauth.CredentialTokenHash, now time.Time) {
	a.cliExchangeMu.Lock()
	defer a.cliExchangeMu.Unlock()
	if a.cliKnownCredentialHashes == nil {
		a.cliKnownCredentialHashes = make(map[string]time.Time)
	}
	if a.cliCredentialAuthKeys == nil {
		a.cliCredentialAuthKeys = make(map[string]cliExchangeWindow)
	}
	for key, expiration := range a.cliKnownCredentialHashes {
		if !expiration.IsZero() && !now.Before(expiration) {
			delete(a.cliKnownCredentialHashes, key)
			delete(a.cliCredentialAuthKeys, key)
		}
	}
	for _, hash := range hashes {
		if hash.Hash == "" || (!hash.ExpiresAt.IsZero() && !now.Before(hash.ExpiresAt)) {
			continue
		}
		if _, exists := a.cliKnownCredentialHashes[hash.Hash]; !exists && len(a.cliKnownCredentialHashes) >= cliCredentialKnownLimit {
			break
		}
		a.cliKnownCredentialHashes[hash.Hash] = hash.ExpiresAt
	}
}

func (a *API) forgetCLICredentialHash(tokenHash string) {
	if tokenHash == "" {
		return
	}
	a.cliExchangeMu.Lock()
	defer a.cliExchangeMu.Unlock()
	delete(a.cliKnownCredentialHashes, tokenHash)
	delete(a.cliCredentialAuthKeys, tokenHash)
}

func (a *API) allowCLIAttempt(windows map[string]cliExchangeWindow, rateLimitKey string, now time.Time, limit int) bool {
	a.cliExchangeMu.Lock()
	defer a.cliExchangeMu.Unlock()
	window, ok := windows[rateLimitKey]
	if !ok {
		if len(windows) >= cliExchangeMaxIPEntries-1 {
			for key, entry := range windows {
				if now.Sub(entry.startedAt) >= cliExchangeWindowLength {
					delete(windows, key)
				}
			}
			if len(windows) >= cliExchangeMaxIPEntries-1 {
				rateLimitKey = cliExchangeOverflowKey
				window, ok = windows[rateLimitKey]
			}
		}
	}
	if !ok || now.Sub(window.startedAt) >= cliExchangeWindowLength {
		window = cliExchangeWindow{startedAt: now}
	}
	if window.attempts >= limit {
		windows[rateLimitKey] = window
		return false
	}
	window.attempts++
	windows[rateLimitKey] = window
	return true
}

func rateLimitAddress(remoteAddr string) string {
	if address, _, err := net.SplitHostPort(remoteAddr); err == nil {
		remoteAddr = address
	}
	address, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	address = address.Unmap()
	if address.Is6() {
		return netip.PrefixFrom(address, 64).Masked().String()
	}
	return address.String()
}

func (a *API) clientAddress(r *http.Request) string {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(remote)
	if err != nil {
		return remote
	}
	peer = peer.Unmap()
	if !a.isTrustedProxy(peer) {
		return peer.String()
	}
	forwarded := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		candidate, parseErr := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if parseErr != nil {
			return peer.String()
		}
		candidate = candidate.Unmap()
		if !a.isTrustedProxy(candidate) {
			return candidate.String()
		}
		peer = candidate
	}
	return peer.String()
}

func (a *API) isTrustedProxy(address netip.Addr) bool {
	for _, network := range a.trustedProxyCIDRs {
		if network.Contains(address) {
			return true
		}
	}
	return false
}

func (a *API) listCLICredentials(w http.ResponseWriter, r *http.Request) {
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	items, err := store.ListCLICredentials(r.Context(), "")
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list CLI credentials", "error", err)
		writeError(w, http.StatusInternalServerError, "could not list CLI credentials")
		return
	}
	credentials := make([]map[string]any, 0, len(items))
	for _, item := range items {
		credentials = append(credentials, map[string]any{
			"id": item.ID, "name": item.Name, "username": item.Username, "network_ids": item.NetworkIDs,
			"created_at": item.CreatedAt, "last_used_at": item.LastUsedAt, "revoked_at": item.RevokedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": credentials})
}

func (a *API) revokeCLICredential(w http.ResponseWriter, r *http.Request) {
	store, ok := a.cliAuthStore(w)
	if !ok {
		return
	}
	credentialID := chi.URLParam(r, "credentialID")
	tokenHash := ""
	if hashStore, ok := a.store.(CLICredentialRevocationHashStore); ok {
		var err error
		tokenHash, err = hashStore.CLICredentialTokenHash(r.Context(), credentialID)
		if err != nil && !errors.Is(err, cliauth.ErrNotFound) {
			a.logger.ErrorContext(r.Context(), "read CLI credential lookup state", "error", err)
		}
	}
	if err := store.RevokeCLICredential(r.Context(), credentialID, "", time.Now()); err != nil {
		if errors.Is(err, cliauth.ErrNotFound) {
			writeError(w, http.StatusNotFound, "CLI credential not found")
		} else {
			a.logger.ErrorContext(r.Context(), "revoke CLI credential", "error", err)
			writeError(w, http.StatusInternalServerError, "could not revoke CLI credential")
		}
		return
	}
	a.forgetCLICredentialHash(tokenHash)
	w.WriteHeader(http.StatusNoContent)
}

func decodeCLIJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	if !isJSONRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "request body is invalid")
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request body is invalid")
		return false
	}
	return true
}

func validLoopbackCallback(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Opaque != "" || parsed.Path == "" {
		return false
	}
	address := net.ParseIP(strings.Trim(parsed.Hostname(), "[]"))
	if parsed.Hostname() != "localhost" && (address == nil || !address.IsLoopback()) {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	return err == nil && port > 0 && port <= 65535 && parsed.Host != ""
}

func randomEightDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", n.Int64()), nil
}

func normalizeCLIQRCode(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	return strings.ReplaceAll(cleaned, "-", "")
}

func hashCLISecret(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (a *API) managementUsername(r *http.Request) string {
	if claims, ok := a.sessionClaims(r); ok {
		return claims.Username
	}
	if provided, ok := bearerToken(r); ok && a.passwordLogin && constantTimeEqual(provided, a.key) {
		return "superadmin"
	}
	return ""
}
