package api

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	corsorigin "github.com/peerimeter/peerimeter-service/internal/origin"
)

func (a *API) logClientErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrapped := chimiddleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(wrapped, r)
		status := wrapped.Status()
		if status < http.StatusBadRequest {
			return
		}
		route := chi.RouteContext(r.Context()).RoutePattern()
		if route == "" {
			route = "unmatched"
		}
		if status < http.StatusInternalServerError {
			a.logger.WarnContext(r.Context(), "API request rejected", "method", r.Method, "route", route, "status", status)
			return
		}
		a.logger.ErrorContext(r.Context(), "API request failed", "method", r.Method, "route", route, "status", status)
	})
}

func (a *API) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if len(a.allowedOrigins) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		canonical, err := corsorigin.Normalize(origin)
		if err != nil || !a.allowedOrigins[canonical] {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", canonical)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.validBearerTokenRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if a.sessionClaimsValid(r) {
			if !a.validSessionRequestOrigin(r) {
				writeError(w, http.StatusForbidden, "untrusted origin")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
	})
}

func (a *API) validBearerTokenRequest(r *http.Request) bool {
	provided, ok := bearerToken(r)
	if !ok || a.key == "" {
		return false
	}
	masterOK := a.passwordLogin && constantTimeEqual(provided, a.key)
	networkID := requestNetworkID(r)
	networkOK := networkID != "" && constantTimeEqual(provided, networkToken(a.key, networkID))
	if masterOK || networkOK {
		return true
	}
	if networkID == "" || !strings.HasPrefix(provided, cliCredentialPrefix) {
		return false
	}
	store, ok := a.store.(CLIAuthStore)
	if !ok {
		return false
	}
	tokenHash := hashCLISecret(provided)
	knownCredential, allowed := a.allowCLICredentialLookup(r.Context(), tokenHash, a.clientAddress(r), time.Now())
	if !allowed {
		return false
	}
	valid, err := store.AuthenticateCLICredential(r.Context(), hashCLISecret(provided), networkID, time.Now())
	if valid && err == nil && !knownCredential {
		a.rememberCLICredentialLookup(tokenHash, time.Now())
	} else if !valid && err == nil {
		a.forgetCLICredentialHash(tokenHash)
	}
	return err == nil && valid
}

func (a *API) authenticateManagement(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided, ok := bearerToken(r)
		keyOK := a.passwordLogin && ok && a.key != "" && constantTimeEqual(provided, a.key)
		if keyOK {
			next.ServeHTTP(w, r)
			return
		}
		sessionOK := a.sessionClaimsValid(r)
		if !sessionOK {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !a.validSessionRequestOrigin(r) {
			writeError(w, http.StatusForbidden, "untrusted origin")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) validSessionRequestOrigin(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	requestOrigin, err := corsorigin.Normalize(r.Header.Get("Origin"))
	if err != nil {
		return false
	}
	if a.allowedOrigins[requestOrigin] {
		return true
	}
	serviceOrigin, err := corsorigin.Normalize(a.publicURL)
	if err == nil && requestOrigin == serviceOrigin {
		return true
	}
	if a.auth == nil {
		return false
	}
	trustedOrigin, err := corsorigin.Normalize(a.auth.config.DashboardURL)
	return err == nil && requestOrigin == trustedOrigin
}

func bearerToken(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token, ok && token != ""
}

func constantTimeEqual(provided, expected string) bool {
	return expected != "" && len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func requestNetworkID(r *http.Request) string {
	if networkID := chi.URLParam(r, "networkID"); networkID != "" {
		return networkID
	}
	if r.URL.Path == "/api/v1/join-bundle" {
		return r.URL.Query().Get("network_id")
	}
	return ""
}
