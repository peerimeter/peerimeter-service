package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/networking"
)

const selfUnregisterMessage = "peerimeter-self-unregister-v1"

func (a *API) unregisterNode(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	var request struct {
		Version   int    `json:"version"`
		Signature string `json:"signature"`
	}
	if !a.decodeJSONWithValidationError(w, r, &request, "self-unregistration proof is invalid") {
		return
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(request.Signature)
	if request.Version != 1 || err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != request.Signature {
		writeError(w, http.StatusBadRequest, "self-unregistration proof is invalid")
		return
	}
	document, err := a.store.GetRegistration(r.Context(), networkID, nodeID)
	if errors.Is(err, configstore.ErrNotFound) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "read node for self-unregistration", "error", err)
		writeError(w, http.StatusInternalServerError, "could not verify self-unregistration")
		return
	}
	var node struct {
		RevocationKey string `json:"revocation_key"`
	}
	if err := json.Unmarshal(document, &node); err != nil {
		a.logger.ErrorContext(r.Context(), "decode node revocation key", "error", err)
		writeError(w, http.StatusInternalServerError, "could not verify self-unregistration")
		return
	}
	publicKey, err := base64.StdEncoding.Strict().DecodeString(node.RevocationKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(publicKey) != node.RevocationKey {
		writeErrorCode(w, http.StatusConflict, "self_unregistration_unavailable", "node does not have a self-unregistration key; have a network administrator remove it, then rejoin with an updated agent")
		return
	}
	message := []byte(selfUnregisterMessage + "\n" + networkID + "\n" + nodeID)
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		writeError(w, http.StatusForbidden, "self-unregistration proof was rejected")
		return
	}
	if err := a.store.DeleteNodeIfRevocationKey(r.Context(), networkID, nodeID, node.RevocationKey); err != nil {
		if errors.Is(err, configstore.ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if errors.Is(err, configstore.ErrRevocationKeyConflict) {
			writeError(w, http.StatusConflict, "node registration changed during self-unregistration; retry leave")
			return
		}
		a.logger.ErrorContext(r.Context(), "delete self-unregistered node", "error", err)
		writeError(w, http.StatusInternalServerError, "could not unregister node")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
