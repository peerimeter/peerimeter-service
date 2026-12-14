package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/networking"
)

func (a *API) getNetwork(w http.ResponseWriter, r *http.Request) {
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	value, err := a.store.GetNetwork(r.Context(), networkID)
	a.writeConfig(w, value, err)
}

func (a *API) getNode(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	value, err := a.store.GetNode(r.Context(), networkID, nodeID)
	a.writeConfig(w, value, err)
}

func (a *API) getNodeRegistration(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	value, err := a.store.GetRegistration(r.Context(), networkID, nodeID)
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "node registration not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "read node registration", "network_id", networkID, "node_id", nodeID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not read node registration")
		return
	}
	projected, err := agentPeerRegistrationProjection(value)
	if err != nil {
		a.logger.ErrorContext(r.Context(), "project node registration", "network_id", networkID, "node_id", nodeID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not read node registration")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(projected)
}

func agentPeerRegistrationProjection(value json.RawMessage) (json.RawMessage, error) {
	var registration map[string]json.RawMessage
	if err := json.Unmarshal(value, &registration); err != nil {
		return nil, err
	}
	projection := make(map[string]json.RawMessage)
	for _, field := range []string{
		"version", "node_id", "public_key", "registered_at", "tunnel_address", "listen_port",
		"local_addresses", "primary_interface", "public_endpoint", "endpoint_candidate", "maintenance_endpoint",
	} {
		if value, exists := registration[field]; exists {
			projection[field] = value
		}
	}
	return json.Marshal(projection)
}

func (a *API) writeConfig(w http.ResponseWriter, value json.RawMessage, err error) {
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "configuration not found")
		return
	}
	if err != nil {
		a.logger.Error("read config", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read configuration")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(value)
}

func (a *API) putNetwork(w http.ResponseWriter, r *http.Request) {
	if !networking.ValidID(chi.URLParam(r, "networkID")) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	value, err := readConfig(w, r)
	if err == nil {
		err = a.store.PutNetwork(r.Context(), chi.URLParam(r, "networkID"), value)
	}
	a.writePutResult(w, err)
}

func (a *API) putNode(w http.ResponseWriter, r *http.Request) {
	if !networking.ValidID(chi.URLParam(r, "networkID")) || !networking.ValidID(chi.URLParam(r, "nodeID")) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	value, err := readConfig(w, r)
	if err == nil {
		err = a.store.PutNode(r.Context(), chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID"), value)
	}
	a.writePutResult(w, err)
}

type patchNodeRequest struct {
	TunnelAddress      *string `json:"tunnel_address,omitempty"`
	MTU                *int    `json:"mtu,omitempty"`
	KeepAlive          *int    `json:"keepalive,omitempty"`
	MaintenanceBastion *bool   `json:"maintenance_bastion,omitempty"`
}

func (a *API) patchNode(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	var req patchNodeRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid node settings payload")
		return
	}
	if req.TunnelAddress == nil && req.MTU == nil && req.KeepAlive == nil && req.MaintenanceBastion == nil {
		writeError(w, http.StatusBadRequest, "at least one setting must be provided")
		return
	}
	if req.MTU != nil && (*req.MTU < 576 || *req.MTU > 65535) {
		writeError(w, http.StatusBadRequest, "mtu must be between 576 and 65535")
		return
	}
	if req.KeepAlive != nil && (*req.KeepAlive < 0 || *req.KeepAlive > 65535) {
		writeError(w, http.StatusBadRequest, "keepalive must be between 0 and 65535")
		return
	}
	var parsedAddress *netip.Addr
	if req.TunnelAddress != nil {
		addr, err := netip.ParseAddr(strings.TrimSpace(*req.TunnelAddress))
		if err != nil || !addr.Is4() {
			writeError(w, http.StatusBadRequest, "tunnel_address must be a valid IPv4 address")
			return
		}
		parsedAddress = &addr
	}
	if req.TunnelAddress != nil || req.MTU != nil || req.KeepAlive != nil {
		if err := a.store.PatchNode(r.Context(), networkID, nodeID, parsedAddress, req.MTU, req.KeepAlive); err != nil {
			switch {
			case errors.Is(err, configstore.ErrNotFound):
				writeError(w, http.StatusNotFound, "node registration not found")
			case errors.Is(err, configstore.ErrInvalidTunnelAddress):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, configstore.ErrAddressConflict):
				writeError(w, http.StatusConflict, err.Error())
			default:
				a.logger.Error("patch node", "error", err)
				writeError(w, http.StatusInternalServerError, "could not update node settings")
			}
			return
		}
	}
	if req.MaintenanceBastion != nil {
		bastionStore, ok := a.store.(MaintenanceBastionStore)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "maintenance bastion configuration is unavailable in this store")
			return
		}
		if err := bastionStore.PatchNodeMaintenanceBastion(r.Context(), networkID, nodeID, *req.MaintenanceBastion); err != nil {
			if errors.Is(err, configstore.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node registration not found")
				return
			}
			a.logger.Error("patch node maintenance bastion", "error", err)
			writeError(w, http.StatusInternalServerError, "could not update maintenance bastion setting")
			return
		}
	}
	writeJSON(w, http.StatusOK, req)
}

func (a *API) deleteNode(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	if err := a.store.DeleteNode(r.Context(), networkID, nodeID); err != nil {
		if errors.Is(err, configstore.ErrInvalidID) {
			writeError(w, http.StatusBadRequest, err.Error())
		} else if errors.Is(err, configstore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "peer not found")
		} else {
			a.logger.Error("delete peer", "error", err)
			writeError(w, http.StatusInternalServerError, "could not delete peer")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func readConfig(w http.ResponseWriter, r *http.Request) (json.RawMessage, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigSize))
	if err != nil {
		return nil, err
	}
	var value map[string]json.RawMessage
	if !json.Valid(data) || json.Unmarshal(data, &value) != nil || value == nil {
		return nil, errInvalidConfig
	}
	var version int
	if err := json.Unmarshal(value["version"], &version); err != nil || version != configVersion {
		return nil, errInvalidConfig
	}
	return json.RawMessage(data), nil
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigSize))
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func (a *API) decodeJSONOrWriteError(w http.ResponseWriter, r *http.Request, dst any, invalidMessage string) bool {
	if err := decodeStrictJSON(w, r, dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			a.writePutResult(w, err)
		} else {
			writeError(w, http.StatusBadRequest, invalidMessage)
		}
		return false
	}
	return true
}

func (a *API) decodeJSONWithValidationError(w http.ResponseWriter, r *http.Request, dst any, invalidMessage string) bool {
	err := decodeStrictJSON(w, r, dst)
	if err == nil {
		return true
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		a.writePutResult(w, err)
		return false
	}

	issue := validationIssue{code: "invalid_request_body"}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxErr):
		issue.code = "invalid_json"
	case errors.As(err, &typeErr):
		issue.code = "invalid_field_type"
		issue.field = jsonFieldName(dst, typeErr.Field)
	}
	writeValidationError(w, http.StatusBadRequest, invalidMessage, issue)
	return false
}

func jsonFieldName(value any, fieldPath string) string {
	if fieldPath == "" {
		return ""
	}
	valueType := reflect.TypeOf(value)
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	parts := strings.Split(fieldPath, ".")
	for index, part := range parts {
		if valueType.Kind() != reflect.Struct {
			return ""
		}
		field, ok := valueType.FieldByName(part)
		if !ok {
			field, ok = fieldByJSONName(valueType, part)
			if !ok {
				return ""
			}
		}
		jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
		if jsonName == "-" {
			return ""
		}
		if jsonName == "" {
			jsonName = part
		}
		parts[index] = jsonName
		valueType = field.Type
		for valueType.Kind() == reflect.Pointer || valueType.Kind() == reflect.Slice || valueType.Kind() == reflect.Array {
			valueType = valueType.Elem()
		}
	}
	return strings.Join(parts, ".")
}

func fieldByJSONName(valueType reflect.Type, name string) (reflect.StructField, bool) {
	for index := 0; index < valueType.NumField(); index++ {
		field := valueType.Field(index)
		jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
		if jsonName == name {
			return field, true
		}
	}
	return reflect.StructField{}, false
}

func (a *API) writePutResult(w http.ResponseWriter, err error) {
	if err != nil {
		if errors.Is(err, configstore.ErrInvalidID) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "configuration exceeds 1 MiB")
			return
		}
		if errors.Is(err, errInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		a.logger.Error("write config", "error", err)
		writeError(w, http.StatusInternalServerError, "could not write configuration")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
