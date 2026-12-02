// Package admin serves the administrative JSON API.
package admin

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/authz"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

type Handler struct {
	Directory directory.Service
	Audit     audit.Recorder
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := authn.FromContext(r.Context())
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/admin/v1/")
	if !ok {
		writeError(w, r, directory.ErrNotFound)
		return
	}
	parts := strings.Split(path, "/")
	method := r.Method
	var action, kind, methods string
	var tenant, target uuid.UUID
	var parseErr error
	explicit := parts[0] == "tenants"
	switch {
	case path == "tenants":
		methods = "GET, POST"
		action, kind = "tenant.list", "Tenant"
		if method == http.MethodPost {
			action = "tenant.create"
		}
	case explicit && len(parts) == 2:
		methods = "GET, PATCH, DELETE"
		action, kind = "tenant.read", "Tenant"
		if method == http.MethodPatch {
			action = "tenant.update"
		}
		if method == http.MethodDelete {
			action = "tenant.delete"
		}
		tenant, parseErr = parseID(parts[1])
		target = tenant
	case explicit && (len(parts) == 3 || len(parts) == 4) && parts[2] == "domains":
		action, kind = "domain.list", "Domain"
		tenant, parseErr = parseID(parts[1])
		if len(parts) == 3 {
			methods = "GET, POST"
			if method == http.MethodPost {
				action = "domain.assign"
			}
		} else {
			methods, action = "DELETE", "domain.remove"
			if parseErr == nil {
				target, parseErr = parseID(parts[3])
			}
		}
	case explicit && len(parts) == 3 && parts[2] == "recovery-admins":
		methods, action, kind = "POST", "tenant.recovery", "User"
		tenant, parseErr = parseID(parts[1])
	case path == "domains":
		methods, action, kind = "GET", "domain.list", "Domain"
		tenant = p.TenantID
	case path == "tenant-admins":
		methods, action, kind = "GET", "role.list", "User"
		tenant = p.TenantID
	case len(parts) == 2 && parts[0] == "tenant-admins":
		methods, action, kind = "PUT, DELETE", "role.grant", "User"
		if method == http.MethodDelete {
			action = "role.revoke"
		}
		tenant = p.TenantID
		target, parseErr = parseID(parts[1])
	default:
		writeError(w, r, directory.ErrNotFound)
		return
	}
	if !strings.Contains(", "+methods+", ", ", "+method+", ") {
		httpapi.Allow(w, r, methods)
		return
	}
	ctx := r.Context()
	event := audit.Event{Actor: p.UserID, Tenant: tenant, Target: target, Action: action, TargetType: kind}
	fail := func(err error) {
		if h.Audit.Record(ctx, event) != nil {
			err = errors.New("audit write failed")
		}
		writeError(w, r, err)
	}
	if explicit && !p.PlatformAdmin || !explicit && !authz.ManageDirectory(p) {
		event.Tenant, event.Target = p.TenantID, uuid.Nil
		fail(directory.ErrForbidden)
		return
	}
	if parseErr != nil {
		fail(parseErr)
		return
	}
	if !explicit && target != uuid.Nil {
		// Audit records do not attribute unresolved IDs to a tenant.
		event.Target = uuid.Nil
	}
	repo := h.Directory.Management
	var result any
	var err error
	status := http.StatusOK
	switch action {
	case "tenant.create":
		var input struct {
			Name          string             `json:"name"`
			Domain        string             `json:"domain"`
			Administrator directory.NewAdmin `json:"administrator"`
		}
		if err = httpapi.Body(w, r, &input); err == nil {
			result, err = h.Directory.Provision(ctx, p, input.Name, input.Domain, input.Administrator)
		}
		status = http.StatusCreated
	case "tenant.list":
		var data []directory.Tenant
		data, err = repo.ListOrdinaryTenants(ctx)
		result = map[string]any{"tenants": data}
	case "tenant.read":
		result, err = repo.GetOrdinaryTenant(ctx, tenant)
	case "tenant.update":
		var change directory.TenantUpdate
		if err = httpapi.Body(w, r, &change); err == nil {
			if change.Name == nil && change.Active == nil || change.Name != nil && !directory.ValidName(*change.Name) {
				err = directory.ErrInvalid
			} else {
				result, err = repo.UpdateOrdinaryTenant(ctx, p.UserID, tenant, change)
			}
		}
	case "tenant.delete":
		err = repo.DeleteOrdinaryTenant(ctx, p.UserID, tenant)
		status = http.StatusNoContent
	case "domain.list":
		var data []directory.Domain
		data, err = repo.ListOrdinaryDomains(ctx, tenant)
		result = map[string]any{"domains": data}
	case "domain.assign":
		var input struct {
			Name string `json:"name"`
		}
		if err = httpapi.Body(w, r, &input); err == nil {
			result, err = h.Directory.Assign(ctx, p, tenant, input.Name)
		}
		status = http.StatusCreated
	case "domain.remove":
		err = repo.RemoveDomain(ctx, p.UserID, tenant, target)
		status = http.StatusNoContent
	case "tenant.recovery":
		var input directory.NewAdmin
		if err = httpapi.Body(w, r, &input); err == nil {
			var id uuid.UUID
			id, err = h.Directory.RecoverTenant(ctx, p, tenant, input)
			result = map[string]uuid.UUID{"id": id}
		}
		status = http.StatusCreated
	case "role.list":
		var ids []uuid.UUID
		ids, err = repo.ListTenantAdmins(ctx, tenant)
		result = map[string]any{"tenantAdmins": ids}
	case "role.grant", "role.revoke":
		err = repo.SetTenantAdmin(ctx, p, target, method == http.MethodPut)
		status = http.StatusNoContent
	}
	if err != nil {
		fail(err)
		return
	}
	if method == http.MethodGet {
		event.Success = true
		if err := h.Audit.Record(ctx, event); err != nil {
			writeError(w, r, err)
			return
		}
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	httpapi.Write(w, status, httpapi.JSON, result)
}

func parseID(raw string) (uuid.UUID, error) {
	id, err := uuid.Parse(raw)
	if err != nil || len(raw) != 36 || id == uuid.Nil {
		return uuid.Nil, directory.ErrNotFound
	}
	return id, nil
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, directory.ErrForbidden):
		httpapi.Error(w, r, http.StatusForbidden, "Operation is forbidden.")
	case errors.Is(err, directory.ErrNotFound):
		httpapi.Error(w, r, http.StatusNotFound, "Resource does not exist.")
	case errors.Is(err, directory.ErrConflict), errors.Is(err, directory.ErrState):
		httpapi.Error(w, r, http.StatusConflict, "Operation conflicts with the current directory state.")
	case errors.Is(err, authn.ErrPassword):
		httpapi.Error(w, r, http.StatusBadRequest, "Password does not meet the password policy.")
	case errors.Is(err, directory.ErrInvalid), errors.Is(err, httpapi.ErrBody):
		httpapi.Error(w, r, http.StatusBadRequest, "Invalid request data.")
	case errors.Is(err, httpapi.ErrMedia):
		httpapi.Error(w, r, http.StatusUnsupportedMediaType, "Unsupported request content type.")
	case errors.Is(err, httpapi.ErrBodyLimit):
		httpapi.Error(w, r, http.StatusRequestEntityTooLarge, "Request body is too large.")
	case errors.Is(err, authn.ErrBusy):
		w.Header().Set("Retry-After", "1")
		httpapi.Error(w, r, http.StatusTooManyRequests, "Credential processing capacity reached.")
	default:
		httpapi.Error(w, r, http.StatusServiceUnavailable, "Operation is unavailable.")
	}
}
