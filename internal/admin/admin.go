// Package admin serves the administrative JSON API.
package admin

import (
	"errors"
	"net/http"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

type handler struct {
	Directory directory.Service
}

func (h handler) serve(w http.ResponseWriter, r *http.Request, platform bool, action, kind string) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	fail := func(err error) { writeError(w, r, h.Directory.Reject(ctx, p, action, kind, err)) }
	authorize := h.Directory.RequireTenantAdmin
	if platform {
		authorize = h.Directory.RequirePlatformAdmin
	}
	if err := authorize(p); err != nil {
		fail(err)
		return
	}

	tenant := p.TenantID
	if raw := r.PathValue("tenant"); raw != "" {
		id, err := parseID(raw)
		if err != nil {
			fail(err)
			return
		}
		tenant = id
	}
	var target uuid.UUID
	if raw := r.PathValue("target"); raw != "" {
		id, err := parseID(raw)
		if err != nil {
			fail(err)
			return
		}
		target = id
	}

	var result any
	var err error
	status := http.StatusOK
	decoded := true
	decode := func(out any) error { err := httpapi.Body(w, r, out); decoded = err == nil; return err }
	switch action {
	case "tenant.create":
		var input struct {
			Name          string             `json:"name"`
			Domain        string             `json:"domain"`
			Administrator directory.NewAdmin `json:"administrator"`
		}
		if err = decode(&input); err == nil {
			var out directory.Provisioned
			out, err = h.Directory.Provision(ctx, p, input.Name, input.Domain, input.Administrator)
			result = map[string]any{"tenant": tenantJSON(out.Tenant), "domain": domainJSON(out.Domain), "administratorId": out.AdministratorID}
		}
		status = http.StatusCreated
	case "tenant.list":
		var data []directory.Tenant
		data, err = h.Directory.ListTenants(ctx, p)
		tenants := make([]map[string]any, 0, len(data))
		for _, t := range data {
			tenants = append(tenants, tenantJSON(t))
		}
		result = map[string]any{"tenants": tenants}
	case "tenant.read":
		var out directory.Tenant
		out, err = h.Directory.Tenant(ctx, p, tenant)
		result = tenantJSON(out)
	case "tenant.update":
		var change directory.TenantUpdate
		if err = decode(&change); err == nil {
			var out directory.Tenant
			out, err = h.Directory.UpdateTenant(ctx, p, tenant, change)
			result = tenantJSON(out)
		}
	case "tenant.delete":
		err = h.Directory.DeleteTenant(ctx, p, tenant)
		status = http.StatusNoContent
	case "domain.list":
		var data []directory.Domain
		if platform {
			data, err = h.Directory.PlatformDomains(ctx, p, tenant)
		} else {
			data, err = h.Directory.TenantDomains(ctx, p)
		}
		domains := make([]map[string]any, 0, len(data))
		for _, d := range data {
			domains = append(domains, domainJSON(d))
		}
		result = map[string]any{"domains": domains}
	case "domain.assign":
		var input struct {
			Name string `json:"name"`
		}
		if err = decode(&input); err == nil {
			var out directory.Domain
			out, err = h.Directory.Assign(ctx, p, tenant, input.Name)
			result = domainJSON(out)
		}
		status = http.StatusCreated
	case "domain.remove":
		err = h.Directory.RemoveDomain(ctx, p, tenant, target)
		status = http.StatusNoContent
	case "tenant.recovery":
		var input directory.NewAdmin
		if err = decode(&input); err == nil {
			var id uuid.UUID
			id, err = h.Directory.RecoverTenant(ctx, p, tenant, input)
			result = map[string]uuid.UUID{"id": id}
		}
		status = http.StatusCreated
	case "role.list":
		var ids []uuid.UUID
		ids, err = h.Directory.ListTenantAdmins(ctx, p)
		result = map[string]any{"tenantAdmins": ids}
	case "role.grant", "role.revoke":
		err = h.Directory.SetTenantAdmin(ctx, p, target, action == "role.grant")
		status = http.StatusNoContent
	}
	if err != nil {
		if !decoded {
			fail(err)
		} else {
			writeError(w, r, err)
		}
		return
	}

	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	httpapi.Write(w, status, httpapi.JSON, result)
}

func tenantJSON(t directory.Tenant) map[string]any {
	return map[string]any{"id": t.ID, "name": t.Name, "active": t.Active, "created": t.Created, "lastModified": t.Modified}
}

func domainJSON(d directory.Domain) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "created": d.Created}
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
