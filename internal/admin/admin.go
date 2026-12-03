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

type request struct {
	w         http.ResponseWriter
	r         *http.Request
	principal authn.Principal
	reject    func(error)
}

func (h handler) authorize(w http.ResponseWriter, r *http.Request, require func(authn.Principal) error, action, kind string) (request, bool) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	req := request{w: w, r: r, principal: p, reject: func(err error) {
		writeError(w, r, h.Directory.Reject(ctx, p, action, kind, err))
	}}
	if err := require(p); err != nil {
		req.reject(err)
		return request{}, false
	}
	return req, true
}

func (req request) id(name string) (uuid.UUID, bool) {
	raw := req.r.PathValue(name)
	id, err := uuid.Parse(raw)
	if err != nil || len(raw) != 36 || id == uuid.Nil {
		req.reject(directory.ErrNotFound)
		return uuid.Nil, false
	}
	return id, true
}

func (req request) decode(out any) bool {
	if err := httpapi.Body(req.w, req.r, out); err != nil {
		req.reject(err)
		return false
	}
	return true
}

func (req request) respond(status int, value any, err error) {
	if err != nil {
		writeError(req.w, req.r, err)
		return
	}
	if status == http.StatusNoContent {
		req.w.WriteHeader(status)
		return
	}
	httpapi.Write(req.w, status, httpapi.JSON, value)
}

func (h handler) createTenant(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.create", "Tenant")
	if !ok {
		return
	}
	var input struct {
		Name          string             `json:"name"`
		Domain        string             `json:"domain"`
		Administrator directory.NewAdmin `json:"administrator"`
	}
	if !req.decode(&input) {
		return
	}
	out, err := h.Directory.Provision(r.Context(), req.principal, input.Name, input.Domain, input.Administrator)
	req.respond(http.StatusCreated, map[string]any{
		"tenant": tenantJSON(out.Tenant), "domain": domainJSON(out.Domain), "administratorId": out.AdministratorID,
	}, err)
}

func (h handler) listTenants(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.list", "Tenant")
	if !ok {
		return
	}
	data, err := h.Directory.ListTenants(r.Context(), req.principal)
	tenants := make([]map[string]any, 0, len(data))
	for _, tenant := range data {
		tenants = append(tenants, tenantJSON(tenant))
	}
	req.respond(http.StatusOK, map[string]any{"tenants": tenants}, err)
}

func (h handler) getTenant(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.read", "Tenant")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	out, err := h.Directory.Tenant(r.Context(), req.principal, tenant)
	req.respond(http.StatusOK, tenantJSON(out), err)
}

func (h handler) updateTenant(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.update", "Tenant")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	var change directory.TenantUpdate
	if !req.decode(&change) {
		return
	}
	out, err := h.Directory.UpdateTenant(r.Context(), req.principal, tenant, change)
	req.respond(http.StatusOK, tenantJSON(out), err)
}

func (h handler) deleteTenant(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.delete", "Tenant")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	err := h.Directory.DeleteTenant(r.Context(), req.principal, tenant)
	req.respond(http.StatusNoContent, nil, err)
}

func (h handler) listPlatformDomains(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "domain.list", "Domain")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	domains, err := h.Directory.PlatformDomains(r.Context(), req.principal, tenant)
	req.respond(http.StatusOK, domainsJSON(domains), err)
}

func (h handler) listTenantDomains(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequireTenantAdmin, "domain.list", "Domain")
	if !ok {
		return
	}
	domains, err := h.Directory.TenantDomains(r.Context(), req.principal)
	req.respond(http.StatusOK, domainsJSON(domains), err)
}

func (h handler) assignDomain(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "domain.assign", "Domain")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	var input struct {
		Name string `json:"name"`
	}
	if !req.decode(&input) {
		return
	}
	out, err := h.Directory.Assign(r.Context(), req.principal, tenant, input.Name)
	req.respond(http.StatusCreated, domainJSON(out), err)
}

func (h handler) removeDomain(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "domain.remove", "Domain")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	domain, ok := req.id("target")
	if !ok {
		return
	}
	err := h.Directory.RemoveDomain(r.Context(), req.principal, tenant, domain)
	req.respond(http.StatusNoContent, nil, err)
}

func (h handler) createRecoveryAdmin(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequirePlatformAdmin, "tenant.recovery", "User")
	if !ok {
		return
	}
	tenant, ok := req.id("tenant")
	if !ok {
		return
	}
	var input directory.NewAdmin
	if !req.decode(&input) {
		return
	}
	id, err := h.Directory.RecoverTenant(r.Context(), req.principal, tenant, input)
	req.respond(http.StatusCreated, map[string]uuid.UUID{"id": id}, err)
}

func (h handler) listTenantAdmins(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequireTenantAdmin, "role.list", "User")
	if !ok {
		return
	}
	ids, err := h.Directory.ListTenantAdmins(r.Context(), req.principal)
	req.respond(http.StatusOK, map[string]any{"tenantAdmins": ids}, err)
}

func (h handler) grantTenantAdmin(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequireTenantAdmin, "role.grant", "User")
	if !ok {
		return
	}
	target, ok := req.id("target")
	if !ok {
		return
	}
	err := h.Directory.SetTenantAdmin(r.Context(), req.principal, target, true)
	req.respond(http.StatusNoContent, nil, err)
}

func (h handler) revokeTenantAdmin(w http.ResponseWriter, r *http.Request) {
	req, ok := h.authorize(w, r, h.Directory.RequireTenantAdmin, "role.revoke", "User")
	if !ok {
		return
	}
	target, ok := req.id("target")
	if !ok {
		return
	}
	err := h.Directory.SetTenantAdmin(r.Context(), req.principal, target, false)
	req.respond(http.StatusNoContent, nil, err)
}

func tenantJSON(t directory.Tenant) map[string]any {
	return map[string]any{"id": t.ID, "name": t.Name, "active": t.Active, "created": t.Created, "lastModified": t.Modified}
}

func domainJSON(d directory.Domain) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "created": d.Created}
}

func domainsJSON(domains []directory.Domain) map[string]any {
	items := make([]map[string]any, 0, len(domains))
	for _, domain := range domains {
		items = append(items, domainJSON(domain))
	}
	return map[string]any{"domains": items}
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
