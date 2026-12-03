package admin

import (
	"net/http"
	"path"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

func NewHandler(service directory.Service) http.Handler {
	h := handler{Directory: service}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/tenants", h.listTenants)
	mux.HandleFunc("POST /admin/v1/tenants", h.createTenant)
	mux.HandleFunc("GET /admin/v1/tenants/{tenant}", h.getTenant)
	mux.HandleFunc("PATCH /admin/v1/tenants/{tenant}", h.updateTenant)
	mux.HandleFunc("DELETE /admin/v1/tenants/{tenant}", h.deleteTenant)
	mux.HandleFunc("GET /admin/v1/tenants/{tenant}/domains", h.listPlatformDomains)
	mux.HandleFunc("POST /admin/v1/tenants/{tenant}/domains", h.assignDomain)
	mux.HandleFunc("DELETE /admin/v1/tenants/{tenant}/domains/{target}", h.removeDomain)
	mux.HandleFunc("POST /admin/v1/tenants/{tenant}/recovery-admins", h.createRecoveryAdmin)
	mux.HandleFunc("GET /admin/v1/domains", h.listTenantDomains)
	mux.HandleFunc("GET /admin/v1/tenant-admins", h.listTenantAdmins)
	mux.HandleFunc("PUT /admin/v1/tenant-admins/{target}", h.grantTenantAdmin)
	mux.HandleFunc("DELETE /admin/v1/tenant-admins/{target}", h.revokeTenantAdmin)
	api := httpapi.RoutingErrors(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped := r.URL.EscapedPath()
		if path.Clean(escaped) != escaped {
			writeError(w, r, directory.ErrNotFound)
			return
		}
		// Administrative route literals and UUIDs have always used the raw path.
		if escaped != r.URL.Path {
			u := *r.URL
			u.Path, u.RawPath = escaped, ""
			raw := r.WithContext(r.Context())
			raw.URL = &u
			r = raw
		}
		api.ServeHTTP(w, r)
	})
}
