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
	mux.HandleFunc("GET /admin/v1/tenants", h.operation(true, "tenant.list", "Tenant"))
	mux.HandleFunc("POST /admin/v1/tenants", h.operation(true, "tenant.create", "Tenant"))
	mux.HandleFunc("GET /admin/v1/tenants/{tenant}", h.operation(true, "tenant.read", "Tenant"))
	mux.HandleFunc("PATCH /admin/v1/tenants/{tenant}", h.operation(true, "tenant.update", "Tenant"))
	mux.HandleFunc("DELETE /admin/v1/tenants/{tenant}", h.operation(true, "tenant.delete", "Tenant"))
	mux.HandleFunc("GET /admin/v1/tenants/{tenant}/domains", h.operation(true, "domain.list", "Domain"))
	mux.HandleFunc("POST /admin/v1/tenants/{tenant}/domains", h.operation(true, "domain.assign", "Domain"))
	mux.HandleFunc("DELETE /admin/v1/tenants/{tenant}/domains/{target}", h.operation(true, "domain.remove", "Domain"))
	mux.HandleFunc("POST /admin/v1/tenants/{tenant}/recovery-admins", h.operation(true, "tenant.recovery", "User"))
	mux.HandleFunc("GET /admin/v1/domains", h.operation(false, "domain.list", "Domain"))
	mux.HandleFunc("GET /admin/v1/tenant-admins", h.operation(false, "role.list", "User"))
	mux.HandleFunc("PUT /admin/v1/tenant-admins/{target}", h.operation(false, "role.grant", "User"))
	mux.HandleFunc("DELETE /admin/v1/tenant-admins/{target}", h.operation(false, "role.revoke", "User"))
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

func (h handler) operation(platform bool, action, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, platform, action, kind)
	}
}
