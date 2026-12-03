package admin

import (
	"net/http"
	"path"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

func NewHandler(service directory.Service) http.Handler {
	h := handler{Directory: service}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/tenants", h.route("Tenant", true,
		operation{http.MethodGet, "tenant.list"},
		operation{http.MethodPost, "tenant.create"}))
	mux.HandleFunc("/admin/v1/tenants/{tenant}", h.route("Tenant", true,
		operation{http.MethodGet, "tenant.read"},
		operation{http.MethodPatch, "tenant.update"},
		operation{http.MethodDelete, "tenant.delete"}))
	mux.HandleFunc("/admin/v1/tenants/{tenant}/domains", h.route("Domain", true,
		operation{http.MethodGet, "domain.list"},
		operation{http.MethodPost, "domain.assign"}))
	mux.HandleFunc("/admin/v1/tenants/{tenant}/domains/{target}", h.route("Domain", true,
		operation{http.MethodDelete, "domain.remove"}))
	mux.HandleFunc("/admin/v1/tenants/{tenant}/recovery-admins", h.route("User", true,
		operation{http.MethodPost, "tenant.recovery"}))
	mux.HandleFunc("/admin/v1/domains", h.route("Domain", false,
		operation{http.MethodGet, "domain.list"}))
	mux.HandleFunc("/admin/v1/tenant-admins", h.route("User", false,
		operation{http.MethodGet, "role.list"}))
	mux.HandleFunc("/admin/v1/tenant-admins/{target}", h.route("User", false,
		operation{http.MethodPut, "role.grant"},
		operation{http.MethodDelete, "role.revoke"}))
	mux.HandleFunc("/", notFound)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped := r.URL.EscapedPath()
		if path.Clean(escaped) != escaped {
			notFound(w, r)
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
		mux.ServeHTTP(w, r)
	})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, directory.ErrNotFound)
}

type operation struct {
	method string
	action string
}

func (h handler) route(kind string, platform bool, operations ...operation) http.HandlerFunc {
	methods := make([]string, 0, len(operations))
	for _, op := range operations {
		methods = append(methods, op.method)
	}
	allow := strings.Join(methods, ", ")
	return func(w http.ResponseWriter, r *http.Request) {
		for _, op := range operations {
			if r.Method == op.method {
				h.serve(w, r, platform, op.action, kind)
				return
			}
		}
		httpapi.Allow(w, r, allow)
	}
}
