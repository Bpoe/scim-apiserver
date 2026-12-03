package scim

import (
	"net/http"
	"path"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

func NewHandler(service directory.Service, baseURL string) http.Handler {
	h := handler{Directory: service, BaseURL: baseURL}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/ServiceProviderConfig", h.discoveryRoute("ServiceProviderConfig"))
	mux.HandleFunc("GET /v2/ResourceTypes", h.discoveryRoute("ResourceTypes"))
	mux.HandleFunc("GET /v2/ResourceTypes/{id}", h.discoveryRoute("ResourceTypes"))
	mux.HandleFunc("GET /v2/Schemas", h.discoveryRoute("Schemas"))
	mux.HandleFunc("GET /v2/Schemas/{id}", h.discoveryRoute("Schemas"))
	mux.HandleFunc("POST /v2/.search", h.search(rootSchema, searchBody))

	mux.HandleFunc("GET /v2/Users", h.search(userSchema, searchQuery))
	mux.HandleFunc("POST /v2/Users", h.createUser)
	mux.HandleFunc("GET /v2/Users/{id}", h.withUserID(h.getUser))
	mux.HandleFunc("PUT /v2/Users/{id}", h.withUserID(h.replaceUser))
	mux.HandleFunc("PATCH /v2/Users/{id}", h.withUserID(h.patchUser))
	mux.HandleFunc("DELETE /v2/Users/{id}", h.withUserID(h.deleteUser))

	mux.HandleFunc("GET /v2/Groups", h.search(groupSchema, searchQuery))
	mux.HandleFunc("POST /v2/Groups", h.createGroup)
	mux.HandleFunc("GET /v2/Groups/{id}", h.withGroupID(h.getGroup))
	mux.HandleFunc("PUT /v2/Groups/{id}", h.withGroupID(h.replaceGroup))
	mux.HandleFunc("PATCH /v2/Groups/{id}", h.withGroupID(h.patchGroup))
	mux.HandleFunc("DELETE /v2/Groups/{id}", h.withGroupID(h.deleteGroup))

	mux.HandleFunc("GET /v2/Me", h.withUserID(h.getUser))
	mux.HandleFunc("PUT /v2/Me", h.withUserID(h.replaceUser))
	mux.HandleFunc("PATCH /v2/Me", h.withUserID(h.patchUser))
	mux.HandleFunc("DELETE /v2/Me", h.withUserID(h.deleteUser))

	// Reserve the search URLs for every method so a failed method match
	// cannot fall through to a resource ID wildcard.
	search := http.NewServeMux()
	search.HandleFunc("POST /v2/Users/.search", h.search(userSchema, searchBody))
	search.HandleFunc("POST /v2/Groups/.search", h.search(groupSchema, searchBody))
	routes := http.NewServeMux()
	routes.Handle("/v2/Users/.search", search)
	routes.Handle("/v2/Groups/.search", search)
	routes.Handle("/", mux)
	api := httpapi.RoutingErrors(routes)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept")
		if !accepts(r.Header.Values("Accept")) {
			writeError(w, problem{406, "", "An acceptable SCIM response content type is required."})
			return
		}
		escaped := r.URL.EscapedPath()
		version, rest, _ := strings.Cut(strings.TrimPrefix(escaped, "/"), "/")
		if version != "v2" {
			writeError(w, problem{400, "invalidVers", "The requested SCIM version is unsupported."})
			return
		}
		collection, _, _ := strings.Cut(rest, "/")
		if strings.Contains(collection, "%") || path.Clean(escaped) != escaped {
			writeError(w, directory.ErrNotFound)
			return
		}
		api.ServeHTTP(w, r)
	})
}

func (h handler) search(s schema, decode func(http.ResponseWriter, *http.Request) (searchRequest, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.searchResources(w, r, s, decode)
	}
}

func (h handler) discoveryRoute(resource string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.discovery(w, r, resource, r.PathValue("id"))
	}
}

func (h handler) withUserID(serve func(http.ResponseWriter, *http.Request, uuid.UUID)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := r.PathValue("id")
		if raw == "" {
			// /Me has no path parameter and always uses the authenticated caller.
			serve(w, r, authn.FromContext(r.Context()).UserID)
			return
		}
		id, err := uuid.Parse(raw)
		if err != nil || len(raw) != 36 {
			writeError(w, directory.ErrNotFound)
			return
		}
		serve(w, r, id)
	}
}

func (h handler) withGroupID(serve func(http.ResponseWriter, *http.Request, uuid.UUID)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := r.PathValue("id")
		id, err := uuid.Parse(raw)
		if err != nil || len(raw) != 36 || id == uuid.Nil {
			writeError(w, directory.ErrNotFound)
			return
		}
		serve(w, r, id)
	}
}
