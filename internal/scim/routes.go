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
	mux.HandleFunc("/v2/ServiceProviderConfig", h.discoveryRoute("ServiceProviderConfig"))
	mux.HandleFunc("/v2/ResourceTypes", h.discoveryRoute("ResourceTypes"))
	mux.HandleFunc("/v2/ResourceTypes/{id}", h.discoveryRoute("ResourceTypes"))
	mux.HandleFunc("/v2/Schemas", h.discoveryRoute("Schemas"))
	mux.HandleFunc("/v2/Schemas/{id}", h.discoveryRoute("Schemas"))
	mux.HandleFunc("/v2/.search", h.search(rootSchema))
	mux.HandleFunc("/v2/Users", h.collection(userSchema, h.createUser))
	mux.HandleFunc("/v2/Users/.search", h.search(userSchema))
	mux.HandleFunc("/v2/Users/{id}", h.userByID)
	mux.HandleFunc("/v2/Groups", h.collection(groupSchema, h.createGroup))
	mux.HandleFunc("/v2/Groups/.search", h.search(groupSchema))
	mux.HandleFunc("/v2/Groups/{id}", h.group)
	mux.HandleFunc("/v2/Me", func(w http.ResponseWriter, r *http.Request) {
		h.user(w, r, authn.FromContext(r.Context()).UserID)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, directory.ErrNotFound)
	})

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
		// Keep the collection names literal and suppress ServeMux's path redirects.
		// The escaped path keeps a schema URI within its single wildcard segment.
		if strings.Contains(collection, "%") || path.Clean(escaped) != escaped {
			writeError(w, directory.ErrNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (h handler) collection(s schema, create http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			h.searchResources(w, r, s, false)
		case http.MethodPost:
			create(w, r)
		default:
			httpapi.Allow(w, r, "GET, POST")
		}
	}
}

func (h handler) search(s schema) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.searchResources(w, r, s, true)
	}
}

func (h handler) discoveryRoute(resource string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.discovery(w, r, resource, r.PathValue("id"))
	}
}

func (h handler) userByID(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil || len(raw) != 36 {
		writeError(w, directory.ErrNotFound)
		return
	}
	h.user(w, r, id)
}
