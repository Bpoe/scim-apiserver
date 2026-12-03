// Package server assembles the HTTP application.
package server

import (
	"net/http"

	"github.com/Bpoe/scim-apiserver/internal/admin"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/internal/scim"
)

func NewHandler(service directory.Service, baseURL string, authentication authn.Middleware, observer *httpapi.Observer) http.Handler {
	adminAPI := admin.NewHandler(service)
	scimAPI := scim.NewHandler(service, baseURL)
	routes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpapi.IsSCIM(r) {
			scimAPI.ServeHTTP(w, r)
			return
		}
		adminAPI.ServeHTTP(w, r)
	})
	authentication.Error = httpapi.Error
	return httpapi.Request(observer.Wrap(authentication.Wrap(routes)))
}
