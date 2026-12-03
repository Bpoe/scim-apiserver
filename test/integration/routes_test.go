package integration

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/internal/scim"
)

func TestHTTPRouting(t *testing.T) {
	f := setup(t)
	org := f.tenant(t, "example.org")
	const admin = "admin@example.org"
	tenantPath := "/admin/v1/tenants/" + org.Tenant.ID.String()
	userPath := "/v2/Users/" + org.AdministratorID.String()

	for _, tc := range []struct {
		method, path, user, media string
		status                    int
		allow                     string
	}{
		{http.MethodGet, userPath, admin, httpapi.SCIM, 200, ""},
		{http.MethodHead, userPath, admin, httpapi.SCIM, 200, ""},
		{http.MethodHead, userPath, "", httpapi.SCIM, 401, ""},
		{http.MethodOptions, userPath, admin, httpapi.SCIM, 405, "DELETE, GET, HEAD, PATCH, PUT"},
		{http.MethodGet, "/v2/Users/.search", admin, httpapi.SCIM, 405, "POST"},
		{http.MethodGet, "/v2/Groups/.search", admin, httpapi.SCIM, 405, "POST"},
		{http.MethodOptions, "/v2/Groups/.search", admin, httpapi.SCIM, 405, "POST"},
		{http.MethodGet, "/v2/Users/missing", admin, httpapi.SCIM, 404, ""},
		{http.MethodGet, "/v2/Users/", admin, httpapi.SCIM, 404, ""},
		{http.MethodGet, "/v2//Users", admin, httpapi.SCIM, 404, ""},
		{http.MethodGet, "/v2/./Users", admin, httpapi.SCIM, 404, ""},
		{http.MethodGet, "/v2/%55sers", admin, httpapi.SCIM, 404, ""},
		{http.MethodGet, "/v2/Unknown", "", httpapi.SCIM, 401, ""},
		{http.MethodGet, "/v3/Users", admin, httpapi.SCIM, 400, ""},
		{http.MethodGet, tenantPath, operator, httpapi.JSON, 200, ""},
		{http.MethodGet, tenantPath, admin, httpapi.JSON, 403, ""},
		{http.MethodHead, tenantPath, operator, httpapi.JSON, 200, ""},
		{http.MethodOptions, tenantPath, operator, httpapi.JSON, 405, "DELETE, GET, HEAD, PATCH"},
		{http.MethodOptions, tenantPath + "/domains/bad-id", operator, httpapi.JSON, 405, "DELETE"},
		{http.MethodDelete, tenantPath + "/domains/bad-id", operator, httpapi.JSON, 404, ""},
		{http.MethodGet, "/admin/v1/%74enants", operator, httpapi.JSON, 404, ""},
		{http.MethodGet, "/admin/v1//tenants", operator, httpapi.JSON, 404, ""},
		{http.MethodGet, "/admin/v1/unknown", "", httpapi.JSON, 401, ""},
	} {
		t.Run(tc.method+" "+tc.path+" as "+tc.user, func(t *testing.T) {
			w := f.call(tc.method, tc.path, tc.user, password, "")
			status(t, w, tc.status)
			if got := w.Header().Get("Content-Type"); got != tc.media {
				t.Errorf("Content-Type = %q, want %q", got, tc.media)
			}
			if got := w.Header().Get("Allow"); got != tc.allow {
				t.Errorf("Allow = %q, want %q", got, tc.allow)
			}
			if tc.status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") != authn.Challenge {
				t.Error("missing Basic authentication challenge")
			}
			if tc.media == httpapi.SCIM && tc.status != http.StatusUnauthorized && w.Header().Get("Vary") != "Accept" {
				t.Error("missing Vary: Accept")
			}
			switch tc.status {
			case http.StatusBadRequest:
				if object(t, w)["scimType"] != "invalidVers" {
					t.Error("incorrect SCIM version error")
				}
			case http.StatusMethodNotAllowed:
				body := object(t, w)
				if tc.media == httpapi.SCIM && body["status"] != "405" || tc.media == httpapi.JSON && body["error"] == nil {
					t.Error("incorrect method error")
				}
			}
		})
	}

	location := "/v2/Schemas/" + url.PathEscape(scim.TenantSchema)
	w := f.call(http.MethodGet, location, admin, password, "")
	status(t, w, http.StatusOK)
	if object(t, w)["id"] != scim.TenantSchema || w.Header().Get("Location") != "https://identity.example"+location {
		t.Fatal("incorrect discovery response for escaped schema URI")
	}

	search := encode(map[string]any{"schemas": []string{searchSchema}, "filter": `userName eq "admin@example.org"`})
	w = f.call(http.MethodPost, "/v2/Users/.search?filter=invalid", admin, password, search)
	status(t, w, http.StatusOK)
	if object(t, w)["totalResults"] != float64(1) {
		t.Fatal("POST search did not use the request body")
	}
	status(t, f.call(http.MethodGet, "/v2/Users?filter=invalid", admin, password, search), http.StatusBadRequest)

	patchBody := patch(map[string]any{"op": "replace", "path": "displayName", "value": "Patched"})
	replacement := userJSON(admin, map[string]any{"displayName": "Replaced"})
	for _, path := range []string{userPath, "/v2/Me"} {
		status(t, f.call(http.MethodPut, path, admin, password, patchBody), http.StatusBadRequest)
		status(t, f.call(http.MethodPatch, path, admin, password, replacement), http.StatusBadRequest)
	}
}
