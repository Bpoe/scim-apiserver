package integration

import (
	"context"
	"encoding/json"
	"github.com/Bpoe/scim-apiserver/internal/scim"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
const searchSchema = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"

func encode(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(body)
}

func userJSON(login string, other map[string]any) string {
	doc := map[string]any{"schemas": []string{scim.UserSchema}, "userName": login, "password": password}
	for key, value := range other {
		doc[key] = value
	}
	return encode(doc)
}

func patch(ops ...map[string]any) string {
	return encode(map[string]any{"schemas": []string{patchSchema}, "Operations": ops})
}

func object(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func scimType(t *testing.T, w *httptest.ResponseRecorder, code int, kind string) {
	t.Helper()
	status(t, w, code)
	if w.Header().Get("Content-Type") != httpapi.SCIM || object(t, w)["scimType"] != kind {
		t.Fatalf("unexpected SCIM error %s", w.Body)
	}
}

func TestUsersAndMe(t *testing.T) {
	f := setup(t)
	org, netTenant := f.tenant(t, "example.org"), f.tenant(t, "example.net")
	const orgAdmin = "admin@example.org"
	const netAdmin = "admin@example.net"
	const orgUser = "alex@example.org"
	a := f.call("POST", "/v2/Users", orgAdmin, password, userJSON("Ａlex@EXAMPLE.org", map[string]any{
		"id": "ignored", "displayName": "Alex", "active": true, "name": map[string]any{"GiVenNaMe": "Alex", "familyName": "Smith"},
		"emails": []map[string]any{{"value": "alex@example.org", "type": "work"}, {"value": "test@example.net", "type": "home"}},
		"roles":  []map[string]any{{"value": "Administrator"}}, scim.TenantSchema: map[string]any{"tenantId": netTenant.Tenant.ID},
	}))
	status(t, a, 201)
	one := object(t, a)
	id := one["id"].(string)
	if one["userName"] != orgUser || one[scim.TenantSchema].(map[string]any)["tenantId"] != org.Tenant.ID.String() ||
		strings.Contains(a.Body.String(), password) || strings.Contains(a.Body.String(), "argon2") {
		t.Fatal("incorrect creation response")
	}
	b := f.call("POST", "/v2/Users", netAdmin, password, userJSON("alex@example.net", nil))
	status(t, b, 201)
	two := object(t, b)["id"].(string)
	if two == id {
		t.Fatal("duplicate UUID")
	}
	scimType(t, f.call("POST", "/v2/Users", orgAdmin, password, userJSON("ALEX@EXAMPLE.ORG", nil)), 409, "uniqueness")
	scimType(t, f.call("POST", "/v2/Users", orgAdmin, password, userJSON("unassigned@example.net", nil)), 400, "invalidValue")
	w := f.call("GET", "/v2/Me?tenantId="+netTenant.Tenant.ID.String(), "ALEX@EXAMPLE.ORG", password, "")
	status(t, w, 200)
	me := object(t, w)
	if me["id"] != id || w.Header().Get("Location") != f.baseURL+"/Users/"+id || w.Header().Get("Cache-Control") != "no-store" ||
		me["meta"].(map[string]any)["location"] != w.Header().Get("Location") {
		t.Fatal("incorrect /Me representation")
	}
	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		status(t, f.call(method, "/v2/Users/"+two, orgAdmin, password, "{}"), 404)
		status(t, f.call(method, "/v2/Users/"+two, orgUser, password, "{}"), 404)
	}
	status(t, f.call("GET", "/v2/Users", orgUser, password, ""), 403)
	status(t, f.call("GET", "/v2/Users/"+org.AdministratorID.String(), orgUser, password, ""), 403)
	status(t, f.call("GET", "/v2/Users", operator, password, ""), 403)
	status(t, f.call("GET", "/v2/tenants/"+netTenant.Tenant.ID.String()+"/Users", orgAdmin, password, ""), 404)
	status(t, f.call("GET", "/v2/Me", "alex@example.net", password+"wrong", ""), 401)
	r := httptest.NewRequest("GET", "https://identity.example/v2/Me", nil)
	r.SetBasicAuth(orgUser, password)
	r.Header.Set("X-Tenant-ID", netTenant.Tenant.ID.String())
	r.Header.Set("Forwarded", "host=foreign.test")
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	status(t, w, 200)
	if object(t, w)["id"] != id || w.Header().Get("Location") != f.baseURL+"/Users/"+id {
		t.Fatal("header override succeeded")
	}
	invalidRole := patch(map[string]any{"op": "add", "path": "roles", "value": []any{map[string]any{"value": "platform"}}})
	status(t, f.call("PATCH", "/v2/Me", orgUser, password, invalidRole), 403)
	badPatch := patch(map[string]any{"op": "replace", "path": "displayName", "value": "Rolled back"},
		map[string]any{"op": "replace", "path": scim.TenantSchema + ":tenantId", "value": netTenant.Tenant.ID})
	scimType(t, f.call("PATCH", "/v2/Me", orgUser, password, badPatch), 400, "mutability")
	w = f.call("GET", "/v2/Me?attributes=name.givenName,password&tenantId="+netTenant.Tenant.ID.String(), orgUser, password, "")
	status(t, w, 200)
	projected := object(t, w)
	if len(projected) != 4 || len(projected["name"].(map[string]any)) != 1 || projected["name"].(map[string]any)["givenName"] != "Alex" ||
		projected[scim.TenantSchema].(map[string]any)["tenantId"] != org.Tenant.ID.String() {
		t.Fatalf("incorrect projection %s", w.Body)
	}
	w = f.call("GET", "/v2/Me", orgUser, password, "")
	if object(t, w)["displayName"] != "Alex" {
		t.Fatal("failed patch persisted")
	}
	newPass := "A different long password"
	w = f.call("PATCH", "/v2/Me", orgUser, password, patch(
		map[string]any{"op": "replace", "path": "password", "value": newPass},
		map[string]any{"op": "replace", "path": `emails[type eq "work"].value`, "value": "different@example.org"},
	))
	status(t, w, 200)
	if strings.Contains(w.Body.String(), newPass) || !strings.Contains(w.Body.String(), "different@example.org") {
		t.Fatal("bad PATCH response")
	}
	status(t, f.call("GET", "/v2/Me", orgUser, password, ""), 401)
	status(t, f.call("GET", "/v2/Me", orgUser, newPass, ""), 200)
	w = f.call("PUT", "/v2/Me", orgUser, newPass, encode(map[string]any{"schemas": []string{scim.UserSchema}, "userName": "ALEX@example.org", "active": true}))
	status(t, w, 200)
	replaced := object(t, w)
	if replaced["displayName"] != nil || replaced["emails"] != nil || replaced["roles"] == nil {
		t.Fatal("incorrect replacement behavior")
	}
	status(t, f.call("DELETE", "/v2/Me", orgUser, newPass, ""), 403)
	status(t, f.call("PATCH", "/v2/Me", orgAdmin, password, patch(map[string]any{"op": "replace", "path": "active", "value": false})), 409)
	status(t, f.call("DELETE", "/v2/Users/"+id, orgAdmin, password, ""), 204)
	status(t, f.call("GET", "/v2/Me", orgUser, newPass, ""), 401)
}

func TestUsersSearchAndDiscovery(t *testing.T) {
	f := setup(t)
	org, b := f.tenant(t, "example.org"), f.tenant(t, "example.net")
	const admin = "admin@example.org"
	for _, local := range []string{"al", "alex", "beth"} {
		status(t, f.call("POST", "/v2/Users", admin, password, userJSON(local+"@example.org", map[string]any{
			"displayName": strings.ToUpper(local),
			"emails":      []map[string]any{{"value": "personal@example.org", "type": "home"}, {"value": "staff@example.net", "type": "work"}},
		})), 201)
	}
	for _, tc := range []struct {
		filter string
		want   int
	}{
		{`USERNAME sw "AL" and active eq true`, 2},
		{`emails[TYPE eq "WORK" and value ew ".org"]`, 0},
		{`emails[type eq "home" and value ew ".org"]`, 3},
		{`not (displayName pr)`, 1},
		{`meta.created gt "2020-01-01T00:00:00Z"`, 4},
		{scim.TenantSchema + `:TenantId eq "` + b.Tenant.ID.String() + `"`, 0},
		{scim.TenantSchema + `:TenantId eq "` + org.Tenant.ID.String() + `"`, 4},
		{`displayName eq "abc' OR 1=1 --"`, 0},
	} {
		w := f.call("GET", "/v2/Users?count=0&filter="+url.QueryEscape(tc.filter), admin, password, "")
		status(t, w, 200)
		doc := object(t, w)
		if doc["totalResults"] != float64(tc.want) || doc["itemsPerPage"] != float64(0) || len(doc["Resources"].([]any)) != 0 {
			t.Errorf("filter %s: wrong page %s", tc.filter, w.Body)
		}
	}
	for _, tc := range []struct {
		params       string
		start, count int
	}{
		{"?startIndex=0&count=1", 1, 1}, {"?startIndex=3&count=2000", 3, 2}, {"?startIndex=99", 99, 0}, {"?count=-2", 1, 0},
	} {
		w := f.call("GET", "/v2/Users"+tc.params, admin, password, "")
		status(t, w, 200)
		doc := object(t, w)
		if doc["totalResults"] != float64(4) || doc["startIndex"] != float64(tc.start) || doc["itemsPerPage"] != float64(tc.count) {
			t.Fatalf("incorrect page %s", w.Body)
		}
	}
	w := f.call("POST", "/v2/.search", admin, password, encode(map[string]any{"schemas": []string{searchSchema}, "filter": `userName eq "ALEX@example.org"`, "attributes": []string{"userName"}}))
	status(t, w, 200)
	if doc := object(t, w); doc["totalResults"] != float64(1) {
		t.Fatal("wrong root search result")
	}
	scimType(t, f.call("GET", "/v2/Users?filter=password+pr", admin, password, ""), 400, "invalidFilter")
	scimType(t, f.call("GET", "/v2/Users?filter=tenantId+pr", admin, password, ""), 400, "invalidFilter")
	status(t, f.call("GET", "/v2/ServiceProviderConfig", "", "", ""), 401)
	w = f.call("GET", "/v2/ServiceProviderConfig", admin, password, "")
	status(t, w, 200)
	if doc := object(t, w); doc["sort"].(map[string]any)["supported"] != false || doc["filter"].(map[string]any)["maxResults"] != float64(200) {
		t.Fatal("incorrect capability discovery")
	}
	status(t, f.call("GET", "/v2/ResourceTypes/User", admin, password, ""), 200)
	w = f.call("GET", "/v2/Schemas/"+url.PathEscape(scim.TenantSchema), admin, password, "")
	status(t, w, 200)
	if object(t, w)["id"] != scim.TenantSchema {
		t.Fatal("extension not discoverable")
	}
	w = f.call("OPTIONS", "/v2/Users", admin, password, "")
	status(t, w, 405)
	if w.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Fatal("wrong Allow header")
	}
}

func TestWireValidation(t *testing.T) {
	f := setup(t)
	f.tenant(t, "example.org")
	const admin = "admin@example.org"
	call := func(method, path, media, accept, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://identity.example"+path, strings.NewReader(body))
		r.SetBasicAuth(admin, password)
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		return w
	}
	status(t, call("POST", "/v2/Users", "text/plain", httpapi.SCIM, userJSON("x@example.org", nil)), 415)
	status(t, call("GET", "/v2/Me", "", "text/plain", ""), 406)
	scimType(t, call("GET", "/v3/Users", "", httpapi.SCIM, ""), 400, "invalidVers")
	scimType(t, call("POST", "/v2/Users", httpapi.SCIM, httpapi.SCIM,
		`{"schemas":["`+scim.UserSchema+`"],"userName":"x@example.org","USERNAME":"y@example.org"}`), 400, "invalidSyntax")
	status(t, call("POST", "/v2/Users", httpapi.SCIM, httpapi.SCIM, strings.Repeat(" ", httpapi.MaxBody+1)), 413)
	w := call("GET", "/v2/ServiceProviderConfig?attributes=filter.maxResults", "", httpapi.SCIM, "")
	status(t, w, 200)
	if doc := object(t, w); len(doc) != 2 || len(doc["filter"].(map[string]any)) != 1 {
		t.Fatal("discovery projection failed")
	}
	status(t, call("GET", "/v2/Schemas?filter=id+pr", "", httpapi.SCIM, ""), 403)
}

func TestInactiveUserLifecycleAndReservedRoles(t *testing.T) {
	f := setup(t)
	org := f.tenant(t, "example.org")
	const admin = "admin@example.org"
	const employee = "inactive@example.org"
	w := f.call("POST", "/v2/Users", admin, password, userJSON(employee, map[string]any{"active": false, "password": nil}))
	status(t, w, 201)
	id := object(t, w)["id"].(string)
	status(t, f.call("GET", "/v2/Me", employee, password, ""), 401)
	path := "/v2/Users/" + id
	enable := map[string]any{"op": "replace", "path": "active", "value": true}
	scimType(t, f.call("PATCH", path, admin, password, patch(enable)), 400, "invalidValue")
	scimType(t, f.call("PATCH", path, admin, password, patch(enable, replace("password", password))), 400, "invalidValue")
	status(t, f.call("PATCH", path, admin, password,
		patch(map[string]any{"op": "replace", "path": "password", "value": password}, enable)), 200)
	status(t, f.call("GET", "/v2/Me", employee, password, ""), 200)
	status(t, f.call("PATCH", "/v2/Me", operator, password,
		patch(map[string]any{"op": "replace", "path": "active", "value": false})), 403)
	status(t, f.call("DELETE", "/v2/Me", operator, password, ""), 403)
	if _, err := f.db.Exec(context.Background(), "UPDATE users SET platform_admin=true WHERE tenant_id=$1 AND id=$2",
		org.Tenant.ID, org.AdministratorID); err == nil {
		t.Fatal("database allowed a platform role outside the system tenant")
	}
}
