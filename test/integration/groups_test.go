package integration

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"errors"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func groupJSON(name string, members ...map[string]any) string {
	return encode(map[string]any{"schemas": []string{directory.GroupSchema}, "displayName": name, "members": members})
}

func TestGroups(t *testing.T) {
	f := setup(t, 25)
	org, other := f.tenant(t, "example.org"), f.tenant(t, "example.net")
	const admin = "admin@example.org"
	const member = "alex@example.org"
	const otherAdmin = "admin@example.net"
	w := f.call("POST", "/v2/Users", admin, password, userJSON(member, nil))
	status(t, w, 201)
	user := object(t, w)["id"].(string)
	w = f.call("POST", "/v2/Groups", admin, password, groupJSON("Engineering",
		map[string]any{"value": user, "type": "User", "$ref": "https://foreign.invalid/ignored"},
		map[string]any{"value": strings.ToUpper(user)}))
	status(t, w, 201)
	group := object(t, w)["id"].(string)
	path := "/v2/Groups/" + group
	members := object(t, w)["members"].([]any)
	if len(members) != 1 || members[0].(map[string]any)["$ref"] != f.baseURL+"/Users/"+user ||
		w.Header().Get("Location") != f.baseURL+"/Groups/"+group {
		t.Fatal("incorrect members or location")
	}
	w = f.call("GET", "/v2/Me", member, password, "")
	status(t, w, 200)
	groups := object(t, w)["groups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["value"] != group || groups[0].(map[string]any)["$ref"] != f.baseURL+"/Groups/"+group {
		t.Fatal("missing derived membership")
	}
	w = f.call("POST", "/v2/Groups", otherAdmin, password, groupJSON("Other"))
	status(t, w, 201)
	otherGroup := object(t, w)["id"].(string)
	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		status(t, f.call(method, "/v2/Groups/"+otherGroup, admin, password, "{}"), 404)
	}
	status(t, f.call("GET", path, member, password, ""), 403)
	status(t, f.call("GET", "/v2/Groups", member, password, ""), 403)
	status(t, f.call("PATCH", path, member, password, patch(map[string]any{"op": "replace", "path": "displayName", "value": "Denied"})), 403)
	scimType(t, f.call("POST", "/v2/Groups", admin, password, groupJSON("Invalid", map[string]any{"value": otherGroup, "type": "Group"})), 400, "invalidValue")
	scimType(t, f.call("POST", "/v2/Groups", admin, password, groupJSON("Invalid", map[string]any{"value": other.AdministratorID})), 400, "invalidValue")
	badPatch := patch(map[string]any{"op": "replace", "path": "displayName", "value": "Rolled back"},
		map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": other.AdministratorID}}})
	scimType(t, f.call("PATCH", path, admin, password, badPatch), 400, "invalidValue")
	foreign := other.AdministratorID.String()
	transient := patch(map[string]any{"op": "add", "path": "members", "value": map[string]any{"value": foreign}},
		map[string]any{"op": "remove", "path": `members[value eq "` + foreign + `"]`})
	scimType(t, f.call("PATCH", path, admin, password, transient), 400, "invalidValue")
	w = f.call("GET", path, admin, password, "")
	status(t, w, 200)
	if object(t, w)["displayName"] != "Engineering" {
		t.Fatal("failed membership update persisted")
	}

	var pgerr *pgconn.PgError
	_, err := f.db.Exec(context.Background(), "INSERT INTO group_members(tenant_id,group_id,user_id) VALUES ($1,$2,$3)", org.Tenant.ID, group, other.AdministratorID)
	if !errors.As(err, &pgerr) || pgerr.Code != "23503" {
		t.Fatal("cross-tenant membership passed the database constraint")
	}
	_, err = f.db.Exec(context.Background(), "INSERT INTO group_members(tenant_id,group_id,user_id) VALUES ($1,$2,$3)", other.Tenant.ID, group, other.AdministratorID)
	if !errors.As(err, &pgerr) || pgerr.Code != "23503" {
		t.Fatal("cross-tenant group passed the database constraint")
	}

	w = f.call("POST", "/v2/Groups/.search", admin, password, encode(map[string]any{"schemas": []string{searchSchema},
		"filter": `members[value eq "` + user + `" and type eq "user"]`}))
	status(t, w, 200)
	if object(t, w)["totalResults"] != float64(1) {
		t.Fatalf("filtered groups %s", w.Body)
	}
	w = f.call("POST", "/v2/.search", admin, password, encode(map[string]any{"schemas": []string{searchSchema},
		"filter": directory.GroupSchema + `:displayName pr or userName sw "al"`}))
	status(t, w, 200)
	if object(t, w)["totalResults"] != float64(2) {
		t.Fatalf("mixed resource filter %s", w.Body)
	}
	w = f.call("GET", "/v2/Users?filter="+url.QueryEscape(`groups.value eq "`+group+`"`), admin, password, "")
	status(t, w, 200)
	if object(t, w)["totalResults"] != float64(1) {
		t.Fatalf("filtered users %s", w.Body)
	}

	w = f.call("PATCH", path, admin, password, patch(map[string]any{"op": "remove", "path": `members[value eq "` + user + `"]`}))
	status(t, w, 200)
	if object(t, w)["members"] != nil {
		t.Fatal("targeted removal failed")
	}
	w = f.call("PUT", path, admin, password, groupJSON("Replacement", map[string]any{"value": user}))
	status(t, w, 200)
	status(t, f.call("DELETE", "/v2/Users/"+user, admin, password, ""), 204)
	w = f.call("GET", path, admin, password, "")
	status(t, w, 200)
	if object(t, w)["members"] != nil {
		t.Fatal("membership survived user deletion")
	}
	status(t, f.call("DELETE", path, admin, password, ""), 204)
	status(t, f.call("GET", path, admin, password, ""), 404)
	status(t, f.call("PATCH", "/v2/Groups/"+uuid.Nil.String(), admin, password, "{}"), 404)
}
