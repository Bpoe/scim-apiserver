package integration

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
)

func replace(path string, value any) map[string]any {
	return map[string]any{"op": "replace", "path": path, "value": value}
}

func TestResourceSizeAndSequentialPatch(t *testing.T) {
	f := setup(t)
	f.tenant(t, "example.org")
	admin := "admin@example.org"
	login := "size@example.org"
	for _, attrs := range []map[string]any{
		{"nickName": strings.Repeat("x", directory.MaxAttributeBytes+1)},
		{"externalId": strings.Repeat("x", directory.MaxAttributeBytes+1)},
		{"roles": profileValues(0, directory.MaxProfileValues+1, 1)},
		{"roles": profileValues(0, 17, 4000)},
	} {
		scimType(t, f.call("POST", "/v2/Users", admin, password, userJSON(login, attrs)), 400, "invalidValue")
	}
	w := f.call("POST", "/v2/Users", admin, password, userJSON(login, map[string]any{"displayName": "Original"}))
	status(t, w, 201)
	path := "/v2/Users/" + object(t, w)["id"].(string)
	for _, attrs := range []map[string]any{
		{"nickName": strings.Repeat("x", directory.MaxAttributeBytes+1)},
		{"roles": profileValues(0, directory.MaxProfileValues+1, 1)},
		{"roles": profileValues(0, 17, 4000)},
	} {
		scimType(t, f.call("PUT", path, admin, password, userJSON(login, attrs)), 400, "invalidValue")
	}
	status(t, f.call("PATCH", path, admin, password, patch(replace("roles", profileValues(0, 60, 1)))), 200)
	add := map[string]any{"op": "add", "path": "roles", "value": profileValues(60, 41, 1)}
	scimType(t, f.call("PATCH", path, admin, password, patch(add, replace("roles", profileValues(0, 1, 1)))), 400, "invalidValue")
	w = f.call("GET", path, admin, password, "")
	status(t, w, 200)
	if len(object(t, w)["roles"].([]any)) != 60 {
		t.Fatal("failed patch changed stored cardinality")
	}
	status(t, f.call("PATCH", path, admin, password, patch(replace("roles", profileValues(0, 10, 4000)))), 200)
	add["value"] = profileValues(10, 7, 4000)
	scimType(t, f.call("PATCH", path, admin, password, patch(add)), 400, "invalidValue")
	scimType(t, f.call("PATCH", path, admin, password, patch(replace("displayName", strings.Repeat("x", directory.MaxAttributeBytes+1)),
		replace("displayName", "Later valid value"))), 400, "invalidValue")

	for _, intermediate := range []map[string]any{
		replace("password", "short"), replace("userName", "unqualified"), replace("userName", "other@outside.example"),
	} {
		scimType(t, f.call("PATCH", path, admin, password, patch(intermediate, replace(intermediate["path"].(string),
			map[string]string{"userName": login, "password": "A later valid password"}[intermediate["path"].(string)]))), 400, "invalidValue")
	}
	scimType(t, f.call("PATCH", path, admin, password, patch(replace("userName", admin), replace("userName", login))), 409, "uniqueness")
	status(t, f.call("PATCH", "/v2/Me", admin, password, patch(replace("active", false), replace("active", true))), 409)
	w = f.call("GET", "/v2/Me", login, password, "")
	status(t, w, 200)
	doc := object(t, w)
	if doc["displayName"] != "Original" || len(doc["roles"].([]any)) != 10 {
		t.Fatal("failed PATCH changed the original resource")
	}
}

func profileValues(start, count, size int) []map[string]any {
	values := make([]map[string]any, 0, count)
	for i := start; i < start+count; i++ {
		values = append(values, map[string]any{"value": strings.Repeat("x", size) + fmt.Sprint(i)})
	}
	return values
}

func TestCollectionFiltersAndReferenceComparisons(t *testing.T) {
	f := setup(t)
	tenant := f.tenant(t, "example.org")
	admin := "admin@example.org"
	email := func(typ, value string) map[string]any {
		out := map[string]any{"value": value}
		if typ != "" {
			out["type"] = typ
		}
		return out
	}
	for name, emails := range map[string][]map[string]any{
		"missing": nil, "empty": {}, "work": {email("work", "staff@example.org")},
		"home":    {email("home", "personal@example.org")},
		"mixed":   {email("work", "staff@example.org"), email("home", "personal@example.net")},
		"untyped": {email("", "alias@example.org")},
	} {
		w := f.call("POST", "/v2/Users", admin, password, userJSON(name+"@example.org", map[string]any{"emails": emails}))
		status(t, w, 201)
	}
	if _, err := f.db.Exec(context.Background(), `UPDATE users SET profile=jsonb_set(profile,'{emails}','[]')
		WHERE tenant_id=$1 AND user_name='empty@example.org'`, tenant.Tenant.ID); err != nil {
		t.Fatal(err)
	}
	for filter, want := range map[string]int{
		`emails[not (type eq "work")]`:      3,
		`emails[type eq null]`:              1,
		`emails.type eq null`:               1,
		`not (emails pr)`:                   3,
		`displayName eq null and active pr`: 7,
		`emails[not (type eq "work" or (type eq "home" and value ew ".net"))]`:     2,
		`(emails[not (type eq "work")] and active eq true) or userName sw "work@"`: 4,
		`not (emails[not (type eq "work")])`:                                       4,
		`emails[type pr and not (type eq "work")]`:                                 2,
	} {
		w := f.call("GET", "/v2/Users?count=0&filter="+url.QueryEscape(filter), admin, password, "")
		status(t, w, 200)
		if got := object(t, w)["totalResults"]; got != float64(want) {
			t.Errorf("%s = %v, want %d", filter, got, want)
		}
	}
	user := tenant.AdministratorID.String()
	w := f.call("POST", "/v2/Groups", admin, password, groupJSON("Engineering", map[string]any{"value": user}))
	status(t, w, 201)
	group := object(t, w)["id"].(string)
	for resource, filter := range map[string]string{
		"Users":  `groups[$ref eq "` + f.baseURL + "/Groups/" + group + `" and type eq "direct"]`,
		"Groups": `members.$ref co "/Users/` + user[:8] + `" and meta.location eq "` + f.baseURL + "/Groups/" + group + `"`,
	} {
		w := f.call("GET", "/v2/"+resource+"?filter="+url.QueryEscape(filter), admin, password, "")
		status(t, w, 200)
		if got := object(t, w)["totalResults"]; got != float64(1) {
			t.Errorf("%s = %v, want 1", filter, got)
		}
	}
}

type waitingPasswordPolicy struct {
	*authn.Passwords
	started chan struct{}
	resume  chan struct{}
}

func (w waitingPasswordPolicy) Hash(ctx context.Context, raw string) (string, error) {
	close(w.started)
	select {
	case <-w.resume:
		return w.Passwords.Hash(ctx, raw)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestPrivilegeRevocationAffectsNewRequests(t *testing.T) {
	f := setup(t)
	f.tenant(t, "example.org")
	admin := "admin@example.org"
	second := "other@example.org"
	employee := "employee@example.org"
	w := f.call("POST", "/v2/Users", admin, password, userJSON(second, nil))
	status(t, w, 201)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+object(t, w)["id"].(string), admin, password, ""), 204)
	w = f.call("POST", "/v2/Users", admin, password, userJSON(employee, nil))
	status(t, w, 201)
	id, err := uuid.Parse(object(t, w)["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first, err := f.store.LookupCredential(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.store.LookupCredential(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := authn.NewPasswords(authn.Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy := waitingPasswordPolicy{Passwords: passwords, started: make(chan struct{}), resume: make(chan struct{})}
	service := directory.Service{Repo: f.store, Passwords: policy}
	newPassword := "New password after revocation"
	result := make(chan error, 1)
	go func() {
		_, err := service.EditUser(ctx, first.Principal, id, func(before directory.User, emit func(directory.UserChange) error) error {
			return emit(directory.UserChange{UserName: before.UserName, Profile: before.Profile, Password: &newPassword})
		})
		result <- err
	}()
	select {
	case <-policy.started:
	case err := <-result:
		t.Fatalf("request ended before preparing credential: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := service.SetTenantAdmin(ctx, other.Principal, first.Principal.UserID, false); err != nil {
		t.Fatalf("revocation could not complete while credential work was paused: %v", err)
	}
	path := "/v2/Users/" + id.String()
	status(t, f.call("PATCH", path, admin, password, patch(replace("password", newPassword))), 403)
	status(t, f.call("PATCH", path, second, password, patch(replace("displayName", "Concurrent edit"))), 200)
	close(policy.resume)
	if err := <-result; err != nil {
		t.Fatalf("in-flight reset failed: %v", err)
	}
	w = f.call("GET", "/v2/Me", employee, newPassword, "")
	status(t, w, 200)
	if object(t, w)["displayName"] != "Concurrent edit" {
		t.Fatal("password reset overwrote a concurrent profile edit")
	}
	status(t, f.call("GET", "/v2/Me", employee, password, ""), 401)
}

func TestPasswordUpdateDoesNotWaitForTenantLock(t *testing.T) {
	f := setup(t)
	tenant := f.tenant(t, "example.org")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := f.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, "SELECT id FROM tenants WHERE id=$1 FOR UPDATE", tenant.Tenant.ID); err != nil {
		t.Fatal(err)
	}
	login := "admin@example.org"
	newPassword := "New password during tenant lock"
	r := httptest.NewRequest("PATCH", "/v2/Me", strings.NewReader(patch(replace("password", newPassword)))).WithContext(ctx)
	r.SetBasicAuth(login, password)
	r.Header.Set("Content-Type", "application/scim+json")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	status(t, w, 200)
	status(t, f.call("GET", "/v2/Me", login, newPassword, ""), 200)
}
