package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestManagement(t *testing.T) {
	f := setup(t)
	a, b := f.tenant(t, "example.org"), f.tenant(t, "example.net")
	const admin = "admin@example.org"
	path := "/admin/v1/tenants/" + a.Tenant.ID.String()
	w := f.call("GET", "/admin/v1/tenants", operator, password, "")
	status(t, w, 200)
	if len(object(t, w)["tenants"].([]any)) != 2 || strings.Contains(w.Body.String(), "System") {
		t.Fatal("ordinary tenant listing incorrect")
	}
	status(t, f.call("GET", path, operator, password, ""), 200)
	status(t, f.call("DELETE", path, operator, password, ""), 409)
	status(t, f.call("PATCH", path, operator, password, `{"name":"New name","active":false}`), 200)
	status(t, f.call("GET", "/v2/Me", admin, password, ""), 401)
	status(t, f.call("DELETE", path+"/domains/"+a.Domain.ID.String(), operator, password, ""), 409)
	status(t, f.call("GET", path+"/domains", operator, password, ""), 200)
	status(t, f.call("GET", path+"/domains", admin, password, ""), 401)
	w = f.call("POST", path+"/domains", operator, password, `{"name":"BÜCHER.Example"}`)
	status(t, w, 201)
	domain := object(t, w)
	if domain["name"] != "xn--bcher-kva.example" {
		t.Fatal("assigned domain was not canonicalized")
	}
	status(t, f.call("POST", path+"/domains", operator, password, `{"name":"example.net"}`), 409)
	status(t, f.call("POST", path+"/domains", operator, password, `{"name":"identity.invalid"}`), 400)
	status(t, f.call("DELETE", path+"/domains/"+b.Domain.ID.String(), operator, password, ""), 404)
	status(t, f.call("POST", path+"/recovery-admins", operator, password,
		encode(map[string]string{"userName": "recover@example.net", "password": password})), 400)
	w = f.call("POST", path+"/recovery-admins", operator, password,
		encode(map[string]string{"userName": "recover@BÜCHER.example", "password": password, "displayName": "Recovery"}))
	status(t, w, 201)
	if strings.Contains(w.Body.String(), password) {
		t.Fatal("recovery exposed a credential")
	}
	recovery := object(t, w)["id"].(string)
	status(t, f.call("GET", "/v2/Me", "recover@bücher.example", password, ""), 401)
	status(t, f.call("PATCH", path, operator, password, `{"active":true}`), 200)
	status(t, f.call("GET", "/v2/Me", "recover@bücher.example", password, ""), 200)
	status(t, f.call("GET", "/admin/v1/domains", admin, password, ""), 200)
	status(t, f.call("GET", path+"/domains", admin, password, ""), 403)
	status(t, f.call("DELETE", path+"/domains/"+domain["id"].(string), operator, password, ""), 409)
	status(t, f.call("DELETE", "/v2/Users/"+recovery, admin, password, ""), 204)
	status(t, f.call("DELETE", path+"/domains/"+domain["id"].(string), operator, password, ""), 204)
	status(t, f.call("GET", "/admin/v1/tenant-admins", admin, password, ""), 200)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+b.AdministratorID.String(), admin, password, ""), 404)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+a.AdministratorID.String(), operator, password, ""), 403)
	status(t, f.call("DELETE", "/admin/v1/tenant-admins/"+a.AdministratorID.String(), admin, password, ""), 409)
	w = f.call("POST", "/v2/Users", admin, password, userJSON("employee@example.org", nil))
	status(t, w, 201)
	employee := object(t, w)["id"].(string)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+employee, "employee@example.org", password, ""), 403)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+employee, admin, password, ""), 204)
	status(t, f.call("GET", "/v2/Users", "employee@example.org", password, ""), 200)
	status(t, f.call("DELETE", "/admin/v1/tenant-admins/"+employee, admin, password, ""), 204)
	status(t, f.call("GET", "/v2/Users", "employee@example.org", password, ""), 403)

	var system uuid.UUID
	if err := f.db.QueryRow(context.Background(), "SELECT id FROM tenants WHERE kind='system'").Scan(&system); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "PATCH", "DELETE"} {
		status(t, f.call(method, "/admin/v1/tenants/"+system.String(), operator, password, `{"active":false}`), 404)
	}
	status(t, f.call("POST", "/v2/Groups", admin, password, groupJSON("Deletion", map[string]any{"value": a.AdministratorID})), 201)
	status(t, f.call("PATCH", path, operator, password, `{"active":false}`), 200)
	status(t, f.call("DELETE", path, operator, password, ""), 204)
	status(t, f.call("GET", "/v2/Me", admin, password, ""), 401)
	status(t, f.call("GET", "/v2/Me", "admin@example.net", password, ""), 200)
	var remaining, history int
	err := f.db.QueryRow(context.Background(),
		`SELECT (SELECT count(*) FROM users WHERE tenant_id=$1)+(SELECT count(*) FROM domains WHERE tenant_id=$1)
		+(SELECT count(*) FROM group_members WHERE tenant_id=$1)+(SELECT count(*) FROM groups WHERE tenant_id=$1),
		(SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND action='tenant.delete' AND outcome='success')`, a.Tenant.ID).
		Scan(&remaining, &history)
	if err != nil || remaining != 0 || history != 1 {
		t.Fatalf("directory or audit history incorrect: %d %d %v", remaining, history, err)
	}
	var failed, leaked int
	err = f.db.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE outcome='failure'),
		count(*) FILTER (WHERE to_jsonb(audit_events)::text LIKE '%'||$1||'%' OR to_jsonb(audit_events)::text LIKE '%argon2%') FROM audit_events`, password).
		Scan(&failed, &leaked)
	if err != nil || failed == 0 || leaked != 0 {
		t.Fatalf("audit outcomes or redaction incorrect: %d %d %v", failed, leaked, err)
	}
}

func TestConcurrentLastAdministrator(t *testing.T) {
	f := setup(t)
	tenant := f.tenant(t, "example.org")
	const admin = "admin@example.org"
	w := f.call("POST", "/v2/Users", admin, password, userJSON("other@example.org", nil))
	status(t, w, 201)
	second := object(t, w)["id"].(string)
	status(t, f.call("PUT", "/admin/v1/tenant-admins/"+second, admin, password, ""), 204)
	begin, results := make(chan struct{}), make(chan int, 2)
	go func() {
		<-begin
		results <- f.call("DELETE", "/admin/v1/tenant-admins/"+tenant.AdministratorID.String(), admin, password, "").Code
	}()
	go func() {
		<-begin
		results <- f.call("PATCH", "/v2/Users/"+second, "other@example.org", password,
			patch(map[string]any{"op": "replace", "path": "active", "value": false})).Code
	}()
	close(begin)
	a, b := <-results, <-results
	if max(a, b) != 409 || (min(a, b) != 204 && min(a, b) != 200) {
		t.Fatalf("unexpected concurrent outcomes %d and %d", a, b)
	}
	var active int
	err := f.db.QueryRow(context.Background(), `SELECT count(*) FROM users WHERE tenant_id=$1 AND active AND tenant_admin`, tenant.Tenant.ID).Scan(&active)
	if err != nil || active != 1 {
		t.Fatalf("lost final active administrator: %d, %v", active, err)
	}
}
