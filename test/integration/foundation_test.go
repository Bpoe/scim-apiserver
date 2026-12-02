// Package integration exercises the API against an isolated PostgreSQL database.
package integration

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/admin"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/internal/scim"
	"github.com/Bpoe/scim-apiserver/internal/store/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const operator = "operator@identity.invalid"
const password = "Sample test password 123"

type fixture struct {
	store   *postgres.Store
	db      *pgx.Conn
	handler http.Handler
	baseURL string
	dsn     string
}

func database(t *testing.T) (*postgres.Store, *pgx.Conn, string) {
	t.Helper()
	dsn := os.Getenv("SCIM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("configure SCIM_TEST_DATABASE_URL with permission to create disposable databases")
	}
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid integration database configuration")
	}
	root, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot connect to integration database")
	}
	name := "scim_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		root.Close(ctx)
		t.Fatal("cannot create integration database")
	}
	t.Cleanup(func() {
		if _, err := root.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error("cannot drop integration database")
		}
		root.Close(ctx)
	})
	cfg.Database = name
	// pgx stores the original DSN, so pass the database override explicitly.
	if strings.Contains(dsn, "://") {
		u, err := http.NewRequest(http.MethodGet, dsn, nil)
		if err != nil {
			t.Fatal(err)
		}
		u.URL.Path = "/" + name
		dsn = u.URL.String()
	} else {
		dsn += " dbname=" + name
	}
	store, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	db, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot connect to disposable database")
	}
	t.Cleanup(func() { db.Close(ctx) })
	return store, db, dsn
}

func setup(t *testing.T, limit int) fixture {
	t.Helper()
	return setupBase(t, limit, "https://identity.example/v2")
}

func setupBase(t *testing.T, limit int, base string) fixture {
	t.Helper()
	store, db, dsn := database(t)
	ctx := context.Background()
	if err := store.CheckSchema(ctx); err == nil {
		t.Fatal("unmigrated PostgreSQL accepted")
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckOperator(ctx); err == nil {
		t.Fatal("uninitialized database accepted")
	}
	passwords, err := authn.NewPasswords(authn.Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 8)
	if err != nil {
		t.Fatal(err)
	}
	service := directory.Service{Provisioner: store, Management: store, Passwords: passwords}
	if err := service.Bootstrap(ctx, func() (directory.NewAdmin, error) {
		return directory.NewAdmin{UserName: operator, Password: password}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.Bootstrap(ctx, func() (directory.NewAdmin, error) {
		t.Error("bootstrapping an initialized database reread the secret")
		return directory.NewAdmin{}, directory.ErrInvalid
	}); err != nil {
		t.Fatal(err)
	}
	limiter, err := authn.NewLimiter(authn.LimitConfig{Account: limit, Source: 100, Keys: 100, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return fixture{store: store, db: db, handler: handlerFor(store, passwords, limiter, base), baseURL: base, dsn: dsn}
}

func handlerFor(store *postgres.Store, passwords *authn.Passwords, limiter *authn.Limiter, base string) http.Handler {
	m := authn.Middleware{Store: store, Passwords: passwords, Limiter: limiter, Audit: store, Error: httpapi.Error}
	service := directory.Service{Provisioner: store, Management: store, Passwords: passwords}
	adminAPI := admin.Handler{Directory: service, Audit: store}
	scimAPI := scim.Handler{Users: store, Groups: store, Passwords: passwords, Audit: store, BaseURL: base}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpapi.IsSCIM(r) {
			scimAPI.ServeHTTP(w, r)
			return
		}
		adminAPI.ServeHTTP(w, r)
	})
	return httpapi.Request(m.Wrap(handler))
}

func request(handler http.Handler, method, path, user, pass, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func (f fixture) call(method, path, user, pass, body string) *httptest.ResponseRecorder {
	return request(f.handler, method, path, user, pass, body)
}

func (f fixture) tenant(t *testing.T, domain string) directory.Provisioned {
	t.Helper()
	w := f.call("POST", "/admin/v1/tenants", operator, password, tenantJSON(domain, "admin@"+domain))
	status(t, w, 201)
	var result directory.Provisioned
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.AdministratorID == uuid.Nil || result.Tenant.ID == uuid.Nil ||
		result.Domain.ID == uuid.Nil || strings.Contains(w.Body.String(), password) {
		t.Fatal("invalid provisioning response")
	}
	return result
}

func tenantJSON(domain, admin string) string {
	b, _ := json.Marshal(map[string]any{"name": "Example", "domain": domain,
		"administrator": map[string]string{"userName": admin, "password": password}})
	return string(b)
}

func status(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d, want %d; response %s", w.Code, want, w.Body)
	}
}

func TestFoundation(t *testing.T) {
	f := setup(t, 3)
	ctx := context.Background()
	f.tenant(t, "example.org")
	for _, input := range []struct{ user, pass string }{
		{"", ""}, {"missing@example.org", password}, {"admin@example.org", "bad"},
	} {
		w := f.call("POST", "/admin/v1/tenants", input.user, input.pass, "{}")
		status(t, w, 401)
		if w.Header().Get("WWW-Authenticate") != authn.Challenge {
			t.Fatal("missing or invalid Basic challenge")
		}
	}
	for _, raw := range [][]string{{"Basic %%"}, {"Basic dTpw", "Basic dTpw"}, {"Bearer token"}} {
		r := httptest.NewRequest("GET", "https://identity.example/v2/Users", nil)
		r.Header["Authorization"] = raw
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		status(t, w, 401)
		if w.Header().Get("WWW-Authenticate") != authn.Challenge {
			t.Fatal("missing or invalid Basic challenge")
		}
	}
	status(t, f.call("POST", "/admin/v1/tenants", "ADMIN@EXAMPLE.ORG", password, "{}"), 403)
	status(t, f.call("POST", "/admin/v1/tenants", operator, password, tenantJSON("sample.org", "admin@example.org")), 400)
	status(t, f.call("POST", "/admin/v1/tenants", operator, password, tenantJSON("example.org", "admin@example.org")), 409)
	status(t, f.call("POST", "/admin/v1/tenants", operator, password, tenantJSON("identity.invalid", operator)), 400)
	if _, err := f.db.Exec(ctx, "UPDATE users SET active=false WHERE canonical_username='admin@example.org'"); err != nil {
		t.Fatal(err)
	}
	status(t, f.call("POST", "/admin/v1/tenants", "admin@example.org", password, "{}"), 401)
	if _, err := f.db.Exec(ctx, "UPDATE users SET active=true WHERE canonical_username='admin@example.org'"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(ctx, "UPDATE tenants SET active=false WHERE kind='ordinary'"); err != nil {
		t.Fatal(err)
	}
	status(t, f.call("POST", "/admin/v1/tenants", "admin@example.org", password, "{}"), 401)
	w := f.call("POST", "/admin/v1/tenants", "admin@example.org", password, "{}")
	status(t, w, 429)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("rate limiting omitted Retry-After")
	}
	var tenants int
	if err := f.db.QueryRow(ctx, "SELECT count(*) FROM tenants").Scan(&tenants); err != nil || tenants != 2 {
		t.Fatalf("provisioning was not atomic: %d tenants, %v", tenants, err)
	}
	f.store.Close()
	status(t, f.call("POST", "/admin/v1/tenants", operator, password, "{}"), 503)
}
