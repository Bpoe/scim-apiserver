package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/Bpoe/scim-apiserver/migrations"
	"github.com/jackc/pgx/v5"
)

func TestHTTPSAndIngress(t *testing.T) {
	for _, prefix := range []string{"", "/scim"} {
		t.Run("prefix="+prefix, func(t *testing.T) {
			base := "https://public.example" + prefix + "/v2"
			f := setupBase(t, 25, base)
			var log bytes.Buffer
			observer := &httpapi.Observer{Log: slog.New(slog.NewJSONHandler(&log, nil))}
			backend := httptest.NewTLSServer(httpapi.Request(observer.Wrap(f.handler)))
			defer backend.Close()
			target, _ := url.Parse(backend.URL)
			proxy := httputil.NewSingleHostReverseProxy(target)
			proxy.Transport = backend.Client().Transport
			edge := httptest.NewTLSServer(http.StripPrefix(prefix, proxy))
			defer edge.Close()
			var w *http.Response
			call := func(method, path, user, pass, body string, want int) map[string]any {
				t.Helper()
				route := path
				if strings.HasPrefix(path, "/v2") {
					route = prefix + path
				}
				// Administrative routes reach the same TLS service at their own path.
				host, client := edge.URL, edge.Client()
				if strings.HasPrefix(path, "/admin/") {
					host, client = backend.URL, backend.Client()
				}
				r, err := http.NewRequest(method, host+route, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if user != "" {
					r.SetBasicAuth(user, pass)
				}
				if strings.HasPrefix(path, "/v2") {
					r.Header.Set("Accept", httpapi.SCIM)
				}
				if body != "" {
					r.Header.Set("Content-Type", httpapi.JSON)
				}
				r.Header.Set("Forwarded", "host=attacker.invalid;proto=http")
				w, err = client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				defer w.Body.Close()
				if w.StatusCode != want || w.TLS == nil || w.TLS.Version != tls.VersionTLS13 {
					t.Fatalf("%s %s: status %d, expected %d with TLS 1.3", method, path, w.StatusCode, want)
				}
				var doc map[string]any
				if w.Header.Get("Content-Type") != "" && json.NewDecoder(w.Body).Decode(&doc) != nil {
					t.Fatal("invalid JSON")
				}
				return doc
			}
			tenant := call("POST", "/admin/v1/tenants", operator, password, tenantJSON("example.org", "admin@example.org"), 201)
			adminID := tenant["administratorId"].(string)
			me := call("GET", "/v2/Me?password=secret-in-query", "admin@example.org", password, "", 200)
			if me["id"] != adminID || w.Header.Get("Location") != base+"/Users/"+adminID || me["meta"].(map[string]any)["location"] != w.Header.Get("Location") {
				t.Fatal("incorrect native or proxy-mounted canonical URL")
			}
			group := call("POST", "/v2/Groups", "admin@example.org", password, groupJSON("Project", map[string]any{"value": adminID}), 201)
			if group["members"].([]any)[0].(map[string]any)["$ref"] != base+"/Users/"+adminID ||
				group["meta"].(map[string]any)["location"] != base+"/Groups/"+group["id"].(string) {
				t.Fatal("incorrect proxy-mounted member or metadata URL")
			}
			me = call("GET", "/v2/Me", "admin@example.org", password, "", 200)
			if me["groups"].([]any)[0].(map[string]any)["$ref"] != base+"/Groups/"+group["id"].(string) {
				t.Fatal("incorrect User.groups reference")
			}
			call("GET", "/v2/Me", "", "", "", 401)
			if w.Header.Get("WWW-Authenticate") != authn.Challenge {
				t.Fatal("challenge missing over TLS")
			}
			raw := httptest.NewRequest("GET", "/v2/Me", nil)
			raw.Header.Set("X-Forwarded-Proto", "https")
			raw.SetBasicAuth(operator, password)
			result := httptest.NewRecorder()
			f.handler.ServeHTTP(result, raw)
			status(t, result, 400)
			// Once requests complete, closing the servers joins their handlers.
			edge.Close()
			backend.Close()
			for _, secret := range []string{password, "argon2", operator, "admin@example.org", "secret-in-query", "attacker.invalid",
				base64.StdEncoding.EncodeToString([]byte(operator + ":" + password))} {
				if strings.Contains(log.String(), secret) {
					t.Fatal("request logs contained sensitive data")
				}
			}
			if !strings.Contains(log.String(), "request_id") || !strings.Contains(log.String(), "latency_ms") {
				t.Fatal("missing request instrumentation")
			}
		})
	}
}

func TestOperatorRecoveryAndRetention(t *testing.T) {
	f := setup(t, 25)
	ctx := context.Background()
	prior := f.call("GET", "/v2/Me", operator, password, "")
	status(t, prior, 200)
	original := object(t, prior)["id"]
	passwords, err := authn.NewPasswords(authn.Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	svc := directory.Service{Provisioner: f.store, Passwords: passwords}
	secret := "New emergency operator password"
	admin, err := svc.PrepareAdmin(ctx, directory.NewAdmin{UserName: operator, Password: secret})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecoverOperator(ctx, admin); err != nil {
		t.Fatal(err)
	}
	status(t, f.call("GET", "/v2/Me", operator, password, ""), 401)
	w := f.call("GET", "/v2/Me", operator, secret, "")
	status(t, w, 200)
	if object(t, w)["id"] != original {
		t.Fatal("operator recovery changed the ID")
	}
	if _, err := f.db.Exec(ctx, "UPDATE audit_events SET occurred_at=now()-interval '3 days' WHERE action='system.bootstrap'"); err != nil {
		t.Fatal(err)
	}
	if n, err := f.store.PruneAudit(ctx, time.Now().Add(-24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("retention removed %d events, %v", n, err)
	}
	var remaining int
	if err := f.db.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action='system.recover'").Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("emergency recovery was not audited: %d, %v", remaining, err)
	}
}

func commandDatabase(t *testing.T, dsn string, command string, args ...string) *exec.Cmd {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid tool database DSN")
	}
	cmd := exec.Command(command, args...)
	cmd.Env = append(cmd.Environ(), "PGHOST="+cfg.Host, "PGPORT="+strconv.Itoa(int(cfg.Port)),
		"PGDATABASE="+cfg.Database, "PGUSER="+cfg.User, "PGPASSWORD="+cfg.Password)
	return cmd
}

func TestBackupRestore(t *testing.T) {
	f := setup(t, 25)
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal("PostgreSQL integration requires " + tool)
		}
	}
	org := f.tenant(t, "example.org")
	const admin = "admin@example.org"
	const consumer = "consumer@example.org"
	w := f.call("POST", "/v2/Users", admin, password, userJSON(consumer, map[string]any{"displayName": "Consumer"}))
	status(t, w, 201)
	id := object(t, w)["id"]
	archive := t.TempDir() + "/directory.pgdump"
	if err := commandDatabase(t, f.dsn, "pg_dump", "--format=custom", "--no-password", "--file", archive).Run(); err != nil {
		t.Fatal("pg_dump failed", err)
	}
	restored, _, dsn := database(t)
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid restore DSN")
	}
	cmd := commandDatabase(t, dsn, "pg_restore", "--dbname", cfg.Database, "--no-password", "--exit-on-error", "--single-transaction", archive)
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		t.Fatal("pg_restore failed", err)
	}
	ctx := context.Background()
	if err := restored.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restored.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restored.CheckOperator(ctx); err != nil {
		t.Fatal(err)
	}
	passwords, err := authn.NewPasswords(authn.Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := authn.NewLimiter(authn.LimitConfig{Account: 8, Source: 32, Keys: 128, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	h := handlerFor(restored, passwords, limiter, f.baseURL)
	w = request(h, "GET", "/v2/Me", consumer, password, "")
	status(t, w, 200)
	doc := object(t, w)
	if doc["id"] != id || doc[directory.TenantSchema].(map[string]any)["tenantId"] != org.Tenant.ID.String() {
		t.Fatal("backup/restore changed stable identity")
	}
	status(t, request(h, "GET", "/v2/Me", operator, password, ""), 200)
}

func TestUpgradeFromInitialSchema(t *testing.T) {
	store, db, _ := database(t)
	ctx := context.Background()
	const version = "001_directory.sql"
	body, err := migrations.Files.ReadFile(version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, string(body), pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal("could not apply initial schema")
	}
	if _, err = db.Exec(ctx, "CREATE TABLE schema_migrations(version text PRIMARY KEY, checksum text NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	checksum := fmt.Sprintf("%x", sha256.Sum256(body))
	if _, err = db.Exec(ctx, "INSERT INTO schema_migrations VALUES ($1,$2)", version, checksum); err != nil {
		t.Fatal(err)
	}
	passwords, err := authn.NewPasswords(authn.Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	svc := directory.Service{Provisioner: store, Passwords: passwords}
	if err := svc.Bootstrap(ctx, func() (directory.NewAdmin, error) {
		return directory.NewAdmin{UserName: operator, Password: password}, nil
	}); err != nil {
		t.Fatal(err)
	}
	operatorBefore, err := store.LookupCredential(ctx, operator)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := svc.Provision(ctx, operatorBefore.Principal, "Example", "example.org", directory.NewAdmin{
		UserName: "admin@example.org", Password: password, DisplayName: "Administrator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if store.CheckSchema(ctx) == nil {
		t.Fatal("older schema passed the readiness gate")
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	operatorAfter, err := store.LookupCredential(ctx, operator)
	if err != nil || operatorBefore != operatorAfter {
		t.Fatal("upgrade changed platform identity or credential")
	}
	limiter, err := authn.NewLimiter(authn.LimitConfig{Account: 8, Source: 32, Keys: 128, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	h := handlerFor(store, passwords, limiter, "https://identity.example/v2")
	w := request(h, "GET", "/v2/Me", "admin@example.org", password, "")
	status(t, w, 200)
	doc := object(t, w)
	if doc["id"] != ordinary.AdministratorID.String() || doc[directory.TenantSchema].(map[string]any)["tenantId"] != ordinary.Tenant.ID.String() {
		t.Fatal("upgrade changed tenant identity")
	}
}
