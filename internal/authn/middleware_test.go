package authn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/google/uuid"
)

type missingCredentials struct{}

func (missingCredentials) LookupCredential(context.Context, string) (Credential, error) {
	return Credential{}, nil
}
func (missingCredentials) Rehash(context.Context, uuid.UUID, uuid.UUID, string, string) error {
	return nil
}
func (missingCredentials) Record(context.Context, audit.Event) error { return nil }

func TestAuthenticationCapacity(t *testing.T) {
	p, err := NewPasswords(Cost{Memory: 8192, Passes: 1, Lanes: 1}, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	stub := missingCredentials{}
	m := Middleware{Store: stub, Passwords: p, Audit: stub, Error: func(w http.ResponseWriter, _ *http.Request, code int, _ string) {
		w.WriteHeader(code)
	}}
	handler := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("unknown identity authenticated") }))
	request := func(want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://backend.test/v2/Me", nil)
		r.SetBasicAuth("missing@example.org", "Sample test password")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status = %d, want %d", w.Code, want)
		}
		if want == 429 && w.Header().Get("Retry-After") != "1" {
			t.Fatal("missing capacity retry hint")
		}
		if want == 401 && w.Header().Get("WWW-Authenticate") != Challenge {
			t.Fatal("missing Basic challenge")
		}
	}
	p.slots <- struct{}{}
	request(http.StatusTooManyRequests)
	<-p.slots
	if !p.memory.TryAcquire(512 * 1024) {
		t.Fatal("could not reserve test memory")
	}
	request(http.StatusTooManyRequests)
	p.memory.Release(512 * 1024)
	for range 34 {
		request(http.StatusUnauthorized)
	}
}
