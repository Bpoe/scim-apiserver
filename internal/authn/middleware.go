package authn

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/google/uuid"
)

const Challenge = `Basic realm="Identity", charset="UTF-8"`

type Principal struct {
	UserID, TenantID           uuid.UUID
	UserName                   string
	TenantAdmin, PlatformAdmin bool
}

type principalKey struct{}

func FromContext(ctx context.Context) Principal {
	p, _ := ctx.Value(principalKey{}).(Principal)
	return p
}

type Credential struct {
	Principal                Principal
	Hash                     string
	UserActive, TenantActive bool
}

type Credentials interface {
	LookupCredential(ctx context.Context, login string) (Credential, error)
	Rehash(ctx context.Context, user, tenant uuid.UUID, old, replacement string) error
}

type Middleware struct {
	Store     Credentials
	Passwords *Passwords
	Limiter   *Limiter
	Audit     audit.Recorder
	Error     func(http.ResponseWriter, *http.Request, int, string)
}

func parseBasic(headers []string) (string, string, bool) {
	if len(headers) != 1 {
		return "", "", false
	}
	scheme, token, ok := strings.Cut(headers[0], " ")
	token = strings.TrimLeft(token, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") || len(token) > 32768 || strings.ContainsAny(token, "\t\r\n ") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(token)
	if err != nil || !utf8.Valid(raw) {
		return "", "", false
	}
	for _, b := range raw {
		if b < 32 || b == 127 {
			return "", "", false
		}
	}
	user, password, ok := strings.Cut(string(raw), ":")
	return user, password, ok && user != "" && password != ""
}

func (m Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.URL.User != nil {
			m.Error(w, r, http.StatusBadRequest, "A TLS connection is required.")
			return
		}
		ctx := r.Context()
		now := time.Now()
		source, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			source = r.RemoteAddr
		}
		user, password, parsed := parseBasic(r.Header.Values("Authorization"))
		login, _, loginErr := Login(user)
		event := audit.Event{Action: "authenticate", TargetType: "User"}
		unavailable := func() { m.Error(w, r, http.StatusServiceUnavailable, "Authentication is unavailable.") }
		fail := func() {
			m.Limiter.Failed(login, source, now)
			if m.Audit.Record(ctx, event) != nil {
				unavailable()
				return
			}
			w.Header().Set("WWW-Authenticate", Challenge)
			m.Error(w, r, http.StatusUnauthorized, "Valid credentials are required.")
		}
		if retry := m.Limiter.Retry(login, source, now); retry > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int((retry+time.Second-1)/time.Second)))
			m.Error(w, r, http.StatusTooManyRequests, "Too many authentication attempts.")
			return
		}
		if !parsed || loginErr != nil {
			fail()
			return
		}
		prepared, err := m.Passwords.Prepare(password)
		if err != nil {
			fail()
			return
		}
		credential, err := m.Store.LookupCredential(ctx, login)
		if err != nil {
			unavailable()
			return
		}
		valid, replacement, err := m.Passwords.Verify(ctx, prepared, credential.Hash)
		if errors.Is(err, ErrBusy) {
			w.Header().Set("Retry-After", "1")
			m.Error(w, r, http.StatusTooManyRequests, "Authentication capacity reached.")
			return
		}
		if err != nil {
			unavailable()
			return
		}
		p := credential.Principal
		if !valid || !credential.UserActive || !credential.TenantActive {
			fail()
			return
		}
		if replacement != "" && m.Store.Rehash(ctx, p.UserID, p.TenantID, credential.Hash, replacement) != nil {
			unavailable()
			return
		}
		event.Actor, event.Tenant, event.Success = p.UserID, p.TenantID, true
		if m.Audit.Record(ctx, event) != nil {
			unavailable()
			return
		}
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, principalKey{}, p)))
	})
}
