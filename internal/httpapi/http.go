package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/google/uuid"
)

const SCIM = "application/scim+json"
const JSON = "application/json"
const MaxBody = 1 << 20

func IsSCIM(r *http.Request) bool {
	segment, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(segment) < 2 || segment[0] != 'v' {
		return false
	}
	for _, ch := range segment[1:] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func Error(w http.ResponseWriter, r *http.Request, status int, detail string) {
	if IsSCIM(r) {
		SCIMError(w, status, "", detail)
		return
	}
	Write(w, status, JSON, map[string]string{"error": detail})
}

func SCIMError(w http.ResponseWriter, status int, kind, detail string) {
	body := map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if kind != "" {
		body["scimType"] = kind
	}
	Write(w, status, SCIM, body)
}

func Write(w http.ResponseWriter, status int, media string, value any) {
	w.Header().Set("Content-Type", media)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func Allow(w http.ResponseWriter, r *http.Request, methods string) {
	w.Header().Set("Allow", methods)
	Error(w, r, http.StatusMethodNotAllowed, "Method not allowed.")
}

var (
	ErrMedia     = errors.New("unsupported request content type")
	ErrBody      = errors.New("invalid JSON request")
	ErrBodyLimit = errors.New("request body is too large")
)

func contentType(r *http.Request) error {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || (media != JSON && !(IsSCIM(r) && media == SCIM)) ||
		(params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return ErrMedia
	}
	return nil
}

func bodyError(err error) error {
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return ErrBodyLimit
	}
	return ErrBody
}

func Body(w http.ResponseWriter, r *http.Request, out any) error {
	obj, err := Object(w, r)
	if err != nil {
		return err
	}
	body, err := json.Marshal(obj)
	if err != nil {
		return ErrBody
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return ErrBody
	}
	return nil
}

func Request(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		id := uuid.New()
		w.Header().Set("X-Request-ID", id.String())
		next.ServeHTTP(w, r.WithContext(audit.WithRequestID(r.Context(), id)))
	})
}
