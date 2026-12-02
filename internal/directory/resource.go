package directory

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

const (
	UserSchema   = "urn:ietf:params:scim:schemas:core:2.0:User"
	TenantSchema = "https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User"
)

type Document map[string]any

type Query struct {
	Filter       *Filter
	Start, Count int
}

type Filter struct {
	Resource    string
	Op          string
	Path        []string
	Kind        string
	CaseExact   bool
	Value       any
	Left, Right *Filter
}

type UserChange struct {
	Login, Domain string
	Active        *bool
	Password      *string
	ExternalID    *string
	Profile       Document
}

type UserRepository interface {
	FindUser(ctx context.Context, tenant, user uuid.UUID) error
	GetUser(ctx context.Context, tenant, user uuid.UUID, base string) (Document, error)
	ListUsers(ctx context.Context, tenant uuid.UUID, base string, q Query) ([]Document, int, error)
	CreateUser(ctx context.Context, p authn.Principal, base string, change UserChange) (Document, error)
	UpdateUser(ctx context.Context, p authn.Principal, id uuid.UUID, base string, edit func(Document) (UserChange, error)) (Document, error)
	DeleteUser(ctx context.Context, p authn.Principal, id uuid.UUID) error
}

// String returns an assigned string attribute, or the empty string.
func String(doc Document, key string) string {
	value, _ := doc[key].(string)
	return value
}
