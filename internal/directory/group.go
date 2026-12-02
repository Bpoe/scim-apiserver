package directory

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

const GroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"

type GroupChange struct {
	DisplayName       string
	ExternalID        *string
	Members           []uuid.UUID
	ReferencedMembers []uuid.UUID
}

type GroupRepository interface {
	FindGroup(ctx context.Context, tenant, group uuid.UUID) error
	GetGroup(ctx context.Context, tenant, group uuid.UUID, base string) (Document, error)
	ListGroups(ctx context.Context, tenant uuid.UUID, base string, q Query) ([]Document, int, error)
	ListResources(ctx context.Context, tenant uuid.UUID, base string, q Query) ([]Document, int, error)
	CreateGroup(ctx context.Context, p authn.Principal, base string, change GroupChange) (Document, error)
	UpdateGroup(ctx context.Context, p authn.Principal, id uuid.UUID, base string, edit func(Document) (GroupChange, error)) (Document, error)
	DeleteGroup(ctx context.Context, p authn.Principal, id uuid.UUID) error
}
