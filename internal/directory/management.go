package directory

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

type TenantUpdate struct {
	Name   *string `json:"name"`
	Active *bool   `json:"active"`
}

type ManagementRepository interface {
	ListOrdinaryTenants(context.Context) ([]Tenant, error)
	GetOrdinaryTenant(context.Context, uuid.UUID) (Tenant, error)
	UpdateOrdinaryTenant(context.Context, uuid.UUID, uuid.UUID, TenantUpdate) (Tenant, error)
	DeleteOrdinaryTenant(context.Context, uuid.UUID, uuid.UUID) error
	ListOrdinaryDomains(context.Context, uuid.UUID) ([]Domain, error)
	AssignDomain(context.Context, uuid.UUID, uuid.UUID, string) (Domain, error)
	RemoveDomain(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) error
	CreateRecoveryAdmin(context.Context, uuid.UUID, uuid.UUID, AdminCredential) error
	ListTenantAdmins(context.Context, uuid.UUID) ([]uuid.UUID, error)
	SetTenantAdmin(context.Context, authn.Principal, uuid.UUID, bool) error
}

func (s Service) Assign(ctx context.Context, p authn.Principal, tenant uuid.UUID, name string) (Domain, error) {
	if !p.PlatformAdmin {
		return Domain{}, ErrForbidden
	}
	domain, err := authn.Domain(name)
	if err != nil || domain == authn.SystemDomain {
		return Domain{}, ErrInvalid
	}
	return s.Management.AssignDomain(ctx, p.UserID, tenant, domain)
}

func (s Service) RecoverTenant(ctx context.Context, p authn.Principal, tenant uuid.UUID, input NewAdmin) (uuid.UUID, error) {
	if !p.PlatformAdmin {
		return uuid.Nil, ErrForbidden
	}
	admin, err := s.PrepareAdmin(ctx, input)
	if err != nil {
		return uuid.Nil, err
	}
	if admin.Domain == authn.SystemDomain {
		return uuid.Nil, ErrInvalid
	}
	return admin.ID, s.Management.CreateRecoveryAdmin(ctx, p.UserID, tenant, admin)
}
