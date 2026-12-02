package directory

import (
	"context"
	"errors"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

type TenantUpdate struct {
	Name   *string
	Active *bool
}

func (s Service) RequirePlatformAdmin(p authn.Principal) error {
	if !authorized(p, platformAdmin) {
		return ErrForbidden
	}
	return nil
}

func (s Service) readAudit(ctx context.Context, p authn.Principal, need permission, e audit.Event, read func() error) error {
	if !authorized(p, need) {
		e.Tenant, e.Target = p.TenantID, uuid.Nil
		return s.failed(ctx, e, ErrForbidden)
	}
	if err := read(); err != nil {
		return s.failed(ctx, e, err)
	}
	return success(ctx, s.Repo, e)
}

func (s Service) ListTenants(ctx context.Context, p authn.Principal) ([]Tenant, error) {
	var out []Tenant
	err := s.readAudit(ctx, p, platformAdmin, event(p, uuid.Nil, uuid.Nil, "tenant.list", "Tenant"), func() error {
		var err error
		out, err = s.Repo.ListOrdinaryTenants(ctx)
		return err
	})
	return out, err
}

func (s Service) Tenant(ctx context.Context, p authn.Principal, id uuid.UUID) (Tenant, error) {
	var out Tenant
	err := s.readAudit(ctx, p, platformAdmin, event(p, id, id, "tenant.read", "Tenant"), func() error {
		var err error
		out, err = s.Repo.OrdinaryTenant(ctx, id)
		return err
	})
	return out, err
}

func lockOrdinary(ctx context.Context, tx Tx, id uuid.UUID) (Tenant, error) {
	t, err := tx.LockTenant(ctx, id)
	if err != nil {
		return t, err
	}
	if t.Kind != ordinary {
		return t, ErrNotFound
	}
	return t, nil
}

func (s Service) UpdateTenant(ctx context.Context, p authn.Principal, id uuid.UUID, change TenantUpdate) (Tenant, error) {
	e := event(p, id, id, "tenant.update", "Tenant")
	var out Tenant
	if !authorized(p, platformAdmin) {
		return out, s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	if change.Name == nil && change.Active == nil || change.Name != nil && !validName(*change.Name) {
		return out, s.failed(ctx, e, ErrInvalid)
	}
	err := s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		t, err := lockOrdinary(ctx, tx, id)
		if err != nil {
			return err
		}
		if change.Name != nil {
			t.Name = *change.Name
		}
		if change.Active != nil {
			t.Active = *change.Active
		}
		out, err = tx.SaveTenant(ctx, t)
		return err
	})
	return out, err
}

func (s Service) DeleteTenant(ctx context.Context, p authn.Principal, id uuid.UUID) error {
	e := event(p, id, id, "tenant.delete", "Tenant")
	if !authorized(p, platformAdmin) {
		return s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	return s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		t, err := lockOrdinary(ctx, tx, id)
		if err != nil {
			return err
		}
		if t.Active {
			return ErrState
		}
		return tx.DeleteTenant(ctx, id)
	})
}

func (s Service) TenantDomains(ctx context.Context, p authn.Principal) ([]Domain, error) {
	return s.domains(ctx, p, p.TenantID, tenantAdmin)
}

func (s Service) PlatformDomains(ctx context.Context, p authn.Principal, tenant uuid.UUID) ([]Domain, error) {
	return s.domains(ctx, p, tenant, platformAdmin)
}

func (s Service) domains(ctx context.Context, p authn.Principal, tenant uuid.UUID, need permission) ([]Domain, error) {
	var out []Domain
	err := s.readAudit(ctx, p, need, event(p, tenant, uuid.Nil, "domain.list", "Domain"), func() error {
		var err error
		out, err = s.Repo.Domains(ctx, tenant)
		return err
	})
	return out, err
}

func (s Service) Assign(ctx context.Context, p authn.Principal, tenant uuid.UUID, name string) (Domain, error) {
	e := event(p, tenant, uuid.Nil, "domain.assign", "Domain")
	if !authorized(p, platformAdmin) {
		return Domain{}, s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	canonical, err := authn.Domain(name)
	if err != nil || canonical == authn.SystemDomain {
		return Domain{}, s.failed(ctx, e, ErrInvalid)
	}
	var out Domain
	err = s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		if _, err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		out, err = tx.InsertDomain(ctx, tenant, ordinary, Domain{ID: uuid.New(), Name: canonical})
		if err == nil {
			e.Target = out.ID
		}
		return err
	})
	return out, err
}

func (s Service) RemoveDomain(ctx context.Context, p authn.Principal, tenant, id uuid.UUID) error {
	e := event(p, tenant, uuid.Nil, "domain.remove", "Domain")
	if !authorized(p, platformAdmin) {
		return s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	return s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		if _, err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		state, err := tx.DomainState(ctx, tenant, id)
		if err != nil {
			return err
		}
		e.Target = id
		if !state.HasOther || state.InUse {
			return ErrState
		}
		return tx.DeleteDomain(ctx, tenant, id)
	})
}

func (s Service) ListTenantAdmins(ctx context.Context, p authn.Principal) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := s.readAudit(ctx, p, tenantAdmin, event(p, p.TenantID, uuid.Nil, "role.list", "User"), func() error {
		var err error
		ids, err = s.Repo.TenantAdmins(ctx, p.TenantID)
		return err
	})
	return ids, err
}

func (s Service) SetTenantAdmin(ctx context.Context, p authn.Principal, id uuid.UUID, grant bool) error {
	action := "role.revoke"
	if grant {
		action = "role.grant"
	}
	e := event(p, p.TenantID, uuid.Nil, action, "User")
	return s.mutate(ctx, p, tenantAdmin, &e, func(tx Tx) error {
		if !grant {
			if _, err := tx.LockTenant(ctx, p.TenantID); err != nil {
				return err
			}
			user, err := tx.User(ctx, p.TenantID, id)
			if err != nil {
				return err
			}
			if err := protectAdmin(ctx, tx, user); err != nil {
				return err
			}
		}
		if err := tx.SetTenantAdmin(ctx, p.TenantID, id, grant); err != nil {
			return err
		}
		e.Target = id
		return nil
	})
}

func (s Service) prepareAdmin(ctx context.Context, input NewAdmin) (User, string, string, error) {
	login, domain, err := authn.Login(input.UserName)
	if err != nil || input.DisplayName != "" && !validName(input.DisplayName) {
		return User{}, "", "", ErrInvalid
	}
	profile := make(Profile)
	if input.DisplayName != "" {
		profile["displayName"] = input.DisplayName
	}
	hash, err := s.Passwords.Hash(ctx, input.Password)
	return User{ID: uuid.New(), UserName: login, Profile: profile, Active: true, HasPassword: true}, domain, hash, err
}

func insertDirectory(ctx context.Context, tx Tx, kind, name, domain string, u User, hash string) (Provisioned, error) {
	t, err := tx.InsertTenant(ctx, Tenant{ID: uuid.New(), Kind: kind, Name: name, Active: true})
	if err != nil {
		return Provisioned{}, err
	}
	d, err := tx.InsertDomain(ctx, t.ID, kind, Domain{ID: uuid.New(), Name: domain})
	if err != nil {
		return Provisioned{}, err
	}
	u.TenantID, u.DomainID = t.ID, d.ID
	if err := tx.InsertAdministrator(ctx, u, kind, hash); err != nil {
		return Provisioned{}, err
	}
	return Provisioned{Tenant: t, Domain: d, AdministratorID: u.ID}, nil
}

func (s Service) Provision(ctx context.Context, p authn.Principal, name, domain string, input NewAdmin) (Provisioned, error) {
	e := event(p, uuid.Nil, uuid.Nil, "tenant.create", "Tenant")
	if !authorized(p, platformAdmin) {
		return Provisioned{}, s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	assigned, err := authn.Domain(domain)
	_, loginDomain, loginErr := authn.Login(input.UserName)
	if err != nil || loginErr != nil || assigned == authn.SystemDomain || !validName(name) || loginDomain != assigned {
		return Provisioned{}, s.failed(ctx, e, ErrInvalid)
	}
	admin, _, hash, err := s.prepareAdmin(ctx, input)
	if err != nil {
		return Provisioned{}, s.failed(ctx, e, err)
	}
	var out Provisioned
	err = s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		out, err = insertDirectory(ctx, tx, ordinary, name, assigned, admin, hash)
		if err == nil {
			e.Tenant, e.Target = out.Tenant.ID, out.Tenant.ID
		}
		return err
	})
	return out, err
}

func (s Service) RecoverTenant(ctx context.Context, p authn.Principal, tenant uuid.UUID, input NewAdmin) (uuid.UUID, error) {
	e := event(p, tenant, uuid.Nil, "tenant.recovery", "User")
	if !authorized(p, platformAdmin) {
		return uuid.Nil, s.Reject(ctx, p, e.Action, e.TargetType, ErrForbidden)
	}
	admin, domain, hash, err := s.prepareAdmin(ctx, input)
	if err != nil {
		return uuid.Nil, s.failed(ctx, e, err)
	}
	if domain == authn.SystemDomain {
		return uuid.Nil, s.failed(ctx, e, ErrInvalid)
	}
	err = s.mutate(ctx, p, platformAdmin, &e, func(tx Tx) error {
		if _, err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		id, err := ownedDomain(ctx, tx, tenant, domain)
		if err != nil {
			return err
		}
		admin.TenantID, admin.DomainID = tenant, id
		if err := tx.InsertAdministrator(ctx, admin, ordinary, hash); err != nil {
			return err
		}
		e.Target = admin.ID
		return nil
	})
	return admin.ID, err
}

func (s Service) Bootstrap(ctx context.Context, read func() (NewAdmin, error)) error {
	initialized, err := s.Repo.SystemInitialized(ctx)
	if err != nil || initialized {
		return err
	}
	input, err := read()
	if err != nil {
		return err
	}
	_, domain, err := authn.Login(input.UserName)
	if err != nil || domain != authn.SystemDomain {
		return ErrInvalid
	}
	admin, _, hash, err := s.prepareAdmin(ctx, input)
	if err != nil {
		return err
	}
	return s.Repo.Transact(ctx, func(tx Tx) error {
		if err := tx.LockBootstrap(ctx); err != nil {
			return err
		}
		existing, err := tx.SystemTenant(ctx)
		if err == nil {
			has, err := tx.HasOtherActiveAdmin(ctx, existing.ID, uuid.Nil)
			if err != nil {
				return err
			}
			if !has {
				return ErrUninitialized
			}
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		result, err := insertDirectory(ctx, tx, system, "System", domain, admin, hash)
		if err != nil {
			return err
		}
		return success(ctx, tx, audit.Event{Tenant: result.Tenant.ID, Target: admin.ID, Action: "system.bootstrap", TargetType: "User"})
	})
}

func (s Service) RecoverOperator(ctx context.Context, input NewAdmin) error {
	login, domain, err := authn.Login(input.UserName)
	if err != nil || domain != authn.SystemDomain || input.DisplayName != "" && !validName(input.DisplayName) {
		return ErrInvalid
	}
	hash, err := s.Passwords.Hash(ctx, input.Password)
	if err != nil {
		return err
	}
	return s.Repo.Transact(ctx, func(tx Tx) error {
		if err := tx.LockBootstrap(ctx); err != nil {
			return err
		}
		t, err := tx.SystemTenant(ctx)
		if err != nil {
			return err
		}
		id, err := tx.OperatorID(ctx, t.ID, login)
		if err != nil {
			return err
		}
		if err := tx.ResetOperator(ctx, t.ID, id, hash); err != nil {
			return err
		}
		return success(ctx, tx, audit.Event{Tenant: t.ID, Target: id, Action: "system.recover", TargetType: "User"})
	})
}
