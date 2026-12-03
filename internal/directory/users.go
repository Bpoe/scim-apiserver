package directory

import (
	"context"
	"errors"
	"maps"
	"reflect"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

func (s Service) User(ctx context.Context, p authn.Principal, id uuid.UUID) (User, error) {
	if !authorized(p, self) {
		return User{}, ErrForbidden
	}
	if p.UserID != id && !authorized(p, tenantAdmin) {
		if err := s.Repo.UserExists(ctx, p.TenantID, id); err != nil {
			return User{}, err
		}
		return User{}, ErrForbidden
	}
	return s.Repo.User(ctx, p.TenantID, id)
}

func (s Service) Search(ctx context.Context, p authn.Principal, q Query) ([]Entry, int, error) {
	if !authorized(p, tenantAdmin) {
		return nil, 0, ErrForbidden
	}
	if !q.Users && !q.Groups || q.Start < 1 || q.Count < 0 || q.Count > 200 {
		return nil, 0, ErrInvalid
	}
	return s.Repo.Search(ctx, p.TenantID, q)
}

// RequireTenantAdmin performs the early, cheap authorization for request decoding.
func (s Service) RequireTenantAdmin(p authn.Principal) error {
	if !authorized(p, tenantAdmin) {
		return ErrForbidden
	}
	return nil
}

func (s Service) CreateUser(ctx context.Context, p authn.Principal, change UserChange) (User, error) {
	e := event(p, p.TenantID, uuid.Nil, "user.create", "User")
	var result User
	if !authorized(p, tenantAdmin) {
		return result, s.failed(ctx, e, ErrForbidden)
	}
	u, domain, err := s.userState(User{ID: uuid.New(), TenantID: p.TenantID, Active: true}, change)
	if err != nil {
		return result, s.failed(ctx, e, err)
	}
	hash, err := s.hash(ctx, change.Password)
	if err != nil {
		return result, s.failed(ctx, e, err)
	}
	err = s.transaction(ctx, &e, func(tx Tx) error {
		if _, err := lockOrdinary(ctx, tx, p.TenantID); err != nil {
			return err
		}
		id, err := ownedDomain(ctx, tx, p.TenantID, domain)
		if err != nil {
			return err
		}
		u.DomainID = id
		if err := tx.InsertUser(ctx, u, hash); err != nil {
			return err
		}
		result, err = tx.User(ctx, p.TenantID, u.ID)
		if err == nil {
			e.Target = u.ID
		}
		return err
	})
	return result, s.failed(ctx, e, err)
}

type UserEditor func(User, func(UserChange) error) error

// ReplaceUser replaces writable profile data. Omitted active and password
// preserve their current values, as do administrator-managed fields on self PUT.
func (s Service) ReplaceUser(ctx context.Context, p authn.Principal, id uuid.UUID, change UserChange) (User, error) {
	return s.EditUser(ctx, p, id, func(_ User, emit func(UserChange) error) error { return emit(change) })
}

type userCheck struct {
	login, domain string
	deactivate    bool
}

// EditUser evaluates each proposed state outside a transaction. A stale
// snapshot causes the editor to be replayed, so editors must be side-effect free.
func (s Service) EditUser(ctx context.Context, p authn.Principal, id uuid.UUID, edit UserEditor) (User, error) {
	e := event(p, p.TenantID, uuid.Nil, "user.update", "User")
	selfEdit := !authorized(p, tenantAdmin)
	var hashedInput, hash *string
	for range 4 {
		before, err := s.User(ctx, p, id)
		if err != nil {
			return User{}, s.failed(ctx, e, err)
		}
		e.Target = id
		next := before
		var checks []userCheck
		var password *string
		input := before
		input.Profile = cloneProfile(before.Profile)
		input.ExternalID = copyString(before.ExternalID)
		var validationErr error
		err = edit(input, func(change UserChange) error {
			if validationErr != nil {
				return validationErr
			}
			if selfEdit {
				if validationErr = authorizeSelf(next, &change); validationErr != nil {
					return validationErr
				}
			}
			candidate, domain, err := s.userState(next, change)
			if err != nil {
				validationErr = err
				return err
			}
			check := userCheck{deactivate: next.Active && !candidate.Active && (before.TenantAdmin || before.PlatformAdmin)}
			if next.UserName != candidate.UserName {
				check.login, check.domain = candidate.UserName, domain
			}
			if check.deactivate || check.login != "" {
				checks = append(checks, check)
			}
			if change.Password != nil {
				raw := *change.Password
				password = &raw
			}
			next = candidate
			return nil
		})
		if validationErr != nil {
			return User{}, s.failed(ctx, e, validationErr)
		}
		if err != nil {
			return User{}, s.failed(ctx, e, err)
		}
		if !sameString(password, hashedInput) {
			hash, err = s.hash(ctx, password)
			if err != nil {
				return User{}, s.failed(ctx, e, err)
			}
			hashedInput = password
		}
		var result User
		err = s.transaction(ctx, &e, func(tx Tx) error {
			if len(checks) > 0 {
				// Renames and administrator deactivation depend on other rows.
				if _, err := tx.LockTenant(ctx, p.TenantID); err != nil {
					return err
				}
				current, err := tx.User(ctx, p.TenantID, id)
				if err != nil {
					return err
				}
				if current.Revision != before.Revision {
					return ErrStale
				}
			}
			for _, check := range checks {
				if check.deactivate {
					prior := before
					prior.Active = true
					if err := protectAdmin(ctx, tx, prior); err != nil {
						return err
					}
				}
				if check.login == "" {
					continue
				}
				domainID, err := ownedDomain(ctx, tx, p.TenantID, check.domain)
				if err != nil {
					return err
				}
				taken, err := tx.LoginTaken(ctx, check.login, id)
				if err != nil {
					return err
				}
				if taken {
					return ErrConflict
				}
				if check.login == next.UserName {
					next.DomainID = domainID
				}
			}
			if hash == nil && reflect.DeepEqual(before, next) {
				result = before
				return nil
			}
			var err error
			result, err = tx.SaveUser(ctx, next, hash)
			return err
		})
		if errors.Is(err, ErrStale) {
			continue
		}
		return result, s.failed(ctx, e, err)
	}
	return User{}, s.failed(ctx, e, ErrState)
}

func (s Service) DeleteUser(ctx context.Context, p authn.Principal, id uuid.UUID) error {
	e := event(p, p.TenantID, uuid.Nil, "user.delete", "User")
	if !authorized(p, self) {
		return s.failed(ctx, e, ErrForbidden)
	}
	if err := s.Repo.UserExists(ctx, p.TenantID, id); err != nil {
		return s.failed(ctx, e, err)
	}
	if id == p.UserID {
		return s.failed(ctx, e, ErrForbidden)
	}
	return s.mutate(ctx, p, tenantAdmin, &e, func(tx Tx) error {
		if _, err := tx.LockTenant(ctx, p.TenantID); err != nil {
			return err
		}
		u, err := tx.User(ctx, p.TenantID, id)
		if err != nil {
			return err
		}
		e.Target = id
		if err := protectAdmin(ctx, tx, u); err != nil {
			return err
		}
		return tx.DeleteUser(ctx, p.TenantID, id)
	})
}

func (s Service) userState(u User, change UserChange) (User, string, error) {
	login, domain, err := authn.Login(change.UserName)
	if err != nil {
		return u, "", ErrInvalid
	}
	if err := validateProfile(change.Profile, change.ExternalID); err != nil {
		return u, "", err
	}
	if change.Active != nil {
		u.Active = *change.Active
	}
	if change.Password != nil {
		if err := s.Passwords.Validate(*change.Password); err != nil {
			return u, "", err
		}
		u.HasPassword = true
	}
	if u.Active && !u.HasPassword {
		return u, "", authn.ErrPassword
	}
	u.UserName, u.ExternalID = login, copyString(change.ExternalID)
	u.Profile = cloneProfile(change.Profile)
	if u.Profile == nil {
		u.Profile = make(Profile)
	}
	return u, domain, nil
}

func (s Service) hash(ctx context.Context, password *string) (*string, error) {
	if password == nil {
		return nil, nil
	}
	hash, err := s.Passwords.Hash(ctx, *password)
	if err != nil {
		return nil, err
	}
	return &hash, nil
}

func ownedDomain(ctx context.Context, tx Tx, tenant uuid.UUID, name string) (uuid.UUID, error) {
	id, err := tx.DomainID(ctx, tenant, name)
	if errors.Is(err, ErrNotFound) {
		return uuid.Nil, ErrInvalid
	}
	return id, err
}

func copyString(value *string) *string {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func sameString(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func selfAttribute(name string) bool {
	switch name {
	case "password", "displayName", "name", "nickName", "profileUrl", "title", "preferredLanguage", "locale",
		"timezone", "emails", "phoneNumbers", "ims", "photos", "addresses":
		return true
	}
	return false
}

func authorizeSelf(before User, change *UserChange) error {
	canonical, _, err := authn.Login(change.UserName)
	if err != nil || canonical != before.UserName || change.Active != nil && *change.Active != before.Active {
		return ErrForbidden
	}
	for _, key := range change.Touched {
		if key != "userName" && key != "active" && !selfAttribute(key) {
			return ErrForbidden
		}
	}
	change.Profile = maps.Clone(change.Profile)
	if change.Profile == nil {
		change.Profile = make(Profile)
	}
	for key, value := range change.Profile {
		if !selfAttribute(key) && !reflect.DeepEqual(value, before.Profile[key]) {
			return ErrForbidden
		}
	}
	for key, value := range before.Profile {
		if !selfAttribute(key) {
			change.Profile[key] = value
		}
	}
	if change.ExternalID != nil && !sameString(change.ExternalID, before.ExternalID) {
		return ErrForbidden
	}
	change.ExternalID = before.ExternalID
	return nil
}
