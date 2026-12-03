// Package directory implements protocol-independent directory operations.
package directory

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

var (
	ErrInvalid       = errors.New("invalid directory data")
	ErrConflict      = errors.New("directory value is unavailable")
	ErrNotFound      = errors.New("resource does not exist")
	ErrForbidden     = errors.New("operation is forbidden")
	ErrState         = errors.New("operation conflicts with the current directory state")
	ErrUninitialized = errors.New("system operator is uninitialized")
	ErrStale         = errors.New("directory snapshot changed")
)

const ordinary = "ordinary"
const system = "system"

type Tenant struct {
	ID       uuid.UUID
	Name     string
	Active   bool
	Kind     string
	Created  time.Time
	Modified time.Time
}

type Domain struct {
	ID      uuid.UUID
	Name    string
	Created time.Time
}

type Provisioned struct {
	Tenant          Tenant
	Domain          Domain
	AdministratorID uuid.UUID
}

type NewAdmin struct {
	UserName    string
	DisplayName string
	Password    string
}

type PasswordPolicy interface {
	Validate(string) error
	Hash(context.Context, string) (string, error)
}

type Service struct {
	Repo      Repository
	Passwords PasswordPolicy
}

func validName(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsRune(name, 0) && strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 256
}

type permission int

const (
	self permission = iota
	tenantAdmin
	platformAdmin
)

func authorized(p authn.Principal, required permission) bool {
	if p.TenantID == uuid.Nil || p.UserID == uuid.Nil {
		return false
	}
	switch required {
	case platformAdmin:
		return p.PlatformAdmin
	case tenantAdmin:
		return p.TenantAdmin && !p.PlatformAdmin
	default:
		return true
	}
}

func event(p authn.Principal, tenant, target uuid.UUID, action, kind string) audit.Event {
	return audit.Event{Actor: p.UserID, Tenant: tenant, Target: target, Action: action, TargetType: kind}
}

func success(ctx context.Context, rec audit.Recorder, e audit.Event) error {
	e.Success = true
	return rec.Record(ctx, e)
}

func (s Service) failed(ctx context.Context, e audit.Event, err error) error {
	if err == nil {
		return nil
	}
	if auditErr := s.Repo.Record(ctx, e); auditErr != nil {
		return auditErr
	}
	return err
}

// Reject records a privileged operation whose request could not be decoded.
// Until scoped validation succeeds, client-supplied identifiers stay out of audit events.
func (s Service) Reject(ctx context.Context, p authn.Principal, action, kind string, err error) error {
	return s.failed(ctx, event(p, p.TenantID, uuid.Nil, action, kind), err)
}

func (s Service) mutate(ctx context.Context, p authn.Principal, need permission, e *audit.Event, fn func(Tx) error) error {
	if !authorized(p, need) {
		return s.failed(ctx, *e, ErrForbidden)
	}
	err := s.transaction(ctx, e, fn)
	return s.failed(ctx, *e, err)
}

func (s Service) transaction(ctx context.Context, e *audit.Event, fn func(Tx) error) error {
	return s.Repo.Transact(ctx, func(tx Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return success(ctx, tx, *e)
	})
}

func protectAdmin(ctx context.Context, tx Tx, user User) error {
	if !user.Active || !(user.PlatformAdmin || user.TenantAdmin) {
		return nil
	}
	other, err := tx.HasOtherActiveAdmin(ctx, user.TenantID, user.ID)
	if err != nil {
		return err
	}
	if !other {
		return ErrState
	}
	return nil
}
