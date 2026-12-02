// Package directory validates directory changes and coordinates their persistence.
package directory

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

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
)

type Tenant struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	Active   bool      `json:"active"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"lastModified"`
}

type Domain struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
}

type Provisioned struct {
	Tenant          Tenant    `json:"tenant"`
	Domain          Domain    `json:"domain"`
	AdministratorID uuid.UUID `json:"administratorId"`
}

type NewAdmin struct {
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Password    string `json:"password"`
}

type AdminCredential struct {
	ID                               uuid.UUID
	Login, Domain, DisplayName, Hash string
}

type Provisioner interface {
	Provision(context.Context, uuid.UUID, string, string, AdminCredential) (Provisioned, error)
	Bootstrap(context.Context, func() (AdminCredential, error)) error
}

type Service struct {
	Provisioner Provisioner
	Management  ManagementRepository
	Passwords   *authn.Passwords
}

func ValidName(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsRune(name, 0) && strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 256
}

func (s Service) PrepareAdmin(ctx context.Context, input NewAdmin) (AdminCredential, error) {
	login, domain, err := authn.Login(input.UserName)
	if err != nil || (input.DisplayName != "" && !ValidName(input.DisplayName)) {
		return AdminCredential{}, ErrInvalid
	}
	hash, err := s.Passwords.Hash(ctx, input.Password)
	if err != nil {
		return AdminCredential{}, err
	}
	return AdminCredential{ID: uuid.New(), Login: login, Domain: domain, DisplayName: input.DisplayName, Hash: hash}, nil
}

func (s Service) Provision(ctx context.Context, p authn.Principal, name, domain string, input NewAdmin) (Provisioned, error) {
	if !p.PlatformAdmin {
		return Provisioned{}, ErrForbidden
	}
	assigned, err := authn.Domain(domain)
	_, loginDomain, loginErr := authn.Login(input.UserName)
	if err != nil || loginErr != nil || assigned == authn.SystemDomain || !ValidName(name) || loginDomain != assigned {
		return Provisioned{}, ErrInvalid
	}
	admin, err := s.PrepareAdmin(ctx, input)
	if err != nil {
		return Provisioned{}, err
	}
	return s.Provisioner.Provision(ctx, p.UserID, name, assigned, admin)
}

func (s Service) Bootstrap(ctx context.Context, read func() (NewAdmin, error)) error {
	return s.Provisioner.Bootstrap(ctx, func() (AdminCredential, error) {
		admin, err := read()
		if err != nil {
			return AdminCredential{}, err
		}
		_, domain, err := authn.Login(admin.UserName)
		if err != nil || domain != authn.SystemDomain {
			return AdminCredential{}, ErrInvalid
		}
		return s.PrepareAdmin(ctx, admin)
	})
}
