package directory

import (
	"context"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/google/uuid"
)

type Profile = map[string]any

// User contains typed directory data and an opaque persistence revision.
type User struct {
	Revision                                        string
	ID, TenantID, DomainID                          uuid.UUID
	UserName                                        string
	Active, HasPassword, TenantAdmin, PlatformAdmin bool
	ExternalID                                      *string
	Profile                                         Profile
	Groups                                          []GroupReference
	Created, Modified                               time.Time
}

type GroupReference struct {
	ID   uuid.UUID
	Name string
}

type Group struct {
	Revision          string
	ID, TenantID      uuid.UUID
	DisplayName       string
	ExternalID        *string
	Members           []uuid.UUID
	Created, Modified time.Time
}

type Entry struct {
	User  *User
	Group *Group
}

// Filter addresses typed directory data or keys inside a profile.
type Filter struct {
	Op          string
	Path        []string
	Many        []bool
	Kind        string
	CaseExact   bool
	Value       any
	Left, Right *Filter
}

type Query struct {
	Users, Groups           bool
	UserFilter, GroupFilter *Filter
	Start, Count            int
}

type UserChange struct {
	UserName   string
	Active     *bool
	Password   *string
	ExternalID *string
	Profile    Profile
	Touched    []string
}

type GroupChange struct {
	DisplayName string
	ExternalID  *string
	Members     []uuid.UUID
}

// Reader exposes tenant-scoped directory data and explicit platform queries.
type Reader interface {
	UserExists(context.Context, uuid.UUID, uuid.UUID) error
	GroupExists(context.Context, uuid.UUID, uuid.UUID) error
	User(context.Context, uuid.UUID, uuid.UUID) (User, error)
	Group(context.Context, uuid.UUID, uuid.UUID) (Group, error)
	Search(context.Context, uuid.UUID, Query) ([]Entry, int, error)
	ListOrdinaryTenants(context.Context) ([]Tenant, error)
	OrdinaryTenant(context.Context, uuid.UUID) (Tenant, error)
	Domains(context.Context, uuid.UUID) ([]Domain, error)
	TenantAdmins(context.Context, uuid.UUID) ([]uuid.UUID, error)
	SystemInitialized(context.Context) (bool, error)
}

type Repository interface {
	Reader
	audit.Recorder
	Transact(context.Context, func(Tx) error) error
}

// Tx operates on one database transaction. The service decides which
// tenant rows to lock and what needs to be checked before a change.
type Tx interface {
	audit.Recorder
	LockTenant(context.Context, uuid.UUID) (Tenant, error)
	LockBootstrap(context.Context) error
	SystemTenant(context.Context) (Tenant, error)
	User(context.Context, uuid.UUID, uuid.UUID) (User, error)
	Group(context.Context, uuid.UUID, uuid.UUID) (Group, error)
	UserAccess(context.Context, uuid.UUID, uuid.UUID) (UserAccess, error)
	HasOtherActiveAdmin(context.Context, uuid.UUID, uuid.UUID) (bool, error)
	DomainID(context.Context, uuid.UUID, string) (uuid.UUID, error)
	DomainState(context.Context, uuid.UUID, uuid.UUID) (DomainState, error)
	LoginTaken(context.Context, string, uuid.UUID) (bool, error)
	OperatorID(context.Context, uuid.UUID, string) (uuid.UUID, error)
	CountUsers(context.Context, uuid.UUID, []uuid.UUID) (int, error)
	InsertTenant(context.Context, Tenant) (Tenant, error)
	SaveTenant(context.Context, Tenant) (Tenant, error)
	DeleteTenant(context.Context, uuid.UUID) error
	InsertDomain(context.Context, uuid.UUID, string, Domain) (Domain, error)
	DeleteDomain(context.Context, uuid.UUID, uuid.UUID) error
	InsertUser(context.Context, User, *string) error
	InsertAdministrator(context.Context, User, string, string) error
	SaveUser(context.Context, User, *string) error
	DeleteUser(context.Context, uuid.UUID, uuid.UUID) error
	SetTenantAdmin(context.Context, uuid.UUID, uuid.UUID, bool) error
	ResetOperator(context.Context, uuid.UUID, uuid.UUID, string) error
	InsertGroup(context.Context, Group) error
	SaveGroup(context.Context, Group, bool) error
	DeleteGroup(context.Context, uuid.UUID, uuid.UUID) error
}

type UserAccess struct {
	Active, TenantAdmin, PlatformAdmin bool
}

type DomainState struct {
	HasOther, InUse bool
}
