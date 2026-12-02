package directory

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

type serviceFixture struct {
	Repository
	Tx
	tenant                Tenant
	users                 map[uuid.UUID]User
	group                 Group
	domain                uuid.UUID
	locked                bool
	inTx                  bool
	writes, hashes, locks int
	audit                 []audit.Event
	afterHash             func()
}

func newFixture() (*serviceFixture, Service, authn.Principal, uuid.UUID) {
	f := &serviceFixture{
		tenant: Tenant{ID: uuid.New(), Kind: ordinary, Active: true}, domain: uuid.New(),
		users: make(map[uuid.UUID]User),
	}
	admin, user := uuid.New(), uuid.New()
	f.users[admin] = User{ID: admin, TenantID: f.tenant.ID, Active: true, TenantAdmin: true, HasPassword: true,
		UserName: "admin@example.org", Profile: Profile{}}
	f.users[user] = User{ID: user, TenantID: f.tenant.ID, Active: true, HasPassword: true,
		UserName: "employee@example.org", Profile: Profile{"displayName": "Before", "roles": []any{map[string]any{"value": "internal"}}}}
	p := authn.Principal{UserID: admin, TenantID: f.tenant.ID, TenantAdmin: true}
	return f, Service{Repo: f, Passwords: f}, p, user
}

func (f *serviceFixture) Record(_ context.Context, event audit.Event) error {
	f.audit = append(f.audit, event)
	return nil
}

func (f *serviceFixture) Transact(_ context.Context, run func(Tx) error) error {
	f.inTx = true
	defer func() { f.inTx, f.locked = false, false }()
	return run(f)
}

func (f *serviceFixture) LockTenant(_ context.Context, id uuid.UUID) (Tenant, error) {
	if id != f.tenant.ID {
		return Tenant{}, ErrNotFound
	}
	f.locked = true
	f.locks++
	return f.tenant, nil
}

func (f *serviceFixture) User(_ context.Context, tenant, id uuid.UUID) (User, error) {
	u, ok := f.users[id]
	if !ok || tenant != u.TenantID {
		return User{}, ErrNotFound
	}
	u.Profile = cloneProfile(u.Profile)
	return u, nil
}

func (f *serviceFixture) UserExists(ctx context.Context, tenant, id uuid.UUID) error {
	_, err := f.User(ctx, tenant, id)
	return err
}

func (f *serviceFixture) HasOtherActiveAdmin(_ context.Context, tenant, id uuid.UUID) (bool, error) {
	for _, u := range f.users {
		if u.TenantID == tenant && u.ID != id && u.Active && u.TenantAdmin {
			return true, nil
		}
	}
	return false, nil
}

func (f *serviceFixture) DomainID(_ context.Context, tenant uuid.UUID, domain string) (uuid.UUID, error) {
	if tenant == f.tenant.ID && domain == "example.org" {
		return f.domain, nil
	}
	return uuid.Nil, ErrNotFound
}

func (f *serviceFixture) LoginTaken(_ context.Context, login string, except uuid.UUID) (bool, error) {
	for _, u := range f.users {
		if u.ID != except && u.UserName == login {
			return true, nil
		}
	}
	return false, nil
}

func (f *serviceFixture) SaveUser(_ context.Context, u User, _ *string) (User, error) {
	if !f.inTx || u.TenantID != f.tenant.ID {
		return User{}, errors.New("write without scoped transaction")
	}
	current, exists := f.users[u.ID]
	if !exists || current.Revision != u.Revision {
		return User{}, ErrStale
	}
	f.writes++
	u.Revision = strconv.Itoa(f.writes)
	f.users[u.ID] = u
	return u, nil
}

func (f *serviceFixture) InsertUser(_ context.Context, u User, _ *string) error {
	if !f.inTx || !f.locked || u.TenantID != f.tenant.ID {
		return errors.New("insert without scoped transaction")
	}
	f.writes++
	u.Revision = strconv.Itoa(f.writes)
	f.users[u.ID] = u
	return nil
}

func (f *serviceFixture) CountUsers(_ context.Context, tenant uuid.UUID, ids []uuid.UUID) (int, error) {
	var count int
	for _, id := range ids {
		if u, ok := f.users[id]; ok && u.TenantID == tenant {
			count++
		}
	}
	return count, nil
}

func (f *serviceFixture) InsertGroup(_ context.Context, g Group) error {
	if !f.inTx || !f.locked || g.TenantID != f.tenant.ID {
		return errors.New("write without scoped transaction")
	}
	f.writes++
	f.group = g
	return nil
}

func (f *serviceFixture) Group(_ context.Context, tenant, id uuid.UUID) (Group, error) {
	if f.group.TenantID != tenant || f.group.ID != id {
		return Group{}, ErrNotFound
	}
	return f.group, nil
}

func (f *serviceFixture) Validate(raw string) error {
	if len(raw) < 15 {
		return authn.ErrPassword
	}
	return nil
}

func (f *serviceFixture) Hash(_ context.Context, raw string) (string, error) {
	if f.inTx {
		return "", errors.New("hashed while holding a transaction")
	}
	if err := f.Validate(raw); err != nil {
		return "", err
	}
	f.hashes++
	if f.afterHash != nil {
		f.afterHash()
	}
	return "opaque test credential", nil
}

func ptr[T any](v T) *T { return &v }

func TestDirectoryCreationAndIsolation(t *testing.T) {
	f, s, admin, employee := newFixture()
	ctx := t.Context()
	ordinaryUser := authn.Principal{UserID: employee, TenantID: admin.TenantID}
	change := UserChange{UserName: " New@example.org", Password: ptr("A secure test password")}
	if _, err := s.CreateUser(ctx, ordinaryUser, change); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ordinary create = %v", err)
	}
	change.UserName = "New@EXAMPLE.org"
	u, err := s.CreateUser(ctx, admin, change)
	if err != nil || u.UserName != "new@example.org" || u.TenantID != admin.TenantID || u.DomainID != f.domain ||
		!u.HasPassword || f.hashes != 1 || f.writes != 1 {
		t.Fatalf("created unexpected user %v, error %v", u.ID, err)
	}
	otherTenant := authn.Principal{UserID: uuid.New(), TenantID: uuid.New(), TenantAdmin: true}
	if _, err := s.User(ctx, otherTenant, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant read = %v", err)
	}
	if _, err := s.User(ctx, ordinaryUser, u.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("peer read = %v", err)
	}
	g, err := s.CreateGroup(ctx, admin, GroupChange{DisplayName: "Engineering", Members: []uuid.UUID{u.ID, u.ID}})
	if err != nil || len(g.Members) != 1 {
		t.Fatalf("group creation = %v", err)
	}
	foreign := uuid.New()
	f.users[foreign] = User{ID: foreign, TenantID: otherTenant.TenantID}
	if _, err := s.CreateGroup(ctx, admin, GroupChange{DisplayName: "Foreign", Members: []uuid.UUID{foreign}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-tenant membership = %v", err)
	}
	members := make([]uuid.UUID, MaxGroupMembers+1)
	for i := range members {
		members[i] = uuid.New()
	}
	if _, err := s.CreateGroup(ctx, admin, GroupChange{DisplayName: "Oversized", Members: members}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("group size limit = %v", err)
	}
	if f.writes != 2 || len(f.audit) != 5 || f.audit[0].Success || !f.audit[1].Success || !f.audit[2].Success {
		t.Fatal("unexpected writes or audit outcomes")
	}
}

func TestDirectorySequentialValidationAndCredentialHashing(t *testing.T) {
	f, s, admin, user := newFixture()
	ctx := t.Context()
	valid := UserChange{UserName: "employee@example.org", Password: ptr("A valid final password"), Profile: Profile{"displayName": "After"}}
	for _, change := range []UserChange{
		{UserName: valid.UserName, Password: ptr("short")},
		{UserName: valid.UserName, Profile: Profile{"displayName": strings.Repeat("x", MaxAttributeBytes+1)}},
		{UserName: valid.UserName, Profile: Profile{"values": make([]any, MaxProfileValues+1)}},
	} {
		_, err := s.EditUser(ctx, admin, user, func(_ User, emit func(UserChange) error) error {
			_ = emit(change)
			return emit(valid)
		})
		if err == nil {
			t.Fatal("accepted invalid intermediate candidate")
		}
	}
	if f.writes != 0 || f.hashes != 0 {
		t.Fatal("invalid sequence attempted to hash or persist")
	}

	result, err := s.EditUser(ctx, admin, user, func(_ User, emit func(UserChange) error) error {
		first := valid
		first.Password = ptr("A valid interim password")
		if err := emit(first); err != nil {
			return err
		}
		return emit(valid)
	})
	if err != nil || result.Profile["displayName"] != "After" || f.hashes != 1 || f.writes != 1 {
		t.Fatalf("expected to hash and save once, got %d hashes, %d writes, %v", f.hashes, f.writes, err)
	}
}

func TestDirectoryAuthorizesSelfAndProtectsAdministrator(t *testing.T) {
	f, s, admin, user := newFixture()
	ctx := t.Context()
	p := authn.Principal{UserID: user, TenantID: admin.TenantID}
	login := f.users[user].UserName
	change := UserChange{UserName: login, Profile: Profile{"displayName": "Self edit"}}
	out, err := s.ReplaceUser(ctx, p, user, change)
	if err != nil || out.Profile["displayName"] != "Self edit" || out.Profile["roles"] == nil {
		t.Fatalf("own profile replacement did not preserve protected values: %v", err)
	}
	change.Touched = []string{"roles"}
	if _, err := s.ReplaceUser(ctx, p, user, change); !errors.Is(err, ErrForbidden) {
		t.Fatalf("protected profile edit = %v", err)
	}
	if _, err := s.ReplaceUser(ctx, admin, admin.UserID, UserChange{UserName: f.users[admin.UserID].UserName, Active: ptr(false)}); !errors.Is(err, ErrState) {
		t.Fatalf("last administrator disable = %v", err)
	}
	if err := s.SetTenantAdmin(ctx, admin, admin.UserID, false); !errors.Is(err, ErrState) {
		t.Fatalf("last administrator revoke = %v", err)
	}
	if err := s.DeleteUser(ctx, p, user); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self delete = %v", err)
	}
}

func TestDirectoryRetriesSnapshotUsingRequestPrincipal(t *testing.T) {
	f, s, admin, user := newFixture()
	ctx := t.Context()
	f.afterHash = func() {
		u := f.users[user]
		u.Profile["title"] = "Concurrent edit"
		u.Revision = "new"
		f.users[user] = u
	}
	var calls int
	out, err := s.EditUser(ctx, admin, user, func(before User, emit func(UserChange) error) error {
		if f.inTx {
			t.Fatal("editor ran inside transaction")
		}
		calls++
		before.Profile["displayName"] = "Updated"
		return emit(UserChange{UserName: before.UserName, Profile: before.Profile, Password: ptr("A valid new password")})
	})
	if err != nil || calls != 2 || f.hashes != 1 || out.Profile["title"] != "Concurrent edit" || out.Profile["displayName"] != "Updated" {
		t.Fatalf("snapshot retry lost an edit or rehashed: %v", err)
	}

	f.afterHash = func() {
		u := f.users[admin.UserID]
		u.TenantAdmin = false
		f.users[admin.UserID] = u
	}
	_, err = s.ReplaceUser(ctx, admin, user, UserChange{UserName: out.UserName, Password: ptr("Another valid password")})
	if err != nil || f.writes != 2 || f.locks != 0 {
		t.Fatalf("password update did not use the request principal and target row: %v", err)
	}
}
