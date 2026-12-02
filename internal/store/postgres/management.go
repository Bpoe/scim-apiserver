package postgres

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const tenantColumns = "id, name, active, created_at, updated_at"

func (s *Store) ListOrdinaryTenants(ctx context.Context) ([]directory.Tenant, error) {
	return collect(ctx, s.pool, "SELECT "+tenantColumns+" FROM tenants WHERE kind='ordinary' ORDER BY id", pgx.RowToStructByPos[directory.Tenant])
}

func scanTenant(row pgx.Row) (directory.Tenant, error) {
	var t directory.Tenant
	err := row.Scan(&t.ID, &t.Name, &t.Active, &t.Created, &t.Modified)
	return t, safe(err)
}

func (s *Store) GetOrdinaryTenant(ctx context.Context, id uuid.UUID) (directory.Tenant, error) {
	return scanTenant(s.pool.QueryRow(ctx, "SELECT "+tenantColumns+" FROM tenants WHERE id=$1 AND kind='ordinary'", id))
}

func managementEvent(actor, tenant, target uuid.UUID, action, kind string) audit.Event {
	return audit.Event{Actor: actor, Tenant: tenant, Target: target, Action: action, TargetType: kind, Success: true}
}

func (s *Store) UpdateOrdinaryTenant(ctx context.Context, actor, id uuid.UUID, change directory.TenantUpdate) (directory.Tenant, error) {
	var tenant directory.Tenant
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var err error
		tenant, err = scanTenant(tx.QueryRow(ctx, `UPDATE tenants SET name=COALESCE($2,name), active=COALESCE($3,active),
			updated_at=CASE WHEN name IS DISTINCT FROM COALESCE($2,name) OR active IS DISTINCT FROM COALESCE($3,active)
				THEN statement_timestamp() ELSE updated_at END WHERE id=$1 AND kind='ordinary' RETURNING `+tenantColumns, id, change.Name, change.Active))
		if err != nil {
			return err
		}
		return record(ctx, tx, managementEvent(actor, id, id, "tenant.update", "Tenant"))
	})
	return tenant, err
}

func (s *Store) DeleteOrdinaryTenant(ctx context.Context, actor, id uuid.UUID) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		var active bool
		err := tx.QueryRow(ctx, "SELECT active FROM tenants WHERE id=$1 AND kind='ordinary' FOR UPDATE", id).Scan(&active)
		if err != nil {
			return safe(err)
		}
		if active {
			return directory.ErrState
		}
		_, err = tx.Exec(ctx, "DELETE FROM tenants WHERE id=$1 AND kind='ordinary'", id)
		if err != nil {
			return safe(err)
		}
		return record(ctx, tx, managementEvent(actor, id, id, "tenant.delete", "Tenant"))
	})
}

type queryRows interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func collect[T any](ctx context.Context, db queryRows, sql string, scan pgx.RowToFunc[T], args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, safe(err)
	}
	data, err := pgx.CollectRows(rows, scan)
	if data == nil {
		data = []T{}
	}
	return data, safe(err)
}

func (s *Store) ListOrdinaryDomains(ctx context.Context, tenant uuid.UUID) ([]directory.Domain, error) {
	var domains []directory.Domain
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var id uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 AND kind='ordinary'", tenant).Scan(&id); err != nil {
			return safe(err)
		}
		var err error
		domains, err = collect(ctx, tx, "SELECT id,canonical_name,created_at FROM domains WHERE tenant_id=$1 ORDER BY canonical_name",
			pgx.RowToStructByPos[directory.Domain], tenant)
		return err
	})
	return domains, err
}

func lockOrdinary(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) error {
	var id uuid.UUID
	return safe(tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 AND kind='ordinary' FOR UPDATE", tenant).Scan(&id))
}

func (s *Store) AssignDomain(ctx context.Context, actor, tenant uuid.UUID, name string) (directory.Domain, error) {
	domain := directory.Domain{ID: uuid.New(), Name: name}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, "INSERT INTO domains(id,tenant_id,canonical_name) VALUES($1,$2,$3) RETURNING created_at",
			domain.ID, tenant, name).Scan(&domain.Created)
		if err != nil {
			return safe(err)
		}
		return record(ctx, tx, managementEvent(actor, tenant, domain.ID, "domain.assign", "Domain"))
	})
	return domain, err
}

func (s *Store) RemoveDomain(ctx context.Context, actor, tenant, id uuid.UUID) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		var current uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM domains WHERE tenant_id=$1 AND id=$2", tenant, id).Scan(&current); err != nil {
			return safe(err)
		}
		var other, inUse bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domains WHERE tenant_id=$1 AND id<>$2),
			EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND domain_id=$2)`, tenant, id).Scan(&other, &inUse)
		if err != nil {
			return safe(err)
		}
		if !other || inUse {
			return directory.ErrState
		}
		_, err = tx.Exec(ctx, "DELETE FROM domains WHERE tenant_id=$1 AND id=$2", tenant, id)
		if err != nil {
			return safe(err)
		}
		return record(ctx, tx, managementEvent(actor, tenant, id, "domain.remove", "Domain"))
	})
}

func (s *Store) CreateRecoveryAdmin(ctx context.Context, actor, tenant uuid.UUID, admin directory.AdminCredential) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := lockOrdinary(ctx, tx, tenant); err != nil {
			return err
		}
		domain, err := findDomain(ctx, tx, tenant, admin.Domain)
		if err != nil {
			return err
		}
		if err := insertAdmin(ctx, tx, tenant, domain, "ordinary", admin); err != nil {
			return err
		}
		return record(ctx, tx, managementEvent(actor, tenant, admin.ID, "tenant.recovery", "User"))
	})
}

func (s *Store) ListTenantAdmins(ctx context.Context, tenant uuid.UUID) ([]uuid.UUID, error) {
	return collect(ctx, s.pool, "SELECT id FROM users WHERE tenant_id=$1 AND tenant_admin ORDER BY id", pgx.RowTo[uuid.UUID], tenant)
}

func (s *Store) SetTenantAdmin(ctx context.Context, p authn.Principal, user uuid.UUID, grant bool) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := lockOrdinary(ctx, tx, p.TenantID); err != nil {
			return err
		}
		var authorized bool
		err := tx.QueryRow(ctx, "SELECT tenant_admin AND active FROM users WHERE tenant_id=$1 AND id=$2",
			p.TenantID, p.UserID).Scan(&authorized)
		if err != nil {
			return safe(err)
		}
		if !authorized {
			return directory.ErrForbidden
		}
		if !grant {
			if err := protectAdmin(ctx, tx, p.TenantID, user); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, "UPDATE users SET tenant_admin=$3 WHERE tenant_id=$1 AND id=$2 AND NOT platform_admin", p.TenantID, user, grant)
		if err != nil {
			return safe(err)
		}
		if tag.RowsAffected() != 1 {
			return directory.ErrNotFound
		}
		action := "role.revoke"
		if grant {
			action = "role.grant"
		}
		return record(ctx, tx, managementEvent(p.UserID, p.TenantID, user, action, "User"))
	})
}
