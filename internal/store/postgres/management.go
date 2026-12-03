package postgres

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const tenantColumns = "id,name,active,kind,created_at,updated_at"

func collect[T any](ctx context.Context, db connection, sql string, scan pgx.RowToFunc[T], args ...any) ([]T, error) {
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

func (q queries) ListOrdinaryTenants(ctx context.Context) ([]directory.Tenant, error) {
	return collect(ctx, q.db, "SELECT "+tenantColumns+" FROM tenants WHERE kind='ordinary' ORDER BY id", pgx.RowToStructByPos[directory.Tenant])
}

func scanTenant(row pgx.Row) (directory.Tenant, error) {
	var t directory.Tenant
	err := row.Scan(&t.ID, &t.Name, &t.Active, &t.Kind, &t.Created, &t.Modified)
	return t, safe(err)
}

func (q queries) OrdinaryTenant(ctx context.Context, id uuid.UUID) (directory.Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, "SELECT "+tenantColumns+" FROM tenants WHERE id=$1 AND kind='ordinary'", id))
}

func (q queries) SystemTenant(ctx context.Context) (directory.Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, "SELECT "+tenantColumns+" FROM tenants WHERE kind='system'"))
}

func (q queries) LockTenant(ctx context.Context, id uuid.UUID) (directory.Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, "SELECT "+tenantColumns+" FROM tenants WHERE id=$1 FOR UPDATE", id))
}

func (q queries) InsertTenant(ctx context.Context, t directory.Tenant) (directory.Tenant, error) {
	sql := "INSERT INTO tenants(id,name) VALUES($1,$2) RETURNING "
	if t.Kind == "system" {
		sql = "INSERT INTO tenants(id,name,kind) VALUES($1,$2,'system') RETURNING "
	}
	return scanTenant(q.db.QueryRow(ctx, sql+tenantColumns, t.ID, t.Name))
}

func (q queries) SaveTenant(ctx context.Context, t directory.Tenant) (directory.Tenant, error) {
	return scanTenant(q.db.QueryRow(ctx, `UPDATE tenants SET name=$2,active=$3,
		updated_at=CASE WHEN name IS DISTINCT FROM $2 OR active IS DISTINCT FROM $3 THEN statement_timestamp()
			ELSE updated_at END WHERE id=$1 AND kind='ordinary' RETURNING `+tenantColumns, t.ID, t.Name, t.Active))
}

func (q queries) DeleteTenant(ctx context.Context, id uuid.UUID) error {
	return affected(q.db.Exec(ctx, "DELETE FROM tenants WHERE id=$1 AND kind='ordinary'", id))
}

func (s *Store) Domains(ctx context.Context, tenant uuid.UUID) ([]directory.Domain, error) {
	var domains []directory.Domain
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := (queries{db: tx}).OrdinaryTenant(ctx, tenant); err != nil {
			return err
		}
		var err error
		domains, err = collect(ctx, tx, "SELECT id,canonical_name,created_at FROM domains WHERE tenant_id=$1 ORDER BY canonical_name",
			pgx.RowToStructByPos[directory.Domain], tenant)
		return err
	})
	return domains, err
}

func (q queries) DomainID(ctx context.Context, tenant uuid.UUID, name string) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.db.QueryRow(ctx, "SELECT id FROM domains WHERE tenant_id=$1 AND canonical_name=$2", tenant, name).Scan(&id)
	return id, safe(err)
}

func (q queries) DomainState(ctx context.Context, tenant, id uuid.UUID) (directory.DomainState, error) {
	var state directory.DomainState
	err := q.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domains WHERE tenant_id=$1 AND id<>$2),
		EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND domain_id=$2)
		FROM domains d WHERE d.tenant_id=$1 AND d.id=$2`, tenant, id).Scan(&state.HasOther, &state.InUse)
	return state, safe(err)
}

func (q queries) InsertDomain(ctx context.Context, tenant uuid.UUID, kind string, d directory.Domain) (directory.Domain, error) {
	sql := "INSERT INTO domains(id,tenant_id,canonical_name) VALUES($1,$2,$3) RETURNING created_at"
	if kind == "system" {
		sql = "INSERT INTO domains(id,tenant_id,canonical_name,tenant_kind) VALUES($1,$2,$3,'system') RETURNING created_at"
	}
	err := q.db.QueryRow(ctx, sql, d.ID, tenant, d.Name).Scan(&d.Created)
	return d, safe(err)
}

func (q queries) DeleteDomain(ctx context.Context, tenant, id uuid.UUID) error {
	return affected(q.db.Exec(ctx, "DELETE FROM domains WHERE tenant_id=$1 AND id=$2", tenant, id))
}

func (q queries) TenantAdmins(ctx context.Context, tenant uuid.UUID) ([]uuid.UUID, error) {
	return collect(ctx, q.db, "SELECT id FROM users WHERE tenant_id=$1 AND tenant_admin ORDER BY id", pgx.RowTo[uuid.UUID], tenant)
}
