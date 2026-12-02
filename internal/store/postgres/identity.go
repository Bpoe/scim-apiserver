package postgres

import (
	"context"
	"errors"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Store) LookupCredential(ctx context.Context, login string) (authn.Credential, error) {
	var c authn.Credential
	p := &c.Principal
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.tenant_id, u.user_name, u.tenant_admin, u.platform_admin,
		       COALESCE(u.password_hash, ''), u.active, t.active
		FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.canonical_username = $1`, login).
		Scan(&p.UserID, &p.TenantID, &p.UserName, &p.TenantAdmin, &p.PlatformAdmin, &c.Hash, &c.UserActive, &c.TenantActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return authn.Credential{}, nil
	}
	return c, safe(err)
}

func (s *Store) Rehash(ctx context.Context, user, tenant uuid.UUID, old, replacement string) error {
	_, err := s.pool.Exec(ctx, "UPDATE users SET password_hash=$4 WHERE tenant_id=$1 AND id=$2 AND password_hash=$3",
		tenant, user, old, replacement)
	return safe(err)
}

type executor interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func record(ctx context.Context, db executor, event audit.Event) error {
	outcome := "failure"
	if event.Success {
		outcome = "success"
	}
	_, err := db.Exec(ctx, `INSERT INTO audit_events
		(id,actor_user_id,tenant_id,action,target_type,target_id,outcome,request_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, uuid.New(), uuidOrNull(event.Actor), uuidOrNull(event.Tenant),
		event.Action, event.TargetType, uuidOrNull(event.Target), outcome, uuidOrNull(audit.RequestID(ctx)))
	return safe(err)
}

func (s *Store) Record(ctx context.Context, event audit.Event) error {
	return record(ctx, s.pool, event)
}

func insertDirectory(ctx context.Context, tx pgx.Tx, name, domain, kind string, admin directory.AdminCredential) (directory.Provisioned, error) {
	out := directory.Provisioned{
		Tenant:          directory.Tenant{ID: uuid.New(), Name: name},
		Domain:          directory.Domain{ID: uuid.New(), Name: domain},
		AdministratorID: admin.ID,
	}
	tenantSQL := "INSERT INTO tenants (id,name) VALUES ($1,$2) RETURNING active,created_at,updated_at"
	domainSQL := "INSERT INTO domains (id,tenant_id,canonical_name) VALUES ($1,$2,$3) RETURNING created_at"
	if kind == "system" {
		tenantSQL = "INSERT INTO tenants (id,name,kind) VALUES ($1,$2,'system') RETURNING active,created_at,updated_at"
		domainSQL = "INSERT INTO domains (id,tenant_id,canonical_name,tenant_kind) VALUES ($1,$2,$3,'system') RETURNING created_at"
	}
	err := tx.QueryRow(ctx, tenantSQL, out.Tenant.ID, name).Scan(&out.Tenant.Active, &out.Tenant.Created, &out.Tenant.Modified)
	if err != nil {
		return out, safe(err)
	}
	err = tx.QueryRow(ctx, domainSQL, out.Domain.ID, out.Tenant.ID, domain).Scan(&out.Domain.Created)
	if err != nil {
		return out, safe(err)
	}
	return out, insertAdmin(ctx, tx, out.Tenant.ID, out.Domain.ID, kind, admin)
}

func insertAdmin(ctx context.Context, tx pgx.Tx, tenant, domain uuid.UUID, kind string, admin directory.AdminCredential) error {
	sql := `INSERT INTO users (id,tenant_id,domain_id,canonical_username,user_name,password_hash,tenant_admin,profile)
		VALUES ($1,$2,$3,$4,$4,$5,true,$6)`
	if kind == "system" {
		sql = `INSERT INTO users (id,tenant_id,domain_id,canonical_username,user_name,password_hash,tenant_kind,platform_admin,profile)
			VALUES ($1,$2,$3,$4,$4,$5,'system',true,$6)`
	}
	_, err := tx.Exec(ctx, sql, admin.ID, tenant, domain, admin.Login, admin.Hash, adminProfile(admin.DisplayName))
	return safe(err)
}

func adminProfile(name string) map[string]string {
	profile := make(map[string]string)
	if name != "" {
		profile["displayName"] = name
	}
	return profile
}

func (s *Store) Provision(ctx context.Context, actor uuid.UUID, name, domain string, admin directory.AdminCredential) (directory.Provisioned, error) {
	var out directory.Provisioned
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, safe(err)
	}
	defer tx.Rollback(ctx)
	out, err = insertDirectory(ctx, tx, name, domain, "ordinary", admin)
	if err != nil {
		return out, err
	}
	err = record(ctx, tx, audit.Event{Actor: actor, Tenant: out.Tenant.ID, Target: out.Tenant.ID, Action: "tenant.create", TargetType: "Tenant", Success: true})
	if err != nil {
		return out, err
	}
	return out, safe(tx.Commit(ctx))
}

func (s *Store) Bootstrap(ctx context.Context, prepare func() (directory.AdminCredential, error)) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock); err != nil {
			return safe(err)
		}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM tenants WHERE kind='system')").Scan(&exists); err != nil {
			return safe(err)
		}
		if exists {
			return requireOperator(ctx, tx)
		}
		admin, err := prepare()
		if err != nil {
			return err
		}
		out, err := insertDirectory(ctx, tx, "System", authn.SystemDomain, "system", admin)
		if err != nil {
			return err
		}
		return record(ctx, tx, audit.Event{Tenant: out.Tenant.ID, Target: admin.ID, Action: "system.bootstrap", TargetType: "User", Success: true})
	})
}

func requireOperator(ctx context.Context, tx pgx.Tx) error {
	var active bool
	err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_kind='system' AND active AND platform_admin)").Scan(&active)
	if err != nil {
		return safe(err)
	}
	if !active {
		return directory.ErrUninitialized
	}
	return nil
}

func (s *Store) CheckOperator(ctx context.Context) error {
	return pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return requireOperator(ctx, tx)
	})
}
