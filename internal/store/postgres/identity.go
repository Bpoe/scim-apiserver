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

func (q queries) Record(ctx context.Context, event audit.Event) error {
	return record(ctx, q.db, event)
}

func (q queries) InsertAdministrator(ctx context.Context, u directory.User, kind, hash string) error {
	sql := `INSERT INTO users (id,tenant_id,domain_id,canonical_username,user_name,password_hash,tenant_admin,profile)
		VALUES ($1,$2,$3,$4,$4,$5,true,$6)`
	if kind == "system" {
		sql = `INSERT INTO users (id,tenant_id,domain_id,canonical_username,user_name,password_hash,tenant_kind,platform_admin,profile)
			VALUES ($1,$2,$3,$4,$4,$5,'system',true,$6)`
	}
	_, err := q.db.Exec(ctx, sql, u.ID, u.TenantID, u.DomainID, u.UserName, hash, u.Profile)
	return safe(err)
}

func (q queries) SystemInitialized(ctx context.Context) (bool, error) {
	var exists, active bool
	err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE kind='system'),
		EXISTS (SELECT 1 FROM users WHERE tenant_kind='system' AND active AND platform_admin)`).Scan(&exists, &active)
	if err != nil {
		return false, safe(err)
	}
	if exists && !active {
		return false, directory.ErrUninitialized
	}
	return exists, nil
}

func (s *Store) CheckOperator(ctx context.Context) error {
	exists, err := s.SystemInitialized(ctx)
	if err != nil {
		return err
	}
	if !exists {
		return directory.ErrUninitialized
	}
	return nil
}
