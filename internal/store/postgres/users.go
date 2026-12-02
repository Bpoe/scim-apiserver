package postgres

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const groupRefs = `COALESCE((SELECT jsonb_agg(jsonb_build_object('id',g.id,'name',g.display_name) ORDER BY g.id)
	FROM group_members gm JOIN groups g ON g.tenant_id=gm.tenant_id AND g.id=gm.group_id
	WHERE gm.tenant_id=u.tenant_id AND gm.user_id=u.id),'[]'::jsonb)`

const userColumns = `u.xmin::text,u.id,u.tenant_id,u.domain_id,u.user_name,u.active,u.password_hash IS NOT NULL,
	u.tenant_admin,u.platform_admin,u.external_id,u.profile,u.created_at,u.updated_at,` + groupRefs

func scanUser(row pgx.CollectableRow) (directory.User, error) {
	return readUser(row)
}

type scanner interface{ Scan(...any) error }

func readUser(row scanner) (directory.User, error) {
	var u directory.User
	err := row.Scan(&u.Revision, &u.ID, &u.TenantID, &u.DomainID, &u.UserName, &u.Active, &u.HasPassword, &u.TenantAdmin, &u.PlatformAdmin,
		&u.ExternalID, &u.Profile, &u.Created, &u.Modified, &u.Groups)
	// Collection callers map scan errors after closing rows.
	return u, err
}

func (q queries) User(ctx context.Context, tenant, id uuid.UUID) (directory.User, error) {
	u, err := readUser(q.db.QueryRow(ctx, "SELECT "+userColumns+" FROM users u WHERE u.tenant_id=$1 AND u.id=$2", tenant, id))
	return u, safe(err)
}

func (q queries) UserExists(ctx context.Context, tenant, id uuid.UUID) error {
	var n int
	return safe(q.db.QueryRow(ctx, "SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2", tenant, id).Scan(&n))
}

func (q queries) UserAccess(ctx context.Context, tenant, id uuid.UUID) (directory.UserAccess, error) {
	var out directory.UserAccess
	err := q.db.QueryRow(ctx, "SELECT active,tenant_admin,platform_admin FROM users WHERE tenant_id=$1 AND id=$2", tenant, id).
		Scan(&out.Active, &out.TenantAdmin, &out.PlatformAdmin)
	return out, safe(err)
}

func (q queries) HasOtherActiveAdmin(ctx context.Context, tenant, user uuid.UUID) (bool, error) {
	var present bool
	err := q.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users
		WHERE tenant_id=$1 AND id<>$2 AND active AND (tenant_admin OR platform_admin))`, tenant, user).Scan(&present)
	return present, safe(err)
}

func (q queries) LoginTaken(ctx context.Context, login string, except uuid.UUID) (bool, error) {
	var taken bool
	err := q.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE canonical_username=$1 AND id<>$2)", login, except).Scan(&taken)
	return taken, safe(err)
}

func (q queries) CountUsers(ctx context.Context, tenant uuid.UUID, ids []uuid.UUID) (int, error) {
	var n int
	err := q.db.QueryRow(ctx, "SELECT count(*) FROM users WHERE tenant_id=$1 AND id=ANY($2)", tenant, ids).Scan(&n)
	return n, safe(err)
}

func (q queries) InsertUser(ctx context.Context, u directory.User, hash *string) error {
	_, err := q.db.Exec(ctx, `INSERT INTO users
		(id,tenant_id,domain_id,canonical_username,user_name,active,password_hash,external_id,profile)
		VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8)`, u.ID, u.TenantID, u.DomainID, u.UserName, u.Active, hash, u.ExternalID, u.Profile)
	return safe(err)
}

func (q queries) SaveUser(ctx context.Context, u directory.User, hash *string) error {
	return affected(q.db.Exec(ctx, `UPDATE users SET domain_id=$3,canonical_username=$4,user_name=$4,active=$5,
		password_hash=COALESCE($6,password_hash),external_id=$7,profile=$8,updated_at=statement_timestamp()
		WHERE tenant_id=$1 AND id=$2`, u.TenantID, u.ID, u.DomainID, u.UserName, u.Active, hash, u.ExternalID, u.Profile))
}

func (q queries) DeleteUser(ctx context.Context, tenant, id uuid.UUID) error {
	_, err := q.db.Exec(ctx, `UPDATE groups SET updated_at=statement_timestamp() WHERE tenant_id=$1 AND id IN (
		SELECT group_id FROM group_members WHERE tenant_id=$1 AND user_id=$2)`, tenant, id)
	if err != nil {
		return safe(err)
	}
	return affected(q.db.Exec(ctx, "DELETE FROM users WHERE tenant_id=$1 AND id=$2", tenant, id))
}

func (q queries) SetTenantAdmin(ctx context.Context, tenant, id uuid.UUID, grant bool) error {
	return affected(q.db.Exec(ctx, "UPDATE users SET tenant_admin=$3 WHERE tenant_id=$1 AND id=$2 AND NOT platform_admin", tenant, id, grant))
}
