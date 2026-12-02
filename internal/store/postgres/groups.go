package postgres

import (
	"context"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const groupColumns = `g.xmin::text,g.id,g.tenant_id,g.display_name,g.external_id,g.created_at,g.updated_at,ARRAY(
	SELECT gm.user_id FROM group_members gm WHERE gm.tenant_id=g.tenant_id AND gm.group_id=g.id ORDER BY gm.user_id)`

func scanGroup(row pgx.CollectableRow) (directory.Group, error) {
	return readGroup(row)
}

func readGroup(row scanner) (directory.Group, error) {
	var g directory.Group
	err := row.Scan(&g.Revision, &g.ID, &g.TenantID, &g.DisplayName, &g.ExternalID, &g.Created, &g.Modified, &g.Members)
	return g, err
}

func (q queries) Group(ctx context.Context, tenant, id uuid.UUID) (directory.Group, error) {
	g, err := readGroup(q.db.QueryRow(ctx, "SELECT "+groupColumns+" FROM groups g WHERE g.tenant_id=$1 AND g.id=$2", tenant, id))
	return g, safe(err)
}

func (q queries) GroupExists(ctx context.Context, tenant, id uuid.UUID) error {
	var n int
	return safe(q.db.QueryRow(ctx, "SELECT 1 FROM groups WHERE tenant_id=$1 AND id=$2", tenant, id).Scan(&n))
}

func (q queries) replaceMembers(ctx context.Context, g directory.Group, nameChanged bool) error {
	_, err := q.db.Exec(ctx, `UPDATE users u SET updated_at=statement_timestamp() WHERE u.tenant_id=$1
		AND (($4 AND u.id=ANY($3)) OR ((u.id=ANY($3)) <>
			EXISTS (SELECT 1 FROM group_members gm WHERE gm.tenant_id=u.tenant_id AND gm.user_id=u.id AND gm.group_id=$2)))`,
		g.TenantID, g.ID, g.Members, nameChanged)
	if err != nil {
		return safe(err)
	}
	if _, err = q.db.Exec(ctx, "DELETE FROM group_members WHERE tenant_id=$1 AND group_id=$2 AND user_id<>ALL($3)", g.TenantID, g.ID, g.Members); err != nil {
		return safe(err)
	}
	_, err = q.db.Exec(ctx, `INSERT INTO group_members (tenant_id,group_id,user_id)
		SELECT $1,$2,id FROM unnest($3::uuid[]) AS ids(id) ON CONFLICT DO NOTHING`, g.TenantID, g.ID, g.Members)
	return safe(err)
}

func (q queries) InsertGroup(ctx context.Context, g directory.Group) error {
	_, err := q.db.Exec(ctx, "INSERT INTO groups(id,tenant_id,display_name,external_id) VALUES($1,$2,$3,$4)", g.ID, g.TenantID, g.DisplayName, g.ExternalID)
	if err != nil {
		return safe(err)
	}
	return q.replaceMembers(ctx, g, false)
}

func (q queries) SaveGroup(ctx context.Context, g directory.Group, nameChanged bool) error {
	if err := affected(q.db.Exec(ctx, `UPDATE groups SET display_name=$3,external_id=$4,updated_at=statement_timestamp()
		WHERE tenant_id=$1 AND id=$2`, g.TenantID, g.ID, g.DisplayName, g.ExternalID)); err != nil {
		return err
	}
	return q.replaceMembers(ctx, g, nameChanged)
}

func (q queries) DeleteGroup(ctx context.Context, tenant, id uuid.UUID) error {
	_, err := q.db.Exec(ctx, `UPDATE users SET updated_at=statement_timestamp() WHERE tenant_id=$1 AND id IN (
		SELECT user_id FROM group_members WHERE tenant_id=$1 AND group_id=$2)`, tenant, id)
	if err != nil {
		return safe(err)
	}
	return affected(q.db.Exec(ctx, "DELETE FROM groups WHERE tenant_id=$1 AND id=$2", tenant, id))
}
