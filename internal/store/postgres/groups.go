package postgres

import (
	"context"
	"slices"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const groupDocument = `
	jsonb_strip_nulls(jsonb_build_object(
		'schemas', jsonb_build_array('` + directory.GroupSchema + `'), 'id', g.id,
		'displayName', g.display_name, 'externalId', g.external_id,
		'members', (SELECT jsonb_agg(jsonb_build_object(
			'value', gm.user_id, '$ref', $2::text || '/Users/' || gm.user_id, 'type', 'User'
		) ORDER BY gm.user_id) FROM group_members gm WHERE gm.tenant_id=g.tenant_id AND gm.group_id=g.id),
		'meta', jsonb_build_object('resourceType', 'Group', 'created', g.created_at,
			'lastModified', g.updated_at, 'location', $2::text || '/Groups/' || g.id)))`

const groupSource = "SELECT g.id," + groupDocument + " AS doc FROM groups g WHERE g.tenant_id=$1"

func getGroup(ctx context.Context, db queryer, tenant, group uuid.UUID, base string) (directory.Document, error) {
	var doc directory.Document
	err := db.QueryRow(ctx, "SELECT "+groupDocument+" FROM groups g WHERE g.tenant_id=$1 AND g.id=$3", tenant, base, group).Scan(&doc)
	return doc, safe(err)
}

func (s *Store) FindGroup(ctx context.Context, tenant, group uuid.UUID) error {
	var exists int
	return safe(s.pool.QueryRow(ctx, "SELECT 1 FROM groups WHERE tenant_id=$1 AND id=$2", tenant, group).Scan(&exists))
}

func (s *Store) GetGroup(ctx context.Context, tenant, group uuid.UUID, base string) (directory.Document, error) {
	return getGroup(ctx, s.pool, tenant, group, base)
}

func (s *Store) ListGroups(ctx context.Context, tenant uuid.UUID, base string, q directory.Query) ([]directory.Document, int, error) {
	return s.list(ctx, tenant, base, q, groupSource)
}

func (s *Store) ListResources(ctx context.Context, tenant uuid.UUID, base string, q directory.Query) ([]directory.Document, int, error) {
	return s.list(ctx, tenant, base, q, userSource+" UNION ALL "+groupSource)
}

func groupEvent(p authn.Principal, id uuid.UUID, action string) audit.Event {
	return audit.Event{Actor: p.UserID, Tenant: p.TenantID, Target: id, TargetType: "Group", Action: action, Success: true}
}

func validateMembers(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, members []uuid.UUID) error {
	if len(members) == 0 {
		return nil
	}
	var existing int
	err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE tenant_id=$1 AND id=ANY($2)", tenant, members).Scan(&existing)
	if err != nil {
		return safe(err)
	}
	if existing != len(members) {
		return directory.ErrInvalid
	}
	return nil
}

func replaceMembers(ctx context.Context, tx pgx.Tx, tenant, group uuid.UUID, members []uuid.UUID, nameChanged bool) error {
	// Include unchanged members only when their derived group display name changed.
	_, err := tx.Exec(ctx, `UPDATE users u SET updated_at=statement_timestamp() WHERE u.tenant_id=$1
		AND (($4 AND u.id=ANY($3)) OR ((u.id=ANY($3)) <>
			EXISTS (SELECT 1 FROM group_members gm WHERE gm.tenant_id=u.tenant_id AND gm.user_id=u.id AND gm.group_id=$2)))`,
		tenant, group, members, nameChanged)
	if err != nil {
		return safe(err)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM group_members WHERE tenant_id=$1 AND group_id=$2 AND user_id<>ALL($3)`, tenant, group, members); err != nil {
		return safe(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO group_members (tenant_id,group_id,user_id)
		SELECT $1,$2,id FROM unnest($3::uuid[]) AS ids(id) ON CONFLICT DO NOTHING`, tenant, group, members)
	return safe(err)
}

func (s *Store) CreateGroup(ctx context.Context, p authn.Principal, base string, change directory.GroupChange) (directory.Document, error) {
	var doc directory.Document
	err := s.transact(ctx, func(tx pgx.Tx) error {
		kind, err := lockTenant(ctx, tx, p.TenantID)
		if err != nil {
			return err
		}
		if kind != "ordinary" {
			return directory.ErrForbidden
		}
		if err := validateMembers(ctx, tx, p.TenantID, change.Members); err != nil {
			return err
		}
		id := uuid.New()
		_, err = tx.Exec(ctx, "INSERT INTO groups(id,tenant_id,display_name,external_id) VALUES($1,$2,$3,$4)",
			id, p.TenantID, change.DisplayName, change.ExternalID)
		if err != nil {
			return safe(err)
		}
		if err := replaceMembers(ctx, tx, p.TenantID, id, change.Members, false); err != nil {
			return err
		}
		doc, err = getGroup(ctx, tx, p.TenantID, id, base)
		if err != nil {
			return err
		}
		return record(ctx, tx, groupEvent(p, id, "group.create"))
	})
	return doc, err
}

func (s *Store) UpdateGroup(ctx context.Context, p authn.Principal, id uuid.UUID, base string, edit func(directory.Document) (directory.GroupChange, error)) (directory.Document, error) {
	var doc directory.Document
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, p.TenantID); err != nil {
			return err
		}
		old, err := getGroup(ctx, tx, p.TenantID, id, base)
		if err != nil {
			return err
		}
		change, err := edit(old)
		if err != nil {
			return err
		}
		required := change.Members
		if change.ReferencedMembers != nil {
			required = change.ReferencedMembers
		}
		if err := validateMembers(ctx, tx, p.TenantID, required); err != nil {
			return err
		}
		nameChanged := directory.String(old, "displayName") != change.DisplayName
		current, assigned := old["externalId"].(string)
		externalChanged := assigned != (change.ExternalID != nil) || (assigned && current != *change.ExternalID)
		if nameChanged || externalChanged || membersChanged(old, change.Members) {
			if err := replaceMembers(ctx, tx, p.TenantID, id, change.Members, nameChanged); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE groups SET display_name=$3,external_id=$4,updated_at=statement_timestamp()
				WHERE tenant_id=$1 AND id=$2`, p.TenantID, id, change.DisplayName, change.ExternalID)
			if err != nil {
				return safe(err)
			}
			doc, err = getGroup(ctx, tx, p.TenantID, id, base)
			if err != nil {
				return err
			}
		} else {
			doc = old
		}
		return record(ctx, tx, groupEvent(p, id, "group.update"))
	})
	return doc, err
}

func membersChanged(before directory.Document, newIDs []uuid.UUID) bool {
	members, _ := before["members"].([]any)
	if len(members) != len(newIDs) {
		return true
	}
	next := make([]string, 0, len(newIDs))
	for _, id := range newIDs {
		next = append(next, id.String())
	}
	slices.SortFunc(next, strings.Compare)
	for i, item := range members {
		doc, _ := item.(map[string]any)
		if doc["value"] != next[i] {
			return true
		}
	}
	return false
}

func (s *Store) DeleteGroup(ctx context.Context, p authn.Principal, id uuid.UUID) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, p.TenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE users SET updated_at=statement_timestamp() WHERE tenant_id=$1 AND id IN (
			SELECT user_id FROM group_members WHERE tenant_id=$1 AND group_id=$2)`, p.TenantID, id)
		if err != nil {
			return safe(err)
		}
		tag, err := tx.Exec(ctx, "DELETE FROM groups WHERE tenant_id=$1 AND id=$2", p.TenantID, id)
		if err != nil {
			return safe(err)
		}
		if tag.RowsAffected() != 1 {
			return directory.ErrNotFound
		}
		return record(ctx, tx, groupEvent(p, id, "group.delete"))
	})
}
