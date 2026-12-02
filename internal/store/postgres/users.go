package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const userDocument = `
	u.profile || jsonb_strip_nulls(jsonb_build_object(
		'schemas', jsonb_build_array('` + directory.UserSchema + `','` + directory.TenantSchema + `'),
		'id', u.id, 'userName', u.user_name, 'active', u.active, 'externalId', u.external_id,
		'groups', (SELECT jsonb_agg(jsonb_build_object(
			'value', g.id, '$ref', $2::text || '/Groups/' || g.id, 'display', g.display_name, 'type', 'direct'
		) ORDER BY g.id) FROM group_members gm JOIN groups g
		ON g.tenant_id=gm.tenant_id AND g.id=gm.group_id WHERE gm.tenant_id=u.tenant_id AND gm.user_id=u.id),
		'` + directory.TenantSchema + `', jsonb_build_object('tenantId', u.tenant_id),
		'meta', jsonb_build_object('resourceType', 'User', 'created', u.created_at,
			'lastModified', u.updated_at, 'location', $2::text || '/Users/' || u.id)))`

const userSource = "SELECT u.id," + userDocument + " AS doc FROM users u WHERE u.tenant_id=$1"

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func getUser(ctx context.Context, db queryer, tenant, user uuid.UUID, base string) (directory.Document, error) {
	var result directory.Document
	err := db.QueryRow(ctx, `SELECT `+userDocument+` FROM users u WHERE u.tenant_id=$1 AND u.id=$3`, tenant, base, user).Scan(&result)
	return result, safe(err)
}

func (s *Store) FindUser(ctx context.Context, tenant, user uuid.UUID) error {
	var exists int
	return safe(s.pool.QueryRow(ctx, "SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2", tenant, user).Scan(&exists))
}

func (s *Store) GetUser(ctx context.Context, tenant, user uuid.UUID, base string) (directory.Document, error) {
	return getUser(ctx, s.pool, tenant, user, base)
}

func (s *Store) ListUsers(ctx context.Context, tenant uuid.UUID, base string, q directory.Query) ([]directory.Document, int, error) {
	return s.list(ctx, tenant, base, q, userSource)
}

func lockTenant(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (string, error) {
	var kind string
	err := tx.QueryRow(ctx, "SELECT kind FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&kind)
	return kind, safe(err)
}

func findDomain(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, domain string) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, "SELECT id FROM domains WHERE tenant_id=$1 AND canonical_name=$2", tenant, domain).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, directory.ErrInvalid
	}
	return id, safe(err)
}

func userEvent(p authn.Principal, id uuid.UUID, action string) audit.Event {
	return audit.Event{Actor: p.UserID, Tenant: p.TenantID, Target: id, Action: action, TargetType: "User", Success: true}
}

func (s *Store) transact(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return safe(err)
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return safe(tx.Commit(ctx))
}

func (s *Store) CreateUser(ctx context.Context, p authn.Principal, base string, change directory.UserChange) (directory.Document, error) {
	var doc directory.Document
	err := s.transact(ctx, func(tx pgx.Tx) error {
		kind, err := lockTenant(ctx, tx, p.TenantID)
		if err != nil {
			return err
		}
		if kind != "ordinary" {
			return directory.ErrForbidden
		}
		domain, err := findDomain(ctx, tx, p.TenantID, change.Domain)
		if err != nil {
			return err
		}
		id := uuid.New()
		_, err = tx.Exec(ctx, `INSERT INTO users
			(id,tenant_id,domain_id,canonical_username,user_name,active,password_hash,external_id,profile)
			VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8)`, id, p.TenantID, domain, change.Login, change.Active,
			change.Password, change.ExternalID, change.Profile)
		if err != nil {
			return safe(err)
		}
		doc, err = getUser(ctx, tx, p.TenantID, id, base)
		if err != nil {
			return err
		}
		return record(ctx, tx, userEvent(p, id, "user.create"))
	})
	return doc, err
}

func (s *Store) UpdateUser(ctx context.Context, p authn.Principal, id uuid.UUID, base string, edit func(directory.Document) (directory.UserChange, error)) (directory.Document, error) {
	var doc directory.Document
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, p.TenantID); err != nil {
			return err
		}
		before, err := getUser(ctx, tx, p.TenantID, id, base)
		if err != nil {
			return err
		}
		change, err := edit(before)
		if err != nil {
			return err
		}
		active, _ := before["active"].(bool)
		if change.Active != nil && active && !*change.Active {
			if err := protectAdmin(ctx, tx, p.TenantID, id); err != nil {
				return err
			}
		}
		var domain uuid.UUID
		if change.Login != directory.String(before, "userName") {
			domain, err = findDomain(ctx, tx, p.TenantID, change.Domain)
			if err != nil {
				return err
			}
		}
		if change.Active != nil && *change.Active && !active && change.Password == nil {
			var hasPassword bool
			err := tx.QueryRow(ctx, "SELECT password_hash IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2", p.TenantID, id).Scan(&hasPassword)
			if err != nil {
				return safe(err)
			}
			if !hasPassword {
				return authn.ErrPassword
			}
		}
		if !userChanged(before, change) {
			doc = before
			return record(ctx, tx, userEvent(p, id, "user.update"))
		}
		_, err = tx.Exec(ctx, `UPDATE users SET domain_id=COALESCE($3,domain_id),
			canonical_username=$4,user_name=$4,active=COALESCE($5,active),password_hash=COALESCE($6,password_hash),
			external_id=$7,profile=$8,updated_at=statement_timestamp() WHERE tenant_id=$1 AND id=$2`,
			p.TenantID, id, uuidOrNull(domain), change.Login, change.Active, change.Password, change.ExternalID, change.Profile)
		if err != nil {
			return safe(err)
		}
		doc, err = getUser(ctx, tx, p.TenantID, id, base)
		if err != nil {
			return err
		}
		return record(ctx, tx, userEvent(p, id, "user.update"))
	})
	return doc, err
}

func userChanged(before directory.Document, change directory.UserChange) bool {
	if change.Login != directory.String(before, "userName") || change.Password != nil ||
		(change.Active != nil && *change.Active != before["active"]) {
		return true
	}
	if current, assigned := before["externalId"].(string); assigned != (change.ExternalID != nil) ||
		(assigned && current != *change.ExternalID) {
		return true
	}
	profile := make(directory.Document)
	for key, value := range before {
		switch key {
		case "id", "userName", "active", "externalId", "schemas", "meta", "groups", directory.TenantSchema:
		default:
			profile[key] = value
		}
	}
	a, _ := json.Marshal(profile)
	b, _ := json.Marshal(change.Profile)
	return string(a) != string(b)
}

func protectAdmin(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) error {
	var final bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users
		WHERE tenant_id=$1 AND id=$2 AND active AND (tenant_admin OR platform_admin))
		AND NOT EXISTS (SELECT 1 FROM users
		WHERE tenant_id=$1 AND id<>$2 AND active AND (tenant_admin OR platform_admin))`, tenant, user).Scan(&final)
	if err != nil {
		return safe(err)
	}
	if final {
		return directory.ErrState
	}
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, p authn.Principal, id uuid.UUID) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, p.TenantID); err != nil {
			return err
		}
		if err := protectAdmin(ctx, tx, p.TenantID, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE groups SET updated_at=statement_timestamp() WHERE tenant_id=$1 AND id IN (
			SELECT group_id FROM group_members WHERE tenant_id=$1 AND user_id=$2)`, p.TenantID, id)
		if err != nil {
			return safe(err)
		}
		tag, err := tx.Exec(ctx, "DELETE FROM users WHERE tenant_id=$1 AND id=$2", p.TenantID, id)
		if err != nil {
			return safe(err)
		}
		if tag.RowsAffected() != 1 {
			return directory.ErrNotFound
		}
		return record(ctx, tx, userEvent(p, id, "user.delete"))
	})
}
