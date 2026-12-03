package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (q queries) LockBootstrap(ctx context.Context) error {
	_, err := q.db.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLock)
	return safe(err)
}

func (q queries) OperatorID(ctx context.Context, tenant uuid.UUID, login string) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.db.QueryRow(ctx, `SELECT id FROM users WHERE tenant_id=$1
		AND canonical_username=$2 AND platform_admin`, tenant, login).Scan(&id)
	return id, safe(err)
}

func (q queries) ResetOperator(ctx context.Context, tenant, user uuid.UUID, hash string) error {
	return affected(q.db.Exec(ctx, `UPDATE users SET password_hash=$3,active=true,updated_at=statement_timestamp()
		WHERE tenant_id=$1 AND id=$2 AND platform_admin`, tenant, user, hash))
}

func (s *Store) PruneAudit(ctx context.Context, cutoff time.Time) (int64, error) {
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, `DELETE FROM audit_events WHERE id IN (
			SELECT id FROM audit_events WHERE occurred_at < $1 ORDER BY occurred_at LIMIT 5000)`, cutoff)
		if err != nil {
			return total, safe(err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < 5000 {
			return total, nil
		}
	}
}

// GrantRuntime applies the minimum privileges used by the serving process.
// The caller is the migration owner and must create the runtime role first.
func (s *Store) GrantRuntime(ctx context.Context, name string) error {
	role := pgx.Identifier{name}.Sanitize()
	grants := []string{
		"USAGE ON SCHEMA public",
		"SELECT ON schema_migrations",
		"SELECT, DELETE ON tenants, domains, users, groups",
		"INSERT (id,name), UPDATE (name,active,updated_at) ON tenants",
		"INSERT (id,tenant_id,canonical_name) ON domains",
		"INSERT (id,tenant_id,domain_id,canonical_username,user_name,active,password_hash,tenant_admin,external_id,profile), " +
			"UPDATE (domain_id,canonical_username,user_name,active,password_hash,tenant_admin,external_id,profile,updated_at) ON users",
		"INSERT, UPDATE ON groups",
		"SELECT, INSERT, DELETE ON group_members",
		"INSERT, DELETE, SELECT (id,occurred_at) ON audit_events",
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		for _, grant := range grants {
			if _, err := tx.Exec(ctx, "GRANT "+grant+" TO "+role); err != nil {
				return safe(err)
			}
		}
		return nil
	})
}
