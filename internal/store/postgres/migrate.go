package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"

	"github.com/Bpoe/scim-apiserver/migrations"
	"github.com/jackc/pgx/v5"
)

const migrateLock int64 = 835672391
const bootstrapLock int64 = 835672392

func (s *Store) Migrate(ctx context.Context) error {
	return s.migrations(ctx, true)
}

func (s *Store) CheckSchema(ctx context.Context) error {
	return s.migrations(ctx, false)
}

func (s *Store) migrations(ctx context.Context, apply bool) error {
	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		return err
	}
	options := pgx.TxOptions{}
	if !apply {
		options.AccessMode = pgx.ReadOnly
	}
	return pgx.BeginTxFunc(ctx, s.pool, options, func(tx pgx.Tx) error {
		var supported bool
		err := tx.QueryRow(ctx, `SELECT current_setting('server_encoding')='UTF8' AND
			to_regcollation('pg_catalog."und-x-icu"') IS NOT NULL`).Scan(&supported)
		if err != nil || !supported {
			return errors.New("PostgreSQL must provide UTF-8 and the und-x-icu collation")
		}
		if apply {
			_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrateLock)
			if err != nil {
				return safe(err)
			}
			_, err = tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, checksum text NOT NULL)")
			if err != nil {
				return safe(err)
			}
		}
		rows, err := tx.Query(ctx, "SELECT version, checksum FROM schema_migrations")
		if err != nil {
			return errors.New("cannot read schema migrations")
		}
		applied, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ Version, Checksum string }])
		if err != nil {
			return errors.New("cannot read schema migrations")
		}
		known := make(map[string]string, len(applied))
		for _, row := range applied {
			known[row.Version] = row.Checksum
		}
		for _, entry := range entries {
			name := entry.Name()
			body, err := migrations.Files.ReadFile(name)
			if err != nil {
				return err
			}
			checksum := fmt.Sprintf("%x", sha256.Sum256(body))
			if old, exists := known[name]; exists {
				if old != checksum {
					return fmt.Errorf("migration checksum mismatch for %s", name)
				}
				delete(known, name)
				continue
			}
			if !apply {
				return fmt.Errorf("database requires migration %s", name)
			}
			if _, err := tx.Exec(ctx, string(body), pgx.QueryExecModeSimpleProtocol); err != nil {
				return fmt.Errorf("%s: %w", name, safe(err))
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations VALUES ($1, $2)", name, checksum); err != nil {
				return safe(err)
			}
		}
		if len(known) != 0 {
			return errors.New("database has migrations unknown to this executable")
		}
		return nil
	})
}
