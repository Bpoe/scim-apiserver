package postgres

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type filterSQL struct {
	args    []any
	aliases int
}

func (b *filterSQL) param(value any, cast string) string {
	b.args = append(b.args, value)
	return "$" + strconv.Itoa(len(b.args)) + "::" + cast
}

func (b *filterSQL) predicate(f *directory.Filter, doc string) string {
	if f == nil {
		return "TRUE"
	}
	switch f.Op {
	case "and":
		return "(" + b.predicate(f.Left, doc) + " AND " + b.predicate(f.Right, doc) + ")"
	case "or":
		return "(" + b.predicate(f.Left, doc) + " OR " + b.predicate(f.Right, doc) + ")"
	case "not":
		return "(NOT " + b.predicate(f.Left, doc) + ")"
	}
	return b.path(f, doc, 0)
}

// A path can traverse arrays of complex values. One element must satisfy the
// complete predicate inside a value path.
func (b *filterSQL) path(f *directory.Filter, doc string, depth int) string {
	value := "(" + doc + " -> " + b.param(f.Path[depth], "text") + ")"
	if depth == 0 && f.Resource != "" {
		value = "(CASE WHEN " + doc + "->'meta'->>'resourceType' = " + b.param(f.Resource, "text") + " THEN " + value + " END)"
	}
	b.aliases++
	number := strconv.Itoa(b.aliases)
	alias := "v" + number + ".val"
	condition := ""
	switch {
	case depth+1 < len(f.Path):
		condition = b.path(f, alias, depth+1)
	case f.Op == "value":
		condition = b.predicate(f.Left, alias)
	default:
		condition = b.compare(f, alias)
	}
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM jsonb_array_elements(CASE jsonb_typeof(%[1]s)
		WHEN 'array' THEN %[1]s ELSE jsonb_build_array(%[1]s) END) AS v%[2]s(val) WHERE %[3]s)`,
		value, number, condition)
}

func (b *filterSQL) compare(f *directory.Filter, value string) string {
	if f.Op == "pr" {
		return value + ` NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb)`
	}
	if f.Value == nil {
		if f.Op == "eq" {
			return value + " = 'null'::jsonb"
		}
		return value + " <> 'null'::jsonb AND " + value + " IS NOT NULL"
	}
	left := "(" + value + " #>> '{}')"
	cast := "text"
	switch f.Kind {
	case "dateTime":
		cast = "timestamptz"
	case "boolean":
		cast = "boolean"
	}
	right := b.param(f.Value, cast)
	if cast != "text" {
		left += "::" + cast
	} else if !f.CaseExact {
		left = `lower(` + left + ` COLLATE pg_catalog."und-x-icu") COLLATE "C"`
		right = `lower(` + right + ` COLLATE pg_catalog."und-x-icu") COLLATE "C"`
	} else {
		left += ` COLLATE "C"`
	}
	switch f.Op {
	case "co":
		return "strpos(" + left + ", " + right + ") > 0"
	case "sw":
		return "left(" + left + ", length(" + right + ")) = " + right
	case "ew":
		return "right(" + left + ", length(" + right + ")) = " + right
	default:
		operator := map[string]string{"eq": "=", "ne": "<>", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}[f.Op]
		return left + " " + operator + " " + right
	}
}

func (s *Store) list(ctx context.Context, tenant uuid.UUID, base string, query directory.Query, source string) ([]directory.Document, int, error) {
	docs := make([]directory.Document, 0)
	var total int
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		b := filterSQL{args: []any{tenant, base}}
		matches := " FROM (" + source + ") AS resources WHERE " + b.predicate(query.Filter, "doc")
		if err := tx.QueryRow(ctx, "SELECT count(*)"+matches, b.args...).Scan(&total); err != nil {
			return safe(err)
		}
		if query.Count == 0 || query.Start > total {
			return nil
		}
		limit, offset := b.param(query.Count, "int"), b.param(query.Start-1, "int")
		rows, err := tx.Query(ctx, "SELECT doc"+matches+" ORDER BY id, doc->'meta'->>'resourceType' LIMIT "+limit+" OFFSET "+offset, b.args...)
		if err != nil {
			return safe(err)
		}
		docs, err = pgx.CollectRows(rows, pgx.RowTo[directory.Document])
		return safe(err)
	})
	return docs, total, err
}
