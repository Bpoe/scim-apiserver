package postgres

import (
	"context"
	"strconv"
	"strings"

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
	case "true":
		return "TRUE"
	case "false":
		return "FALSE"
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
func (b *filterSQL) path(f *directory.Filter, data string, depth int) string {
	value := "(" + data + " -> " + b.param(f.Path[depth], "text") + ")"
	check := func(part string) string {
		switch {
		case depth+1 < len(f.Path):
			return b.path(f, part, depth+1)
		case f.Op == "value":
			return b.predicate(f.Left, part)
		default:
			return "(" + b.compare(f, part) + ") IS TRUE"
		}
	}
	if depth >= len(f.Many) || !f.Many[depth] {
		return check("COALESCE(" + value + ",'null'::jsonb)")
	}
	b.aliases++
	name := "v" + strconv.Itoa(b.aliases)
	elements := "CASE WHEN jsonb_typeof(" + value + ")='array' THEN " + value + " ELSE '[]'::jsonb END"
	return "EXISTS (SELECT 1 FROM jsonb_array_elements(" + elements + ") AS " + name + "(val) WHERE " + check(name+".val") + ")"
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

// Comparison data contains directory fields and persisted profile keys only.
const userFilterData = `jsonb_build_object('id',u.id,'tenant',u.tenant_id,'login',u.user_name,'active',u.active,
	'external',u.external_id,'created',u.created_at,'modified',u.updated_at,'profile',u.profile)`

const groupFilterData = `jsonb_build_object('id',g.id,'tenant',g.tenant_id,'name',g.display_name,'external',g.external_id,
	'created',g.created_at,'modified',g.updated_at)`

const memberFilterData = `(SELECT jsonb_agg(jsonb_build_object('id',gm.user_id))
	FROM group_members gm WHERE gm.tenant_id=g.tenant_id AND gm.group_id=g.id)`

func usesField(f *directory.Filter, field string) bool {
	if f == nil {
		return false
	}
	switch f.Op {
	case "and", "or":
		return usesField(f.Left, field) || usesField(f.Right, field)
	case "not":
		return usesField(f.Left, field)
	}
	return len(f.Path) > 0 && f.Path[0] == field
}

type entryID struct {
	ID   uuid.UUID
	User bool
}

func (s *Store) Search(ctx context.Context, tenant uuid.UUID, q directory.Query) ([]directory.Entry, int, error) {
	var entries []directory.Entry
	var total int
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		b := filterSQL{args: []any{tenant}}
		var sets []string
		if q.Users {
			data := userFilterData
			if usesField(q.UserFilter, "group") {
				data = "(" + data + " || jsonb_build_object('group'," + groupRefs + "))"
			}
			sets = append(sets, "SELECT u.id,true AS is_user FROM users u WHERE u.tenant_id=$1 AND "+b.predicate(q.UserFilter, data))
		}
		if q.Groups {
			data := groupFilterData
			if usesField(q.GroupFilter, "member") {
				data = "(" + data + " || jsonb_build_object('member'," + memberFilterData + "))"
			}
			sets = append(sets, "SELECT g.id,false AS is_user FROM groups g WHERE g.tenant_id=$1 AND "+b.predicate(q.GroupFilter, data))
		}
		from := " FROM (" + strings.Join(sets, " UNION ALL ") + ") AS matches"
		if err := tx.QueryRow(ctx, "SELECT count(*)"+from, b.args...).Scan(&total); err != nil {
			return safe(err)
		}
		if q.Count == 0 || q.Start > total {
			return nil
		}
		limit, offset := b.param(q.Count, "int"), b.param(q.Start-1, "int")
		ids, err := collect(ctx, tx, "SELECT id,is_user"+from+" ORDER BY id,is_user LIMIT "+limit+" OFFSET "+offset,
			pgx.RowToStructByPos[entryID], b.args...)
		if err != nil {
			return err
		}
		var userIDs, groupIDs []uuid.UUID
		for _, id := range ids {
			if id.User {
				userIDs = append(userIDs, id.ID)
			} else {
				groupIDs = append(groupIDs, id.ID)
			}
		}
		users := make(map[uuid.UUID]*directory.User, len(userIDs))
		if len(userIDs) > 0 {
			rows, err := collect(ctx, tx, "SELECT "+userColumns+" FROM users u WHERE u.tenant_id=$1 AND u.id=ANY($2)", scanUser, tenant, userIDs)
			if err != nil {
				return err
			}
			for _, u := range rows {
				users[u.ID] = &u
			}
		}
		groups := make(map[uuid.UUID]*directory.Group, len(groupIDs))
		if len(groupIDs) > 0 {
			rows, err := collect(ctx, tx, "SELECT "+groupColumns+" FROM groups g WHERE g.tenant_id=$1 AND g.id=ANY($2)", scanGroup, tenant, groupIDs)
			if err != nil {
				return err
			}
			for _, g := range rows {
				groups[g.ID] = &g
			}
		}
		for _, id := range ids {
			var e directory.Entry
			if id.User {
				e.User = users[id.ID]
			} else {
				e.Group = groups[id.ID]
			}
			entries = append(entries, e)
		}
		return nil
	})
	return entries, total, err
}
