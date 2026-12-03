package directory

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

func (s Service) Group(ctx context.Context, p authn.Principal, id uuid.UUID) (Group, error) {
	if !authorized(p, self) {
		return Group{}, ErrForbidden
	}
	if !authorized(p, tenantAdmin) {
		if err := s.Repo.GroupExists(ctx, p.TenantID, id); err != nil {
			return Group{}, err
		}
		return Group{}, ErrForbidden
	}
	return s.Repo.Group(ctx, p.TenantID, id)
}

func groupState(g Group, c GroupChange) (Group, error) {
	if !validName(c.DisplayName) || c.ExternalID != nil && !validString(*c.ExternalID) {
		return g, ErrInvalid
	}
	g.DisplayName, g.ExternalID = c.DisplayName, copyString(c.ExternalID)
	g.Members = make([]uuid.UUID, 0, min(len(c.Members), MaxGroupMembers))
	seen := make(map[uuid.UUID]bool)
	for _, id := range c.Members {
		if id == uuid.Nil {
			return g, ErrInvalid
		}
		if !seen[id] {
			if len(g.Members) == MaxGroupMembers {
				return g, ErrInvalid
			}
			seen[id] = true
			g.Members = append(g.Members, id)
		}
	}
	slices.SortFunc(g.Members, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return g, nil
}

func validateMembers(ctx context.Context, tx Tx, tenant uuid.UUID, members []uuid.UUID) error {
	if len(members) == 0 {
		return nil
	}
	n, err := tx.CountUsers(ctx, tenant, members)
	if err != nil {
		return err
	}
	if n != len(members) {
		return ErrInvalid
	}
	return nil
}

func (s Service) CreateGroup(ctx context.Context, p authn.Principal, change GroupChange) (Group, error) {
	e := event(p, p.TenantID, uuid.Nil, "group.create", "Group")
	if !authorized(p, tenantAdmin) {
		return Group{}, s.failed(ctx, e, ErrForbidden)
	}
	next, err := groupState(Group{ID: uuid.New(), TenantID: p.TenantID}, change)
	if err != nil {
		return Group{}, s.failed(ctx, e, err)
	}
	var result Group
	err = s.transaction(ctx, &e, func(tx Tx) error {
		if _, err := lockOrdinary(ctx, tx, p.TenantID); err != nil {
			return err
		}
		if err := validateMembers(ctx, tx, p.TenantID, next.Members); err != nil {
			return err
		}
		if err := tx.InsertGroup(ctx, next); err != nil {
			return err
		}
		result, err = tx.Group(ctx, p.TenantID, next.ID)
		if err == nil {
			e.Target = next.ID
		}
		return err
	})
	return result, s.failed(ctx, e, err)
}

type GroupEditor func(Group, func(GroupChange) error) error

func (s Service) ReplaceGroup(ctx context.Context, p authn.Principal, id uuid.UUID, change GroupChange) (Group, error) {
	return s.EditGroup(ctx, p, id, func(_ Group, emit func(GroupChange) error) error { return emit(change) })
}

func (s Service) EditGroup(ctx context.Context, p authn.Principal, id uuid.UUID, edit GroupEditor) (Group, error) {
	e := event(p, p.TenantID, uuid.Nil, "group.update", "Group")
	for range 4 {
		before, err := s.Group(ctx, p, id)
		if err != nil {
			return Group{}, s.failed(ctx, e, err)
		}
		e.Target = id
		next := before
		seen := make(map[uuid.UUID]bool)
		input := before
		input.ExternalID = copyString(before.ExternalID)
		input.Members = slices.Clone(before.Members)
		var validationErr error
		err = edit(input, func(change GroupChange) error {
			if validationErr != nil {
				return validationErr
			}
			candidate, err := groupState(next, change)
			if err != nil {
				validationErr = err
				return err
			}
			for _, member := range candidate.Members {
				seen[member] = true
			}
			next = candidate
			return nil
		})
		if validationErr != nil {
			return Group{}, s.failed(ctx, e, validationErr)
		}
		if err != nil {
			return Group{}, s.failed(ctx, e, err)
		}
		ids := make([]uuid.UUID, 0, len(seen))
		for member := range seen {
			ids = append(ids, member)
		}
		var result Group
		err = s.transaction(ctx, &e, func(tx Tx) error {
			if _, err := tx.LockTenant(ctx, p.TenantID); err != nil {
				return err
			}
			current, err := tx.Group(ctx, p.TenantID, id)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(current, before) {
				return ErrStale
			}
			if err := validateMembers(ctx, tx, p.TenantID, ids); err != nil {
				return err
			}
			if reflect.DeepEqual(current, next) {
				result = current
				return nil
			}
			if err := tx.SaveGroup(ctx, next, current.DisplayName != next.DisplayName); err != nil {
				return err
			}
			result, err = tx.Group(ctx, p.TenantID, id)
			return err
		})
		if errors.Is(err, ErrStale) {
			continue
		}
		return result, s.failed(ctx, e, err)
	}
	return Group{}, s.failed(ctx, e, ErrState)
}

func (s Service) DeleteGroup(ctx context.Context, p authn.Principal, id uuid.UUID) error {
	e := event(p, p.TenantID, uuid.Nil, "group.delete", "Group")
	if _, err := s.Group(ctx, p, id); err != nil {
		return s.failed(ctx, e, err)
	}
	e.Target = id
	err := s.transaction(ctx, &e, func(tx Tx) error {
		if _, err := tx.LockTenant(ctx, p.TenantID); err != nil {
			return err
		}
		return tx.DeleteGroup(ctx, p.TenantID, id)
	})
	return s.failed(ctx, e, err)
}
