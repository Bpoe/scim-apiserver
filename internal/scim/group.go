package scim

import (
	"net/http"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/authz"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

func groupReplacement(body directory.Document) (directory.Document, error) {
	if err := takeSchemas(body, groupSchema.id, ""); err != nil {
		return nil, err
	}
	return objectFields(body, groupSchema.attrs, true)
}

func groupChange(writable directory.Document) (directory.GroupChange, error) {
	change := directory.GroupChange{DisplayName: directory.String(writable, "displayName"), Members: []uuid.UUID{}}
	if !directory.ValidName(change.DisplayName) {
		return change, invalidValue("A valid displayName is required.")
	}
	if value, ok := writable["externalId"].(string); ok {
		change.ExternalID = &value
	}
	members, err := memberIDs(writable["members"])
	change.Members = members
	return change, err
}

func memberIDs(raw any) ([]uuid.UUID, error) {
	values, _ := raw.([]any)
	members := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]bool, len(values))
	for _, value := range values {
		obj, _ := bodyObject(value)
		raw := directory.String(obj, "value")
		id, err := uuid.Parse(raw)
		typ, assigned := obj["type"].(string)
		if err != nil || len(raw) != 36 || id == uuid.Nil || assigned && !strings.EqualFold(typ, "User") {
			return nil, invalidValue("Group members must be local user IDs.")
		}
		if !seen[id] {
			seen[id] = true
			members = append(members, id)
		}
	}
	return members, nil
}

func stringValue(v any) string { s, _ := v.(string); return s }

func (h Handler) groups(w http.ResponseWriter, r *http.Request, id string) {
	switch id {
	case ".search":
		h.searchResources(w, r, groupSchema, true)
		return
	case "":
		switch r.Method {
		case http.MethodGet:
			h.searchResources(w, r, groupSchema, false)
		case http.MethodPost:
			h.changeGroup(w, r, uuid.Nil)
		default:
			httpapi.Allow(w, r, "GET, POST")
		}
		return
	}
	group, err := uuid.Parse(id)
	if err != nil || len(id) != 36 || group == uuid.Nil {
		writeError(w, directory.ErrNotFound)
		return
	}
	p := authn.FromContext(r.Context())
	switch r.Method {
	case http.MethodGet:
		if err := h.Groups.FindGroup(r.Context(), p.TenantID, group); err != nil {
			writeError(w, err)
			return
		}
		if !authz.ManageDirectory(p) {
			writeError(w, directory.ErrForbidden)
			return
		}
		params, err := resourceProjection(r)
		if err != nil {
			writeError(w, err)
			return
		}
		doc, err := h.Groups.GetGroup(r.Context(), p.TenantID, group, h.BaseURL)
		if err != nil {
			writeError(w, err)
			return
		}
		respond(w, doc, groupSchema, params, http.StatusOK)
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		h.changeGroup(w, r, group)
	default:
		httpapi.Allow(w, r, "GET, PUT, PATCH, DELETE")
	}
}

func (h Handler) changeGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	action := "group.update"
	if r.Method == http.MethodPost {
		action = "group.create"
	}
	if r.Method == http.MethodDelete {
		action = "group.delete"
	}
	event := audit.Event{Actor: p.UserID, Tenant: p.TenantID, Action: action, TargetType: "Group"}
	fail := func(err error) { h.failedMutation(w, r, event, err) }
	if id != uuid.Nil {
		if err := h.Groups.FindGroup(ctx, p.TenantID, id); err != nil {
			fail(err)
			return
		}
		event.Target = id
	}
	if !authz.ManageDirectory(p) {
		fail(directory.ErrForbidden)
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.Groups.DeleteGroup(ctx, p, id); err != nil {
			fail(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	params, err := resourceProjection(r)
	if err != nil {
		fail(err)
		return
	}
	body, err := httpapi.Object(w, r)
	if err != nil {
		fail(err)
		return
	}

	var doc directory.Document
	status := http.StatusOK
	if r.Method == http.MethodPatch {
		ops, err := operations(body)
		if err != nil {
			fail(err)
			return
		}
		doc, err = h.Groups.UpdateGroup(ctx, p, id, h.BaseURL, func(before directory.Document) (directory.GroupChange, error) {
			references := make(map[uuid.UUID]bool)
			next, err := applyPatch(groupSchema, before, ops, func(a attribute, _, after any) error {
				if a.Required && !directory.ValidName(stringValue(after)) {
					return invalidValue("A valid displayName is required.")
				}
				if a.Name == "members" {
					ids, err := memberIDs(after)
					if err != nil {
						return err
					}
					for _, id := range ids {
						references[id] = true
					}
				}
				return nil
			})
			if err != nil {
				return directory.GroupChange{}, err
			}
			change, err := groupChange(next)
			for id := range references {
				change.ReferencedMembers = append(change.ReferencedMembers, id)
			}
			return change, err
		})
		if err != nil {
			fail(err)
			return
		}
	} else {
		next, err := groupReplacement(body)
		if err != nil {
			fail(err)
			return
		}
		change, err := groupChange(next)
		if err != nil {
			fail(err)
			return
		}
		if r.Method == http.MethodPost {
			doc, err = h.Groups.CreateGroup(ctx, p, h.BaseURL, change)
			status = http.StatusCreated
		} else {
			doc, err = h.Groups.UpdateGroup(ctx, p, id, h.BaseURL, func(directory.Document) (directory.GroupChange, error) { return change, nil })
		}
		if err != nil {
			fail(err)
			return
		}
	}
	respond(w, doc, groupSchema, params, status)
}
