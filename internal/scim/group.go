package scim

import (
	"net/http"
	"strings"
	"sync"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

func (h handler) groupDocument(g directory.Group) document {
	out := document{"schemas": []string{GroupSchema}, "id": g.ID.String(), "displayName": g.DisplayName,
		"meta": metadata("Group", h.BaseURL+"/Groups/"+g.ID.String(), g.Created, g.Modified)}
	if g.ExternalID != nil {
		out["externalId"] = *g.ExternalID
	}
	if len(g.Members) > 0 {
		members := make([]any, 0, len(g.Members))
		for _, m := range g.Members {
			members = append(members, document{"value": m.String(), "type": "User", "$ref": h.BaseURL + "/Users/" + m.String()})
		}
		out["members"] = members
	}
	return out
}

func groupReplacement(body document) (document, error) {
	if err := takeSchemas(body, GroupSchema, ""); err != nil {
		return nil, err
	}
	return objectFields(body, groupSchema.attrs, true)
}

func groupChange(doc document) (directory.GroupChange, error) {
	change := directory.GroupChange{DisplayName: stringAttr(doc, "displayName")}
	if id, ok := doc["externalId"].(string); ok {
		change.ExternalID = &id
	}
	values, _ := doc["members"].([]any)
	for _, value := range values {
		obj, _ := bodyObject(value)
		raw := stringAttr(obj, "value")
		id, err := uuid.Parse(raw)
		typ, assigned := obj["type"].(string)
		if err != nil || len(raw) != 36 || id == uuid.Nil || assigned && !strings.EqualFold(typ, "User") {
			return change, invalidValue("Group members must be local user IDs.")
		}
		change.Members = append(change.Members, id)
	}
	return change, nil
}

func (h handler) getGroup(w http.ResponseWriter, r *http.Request, group uuid.UUID) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	g, err := h.Directory.Group(ctx, p, group)
	if err != nil {
		writeError(w, err)
		return
	}
	params, err := resourceProjection(r)
	if err != nil {
		writeError(w, err)
		return
	}
	respond(w, h.groupDocument(g), groupSchema, params, http.StatusOK)
}

func (h handler) deleteGroup(w http.ResponseWriter, r *http.Request, group uuid.UUID) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	if _, err := h.Directory.Group(ctx, p, group); err != nil {
		writeError(w, h.Directory.Reject(ctx, p, "group.delete", "Group", err))
		return
	}
	if _, err := resourceProjection(r); err != nil {
		writeError(w, h.Directory.Reject(ctx, p, "group.delete", "Group", err))
		return
	}
	if err := h.Directory.DeleteGroup(ctx, p, group); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h handler) createGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	fail := func(err error) { writeError(w, h.Directory.Reject(ctx, p, "group.create", "Group", err)) }
	if err := h.Directory.RequireTenantAdmin(p); err != nil {
		fail(err)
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
	body, err = groupReplacement(body)
	if err != nil {
		fail(err)
		return
	}
	change, err := groupChange(body)
	if err != nil {
		fail(err)
		return
	}
	g, err := h.Directory.CreateGroup(ctx, p, change)
	if err != nil {
		writeError(w, err)
		return
	}
	respond(w, h.groupDocument(g), groupSchema, params, http.StatusCreated)
}

func (h handler) replaceGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	h.editGroup(w, r, id, func(body document) (directory.GroupEditor, error) {
		replacement, err := groupReplacement(body)
		if err != nil {
			return nil, err
		}
		change, err := groupChange(replacement)
		if err != nil {
			return nil, err
		}
		return func(_ directory.Group, emit func(directory.GroupChange) error) error {
			return emit(change)
		}, nil
	})
}

func (h handler) patchGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	h.editGroup(w, r, id, func(body document) (directory.GroupEditor, error) {
		ops, err := operations(body)
		if err != nil {
			return nil, err
		}
		return func(before directory.Group, emit func(directory.GroupChange) error) error {
			_, err := applyPatch(groupSchema, h.groupDocument(before), ops, func(doc document, _ []string) error {
				change, err := groupChange(doc)
				if err != nil {
					return err
				}
				return emit(change)
			})
			return err
		}, nil
	})
}

func (h handler) editGroup(w http.ResponseWriter, r *http.Request, id uuid.UUID, prepare func(document) (directory.GroupEditor, error)) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	var params projection
	// Decode after authorization and keep the instructions for any retry.
	editor := sync.OnceValues(func() (directory.GroupEditor, error) {
		var err error
		params, err = resourceProjection(r)
		if err != nil {
			return nil, err
		}
		body, err := httpapi.Object(w, r)
		if err != nil {
			return nil, err
		}
		return prepare(body)
	})
	g, err := h.Directory.EditGroup(ctx, p, id, func(before directory.Group, emit func(directory.GroupChange) error) error {
		edit, err := editor()
		if err != nil {
			return err
		}
		return edit(before, emit)
	})
	if err != nil {
		writeError(w, err)
		return
	}
	respond(w, h.groupDocument(g), groupSchema, params, http.StatusOK)
}
