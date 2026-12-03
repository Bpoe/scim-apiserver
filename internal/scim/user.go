package scim

import (
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

func metadata(kind, location string, created, modified time.Time) document {
	return document{"resourceType": kind, "location": location,
		"created": created.UTC().Format(time.RFC3339Nano), "lastModified": modified.UTC().Format(time.RFC3339Nano)}
}

func (h handler) userDocument(u directory.User) document {
	out := maps.Clone(u.Profile)
	if out == nil {
		out = make(document)
	}
	out["schemas"] = []string{UserSchema, TenantSchema}
	out["id"], out["userName"], out["active"] = u.ID.String(), u.UserName, u.Active
	out[TenantSchema] = document{"tenantId": u.TenantID.String()}
	out["meta"] = metadata("User", h.BaseURL+"/Users/"+u.ID.String(), u.Created, u.Modified)
	if u.ExternalID != nil {
		out["externalId"] = *u.ExternalID
	}
	if len(u.Groups) > 0 {
		refs := make([]any, 0, len(u.Groups))
		for _, g := range u.Groups {
			refs = append(refs, document{"value": g.ID.String(), "display": g.Name, "type": "direct", "$ref": h.BaseURL + "/Groups/" + g.ID.String()})
		}
		out["groups"] = refs
	}
	return out
}

func userChange(doc document, touched []string) directory.UserChange {
	c := directory.UserChange{UserName: stringAttr(doc, "userName"), Touched: touched, Profile: make(directory.Profile)}
	for key, value := range doc {
		switch key {
		case "userName", "id", "meta", "schemas", "groups", TenantSchema:
		case "active":
			if b, ok := value.(bool); ok {
				c.Active = &b
			}
		case "password":
			if raw, ok := value.(string); ok {
				c.Password = &raw
			}
		case "externalId":
			if id, ok := value.(string); ok {
				c.ExternalID = &id
			}
		default:
			c.Profile[key] = value
		}
	}
	return c
}

func userReplacement(input document) (document, error) {
	if err := takeSchemas(input, UserSchema, TenantSchema); err != nil {
		return nil, err
	}
	return objectFields(input, userSchema.attrs, true)
}

func (h handler) createUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	fail := func(err error) { writeError(w, h.Directory.Reject(ctx, p, "user.create", "User", err)) }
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
	writable, err := userReplacement(body)
	if err != nil {
		fail(err)
		return
	}
	u, err := h.Directory.CreateUser(ctx, p, userChange(writable, nil))
	if err != nil {
		writeError(w, err)
		return
	}
	respond(w, h.userDocument(u), userSchema, params, http.StatusCreated)
}

func (h handler) getUser(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	u, err := h.Directory.User(ctx, p, id)
	if err != nil {
		writeError(w, err)
		return
	}
	params, err := resourceProjection(r)
	if err != nil {
		writeError(w, err)
		return
	}
	respond(w, h.userDocument(u), userSchema, params, http.StatusOK)
}

func (h handler) deleteUser(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	if _, err := h.Directory.User(ctx, p, id); err != nil {
		writeError(w, h.Directory.Reject(ctx, p, "user.delete", "User", err))
		return
	}
	if _, err := resourceProjection(r); err != nil {
		writeError(w, h.Directory.Reject(ctx, p, "user.delete", "User", err))
		return
	}
	if err := h.Directory.DeleteUser(ctx, p, id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h handler) replaceUser(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	h.editUser(w, r, id, func(body document) (directory.UserEditor, error) {
		replacement, err := userReplacement(body)
		if err != nil {
			return nil, err
		}
		return func(_ directory.User, emit func(directory.UserChange) error) error {
			return emit(userChange(replacement, nil))
		}, nil
	})
}

func (h handler) patchUser(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	h.editUser(w, r, id, func(body document) (directory.UserEditor, error) {
		ops, err := operations(body)
		if err != nil {
			return nil, err
		}
		return func(before directory.User, emit func(directory.UserChange) error) error {
			_, err := applyPatch(userSchema, h.userDocument(before), ops, func(doc document, touched []string) error {
				return emit(userChange(doc, touched))
			})
			return err
		}, nil
	})
}

func (h handler) editUser(w http.ResponseWriter, r *http.Request, id uuid.UUID, prepare func(document) (directory.UserEditor, error)) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	var params projection
	// Decode lazily after the service authorizes the edit, and reuse the
	// decoded instructions if a concurrent update causes the edit to retry.
	editor := sync.OnceValues(func() (directory.UserEditor, error) {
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
	u, err := h.Directory.EditUser(ctx, p, id, func(before directory.User, emit func(directory.UserChange) error) error {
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
	respond(w, h.userDocument(u), userSchema, params, http.StatusOK)
}
