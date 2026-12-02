package scim

import (
	"context"
	"maps"
	"reflect"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/authz"
	"github.com/Bpoe/scim-apiserver/internal/directory"
)

func (h Handler) userChange(ctx context.Context, p authn.Principal, writable, before directory.Document, creating bool) (directory.UserChange, error) {
	var c directory.UserChange
	login, domain, err := authn.Login(directory.String(writable, "userName"))
	if err != nil {
		return c, invalidValue("A valid qualified userName is required.")
	}
	c.Login, c.Domain = login, domain
	if active, ok := writable["active"].(bool); ok {
		c.Active = &active
	}
	if creating && c.Active == nil {
		active := true
		c.Active = &active
	}
	raw, changed := writable["password"].(string)
	if creating && *c.Active && !changed {
		return c, authn.ErrPassword
	}
	if !creating && !authz.ManageDirectory(p) {
		if login != directory.String(before, "userName") || (c.Active != nil && *c.Active != before["active"]) {
			return c, directory.ErrForbidden
		}
		for key, value := range writable {
			if key != "userName" && key != "active" && !authz.SelfAttribute(key) && !reflect.DeepEqual(value, before[key]) {
				return c, directory.ErrForbidden
			}
		}
	}
	if changed {
		hash, err := h.Passwords.Hash(ctx, raw)
		if err != nil {
			return c, err
		}
		c.Password = &hash
	}
	c.Profile = make(directory.Document)
	for key, value := range writable {
		switch key {
		case "userName", "active", "password", "id", "meta", "schemas", "groups", directory.TenantSchema:
		case "externalId":
			s := value.(string)
			c.ExternalID = &s
		default:
			c.Profile[key] = value
		}
	}
	return c, nil
}

func userReplacement(input directory.Document) (directory.Document, error) {
	if err := takeSchemas(input, userSchema.id, userSchema.extension); err != nil {
		return nil, err
	}
	return objectFields(input, userSchema.attrs, true)
}

func preserveProtected(writable, before directory.Document) directory.Document {
	next := maps.Clone(writable)
	for _, a := range userSchema.attrs {
		if a.Name == "userName" || a.Name == "active" || authz.SelfAttribute(a.Name) || a.Mutability == "readOnly" {
			continue
		}
		if value, ok := before[a.Name]; ok {
			if _, supplied := next[a.Name]; !supplied {
				next[a.Name] = value
			}
		}
	}
	return next
}

func selfGuard(p authn.Principal) patchGuard {
	return func(a attribute, before, after any) error {
		if a.Name == "active" && after == nil {
			return mutability()
		}
		if authz.ManageDirectory(p) || authz.SelfAttribute(a.Name) || (a.Name == "active" && before == after) {
			return nil
		}
		if a.Name == "userName" {
			raw, _ := after.(string)
			if canonical, _, err := authn.Login(raw); err == nil && canonical == before {
				return nil
			}
		}
		return directory.ErrForbidden
	}
}
