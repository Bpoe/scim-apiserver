// Package scim implements the SCIM v2 wire protocol.
package scim

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

const core = "urn:ietf:params:scim:schemas:core:2.0:"
const UserSchema = core + "User"
const GroupSchema = core + "Group"
const TenantSchema = "https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User"
const messages = "urn:ietf:params:scim:api:messages:2.0:"

type attribute struct {
	Name            string      `json:"name"`
	Type            string      `json:"type"`
	Multi           bool        `json:"multiValued"`
	Description     string      `json:"description"`
	Required        bool        `json:"required"`
	CaseExact       bool        `json:"caseExact"`
	Mutability      string      `json:"mutability"`
	Returned        string      `json:"returned"`
	Uniqueness      string      `json:"uniqueness,omitempty"`
	ReferenceTypes  []string    `json:"referenceTypes,omitempty"`
	CanonicalValues []string    `json:"canonicalValues,omitempty"`
	Sub             []attribute `json:"subAttributes,omitempty"`
}

type schema struct {
	id        string
	name      string
	attrs     []attribute
	extension string
}

func attr(name, kind string) attribute {
	a := attribute{Name: name, Type: kind, Description: name, Mutability: "readWrite", Returned: "default", Uniqueness: "none"}
	if kind == "complex" {
		a.Uniqueness = ""
	}
	return a
}

func stringsAttrs(names ...string) []attribute {
	out := make([]attribute, 0, len(names))
	for _, name := range names {
		out = append(out, attr(name, "string"))
	}
	return out
}

func complexAttr(name string, multi bool, sub ...attribute) attribute {
	a := attr(name, "complex")
	a.Multi, a.Sub = multi, sub
	return a
}

func reference(name string, targets ...string) attribute {
	a := attr(name, "reference")
	a.CaseExact, a.ReferenceTypes = true, targets
	return a
}

func readonly(a attribute, always bool) attribute {
	a.Mutability = "readOnly"
	if len(a.Sub) > 0 {
		sub := make([]attribute, len(a.Sub))
		for i, child := range a.Sub {
			sub[i] = readonly(child, false)
		}
		a.Sub = sub
	}
	if always {
		a.Returned = "always"
	}
	return a
}

func required(a attribute) attribute {
	a.Required = true
	return a
}

func exact(a attribute) attribute {
	a.CaseExact = true
	return a
}

func canonical(a attribute, values ...string) attribute {
	a.CanonicalValues = values
	return a
}

func commonFields() []attribute {
	id := readonly(required(exact(attr("id", "string"))), true)
	id.Uniqueness = "global"
	schemas := readonly(required(exact(attr("schemas", "string"))), true)
	schemas.Multi = true
	return []attribute{
		id, schemas, exact(attr("externalId", "string")),
		readonly(complexAttr("meta", false, exact(attr("resourceType", "string")), attr("created", "dateTime"),
			attr("lastModified", "dateTime"), reference("location", "uri")), false),
	}
}

func typical(name string, value attribute, types ...string) attribute {
	return complexAttr(name, true, value, canonical(attr("type", "string"), types...), attr("display", "string"),
		attr("primary", "boolean"))
}

var tenantID = readonly(required(exact(attr("tenantId", "string"))), true)

var userSchema = func() schema {
	attrs := append(commonFields(), stringsAttrs("displayName", "nickName", "title", "userType", "preferredLanguage", "locale", "timezone")...)
	login := required(attr("userName", "string"))
	login.Uniqueness = "server"
	password := exact(attr("password", "string"))
	password.Mutability, password.Returned = "writeOnly", "never"
	extension := readonly(complexAttr(TenantSchema, false, tenantID), true)
	return schema{id: UserSchema, name: "User", extension: TenantSchema, attrs: append(attrs,
		login, attr("active", "boolean"), password, reference("profileUrl", "external"),
		complexAttr("name", false, stringsAttrs("formatted", "familyName", "givenName", "middleName", "honorificPrefix", "honorificSuffix")...),
		typical("emails", attr("value", "string"), "work", "home", "other"),
		typical("phoneNumbers", attr("value", "string"), "work", "home", "mobile", "fax", "pager", "other"),
		typical("ims", attr("value", "string"), "aim", "gtalk", "icq", "xmpp", "msn", "skype", "qq", "yahoo"),
		typical("photos", reference("value", "external"), "photo", "thumbnail"),
		complexAttr("addresses", true, append(stringsAttrs("formatted", "streetAddress", "locality", "region", "postalCode", "country"),
			canonical(attr("type", "string"), "work", "home", "other"), attr("primary", "boolean"))...),
		typical("entitlements", attr("value", "string")), typical("roles", attr("value", "string")),
		typical("x509Certificates", attr("value", "binary")),
		readonly(complexAttr("groups", true, exact(attr("value", "string")), reference("$ref", "Group"),
			attr("display", "string"), canonical(attr("type", "string"), "direct")), false),
		extension)}
}()

func findAttr(attrs []attribute, name string) (attribute, bool) {
	for _, a := range attrs {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return attribute{}, false
}

func (s schema) resolve(path string) ([]attribute, bool) {
	if len(path) > 512 {
		return nil, false
	}
	if s.extension != "" {
		if strings.EqualFold(path, s.extension) {
			a, _ := findAttr(s.attrs, s.extension)
			return []attribute{a}, true
		}
		prefix := s.extension + ":"
		if len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) {
			sub, ok := findAttr([]attribute{tenantID}, path[len(prefix):])
			a, _ := findAttr(s.attrs, s.extension)
			return []attribute{a, sub}, ok
		}
	}
	prefix := s.id + ":"
	if s.id != "" && len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) {
		path = path[len(prefix):]
	}
	top, sub, hasSub := strings.Cut(path, ".")
	root, ok := findAttr(s.attrs, top)
	if !ok || root.Name == s.extension {
		return nil, false
	}
	if !hasSub {
		return []attribute{root}, true
	}
	child, ok := findAttr(root.Sub, sub)
	return []attribute{root, child}, ok
}

func normalizedString(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func validReference(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.User == nil && u.IsAbs()
}

func immutable(a attribute) attribute {
	a.Mutability = "immutable"
	return a
}

var groupSchema = schema{id: GroupSchema, name: "Group", attrs: append(commonFields(), required(attr("displayName", "string")),
	complexAttr("members", true, immutable(required(exact(attr("value", "string")))), readonly(reference("$ref", "User"), false),
		immutable(canonical(attr("type", "string"), "User")), readonly(attr("display", "string"), false)))}

var rootSchema = schema{attrs: append(append([]attribute{}, userSchema.attrs...), groupSchema.attrs...), extension: TenantSchema}
