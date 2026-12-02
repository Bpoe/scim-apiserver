// Package authz defines directory operation and attribute authorization.
package authz

import (
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/google/uuid"
)

func ManageDirectory(p authn.Principal) bool { return p.TenantAdmin && !p.PlatformAdmin }

func AccessUser(p authn.Principal, user uuid.UUID) bool {
	return p.UserID == user || ManageDirectory(p)
}

func SelfAttribute(name string) bool {
	switch name {
	case "password", "displayName", "name", "nickName", "profileUrl", "title", "preferredLanguage", "locale",
		"timezone", "emails", "phoneNumbers", "ims", "photos", "addresses":
		return true
	default:
		return false
	}
}
