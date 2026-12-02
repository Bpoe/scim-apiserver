package directory

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const (
	MaxProfileBytes   = 64 << 10
	MaxAttributeBytes = 4096
	MaxProfileValues  = 100
	MaxGroupMembers   = 10000
)

func validString(value string) bool {
	return len(value) <= MaxAttributeBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validateProfile(profile Profile, external *string) error {
	if external != nil && !validString(*external) {
		return ErrInvalid
	}
	for k, v := range profile {
		if !validString(k) || !validProfileValue(v, 0) {
			return ErrInvalid
		}
		switch strings.ToLower(k) {
		case "id", "username", "active", "password", "externalid", "groups", "schemas", "meta", "tenantid", "tenantadmin", "platformadmin":
			return ErrInvalid
		}
	}
	if b, err := json.Marshal(profile); err != nil || len(b) > MaxProfileBytes {
		return ErrInvalid
	}
	return nil
}

func validProfileValue(v any, depth int) bool {
	if depth > 4 {
		return false
	}
	switch v := v.(type) {
	case nil, bool:
		return true
	case string:
		return validString(v)
	case []any:
		if len(v) > MaxProfileValues {
			return false
		}
		for _, value := range v {
			if !validProfileValue(value, depth+1) {
				return false
			}
		}
	case map[string]any:
		for k, value := range v {
			if !validString(k) || !validProfileValue(value, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	return true
}

func cloneProfile(profile Profile) Profile {
	result := make(Profile, len(profile))
	for key, value := range profile {
		result[key] = cloneValue(value)
	}
	return result
}

func cloneValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneProfile(v)
	case []any:
		values := make([]any, len(v))
		for i, item := range v {
			values[i] = cloneValue(item)
		}
		return values
	default:
		return value
	}
}
