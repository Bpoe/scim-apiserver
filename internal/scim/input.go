package scim

import (
	"encoding/base64"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
)

func bodyObject(input any) (directory.Document, bool) {
	switch obj := input.(type) {
	case map[string]any:
		return directory.Document(obj), obj != nil
	case directory.Document:
		return obj, obj != nil
	default:
		return nil, false
	}
}

// objectFields resolves SCIM attribute names and validates writable values.
func objectFields(input directory.Document, attrs []attribute, ignoreReadOnly bool) (directory.Document, error) {
	result := make(directory.Document)
	seen := make(map[string]bool)
	for key, value := range input {
		a, ok := findAttr(attrs, key)
		if !ok {
			return nil, invalidValue("Unknown attribute.")
		}
		if seen[a.Name] {
			return nil, invalidSyntax("Duplicate attribute.")
		}
		seen[a.Name] = true
		if ignoreReadOnly && a.Mutability == "readOnly" {
			continue
		}
		normalized, err := normalizeValue(a, value, ignoreReadOnly)
		if err != nil {
			return nil, err
		}
		if normalized != nil {
			result[a.Name] = normalized
		}
	}
	return result, nil
}

func normalizeValue(a attribute, value any, ignoreReadOnly bool) (any, error) {
	if value == nil {
		return nil, nil
	}
	if a.Multi {
		values, ok := value.([]any)
		if !ok {
			return nil, invalidValue("A multi-valued attribute requires an array.")
		}
		if len(values) > 10000 {
			return nil, invalidValue("Too many attribute values.")
		}
		a.Multi = false
		result := make([]any, 0, len(values))
		primary := false
		for _, item := range values {
			entry, err := normalizeValue(a, item, ignoreReadOnly)
			if err != nil {
				return nil, err
			}
			if entry == nil {
				return nil, invalidValue("An array element is unassigned.")
			}
			if obj, ok := bodyObject(entry); ok && obj["primary"] == true {
				if primary {
					return nil, invalidValue("Only one value may be primary.")
				}
				primary = true
			}
			result = append(result, entry)
		}
		if len(result) == 0 {
			return nil, nil
		}
		return result, nil
	}
	switch a.Type {
	case "complex":
		obj, ok := bodyObject(value)
		if !ok {
			return nil, invalidValue("A complex attribute requires an object.")
		}
		attrs, err := objectFields(obj, a.Sub, ignoreReadOnly)
		if err != nil || len(attrs) == 0 {
			return nil, err
		}
		return attrs, nil
	case "string", "reference", "binary":
		s, ok := value.(string)
		if !ok || !normalizedString(s) {
			return nil, invalidValue("A string attribute has an invalid value.")
		}
		if a.Type == "reference" && !validReference(s) {
			return nil, invalidValue("Invalid reference.")
		}
		if a.Type == "binary" {
			if _, err := base64.StdEncoding.Strict().DecodeString(s); err != nil {
				return nil, invalidValue("Invalid binary encoding.")
			}
		}
		return s, nil
	case "boolean":
		if b, ok := value.(bool); ok {
			return b, nil
		}
	}
	return nil, invalidValue("An attribute has the wrong type.")
}

func takeSchemas(input directory.Document, required string, optional string) error {
	var raw any
	found := false
	for key, value := range input {
		if strings.EqualFold(key, "schemas") {
			if found {
				return invalidSyntax("Duplicate schemas attribute.")
			}
			raw, found = value, true
			delete(input, key)
		}
	}
	list, ok := raw.([]any)
	if !ok || len(list) < 1 || len(list) > 2 {
		return invalidValue("The required schema is missing or invalid.")
	}
	base, extension := false, false
	for _, value := range list {
		value, ok := value.(string)
		switch {
		case ok && !base && strings.EqualFold(value, required):
			base = true
		case ok && optional != "" && !extension && strings.EqualFold(value, optional):
			extension = true
		default:
			return invalidValue("The resource schema is unsupported.")
		}
	}
	if !base {
		return invalidValue("The required resource schema is missing.")
	}
	return nil
}
