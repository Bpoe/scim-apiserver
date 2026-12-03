package scim

import (
	"encoding/json"
	"maps"
	"reflect"
	"strings"
)

type operation struct {
	Op, Path string
	Value    any
	HasValue bool
}

func operations(input document) ([]operation, error) {
	if err := takeSchemas(input, messages+"PatchOp", ""); err != nil {
		return nil, err
	}
	if len(input) != 1 {
		return nil, invalidSyntax("Invalid PatchOp request.")
	}
	var list []any
	for name, value := range input {
		if strings.EqualFold(name, "operations") {
			list, _ = value.([]any)
		}
	}
	if len(list) == 0 || len(list) > 100 {
		return nil, invalidSyntax("Invalid number of PATCH operations.")
	}
	result := make([]operation, 0, len(list))
	for _, value := range list {
		obj, ok := bodyObject(value)
		if !ok {
			return nil, invalidSyntax("Invalid PATCH operation.")
		}
		var op operation
		seen := map[string]bool{}
		for k, v := range obj {
			name := strings.ToLower(k)
			if seen[name] {
				return nil, invalidSyntax("Duplicate PATCH operation field.")
			}
			seen[name] = true
			switch name {
			case "op":
				op.Op, _ = v.(string)
				op.Op = strings.ToLower(op.Op)
			case "path":
				path, ok := v.(string)
				if !ok || path == "" {
					return nil, invalidPath()
				}
				op.Path = path
			case "value":
				op.Value, op.HasValue = v, true
			default:
				return nil, invalidSyntax("Unknown PATCH operation field.")
			}
		}
		switch op.Op {
		case "add", "replace":
			if !op.HasValue {
				return nil, invalidSyntax("PATCH value is required.")
			}
		case "remove":
			if op.Path == "" {
				return nil, noTarget()
			}
		default:
			return nil, invalidSyntax("Unsupported PATCH operation.")
		}
		result = append(result, op)
	}
	return result, nil
}

type patchPath struct {
	root, child attribute
	filter      *filterExpr
}

func resolvePatch(s schema, raw string) (patchPath, error) {
	tokens, err := filterTokens(raw)
	if err != nil || len(tokens) == 0 || tokens[0].quoted || strings.TrimSpace(raw) != raw {
		return patchPath{}, invalidPath()
	}
	attrs, ok := s.resolve(tokens[0].text)
	if !ok {
		return patchPath{}, invalidPath()
	}
	target := patchPath{root: attrs[0]}
	if len(attrs) == 2 {
		target.child = attrs[1]
	}
	if len(tokens) == 1 {
		return target, nil
	}
	p := filterParser{tokens: tokens, pos: 1}
	if len(attrs) != 1 || !target.root.Multi || target.root.Type != "complex" || !p.take("[") {
		return patchPath{}, invalidPath()
	}
	target.filter, err = p.expression(schema{attrs: target.root.Sub}, 0)
	if err != nil || !p.take("]") {
		return patchPath{}, invalidPath()
	}
	if p.pos < len(tokens) {
		t := p.pop()
		if t.quoted || !strings.HasPrefix(t.text, ".") {
			return patchPath{}, invalidPath()
		}
		target.child, ok = findAttr(target.root.Sub, t.text[1:])
		if !ok {
			return patchPath{}, invalidPath()
		}
	}
	if p.pos != len(tokens) {
		return patchPath{}, invalidPath()
	}
	return target, nil
}

// applyPatch emits a complete candidate after each operation. A pathless
// operation can change several attributes before that candidate is validated.
func applyPatch(s schema, before document, ops []operation, step func(document, []string) error) (document, error) {
	doc := maps.Clone(before)
	for _, op := range ops {
		var touched []string
		if op.Path != "" {
			path, err := resolvePatch(s, op.Path)
			if err != nil {
				return nil, err
			}
			if err := patchAttribute(doc, path, op); err != nil {
				return nil, err
			}
			touched = append(touched, path.root.Name)
		} else {
			obj, ok := bodyObject(op.Value)
			if !ok || len(obj) == 0 {
				return nil, invalidValue("A pathless PATCH requires an attribute object.")
			}
			seen := map[string]bool{}
			for key, value := range obj {
				attrs, ok := s.resolve(key)
				if !ok || len(attrs) != 1 {
					return nil, invalidPath()
				}
				a := attrs[0]
				if seen[a.Name] {
					return nil, invalidSyntax("Duplicate PATCH attribute.")
				}
				seen[a.Name] = true
				if err := patchAttribute(doc, patchPath{root: a}, operation{Op: op.Op, Value: value, HasValue: true}); err != nil {
					return nil, err
				}
				touched = append(touched, a.Name)
			}
		}
		if step != nil {
			if err := step(doc, touched); err != nil {
				return nil, err
			}
		}
	}
	return doc, nil
}

func patchAttribute(doc document, path patchPath, op operation) error {
	root := path.root
	if root.Mutability == "readOnly" || path.child.Mutability == "readOnly" || path.child.Mutability == "immutable" {
		return mutability()
	}
	before := doc[root.Name]
	var value any
	var err error
	switch {
	case root.Multi && (path.filter != nil || path.child.Name != ""):
		value, err = patchEntries(before, path, op)
	case path.child.Name != "":
		entry, _ := bodyObject(before)
		value, err = patchChild(entry, path.child, op)
	default:
		if root.Type == "complex" && !root.Multi && op.Op == "replace" {
			op.Op = "add"
		}
		value, err = patchValue(root, before, op)
	}
	if err != nil {
		return err
	}
	if (root.Required || root.Name == "active") && value == nil {
		return mutability()
	}
	if value == nil {
		delete(doc, root.Name)
	} else {
		doc[root.Name] = value
	}
	return nil
}

func patchValue(a attribute, before any, op operation) (any, error) {
	if op.Op == "remove" {
		if a.Mutability == "writeOnly" {
			return nil, mutability()
		}
		return nil, nil
	}
	if a.Mutability == "writeOnly" && op.Value == nil {
		return nil, mutability()
	}
	if a.Multi && op.Op == "add" {
		if _, ok := bodyObject(op.Value); ok {
			op.Value = []any{op.Value}
		}
	}
	value, err := normalizeValue(a, op.Value, true)
	if err != nil || value == nil || op.Op == "replace" {
		return value, err
	}
	if a.Multi {
		old, _ := before.([]any)
		added := value.([]any)
		values := append([]any{}, old...)
		seen := make(map[string]bool, len(old)+len(added))
		for _, v := range old {
			key, _ := json.Marshal(v)
			seen[string(key)] = true
		}
		for _, v := range added {
			key, _ := json.Marshal(v)
			if !seen[string(key)] {
				values = append(values, v)
				seen[string(key)] = true
			}
		}
		return primaryValues(values, len(old)), nil
	}
	if a.Type == "complex" {
		old, _ := bodyObject(before)
		updated := make(document)
		maps.Copy(updated, old)
		added, _ := bodyObject(value)
		maps.Copy(updated, added)
		return updated, nil
	}
	return value, nil
}

func patchChild(entry document, child attribute, op operation) (any, error) {
	value, err := patchValue(child, entry[child.Name], op)
	if err != nil {
		return nil, err
	}
	next := make(document)
	maps.Copy(next, entry)
	if value == nil {
		delete(next, child.Name)
	} else {
		next[child.Name] = value
	}
	if len(next) == 0 {
		return nil, nil
	}
	return next, nil
}

func patchEntries(before any, path patchPath, op operation) (any, error) {
	values, _ := before.([]any)
	result := make([]any, 0, len(values))
	a := path.root
	a.Multi = false
	found := false
	preferred := -1
	for _, item := range values {
		entry, ok := bodyObject(item)
		if !ok || (path.filter != nil && !matches(path.filter, entry)) {
			result = append(result, item)
			continue
		}
		found = true
		var next any
		var err error
		if path.child.Name != "" {
			next, err = patchChild(entry, path.child, op)
		} else if op.Op != "remove" {
			next, err = patchValue(a, entry, op)
		}
		if err != nil {
			return nil, err
		}
		if next != nil {
			if obj, ok := bodyObject(next); ok && obj["primary"] == true &&
				(path.child.Name == "primary" || path.child.Name == "" && !reflect.DeepEqual(next, entry)) {
				preferred = len(result)
			}
			result = append(result, next)
		}
	}
	if !found {
		if op.Op == "remove" {
			return before, nil
		}
		return nil, noTarget()
	}
	if len(result) == 0 {
		return nil, nil
	}
	if preferred >= 0 {
		result = primaryValues(result, preferred)
	}
	return result, nil
}

// Primary selection resets other primary flags when a new value becomes primary.
func primaryValues(values []any, start int) []any {
	chosen := -1
	for i := start; i < len(values); i++ {
		if entry, ok := bodyObject(values[i]); ok && entry["primary"] == true {
			chosen = i
			break
		}
	}
	if chosen < 0 {
		return values
	}
	for i, v := range values {
		if entry, ok := bodyObject(v); ok && i != chosen && entry["primary"] == true {
			next := maps.Clone(entry)
			next["primary"] = false
			values[i] = next
		}
	}
	return values
}
