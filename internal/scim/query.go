package scim

import (
	"slices"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
)

// directoryFilter translates wire attribute paths to typed directory fields.
// Constants and URL prefixes are resolved before the query reaches persistence.
func (h Handler) directoryFilter(f *filterExpr, s schema) *directory.Filter {
	switch f.Op {
	case "and", "or":
		return &directory.Filter{Op: f.Op, Left: h.directoryFilter(f.Left, s), Right: h.directoryFilter(f.Right, s)}
	case "not":
		return &directory.Filter{Op: f.Op, Left: h.directoryFilter(f.Left, s)}
	}
	field, ok := findAttr(s.attrs, f.Path[0])
	if !ok || f.Resource != "" && f.Resource != s.name {
		return constant(!slices.Contains(f.Many, true) && compare(f, nil))
	}
	switch field.Name {
	case "schemas":
		return constant(compare(f, s.id) || s.extension != "" && compare(f, s.extension))
	case "id", "active":
		return condition(f, f.Path, f.Many)
	case "userName":
		return condition(f, []string{"login"}, nil)
	case "externalId":
		return condition(f, []string{"external"}, nil)
	case TenantSchema:
		if len(f.Path) == 1 {
			return constant(true)
		}
		return condition(f, []string{"tenant"}, nil)
	case "meta":
		if len(f.Path) == 1 {
			return constant(true)
		}
		switch f.Path[1] {
		case "resourceType":
			return constant(compare(f, s.name))
		case "location":
			return referenceFilter(f, []string{"id"}, nil, h.BaseURL+"/"+s.name+"s/")
		case "created":
			return condition(f, []string{"created"}, nil)
		case "lastModified":
			return condition(f, []string{"modified"}, nil)
		}
	case "groups":
		return relationFilter(f, "group", h.BaseURL+"/Groups/", "direct")
	case "members":
		return relationFilter(f, "member", h.BaseURL+"/Users/", "User")
	case "displayName":
		if s.id == GroupSchema {
			return condition(f, []string{"name"}, nil)
		}
	}
	return condition(f, append([]string{"profile"}, f.Path...), append([]bool{false}, f.Many...))
}

func condition(f *filterExpr, path []string, many []bool) *directory.Filter {
	result := &directory.Filter{Op: f.Op, Path: path, Many: many, Kind: f.Kind, CaseExact: f.CaseExact, Value: f.Value}
	if f.Op == "value" {
		result.Left = profileFilter(f.Left)
	}
	return result
}

func profileFilter(f *filterExpr) *directory.Filter {
	out := &directory.Filter{Op: f.Op, Path: f.Path, Many: f.Many, Kind: f.Kind, CaseExact: f.CaseExact, Value: f.Value}
	if f.Left != nil {
		out.Left = profileFilter(f.Left)
	}
	if f.Right != nil {
		out.Right = profileFilter(f.Right)
	}
	return out
}

func constant(ok bool) *directory.Filter {
	if ok {
		return &directory.Filter{Op: "true"}
	}
	return &directory.Filter{Op: "false"}
}

func relationFilter(f *filterExpr, field, prefix, kind string) *directory.Filter {
	if f.Op == "value" {
		return &directory.Filter{Op: "value", Path: []string{field}, Many: []bool{true}, Left: relationEntry(f.Left, prefix, kind)}
	}
	if len(f.Path) == 1 {
		return &directory.Filter{Op: "pr", Path: []string{field}, Many: []bool{true}}
	}
	entry := *f
	entry.Path = f.Path[1:]
	return &directory.Filter{Op: "value", Path: []string{field}, Many: []bool{true}, Left: relationEntry(&entry, prefix, kind)}
}

func relationEntry(f *filterExpr, prefix, kind string) *directory.Filter {
	switch f.Op {
	case "and", "or":
		return &directory.Filter{Op: f.Op, Left: relationEntry(f.Left, prefix, kind), Right: relationEntry(f.Right, prefix, kind)}
	case "not":
		return &directory.Filter{Op: "not", Left: relationEntry(f.Left, prefix, kind)}
	}
	switch f.Path[0] {
	case "value":
		return condition(f, []string{"id"}, nil)
	case "display":
		return condition(f, []string{"name"}, nil)
	case "$ref":
		return referenceFilter(f, []string{"id"}, nil, prefix)
	case "type":
		return constant(compare(f, kind))
	}
	return constant(false)
}

// A canonical reference is a fixed prefix followed by a 36-byte UUID.
// Reduce comparisons with that concatenation to operations on the UUID.
func referenceFilter(f *filterExpr, path []string, many []bool, prefix string) *directory.Filter {
	compareID := func(op, value string) *directory.Filter {
		return &directory.Filter{Op: op, Path: path, Many: many, Kind: "string", CaseExact: true, Value: value}
	}
	if f.Op == "pr" || f.Value == nil {
		return condition(f, path, many)
	}
	want := f.Value.(string)
	suffix, startsWithPrefix := strings.CutPrefix(want, prefix)
	switch f.Op {
	case "sw":
		if strings.HasPrefix(prefix, want) {
			return constant(true)
		}
		if startsWithPrefix {
			return compareID("sw", suffix)
		}
	case "ew":
		if len(want) <= 36 {
			return compareID("ew", want)
		}
		if strings.HasSuffix(prefix, want[:len(want)-36]) {
			return compareID("eq", want[len(want)-36:])
		}
	case "co":
		if strings.Contains(prefix, want) {
			return constant(true)
		}
		out := compareID("co", want)
		start := max(1, len(want)-36)
		for split := start; split <= min(len(want)-1, len(prefix)); split++ {
			if strings.HasSuffix(prefix, want[:split]) {
				out = &directory.Filter{Op: "or", Left: out, Right: compareID("sw", want[split:])}
			}
		}
		return out
	default:
		if startsWithPrefix {
			return compareID(f.Op, suffix)
		}
		return constant(ordered(f.Op, strings.Compare(prefix, want)))
	}
	return constant(false)
}
