package scim

import (
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
)

type projection struct{ include, exclude []string }

func splitAttributes(value string) []string {
	var names []string
	for raw := range strings.SplitSeq(value, ",") {
		if name := strings.TrimSpace(raw); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func project(doc directory.Document, s schema, p projection) directory.Document {
	type selection struct {
		top      bool
		children map[string]bool
	}
	selectPaths := func(paths []string) map[string]selection {
		out := make(map[string]selection)
		for _, name := range paths {
			path, ok := s.resolve(name)
			if !ok {
				continue
			}
			found := out[path[0].Name]
			if len(path) == 1 {
				found.top = true
			} else {
				if found.children == nil {
					found.children = make(map[string]bool)
				}
				found.children[path[1].Name] = true
			}
			out[path[0].Name] = found
		}
		return out
	}
	include, exclude := selectPaths(p.include), selectPaths(p.exclude)
	out := make(directory.Document)
	for _, a := range s.attrs {
		value, ok := doc[a.Name]
		if !ok || a.Returned == "never" {
			continue
		}
		if a.Returned == "always" {
			out[a.Name] = value
			continue
		}
		in, ex := include[a.Name], exclude[a.Name]
		allowed := a.Returned != "request" || in.top || len(in.children) > 0
		if !allowed || ex.top || (len(p.include) > 0 && !in.top && len(in.children) == 0) {
			continue
		}
		if a.Type == "complex" && (len(in.children) > 0 && !in.top || len(ex.children) > 0) {
			value = projectChildren(value, a.Sub, in.children, ex.children, in.top)
		}
		if value != nil {
			out[a.Name] = value
		}
	}
	return out
}

func projectChildren(raw any, attrs []attribute, include, exclude map[string]bool, includeAll bool) any {
	one := func(v any) directory.Document {
		obj, _ := bodyObject(v)
		out := make(directory.Document)
		for _, a := range attrs {
			value, ok := obj[a.Name]
			if ok && a.Returned != "never" && (a.Returned == "always" ||
				(!exclude[a.Name] && (includeAll || len(include) == 0 || include[a.Name]))) {
				out[a.Name] = value
			}
		}
		return out
	}
	if values, ok := raw.([]any); ok {
		items := make([]any, 0, len(values))
		for _, value := range values {
			if item := one(value); len(item) > 0 {
				items = append(items, item)
			}
		}
		if len(items) == 0 {
			return nil
		}
		return items
	}
	if item := one(raw); len(item) > 0 {
		return item
	}
	return nil
}
