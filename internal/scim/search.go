package scim

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

const defaultCount = 100
const maxCount = 200

type searchRequest struct {
	filter       string
	hasFilter    bool
	projection   projection
	start, count int
}

func queryInt(str string) (int, error) {
	n, err := strconv.ParseInt(str, 10, 32)
	if err != nil {
		return 0, invalidValue("Invalid pagination value.")
	}
	return int(n), nil
}

func searchBody(w http.ResponseWriter, r *http.Request) (searchRequest, error) {
	out := searchRequest{start: 1, count: defaultCount}
	raw, err := httpapi.Object(w, r)
	if err != nil {
		return out, err
	}
	if err := takeSchemas(raw, messages+"SearchRequest", ""); err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for key, value := range raw {
		name := strings.ToLower(key)
		if seen[name] {
			return out, invalidSyntax("Duplicate search parameter.")
		}
		seen[name] = true
		switch name {
		case "filter":
			filter, ok := value.(string)
			if !ok {
				return out, badFilter
			}
			out.filter, out.hasFilter = filter, true
		case "startindex", "count":
			raw, ok := value.(json.Number)
			if !ok {
				return out, invalidValue("Invalid pagination value.")
			}
			n, err := queryInt(raw.String())
			if err != nil {
				return out, err
			}
			if name == "count" {
				out.count = n
			} else {
				out.start = n
			}
		case "attributes", "excludedattributes":
			raw, ok := value.([]any)
			if !ok {
				return out, invalidValue("Projection requires an array.")
			}
			names := make([]string, 0, len(raw))
			for _, v := range raw {
				name, ok := v.(string)
				if !ok || name == "" {
					return out, invalidValue("Invalid projection attribute.")
				}
				names = append(names, name)
			}
			if name == "attributes" {
				out.projection.include = names
			} else {
				out.projection.exclude = names
			}
		case "sortby", "sortorder":
			return out, invalidValue("Sorting is unsupported.")
		default:
			return out, invalidSyntax("Unknown search parameter.")
		}
	}
	err = out.normalize()
	return out, err
}

func searchQuery(_ http.ResponseWriter, r *http.Request) (searchRequest, error) {
	out := searchRequest{start: 1, count: defaultCount}
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		return out, invalidSyntax("Invalid query parameters.")
	}
	for _, name := range []string{"filter", "count", "startIndex", "attributes", "excludedAttributes", "sortBy", "sortOrder"} {
		values := query[name]
		if len(values) > 1 {
			return out, invalidSyntax("Duplicate query parameter.")
		}
		if len(values) == 0 {
			continue
		}
		raw := values[0]
		switch name {
		case "filter":
			out.filter, out.hasFilter = raw, true
		case "attributes":
			out.projection.include = splitAttributes(raw)
		case "excludedAttributes":
			out.projection.exclude = splitAttributes(raw)
		case "count", "startIndex":
			n, err := queryInt(raw)
			if err != nil {
				return out, err
			}
			if name == "count" {
				out.count = n
			} else {
				out.start = n
			}
		case "sortBy", "sortOrder":
			return out, invalidValue("Sorting is unsupported.")
		}
	}
	err := out.normalize()
	return out, err
}

func (out *searchRequest) normalize() error {
	if len(out.projection.include) > 0 && len(out.projection.exclude) > 0 {
		return invalidValue("Use either attributes or excludedAttributes.")
	}
	if len(out.projection.include)+len(out.projection.exclude) > 128 {
		return invalidValue("Too many projection attributes.")
	}
	out.count = min(max(0, out.count), maxCount)
	out.start = max(1, out.start)
	return nil
}

func (h handler) searchFilter(s schema, params searchRequest) (directory.Query, error) {
	q := directory.Query{Users: s.id != GroupSchema, Groups: s.id != UserSchema, Start: params.start, Count: params.count}
	if !params.hasFilter {
		return q, nil
	}
	filter, err := parseFilter(s, params.filter)
	if err != nil {
		return q, err
	}
	if q.Users {
		q.UserFilter = h.directoryFilter(filter, userSchema)
	}
	if q.Groups {
		q.GroupFilter = h.directoryFilter(filter, groupSchema)
	}
	return q, nil
}

func list(w http.ResponseWriter, docs []document, total, start int) {
	if docs == nil {
		docs = []document{}
	}
	httpapi.Write(w, http.StatusOK, httpapi.SCIM, document{
		"schemas": []string{messages + "ListResponse"}, "totalResults": total, "startIndex": start, "itemsPerPage": len(docs), "Resources": docs,
	})
}
