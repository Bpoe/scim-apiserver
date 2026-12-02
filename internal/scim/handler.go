package scim

import (
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

type Handler struct {
	Directory directory.Service
	BaseURL   string
}

func accepts(headers []string) bool {
	if len(headers) == 0 {
		return true
	}
	best := 0
	var quality float64
	for _, header := range headers {
		for entry := range strings.SplitSeq(header, ",") {
			media, params, err := mime.ParseMediaType(strings.TrimSpace(entry))
			if err != nil {
				continue
			}
			order := map[string]int{"*/*": 1, "application/*": 2, httpapi.SCIM: 3}[media]
			q := 1.0
			if v, ok := params["q"]; ok {
				q, err = strconv.ParseFloat(v, 64)
				if err != nil || q < 0 || q > 1 {
					continue
				}
				delete(params, "q")
			}
			if charset, ok := params["charset"]; ok && strings.EqualFold(charset, "utf-8") {
				delete(params, "charset")
			}
			if order > 0 && len(params) == 0 && (order > best || order == best && q > quality) {
				best, quality = order, q
			}
		}
	}
	return best > 0 && quality > 0
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	if !accepts(r.Header.Values("Accept")) {
		writeError(w, problem{406, "", "An acceptable SCIM response content type is required."})
		return
	}
	segments := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if segments[0] != "v2" {
		writeError(w, problem{400, "invalidVers", "The requested SCIM version is unsupported."})
		return
	}
	if len(segments) < 2 || len(segments) > 3 || segments[len(segments)-1] == "" {
		writeError(w, directory.ErrNotFound)
		return
	}
	collection := segments[1]
	id := ""
	if len(segments) == 3 {
		id, _ = url.PathUnescape(segments[2])
	}
	switch collection {
	case "ServiceProviderConfig":
		if id != "" {
			writeError(w, directory.ErrNotFound)
			return
		}
		h.discovery(w, r, collection, "")
	case "ResourceTypes", "Schemas":
		h.discovery(w, r, collection, id)
	case ".search":
		if id != "" {
			writeError(w, directory.ErrNotFound)
			return
		}
		h.searchResources(w, r, rootSchema, true)
	case "Groups":
		h.groups(w, r, id)
	case "Users":
		switch id {
		case "":
			switch r.Method {
			case http.MethodGet:
				h.searchResources(w, r, userSchema, false)
			case http.MethodPost:
				h.createUser(w, r)
			default:
				httpapi.Allow(w, r, "GET, POST")
			}
		case ".search":
			h.searchResources(w, r, userSchema, true)
		default:
			uid, err := uuid.Parse(id)
			if err != nil || len(id) != 36 {
				writeError(w, directory.ErrNotFound)
				return
			}
			h.user(w, r, uid)
		}
	case "Me":
		if id != "" {
			writeError(w, directory.ErrNotFound)
			return
		}
		h.user(w, r, authn.FromContext(r.Context()).UserID)
	default:
		writeError(w, directory.ErrNotFound)
	}
}

func (h Handler) searchResources(w http.ResponseWriter, r *http.Request, s schema, post bool) {
	if post && r.Method != http.MethodPost {
		httpapi.Allow(w, r, "POST")
		return
	}
	p := authn.FromContext(r.Context())
	if err := h.Directory.RequireTenantAdmin(p); err != nil {
		writeError(w, err)
		return
	}
	params, err := listParameters(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	q, err := h.searchFilter(s, params)
	if err != nil {
		writeError(w, err)
		return
	}
	entries, total, err := h.Directory.Search(r.Context(), p, q)
	if err != nil {
		writeError(w, err)
		return
	}
	docs := make([]document, 0, len(entries))
	for _, entry := range entries {
		if entry.User != nil {
			docs = append(docs, project(h.userDocument(*entry.User), userSchema, params.projection))
		} else {
			docs = append(docs, project(h.groupDocument(*entry.Group), groupSchema, params.projection))
		}
	}
	list(w, docs, total, q.Start)
}

func respond(w http.ResponseWriter, doc document, s schema, params projection, status int) {
	meta, _ := bodyObject(doc["meta"])
	if location := stringAttr(meta, "location"); location != "" {
		w.Header().Set("Location", location)
	}
	httpapi.Write(w, status, httpapi.SCIM, project(doc, s, params))
}

func resourceProjection(r *http.Request) (projection, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return projection{}, invalidSyntax("Invalid query parameters.")
	}
	p := projection{include: splitAttributes(query.Get("attributes")), exclude: splitAttributes(query.Get("excludedAttributes"))}
	if len(query["attributes"]) > 1 || len(query["excludedAttributes"]) > 1 ||
		(len(p.include) > 0 && len(p.exclude) > 0) || len(p.include)+len(p.exclude) > 128 {
		return p, invalidValue("Invalid projection parameters.")
	}
	return p, nil
}
