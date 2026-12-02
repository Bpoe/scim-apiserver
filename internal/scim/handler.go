package scim

import (
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/audit"
	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/authz"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
	"github.com/google/uuid"
)

type Handler struct {
	Users     directory.UserRepository
	Groups    directory.GroupRepository
	Passwords *authn.Passwords
	Audit     audit.Recorder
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
			h.user(w, r, uid, false)
		}
	case "Me":
		if id != "" {
			writeError(w, directory.ErrNotFound)
			return
		}
		h.user(w, r, authn.FromContext(r.Context()).UserID, true)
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
	if !authz.ManageDirectory(p) {
		writeError(w, directory.ErrForbidden)
		return
	}
	params, err := listParameters(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	q, err := searchFilter(s, params)
	if err != nil {
		writeError(w, err)
		return
	}
	var docs []directory.Document
	var total int
	switch s.id {
	case directory.UserSchema:
		docs, total, err = h.Users.ListUsers(r.Context(), p.TenantID, h.BaseURL, q)
	case directory.GroupSchema:
		docs, total, err = h.Groups.ListGroups(r.Context(), p.TenantID, h.BaseURL, q)
	default:
		docs, total, err = h.Groups.ListResources(r.Context(), p.TenantID, h.BaseURL, q)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	for i, doc := range docs {
		meta, _ := bodyObject(doc["meta"])
		kind := userSchema
		if meta["resourceType"] == "Group" {
			kind = groupSchema
		}
		docs[i] = project(doc, kind, params.projection)
	}
	list(w, docs, total, q.Start)
}

func (h Handler) failedMutation(w http.ResponseWriter, r *http.Request, event audit.Event, err error) {
	if h.Audit.Record(r.Context(), event) != nil {
		err = problem{503, "", "Operation is unavailable."}
	}
	writeError(w, err)
}

func respond(w http.ResponseWriter, doc directory.Document, s schema, params projection, status int) {
	meta, _ := bodyObject(doc["meta"])
	if location := directory.String(meta, "location"); location != "" {
		w.Header().Set("Location", location)
	}
	httpapi.Write(w, status, httpapi.SCIM, project(doc, s, params))
}

func (h Handler) createUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	event := audit.Event{Actor: p.UserID, Tenant: p.TenantID, Action: "user.create", TargetType: "User"}
	fail := func(err error) { h.failedMutation(w, r, event, err) }
	if !authz.ManageDirectory(p) {
		fail(directory.ErrForbidden)
		return
	}
	params, err := resourceProjection(r)
	if err != nil {
		fail(err)
		return
	}
	body, err := httpapi.Object(w, r)
	if err != nil {
		fail(err)
		return
	}
	writable, err := userReplacement(body)
	if err != nil {
		fail(err)
		return
	}
	change, err := h.userChange(ctx, p, writable, nil, true)
	if err != nil {
		fail(err)
		return
	}
	doc, err := h.Users.CreateUser(ctx, p, h.BaseURL, change)
	if err != nil {
		fail(err)
		return
	}
	respond(w, doc, userSchema, params, http.StatusCreated)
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

func (h Handler) user(w http.ResponseWriter, r *http.Request, id uuid.UUID, me bool) {
	ctx := r.Context()
	p := authn.FromContext(ctx)
	method := r.Method
	if method != http.MethodGet && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete {
		httpapi.Allow(w, r, "GET, PUT, PATCH, DELETE")
		return
	}
	lookup := h.Users.FindUser(ctx, p.TenantID, id)
	if method == http.MethodGet {
		if lookup != nil {
			writeError(w, lookup)
			return
		}
		if !authz.AccessUser(p, id) {
			writeError(w, directory.ErrForbidden)
			return
		}
		params, err := resourceProjection(r)
		if err != nil {
			writeError(w, err)
			return
		}
		doc, err := h.Users.GetUser(ctx, p.TenantID, id, h.BaseURL)
		if err != nil {
			writeError(w, err)
			return
		}
		respond(w, doc, userSchema, params, http.StatusOK)
		return
	}
	event := audit.Event{Actor: p.UserID, Tenant: p.TenantID, Action: "user.update", TargetType: "User"}
	if method == http.MethodDelete {
		event.Action = "user.delete"
	}
	fail := func(err error) { h.failedMutation(w, r, event, err) }
	if lookup != nil {
		fail(lookup)
		return
	}
	if !authz.AccessUser(p, id) {
		fail(directory.ErrForbidden)
		return
	}
	event.Target = id
	params, err := resourceProjection(r)
	if err != nil {
		fail(err)
		return
	}
	if method == http.MethodDelete {
		if me || id == p.UserID || !authz.ManageDirectory(p) {
			fail(directory.ErrForbidden)
			return
		}
		if err := h.Users.DeleteUser(ctx, p, id); err != nil {
			fail(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, err := httpapi.Object(w, r)
	if err != nil {
		fail(err)
		return
	}
	var ops []operation
	var replacement directory.Document
	if method == http.MethodPatch {
		ops, err = operations(body)
	} else {
		replacement, err = userReplacement(body)
	}
	if err != nil {
		fail(err)
		return
	}
	doc, err := h.Users.UpdateUser(ctx, p, id, h.BaseURL, func(before directory.Document) (directory.UserChange, error) {
		next := replacement
		if method == http.MethodPatch {
			var err error
			next, err = applyPatch(userSchema, before, ops, selfGuard(p))
			if err != nil {
				return directory.UserChange{}, err
			}
		} else if !authz.ManageDirectory(p) {
			next = preserveProtected(next, before)
		}
		return h.userChange(ctx, p, next, before, false)
	})
	if err != nil {
		fail(err)
		return
	}
	respond(w, doc, userSchema, params, http.StatusOK)
}
