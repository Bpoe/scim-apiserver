package scim

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

func discoveryMeta(kind, loc string) document {
	return document{"resourceType": kind, "location": loc}
}

func (h handler) providerConfig() document {
	return document{
		"schemas":        []string{core + "ServiceProviderConfig"},
		"meta":           discoveryMeta("ServiceProviderConfig", h.BaseURL+"/ServiceProviderConfig"),
		"patch":          document{"supported": true},
		"filter":         document{"supported": true, "maxResults": maxCount},
		"changePassword": document{"supported": true},
		"bulk":           document{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"sort":           document{"supported": false},
		"etag":           document{"supported": false},
		"authenticationSchemes": []any{document{
			"type": "httpbasic", "name": "HTTP Basic", "description": "HTTP Basic authentication over TLS.",
			"specUri": "https://www.rfc-editor.org/rfc/rfc7617", "primary": true,
		}},
	}
}

func (h handler) resourceType(s schema) document {
	doc := document{
		"schemas": []string{core + "ResourceType"}, "id": s.name, "name": s.name, "description": s.name,
		"endpoint": "/" + s.name + "s", "schema": s.id,
		"meta": discoveryMeta("ResourceType", h.BaseURL+"/ResourceTypes/"+s.name),
	}
	if s.extension != "" {
		doc["schemaExtensions"] = []any{document{"schema": s.extension, "required": false}}
	}
	return doc
}

func (h handler) schemaDocument(s schema) document {
	attrs := make([]attribute, 0, len(s.attrs))
	for _, a := range s.attrs {
		if a.Name != s.extension {
			attrs = append(attrs, a)
		}
	}
	return document{
		"schemas": []string{core + "Schema"}, "id": s.id, "name": s.name, "description": s.name, "attributes": descriptorAttrs(attrs),
		"meta": discoveryMeta("Schema", h.BaseURL+"/Schemas/"+url.PathEscape(s.id)),
	}
}

func (h handler) discovery(w http.ResponseWriter, r *http.Request, resource, id string) {
	if r.Method != http.MethodGet {
		httpapi.Allow(w, r, "GET")
		return
	}
	params, err := resourceProjection(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if r.URL.Query().Has("filter") {
		writeError(w, problem{403, "", "Discovery resources do not support filtering."})
		return
	}
	var docs []document
	var descriptor schema
	switch resource {
	case "ServiceProviderConfig":
		respond(w, h.providerConfig(), providerDescriptor, params, http.StatusOK)
		return
	case "ResourceTypes":
		descriptor = resourceTypeDescriptor
		docs = []document{h.resourceType(userSchema), h.resourceType(groupSchema)}
	case "Schemas":
		descriptor = schemaDescriptor
		for _, definition := range []schema{userSchema, groupSchema,
			{id: TenantSchema, name: "Tenant", attrs: []attribute{tenantID}},
			providerDescriptor, resourceTypeDescriptor, schemaDescriptor} {
			docs = append(docs, h.schemaDocument(definition))
		}
	}
	if id == "" {
		for i, doc := range docs {
			docs[i] = project(doc, descriptor, params)
		}
		list(w, docs, len(docs), 1)
		return
	}
	for _, doc := range docs {
		if strings.EqualFold(id, stringAttr(doc, "id")) {
			respond(w, doc, descriptor, params, http.StatusOK)
			return
		}
	}
	writeError(w, directory.ErrNotFound)
}

var schemaDescriptor = schema{id: core + "Schema", name: "Schema", attrs: func() []attribute {
	fields := append(commonFields(), stringsAttrs("name", "description")...)
	definitions := append(stringsAttrs("name", "type", "description", "mutability", "returned", "uniqueness"),
		attr("multiValued", "boolean"), attr("required", "boolean"), attr("caseExact", "boolean"))
	for _, name := range []string{"canonicalValues", "referenceTypes"} {
		a := attr(name, "string")
		a.Multi = true
		definitions = append(definitions, a)
	}
	sub := complexAttr("subAttributes", true, definitions...)
	return append(fields, readonly(complexAttr("attributes", true, append(definitions, sub)...), false))
}()}

var resourceTypeDescriptor = schema{id: core + "ResourceType", name: "ResourceType", attrs: append(
	commonFields(), attr("name", "string"), attr("description", "string"), reference("endpoint", "uri"), reference("schema", "uri"),
	complexAttr("schemaExtensions", true, reference("schema", "uri"), attr("required", "boolean")))}

var providerDescriptor = schema{id: core + "ServiceProviderConfig", name: "ServiceProviderConfig", attrs: func() []attribute {
	return append(commonFields(),
		reference("documentationUri", "external"),
		complexAttr("patch", false, attr("supported", "boolean")), complexAttr("sort", false, attr("supported", "boolean")),
		complexAttr("etag", false, attr("supported", "boolean")), complexAttr("changePassword", false, attr("supported", "boolean")),
		complexAttr("bulk", false, attr("supported", "boolean"), attr("maxOperations", "integer"), attr("maxPayloadSize", "integer")),
		complexAttr("filter", false, attr("supported", "boolean"), attr("maxResults", "integer")),
		complexAttr("authenticationSchemes", true, attr("name", "string"), attr("description", "string"), attr("type", "string"),
			reference("specUri", "external"), reference("documentationUri", "external"), attr("primary", "boolean")))
}()}

func descriptorAttrs(attrs []attribute) []any {
	items := make([]any, 0, len(attrs))
	for _, a := range attrs {
		item := document{
			"name": a.Name, "type": a.Type, "description": a.Description, "multiValued": a.Multi, "required": a.Required,
			"caseExact": a.CaseExact, "mutability": a.Mutability, "returned": a.Returned,
		}
		if a.Uniqueness != "" {
			item["uniqueness"] = a.Uniqueness
		}
		if len(a.ReferenceTypes) > 0 {
			item["referenceTypes"] = a.ReferenceTypes
		}
		if len(a.CanonicalValues) > 0 {
			item["canonicalValues"] = a.CanonicalValues
		}
		if len(a.Sub) > 0 {
			item["subAttributes"] = descriptorAttrs(a.Sub)
		}
		items = append(items, item)
	}
	return items
}
