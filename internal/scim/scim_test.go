package scim

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFilter(t *testing.T) {
	doc := document{
		"active": true, "userName": "alex@xn--bcher-kva.example",
		"emails": []any{document{"type": "home", "value": "Alex@Example.ORG"}, document{"type": "work", "value": "alex@example.com"}},
	}
	for query, want := range map[string]bool{
		`active eq true and userName EQ "Ａlex@Bücher.example"`:  true,
		`emails[type eq "home" and value ew ".org"]`:            true,
		`emails[type eq "work" and value ew ".org"]`:            false,
		`emails.value sw "ALEX"`:                                true,
		`not (active eq true) or not (emails.value co "other")`: true,
		`active eq false and userName pr or active eq true`:     true,
	} {
		f, err := parseFilter(userSchema, query)
		if err != nil || matches(f, doc) != want {
			t.Errorf("%s: got unexpected result, %v", query, err)
		}
	}
	for _, query := range []string{`password pr`, `active gt true`, `emails eq "x"`, `name[givenName pr]`, `userName eq 1`,
		`userName pr or`, `meta.created eq "today"`, `tenantId pr`, strings.Repeat("(", 17) + "active pr" + strings.Repeat(")", 17)} {
		if _, err := parseFilter(userSchema, query); err == nil {
			t.Errorf("accepted %s", query)
		}
	}
}

func TestPatchAndProjection(t *testing.T) {
	doc := document{
		"id": "identifier", "userName": "alex@example.org", "active": true,
		"password": "must stay internal", TenantSchema: document{"tenantId": "test"},
		"emails": []any{document{"type": "home", "value": "one", "primary": true}, document{"type": "work", "value": "two"}},
	}
	next, err := applyPatch(userSchema, doc, []operation{{Op: "replace", Path: `Emails[type eq "WORK"].primary`, Value: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	email := next["emails"].([]any)
	if email[0].(document)["primary"] != false || email[1].(document)["primary"] != true ||
		doc["emails"].([]any)[0].(document)["primary"] != true {
		t.Fatal("invalid primary selection or mutation of input")
	}
	p := project(next, userSchema, projection{include: []string{"emails.value", "password"}})
	b, _ := json.Marshal(p)
	if len(p) != 3 || strings.Contains(string(b), "internal") || strings.Contains(string(b), "primary") || strings.Contains(string(b), "work") {
		t.Fatalf("incorrect projection %s", b)
	}
	for _, path := range []string{TenantSchema + ":tenantId", "groups", "id", "active"} {
		if _, err := applyPatch(userSchema, doc, []operation{{Op: "remove", Path: path}}, nil); err == nil {
			t.Errorf("protected path was accepted: %s", path)
		}
	}
}

func TestPatchTargetSemantics(t *testing.T) {
	doc := document{
		"name":   document{"givenName": "Alex", "familyName": "Original"},
		"emails": []any{document{"value": "work@example.org", "type": "work"}},
	}
	ops := []operation{
		{Op: "replace", Path: "name", Value: document{"givenName": "Jordan"}},
		{Op: "add", Path: "emails", Value: document{"type": "work", "value": "work@example.org"}},
		{Op: "remove", Path: `emails[type eq "missing"]`},
	}
	after, err := applyPatch(userSchema, doc, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := bodyObject(after["name"])
	if name["givenName"] != "Jordan" || name["familyName"] != "Original" || len(after["emails"].([]any)) != 1 {
		t.Fatal("complex replacement or repeated add changed unrelated values")
	}
	_, err = applyPatch(userSchema, doc, []operation{{Op: "replace", Path: `emails[type eq "missing"].value`, Value: "new@example.org"}}, nil)
	if err != noTarget() {
		t.Fatalf("unmatched replacement error = %v", err)
	}
}

func TestMediaNegotiation(t *testing.T) {
	for _, tt := range []struct {
		accept []string
		valid  bool
	}{
		{nil, true}, {[]string{"application/scim+json"}, true}, {[]string{"application/*;q=0.3"}, true},
		{[]string{"*/*;q=1", "application/scim+json;q=0"}, false}, {[]string{"text/plain"}, false},
	} {
		if got := accepts(tt.accept); got != tt.valid {
			t.Errorf("Accept %v: got %t", tt.accept, got)
		}
	}
}
