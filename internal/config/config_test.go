package config

import "testing"

func TestPublicBase(t *testing.T) {
	for raw, want := range map[string]string{
		"https://identity.example/v2":            "https://identity.example/v2",
		"https://identity.example:8443/scim/v2/": "https://identity.example:8443/scim/v2",
		"http://identity.example/v2":             "",
		"https://user:pass@identity.example/v2":  "",
		"https://identity.example/v2?q=test":     "",
		"https://identity.example/v2#fragment":   "",
		"https://identity.example/a/../v2":       "",
		"https://identity.example:bad/v2":        "",
		"https://identity.example/scim":          "",
	} {
		got, err := PublicBase(raw)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("unexpected public base result for %q: %q, %v", raw, got, err)
		}
	}
}
