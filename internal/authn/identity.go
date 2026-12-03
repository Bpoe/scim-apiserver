package authn

import (
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/secure/precis"
)

const SystemDomain = "identity.invalid"

var ErrLogin = errors.New("invalid qualified username")

func Domain(input string) (string, error) {
	if input == "" || len(input) > 1024 || !utf8.ValidString(input) {
		return "", ErrLogin
	}
	name, err := idna.Lookup.ToASCII(input)
	if err != nil {
		return "", ErrLogin
	}
	name = strings.ToLower(name)
	if len(name) > 253 || !strings.Contains(name, ".") {
		return "", ErrLogin
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrLogin
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrLogin
			}
		}
	}
	return name, nil
}

// Login prepares the local part with UsernameCaseMapped and canonicalizes the domain.
func Login(input string) (canonical, domain string, err error) {
	if len(input) > 2048 || !utf8.ValidString(input) || strings.Count(input, "@") != 1 || strings.Contains(input, ":") {
		return "", "", ErrLogin
	}
	local, rawDomain, _ := strings.Cut(input, "@")
	local, err = precis.UsernameCaseMapped.String(local)
	if err != nil || len(local) == 0 || len(local) > 254 || strings.ContainsAny(local, "@:") {
		return "", "", ErrLogin
	}
	domain, err = Domain(rawDomain)
	if err != nil {
		return "", "", err
	}
	return local + "@" + domain, domain, nil
}

// LoginComparison prepares complete logins and the fragments used by SCIM filters.
func LoginComparison(raw string) string {
	if canonical, _, err := Login(raw); err == nil {
		return canonical
	}
	if fragment, err := precis.UsernameCaseMapped.String(raw); err == nil {
		return fragment
	}
	return raw
}
