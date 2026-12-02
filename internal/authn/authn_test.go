package authn

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func TestLogin(t *testing.T) {
	for input, want := range map[string]string{
		"Ａlex@BÜCHER.example":  "alex@xn--bcher-kva.example",
		"Alex@EXAMPLE.org":     "alex@example.org",
		"alex:foo@example.org": "", "alex＠foo@example.org": "",
		"alex@example.org.": "", "alex@localhost": "", "a@foo..org": "",
		"foo@example.org@else.org": "", "foo\x00@example.org": "",
	} {
		got, _, err := Login(input)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("Login(%q) = %q, %v", input, got, err)
		}
	}
}

func TestPasswords(t *testing.T) {
	ctx := context.Background()
	old, err := NewPasswords(Cost{8192, 1, 1}, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	current, err := NewPasswords(Cost{8192, 2, 1}, 1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw := "  A long PaSSword:é  "
	hash, err := old.Hash(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	another, _ := old.Hash(ctx, raw)
	if another == hash {
		t.Fatal("salt was reused")
	}
	prepared, _ := current.Prepare("  A long PaSSword:é  ")
	valid, replacement, err := current.Verify(ctx, prepared, hash)
	if !valid || replacement == "" || err != nil {
		t.Fatalf("expected successful verification and upgrade, got %t, %v", valid, err)
	}
	if valid, _, _ := current.Verify(ctx, strings.TrimSpace(prepared), replacement); valid {
		t.Fatal("password was trimmed")
	}
	if valid, _, _ := current.Verify(ctx, prepared, ""); valid {
		t.Fatal("dummy credential authenticated")
	}
	if _, err := old.Hash(ctx, "short"); err != ErrPassword {
		t.Fatal("expected minimum length enforcement")
	}
	if _, err := old.Prepare(strings.Repeat("é", 513)); err != ErrPassword {
		t.Fatal("expected maximum byte length enforcement")
	}
	if _, _, err := old.Verify(ctx, raw, strings.Replace(hash, "m=8192", "m=999999999", 1)); err != ErrHash {
		t.Fatal("expected stored cost bounds")
	}
}

func TestBasic(t *testing.T) {
	encode := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	if user, password, ok := parseBasic([]string{encode("alex@example.org:a:b")}); !ok || user != "alex@example.org" || password != "a:b" {
		t.Fatal("valid credentials were rejected")
	}
	for _, bad := range [][]string{nil, {"Basic !"}, {encode(":password")}, {encode("user:")}, {encode("u:p"), encode("u:p")}, {encode("u:p\x7f")}, {"Bearer abc"}} {
		if _, _, ok := parseBasic(bad); ok {
			t.Errorf("invalid credentials accepted for %q", bad)
		}
	}
}

func BenchmarkPasswordVerification(b *testing.B) {
	p, err := NewPasswords(DefaultCost, 1024, 1)
	if err != nil {
		b.Fatal(err)
	}
	raw := "Sample benchmark password"
	hash, err := p.Hash(b.Context(), raw)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if valid, _, err := p.Verify(b.Context(), raw, hash); err != nil || !valid {
			b.Fatal("verification failed")
		}
	}
}
