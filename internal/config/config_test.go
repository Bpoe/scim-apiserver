package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestPublicBase(t *testing.T) {
	for raw, want := range map[string]string{
		"https://identity.example/v2":            "https://identity.example/v2",
		"https://identity.example:8443/scim/v2/": "https://identity.example:8443/scim/v2",
		"http://identity.example/v2":             "http://identity.example/v2",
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

func TestListenerTLSConfiguration(t *testing.T) {
	if cfg, err := listenerTLS("", ""); err != nil || cfg != nil {
		t.Fatalf("plain HTTP configuration: %v", err)
	}
	for _, pair := range [][2]string{{"cert", ""}, {"", "key"}, {"cert", "key"}} {
		if cfg, err := listenerTLS(pair[0], pair[1]); err == nil || cfg != nil {
			t.Fatalf("accepted invalid TLS configuration %v", pair)
		}
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: cert}, keyPath: {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := listenerTLS(certPath, keyPath)
	if err != nil || cfg.MinVersion != tls.VersionTLS12 || len(cfg.Certificates) != 1 {
		t.Fatalf("valid certificate pair was rejected: %v", err)
	}
}
