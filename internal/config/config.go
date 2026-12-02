// Package config reads deployment configuration and secret files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
)

type Config struct {
	RuntimeRole                                               string
	AuditRetention                                            time.Duration
	Database, Listen, BaseURL, TLSCert, TLSKey, BootstrapFile string
	Hash                                                      authn.Cost
	PasswordMax, HashConcurrency                              int
	Limits                                                    authn.LimitConfig
}

func Load(mode string) (Config, error) {
	var c Config
	var err error
	c.Database, err = secret("SCIM_DATABASE_URL")
	if err != nil || c.Database == "" {
		return c, errors.New("configure SCIM_DATABASE_URL or SCIM_DATABASE_URL_FILE")
	}
	if mode == "migrate" {
		c.RuntimeRole = os.Getenv("SCIM_RUNTIME_ROLE")
		if len(c.RuntimeRole) > 63 || strings.ContainsRune(c.RuntimeRole, 0) {
			return c, errors.New("invalid SCIM_RUNTIME_ROLE")
		}
		return c, nil
	}
	if mode == "ready" {
		return c, nil
	}
	c.BootstrapFile = os.Getenv("SCIM_BOOTSTRAP_FILE")
	numbers := []struct {
		key                string
		dest               *int
		fallback, min, max int
	}{
		{"SCIM_ARGON_MEMORY_KIB", nil, int(authn.DefaultCost.Memory), 8192, 256 * 1024},
		{"SCIM_ARGON_PASSES", nil, int(authn.DefaultCost.Passes), 1, 10},
		{"SCIM_ARGON_LANES", nil, int(authn.DefaultCost.Lanes), 1, 16},
		{"SCIM_PASSWORD_MAX_BYTES", &c.PasswordMax, 1024, 256, 4096},
		{"SCIM_ARGON_CONCURRENCY", &c.HashConcurrency, 4, 1, 64},
		{"SCIM_RATE_ACCOUNT", &c.Limits.Account, 8, 1, 10000},
		{"SCIM_RATE_SOURCE", &c.Limits.Source, 32, 1, 10000},
		{"SCIM_RATE_KEYS", &c.Limits.Keys, 16384, 2, 1000000},
		{"SCIM_RATE_WINDOW_SECONDS", nil, 60, 1, 3600},
	}
	var values [9]int
	for i, n := range numbers {
		v := n.fallback
		if raw := os.Getenv(n.key); raw != "" {
			v, err = strconv.Atoi(raw)
		}
		if err != nil || v < n.min || v > n.max {
			return c, fmt.Errorf("invalid %s", n.key)
		}
		values[i] = v
		if n.dest != nil {
			*n.dest = v
		}
	}
	c.Hash = authn.Cost{Memory: uint32(values[0]), Passes: uint32(values[1]), Lanes: uint8(values[2])}
	c.Limits.Window = time.Duration(values[8]) * time.Second
	if mode == "bootstrap" || mode == "recover" {
		return c, nil
	}
	days := 365
	if raw := os.Getenv("SCIM_AUDIT_RETENTION_DAYS"); raw != "" {
		days, err = strconv.Atoi(raw)
		if err != nil || days < 1 || days > 3650 {
			return c, errors.New("invalid SCIM_AUDIT_RETENTION_DAYS")
		}
	}
	c.AuditRetention = time.Duration(days) * 24 * time.Hour
	c.Listen = os.Getenv("SCIM_LISTEN")
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	_, port, err := net.SplitHostPort(c.Listen)
	if number, parseErr := strconv.ParseUint(port, 10, 16); err != nil || parseErr != nil || number == 0 {
		return c, errors.New("invalid SCIM_LISTEN, expected host:port")
	}
	c.BaseURL, err = PublicBase(os.Getenv("SCIM_PUBLIC_BASE_URL"))
	if err != nil {
		return c, err
	}
	c.TLSCert, c.TLSKey = os.Getenv("SCIM_TLS_CERT_FILE"), os.Getenv("SCIM_TLS_KEY_FILE")
	if c.TLSCert == "" || c.TLSKey == "" {
		return c, errors.New("configure SCIM_TLS_CERT_FILE and SCIM_TLS_KEY_FILE")
	}
	return c, nil
}

func PublicBase(raw string) (string, error) {
	raw = strings.TrimSuffix(raw, "/")
	base, err := url.Parse(raw)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" ||
		base.ForceQuery || strings.Contains(raw, "#") || base.RawPath != "" || path.Clean(base.Path) != base.Path ||
		!strings.HasSuffix(base.Path, "/v2") {
		return "", errors.New("SCIM_PUBLIC_BASE_URL must be an HTTPS URL with a path ending in /v2")
	}
	return raw, nil
}

func secret(key string) (string, error) {
	value, file := os.Getenv(key), os.Getenv(key+"_FILE")
	if file == "" {
		return value, nil
	}
	if value != "" {
		return "", errors.New("ambiguous secret configuration")
	}
	body, err := readLimited(file)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r"), nil
}

func ReadAdmin(file string) (directory.NewAdmin, error) {
	var admin directory.NewAdmin
	if file == "" {
		return admin, directory.ErrUninitialized
	}
	body, err := readLimited(file)
	if err != nil {
		return admin, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&admin) != nil || decoder.Decode(new(any)) != io.EOF {
		return directory.NewAdmin{}, errors.New("invalid operator secret")
	}
	return admin, nil
}

func readLimited(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, errors.New("cannot open configured secret file")
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil || len(body) > 32768 {
		return nil, errors.New("cannot read configured secret file")
	}
	return body, nil
}
