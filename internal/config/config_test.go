package config

import (
	"strings"
	"testing"
)

func TestParseAndNormalize(t *testing.T) {
	c, err := Parse(strings.NewReader(`version: 2
hosts:
  API.Example.com.:
    auth:
      type: bearer
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Hosts["api.example.com"].Auth.Type != "bearer" {
		t.Fatal("host was not normalized")
	}
}
func TestRejectInvalidConfig(t *testing.T) {
	cases := map[string]string{ //nolint:gosec // Synthetic invalid configurations test secret-field rejection.
		"unknown":              "version: 2\nsecret: sensitive\n",
		"duplicate":            "version: 2\nversion: 2\n",
		"normalized duplicate": "version: 2\nhosts: {API.example: {auth: {type: bearer}}, api.example.: {auth: {type: bearer}}}",
		"wildcard":             "version: 2\nhosts: {'*.example.com': {auth: {type: bearer}}}",
		"port":                 "version: 2\nhosts: {'api.example:443': {auth: {type: bearer}}}",
		"alias":                "version: 2\nhosts: &x {}\nother: *x",
		"custom tag":           "version: 2\nhosts: !secret {}",
		"multi document":       "version: 2\nhosts: {}\n---\nversion: 1",
		"version":              "version: 1",
		"malformed":            "version: 2\nhosts: [sensitive",
		"numeric secret":       "version: 2\nhosts: {example.com: {auth: {type: bearer, token: 123}}}",
		"mixed source":         "version: 2\nhosts: {example.com: {auth: {type: bearer, token: {env: X, command: [echo, sensitive]}}}}",
		"mixed auth":           "version: 2\nhosts: {example.com: {auth: {type: bearer, username: sensitive}}}",
		"empty command":        "version: 2\nhosts: {example.com: {auth: {type: bearer, token: {command: []}}}}",
		"insecure oauth":       "version: 2\nhosts: {example.com: {auth: {type: oauth2-client-credentials, token_url: 'http://auth.example/token', client_id: x}}}",
		"deep":                 "version: 2\nhosts: " + strings.Repeat("[", 40) + "sensitive" + strings.Repeat("]", 40),
		"large":                strings.Repeat(" ", MaxSize+1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(input))
			if err == nil {
				t.Fatal("accepted invalid config")
			}
			if strings.Contains(err.Error(), "sensitive") {
				t.Fatal("error exposed contents")
			}
		})
	}
}
func TestOAuthDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader(`version: 2
hosts:
  example.com:
    auth:
      type: oauth2-client-credentials
      token_url: https://auth.example/token
      client_id: app
      scopes: [read, write]
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Hosts["example.com"].Auth.TokenAuthMethod != "client_secret_basic" {
		t.Fatal("missing default")
	}
}

func TestValidationErrorsIdentifyLocation(t *testing.T) {
	for _, text := range []string{
		"version: 2\nunknown: sensitive\n",
		"version: 2\nhosts:\n  api.example.com:\n    auth:\n      type: unsupported\n",
	} {
		_, err := Parse(strings.NewReader(text))
		if err == nil || !strings.Contains(err.Error(), "line ") || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("missing safe error location", err)
		}
	}
}

func TestClientIDSources(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"literal", `my-client`, true},
		{"environment", `{env: CLIENT_ID}`, false},
		{"command", `{command: [pass-cli, item, view, --field, API Key]}`, false},
		{"empty", `''`, false},
		{"empty reference", `{}`, false},
		{"empty command", `{command: []}`, false},
		{"mixed reference", `{env: CLIENT_ID, command: [echo, x]}`, false},
		{"unknown field", `{env: CLIENT_ID, unknown: sensitive}`, false},
		{"nested unknown field", `{command: {unknown: sensitive}}`, false},
		{"sequence", `[sensitive]`, false},
		{"numeric", `123`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "version: 2\nhosts:\n  api.example.com:\n    auth:\n      type: oauth2-client-credentials\n      token_url: https://api.example.com/token\n      client_id: " + tc.value + "\n"
			c, err := Parse(strings.NewReader(text))
			if (err == nil) != tc.valid {
				t.Fatalf("valid = %v, error = %v", tc.valid, err)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatal("error exposed configuration")
			}
			if tc.name == "literal" && c.Hosts["api.example.com"].Auth.ClientID != "my-client" {
				t.Fatal("literal ID compatibility lost")
			}
		})
	}
}

func TestRejectLiteralSecrets(t *testing.T) {
	for _, settings := range []string{
		"type: bearer\n      token: literal-token",
		"type: basic\n      username: user\n      password: 'literal-password'",
		"type: oauth2-client-credentials\n      token_url: https://example.com/token\n      client_id: app\n      client_secret: 'literal-secret'",
	} {
		_, err := Parse(strings.NewReader("version: 2\nhosts:\n  example.com:\n    auth:\n      " + settings + "\n"))
		if err == nil {
			t.Fatal("literal secret accepted")
		}
	}
}

func TestAPIKeyConfig(t *testing.T) {
	if _, err := Parse(strings.NewReader("version: 2\nhosts: {example.com: {auth: {type: api-key, header: X-API-Key}}}")); err != nil {
		t.Fatal(err)
	}
	for _, settings := range []string{
		"type: api-key, key: sensitive",
		"type: api-key, header: 'Bad Header'",
		"type: api-key, header: Host",
		"type: api-key, header: content-length",
		"type: api-key, header: X-Key, key: sensitive, token: other",
		"type: bearer, token: other, key: sensitive",
		"type: basic, username: user, password: other, header: X-Key",
		"type: api-key, header: X-Key, key: {env: KEY, command: [helper]}",
	} {
		_, err := Parse(strings.NewReader("version: 2\nhosts: {example.com: {auth: {" + settings + "}}}"))
		if err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("unsafe or missing validation: %v", err)
		}
	}
}
