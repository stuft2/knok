package config

import (
	"strings"
	"testing"
)

func TestNonsecretConfiguration(t *testing.T) {
	for _, fields := range []string{"type: bearer", "type: api-key, header: X-API-Key", "type: basic, username: user", "type: oauth2-client-credentials, token_url: 'https://auth.example/token', client_id: app", "type: oauth2-authorization-code, token_url: 'https://auth.example/token', authorize_url: 'https://auth.example/authorize', client_id: app, redirect_uri: 'http://127.0.0.1:0/callback'"} {
		if _, err := Parse(strings.NewReader("version: 2\nhosts: {api.example: {auth: {" + fields + "}}}")); err != nil {
			t.Fatal(fields, err)
		}
	}
}
func TestRejectLegacySecretSources(t *testing.T) {
	for _, field := range []string{"token: sensitive", "password: {env: sensitive}", "client_secret: {command: [sensitive]}", "key: sensitive"} {
		_, err := Parse(strings.NewReader("version: 2\nhosts: {api.example: {auth: {type: bearer, " + field + "}}}"))
		if err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("unsafe legacy field handling", err)
		}
	}
	_, err := Parse(strings.NewReader("version: 1\nhosts: {}"))
	if err == nil || !strings.Contains(err.Error(), "migration") {
		t.Fatal("missing migration instruction", err)
	}
}
