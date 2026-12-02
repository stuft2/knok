// Package config reads and validates knok's host authentication configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

const MaxSize = 1 << 20

var yamlLine = regexp.MustCompile(`(?:^|\n|yaml: )\s*line ([0-9]+)`)

func yamlError(message string, err error) error {
	if line := yamlLine.FindStringSubmatch(err.Error()); len(line) == 2 {
		return fmt.Errorf("%s at line %s", message, line[1])
	}
	return fmt.Errorf("%s", message)
}

type Auth struct {
	Type            string   `yaml:"type" json:"type"`
	Header          string   `yaml:"header" json:"header,omitempty"`
	Username        string   `yaml:"username" json:"username,omitempty"`
	TokenURL        string   `yaml:"token_url" json:"token_url,omitempty"`
	AuthorizeURL    string   `yaml:"authorize_url" json:"authorize_url,omitempty"`
	ClientID        string   `yaml:"client_id" json:"client_id,omitempty"`
	Scopes          []string `yaml:"scopes" json:"scopes,omitempty"`
	RedirectURI     string   `yaml:"redirect_uri" json:"redirect_uri,omitempty"`
	TokenAuthMethod string   `yaml:"token_auth_method" json:"token_auth_method,omitempty"`
	// PKCE defaults to S256. "disabled" is an explicit provider compatibility exception.
	PKCE string `yaml:"pkce" json:"pkce,omitempty"`
}
type Host struct {
	Auth Auth `yaml:"auth"`
}
type Config struct {
	Version int             `yaml:"version"`
	Hosts   map[string]Host `yaml:"hosts"`
}

func Hostname(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func DefaultPath() (string, error) {
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		if !filepath.IsAbs(base) {
			return "", fmt.Errorf("XDG_CONFIG_HOME must be absolute")
		}
		return filepath.Join(base, "knok", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "knok", "config.yaml"), nil
}

func Load(path string, explicit bool) (Config, error) {
	f, err := os.Open(path) //nolint:gosec // The caller explicitly selects the local configuration file.
	if os.IsNotExist(err) && !explicit {
		return Config{Version: 2}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("open configuration: %w", err)
	}
	defer func() { _ = f.Close() }()
	return Parse(f)
}

func Parse(r io.Reader) (Config, error) {
	var c Config
	b, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return c, fmt.Errorf("read configuration: %w", err)
	}
	if len(b) > MaxSize {
		return c, fmt.Errorf("configuration exceeds 1 MiB")
	}
	var node yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(b))
	// Do not forward parser errors: they can quote input containing credentials.
	if err := dec.Decode(&node); err != nil {
		return c, yamlError("invalid YAML configuration", err)
	}
	if err := checkNode(&node, 0); err != nil {
		return c, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("configuration must contain one YAML document")
	}
	strict := yaml.NewDecoder(bytes.NewReader(b))
	strict.KnownFields(true)
	if err := strict.Decode(&c); err != nil {
		return c, yamlError("configuration contains an unknown field, duplicate key, or invalid value; remove legacy secret/source fields and use piped auth login (see docs/configuration.md)", err)
	}
	if c.Version != 2 {
		return c, fmt.Errorf("configuration version must be 2; migration required: remove secret fields and source references, then use auth login with stdin (see docs/configuration.md)")
	}
	hostLines := make(map[string]int)
	if len(node.Content) > 0 {
		root := node.Content[0]
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "hosts" {
				hosts := root.Content[i+1]
				for j := 0; j+1 < len(hosts.Content); j += 2 {
					hostLines[hosts.Content[j].Value] = hosts.Content[j].Line
				}
			}
		}
	}
	normalized := make(map[string]Host, len(c.Hosts))
	for name, h := range c.Hosts {
		key := Hostname(name)
		if !validHost(key) {
			return c, fmt.Errorf("invalid host entry at line %d", hostLines[name])
		}
		if _, ok := normalized[key]; ok {
			return c, fmt.Errorf("duplicate normalized hostname at line %d", hostLines[name])
		}
		if err := h.Auth.validate(); err != nil {
			return c, fmt.Errorf("host authentication at line %d: %w", hostLines[name], err)
		}
		normalized[key] = h
	}
	c.Hosts = normalized
	return c, nil
}

func checkNode(n *yaml.Node, depth int) error {
	if depth > 32 {
		return fmt.Errorf("configuration nesting exceeds 32 levels")
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("YAML aliases and anchors are unsupported at line %d", n.Line)
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!int" && depth != 2 {
		return fmt.Errorf("expected a string at line %d; quote numeric identifiers", n.Line)
	}
	if n.Tag != "" && n.Tag != "!!map" && n.Tag != "!!seq" && n.Tag != "!!str" && n.Tag != "!!int" && n.Tag != "!!null" {
		return fmt.Errorf("unsupported YAML type at line %d", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || seen[k.Value] {
				return fmt.Errorf("invalid or duplicate mapping key at line %d", k.Line)
			}
			seen[k.Value] = true
		}
	}
	for _, child := range n.Content {
		if err := checkNode(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}
func validHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
func (a *Auth) validate() error {
	oauth := a.Type == "oauth2-client-credentials" || a.Type == "oauth2-authorization-code"
	if a.Type != "api-key" && a.Header != "" {
		return fmt.Errorf("header requires api-key authentication")
	}
	if a.Type != "basic" && a.Username != "" {
		return fmt.Errorf("username requires basic authentication")
	}
	if !oauth && (a.TokenURL != "" || a.ClientID != "" || a.AuthorizeURL != "" || a.RedirectURI != "" || a.TokenAuthMethod != "" || a.Scopes != nil || a.PKCE != "") {
		return fmt.Errorf("OAuth fields require OAuth authentication")
	}
	switch a.Type {
	case "api-key":
		if !ValidAPIKeyHeader(a.Header) {
			return fmt.Errorf("api-key requires a valid header")
		}
	case "bearer":
	case "basic":
		if a.Username == "" || strings.ContainsAny(a.Username, ":\r\n") {
			return fmt.Errorf("basic requires a valid username")
		}
	case "oauth2-client-credentials", "oauth2-authorization-code":
		if a.ClientID == "" {
			return fmt.Errorf("OAuth requires a literal client_id")
		}
		if !httpsEndpoint(a.TokenURL) {
			return fmt.Errorf("token_url must be an absolute HTTPS URL without userinfo or fragment")
		}
		if a.TokenAuthMethod == "" {
			a.TokenAuthMethod = "client_secret_basic"
			if a.Type == "oauth2-authorization-code" {
				a.TokenAuthMethod = "none"
			}
		}
		if a.TokenAuthMethod != "client_secret_basic" && a.TokenAuthMethod != "client_secret_post" && (a.Type != "oauth2-authorization-code" || a.TokenAuthMethod != "none") {
			return fmt.Errorf("invalid token_auth_method")
		}
		if a.Type == "oauth2-authorization-code" {
			if !httpsEndpoint(a.AuthorizeURL) {
				return fmt.Errorf("authorize_url must be an absolute HTTPS URL without userinfo or fragment")
			}
			u, err := url.Parse(a.RedirectURI)
			if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" || u.Path == "" {
				return fmt.Errorf("redirect_uri must be an HTTP loopback IP URL with explicit port and path")
			}
			if a.PKCE == "" {
				a.PKCE = "S256"
			}
			if a.PKCE != "S256" && a.PKCE != "disabled" {
				return fmt.Errorf("pkce must be S256 or explicitly disabled for provider compatibility")
			}
		} else if a.AuthorizeURL != "" || a.RedirectURI != "" || a.PKCE != "" {
			return fmt.Errorf("browser fields require authorization-code authentication")
		}
		for _, s := range a.Scopes {
			if s == "" {
				return fmt.Errorf("empty OAuth scope")
			}
			for _, c := range s {
				if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
					return fmt.Errorf("invalid OAuth scope")
				}
			}
		}
	default:
		return fmt.Errorf("unsupported authentication type")
	}
	return nil
}
func httpsEndpoint(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// ValidAPIKeyHeader excludes transport-controlled headers.
func ValidAPIKeyHeader(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$%&'*+-.^`|~", c) {
			return false
		}
	}
	switch strings.ToLower(s) {
	case "host", "content-length", "connection", "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection", "proxy-authorization":
		return false
	}
	return true
}
