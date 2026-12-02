package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stuft2/knok/internal/config"
)

type Provider struct {
	Client      *http.Client
	Store       *Store
	OpenBrowser func(context.Context, string) error
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c <= 32 || c >= 127 {
			return false
		}
	}
	return true
}
func ValidateSecret(a config.Auth, value string) error {
	if value == "" {
		return fmt.Errorf("credential input is empty")
	}
	if (a.Type == "bearer" || a.Type == "api-key") && !validToken(value) {
		return fmt.Errorf("invalid token or API key")
	}
	return nil
}

// ReadSecret removes one trailing CRLF or LF and preserves other whitespace.
// For blocking input, callers must provide an io.ReadCloser whose Close unblocks
// Read. Cancellation closes that input; successful reads leave it open.
func ReadSecret(ctx context.Context, in io.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("credential input canceled: %w", err)
	}
	if closer, ok := in.(io.ReadCloser); ok {
		closed := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(closed)
			_ = closer.Close()
		})
		defer func() {
			if !stop() {
				<-closed
			}
		}()
	}
	b, err := io.ReadAll(io.LimitReader(in, (64<<10)+1))
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("credential input canceled: %w", err)
	}
	if err != nil || len(b) > 64<<10 {
		return "", fmt.Errorf("credential input failed or exceeded 64 KiB")
	}
	v := string(b)
	if strings.HasSuffix(v, "\r\n") {
		v = strings.TrimSuffix(v, "\r\n")
	} else {
		v = strings.TrimSuffix(v, "\n")
	}
	if v == "" {
		return "", fmt.Errorf("credential input is empty")
	}
	return v, nil
}

// needsRenewal uses provider-supplied expiry when available. Unknown-expiry
// tokens remain usable until rejected by the provider; no lifetime is invented.
func needsRenewal(a config.Auth, c Credentials, now time.Time) bool {
	if !validToken(c.AccessToken) {
		return true
	}
	renewable := canRenew(a, c)
	if c.ExpiresAt.IsZero() {
		return false
	}
	return !now.Before(c.ExpiresAt) || (renewable && !now.Add(30*time.Second).Before(c.ExpiresAt))
}

func canRenew(a config.Auth, c Credentials) bool {
	return (a.Type == "oauth2-authorization-code" && c.RefreshToken != "") || (a.Type == "oauth2-client-credentials" && c.Secret != "")
}

func (p Provider) Apply(ctx context.Context, req *http.Request, a config.Auth, ephemeral *Credentials) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("configured authentication requires HTTPS")
	}
	var c Credentials
	if ephemeral != nil {
		c = *ephemeral
		if strings.HasPrefix(a.Type, "oauth2-") && c.AccessToken == "" {
			if a.Type != "oauth2-client-credentials" {
				return fmt.Errorf("authorization-code ephemeral requests require a piped access token")
			}
			var err error
			c, err = p.exchange(ctx, a, c, url.Values{"grant_type": {"client_credentials"}, "scope": {strings.Join(a.Scopes, " ")}})
			if err != nil {
				return err
			}
		}
	} else {
		id := Identity(req.URL.Hostname(), a)
		err := p.Store.WithLock(ctx, id, func() error {
			var err error
			c, err = p.Store.Load(id)
			if err != nil {
				return err
			}
			if strings.HasPrefix(a.Type, "oauth2-") && needsRenewal(a, c, time.Now()) {
				form := url.Values{"grant_type": {"client_credentials"}, "scope": {strings.Join(a.Scopes, " ")}}
				if a.Type == "oauth2-authorization-code" {
					if c.RefreshToken == "" {
						return fmt.Errorf("session cannot renew; run knok auth login")
					}
					form = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {c.RefreshToken}}
				}
				c, err = p.exchange(ctx, a, c, form)
				if err != nil {
					return err
				}
				if err := p.Store.Save(id, c); err != nil {
					return fmt.Errorf("renewed OAuth session could not be saved; run knok auth login again: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	switch a.Type {
	case "basic":
		if err := ValidateSecret(a, c.Secret); err != nil {
			return err
		}
		req.SetBasicAuth(a.Username, c.Secret)
	case "api-key":
		if !config.ValidAPIKeyHeader(a.Header) {
			return fmt.Errorf("invalid API-key header")
		}
		if err := ValidateSecret(a, c.Secret); err != nil {
			return err
		}
		req.Header.Set(a.Header, c.Secret)
	case "bearer":
		if !validToken(c.AccessToken) {
			return fmt.Errorf("invalid bearer token")
		}
		req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	case "oauth2-client-credentials", "oauth2-authorization-code":
		if !validToken(c.AccessToken) {
			return fmt.Errorf("invalid access token")
		}
		req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	default:
		return fmt.Errorf("unsupported authentication type")
	}
	return nil
}
func (p Provider) Login(ctx context.Context, host string, a config.Auth, secret string) error {
	c := Credentials{Secret: secret}
	if a.Type == "bearer" {
		c.AccessToken = secret
		c.Secret = ""
	}
	login := func() error {
		// Fail before opening a browser or contacting a provider if protected
		// storage cannot be used. The random key contains no supplied credentials.
		if _, err := p.Store.aead(Identity(host, a), true); err != nil {
			return err
		}
		var err error
		switch a.Type {
		case "oauth2-authorization-code":
			c, err = p.browserLogin(ctx, a, c)
		case "oauth2-client-credentials":
			c, err = p.exchange(ctx, a, c, url.Values{"grant_type": {"client_credentials"}, "scope": {strings.Join(a.Scopes, " ")}})
		default:
			err = ValidateSecret(a, secret)
		}
		if err != nil {
			return err
		}
		return p.Store.Save(Identity(host, a), c)
	}
	return p.Store.WithLock(ctx, Identity(host, a), login)
}
func (p Provider) exchange(ctx context.Context, a config.Auth, c Credentials, form url.Values) (Credentials, error) {
	u, err := url.Parse(a.TokenURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return Credentials{}, fmt.Errorf("token endpoint requires HTTPS")
	}
	method := a.TokenAuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	if method != "none" && c.Secret == "" {
		return Credentials{}, fmt.Errorf("client secret required; use knok auth login --secret-stdin")
	}
	switch method {
	case "none":
		form.Set("client_id", a.ClientID)
	case "client_secret_post":
		form.Set("client_id", a.ClientID)
		form.Set("client_secret", c.Secret)
	case "client_secret_basic":
	default:
		return Credentials{}, fmt.Errorf("invalid token authentication method")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, fmt.Errorf("invalid token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(a.ClientID), url.QueryEscape(c.Secret))
	}
	client := http.Client{Timeout: 30 * time.Second}
	if p.Client != nil {
		client = *p.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	started := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("OAuth token request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if form.Get("grant_type") == "refresh_token" {
			return Credentials{}, fmt.Errorf("OAuth refresh failed (HTTP %d); run knok auth login if authorization was revoked", res.StatusCode)
		}
		return Credentials{}, fmt.Errorf("OAuth token endpoint returned HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return Credentials{}, fmt.Errorf("invalid or oversized OAuth token response")
	}
	var t struct {
		AccessToken  string          `json:"access_token"`
		TokenType    string          `json:"token_type"`
		RefreshToken string          `json:"refresh_token"`
		ExpiresIn    json.RawMessage `json:"expires_in"`
	}
	if json.Unmarshal(b, &t) != nil || !validToken(t.AccessToken) || !strings.EqualFold(t.TokenType, "Bearer") {
		return Credentials{}, fmt.Errorf("invalid OAuth Bearer token response")
	}
	c.AccessToken = t.AccessToken
	c.ExpiresAt = time.Time{}
	if t.RefreshToken != "" {
		c.RefreshToken = t.RefreshToken
	}
	var seconds int64
	if json.Unmarshal(t.ExpiresIn, &seconds) == nil && seconds > 0 && seconds <= int64((1<<63-1)/int64(time.Second)) {
		c.ExpiresAt = started.Add(time.Duration(seconds) * time.Second)
	}
	return c, nil
}

type Status struct {
	Saved     bool       `json:"saved"`
	Valid     bool       `json:"valid"`
	CanRenew  bool       `json:"can_renew"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (p Provider) Status(ctx context.Context, host string, a config.Auth) (Status, error) {
	var status Status
	id := Identity(host, a)
	err := p.Store.WithLock(ctx, id, func() error {
		c, err := p.Store.Load(id)
		if errors.Is(err, ErrSessionMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		status.Saved = true
		oauth := strings.HasPrefix(a.Type, "oauth2-")
		status.Valid = (!oauth && (c.Secret != "" || c.AccessToken != "")) || (validToken(c.AccessToken) && !c.ExpiresAt.IsZero() && !needsRenewal(a, c, time.Now()))
		status.CanRenew = canRenew(a, c)
		if !c.ExpiresAt.IsZero() {
			status.ExpiresAt = &c.ExpiresAt
		}
		return nil
	})
	return status, err
}
func (p Provider) Logout(ctx context.Context, host string, a config.Auth) error {
	id := Identity(host, a)
	return p.Store.WithLock(ctx, id, func() error { return p.Store.Delete(id) })
}
