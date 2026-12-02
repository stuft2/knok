package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/stuft2/knok/internal/config"
)

func OpenBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("invalid browser authorization URL")
	}
	raw = u.String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", raw) //nolint:gosec // Validated HTTPS URL is passed as a single argument to a fixed executable, without a shell.
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", raw) //nolint:gosec // Validated HTTPS URL is passed as a single argument to a fixed executable, without a shell.
	default:
		cmd = exec.CommandContext(ctx, "xdg-open", raw) //nolint:gosec // Validated HTTPS URL is passed as a single argument to a fixed executable, without a shell.
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not open browser")
	}
	return nil
}
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate OAuth nonce")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func (p Provider) browserLogin(ctx context.Context, a config.Auth, c Credentials) (Credentials, error) {
	if a.TokenAuthMethod != "none" && c.Secret == "" {
		return Credentials{}, fmt.Errorf("client secret required; use --secret-stdin")
	}
	redirect, err := url.Parse(a.RedirectURI)
	if err != nil || redirect.Scheme != "http" || (redirect.Hostname() != "127.0.0.1" && redirect.Hostname() != "::1") || redirect.Port() == "" || redirect.Path == "" || redirect.User != nil || redirect.RawQuery != "" || redirect.Fragment != "" {
		return Credentials{}, fmt.Errorf("invalid loopback callback URL")
	}
	authorize, err := url.Parse(a.AuthorizeURL)
	if err != nil || authorize.Scheme != "https" || authorize.Hostname() == "" || authorize.User != nil || authorize.Fragment != "" {
		return Credentials{}, fmt.Errorf("authorization endpoint requires HTTPS")
	}
	state, err := randomToken()
	if err != nil {
		return Credentials{}, err
	}
	verifier, err := randomToken()
	if err != nil {
		return Credentials{}, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", redirect.Host)
	if err != nil {
		return Credentials{}, fmt.Errorf("listen for OAuth callback; check redirect port availability")
	}
	defer func() { _ = listener.Close() }()
	redirect.Host = listener.Addr().String()
	query := authorize.Query()
	query.Set("client_id", a.ClientID)
	query.Set("response_type", "code")
	query.Set("redirect_uri", redirect.String())
	query.Set("state", state)
	if len(a.Scopes) > 0 {
		query.Set("scope", strings.Join(a.Scopes, " "))
	}
	if a.PKCE != "disabled" {
		h := sha256.Sum256([]byte(verifier))
		query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
		query.Set("code_challenge_method", "S256")
	}
	authorize.RawQuery = query.Encode()
	type callback struct {
		code string
		err  error
	}
	result := make(chan callback, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Path != redirect.Path || r.Host != redirect.Host {
			http.NotFound(w, r)
			return
		}
		if r.Method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["state"]) != 1 || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "Invalid authorization state.", http.StatusBadRequest)
			return
		}
		var cb callback
		if len(q["error"]) > 0 {
			cb.err = fmt.Errorf("OAuth authorization was denied or failed")
		} else if len(q["code"]) != 1 || q.Get("code") == "" {
			http.Error(w, "Missing authorization code.", http.StatusBadRequest)
			return
		} else {
			cb.code = q.Get("code")
		}
		select {
		case result <- cb:
			_, _ = fmt.Fprintln(w, "Authorization received. You may close this tab.")
		default:
			http.Error(w, "Authorization already received.", http.StatusConflict)
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	open := p.OpenBrowser
	if open == nil {
		open = OpenBrowser
	}
	if err := open(authorize.String()); err != nil {
		return Credentials{}, fmt.Errorf("could not open authorization browser")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	select {
	case <-ctx.Done():
		return Credentials{}, fmt.Errorf("OAuth login timed out or canceled")
	case err := <-serveErr:
		if err == nil {
			return Credentials{}, fmt.Errorf("OAuth callback listener stopped")
		}
		// Do not expose listener errors, which may contain sensitive request details.
		return Credentials{}, fmt.Errorf("OAuth callback listener stopped")
	case cb := <-result:
		if cb.err != nil {
			return Credentials{}, cb.err
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {cb.code}, "redirect_uri": {redirect.String()}}
		if a.PKCE != "disabled" {
			form.Set("code_verifier", verifier)
		}
		// Login starts a fresh identity; never retain a previous user's refresh token.
		c.AccessToken = ""
		c.RefreshToken = ""
		c.ExpiresAt = time.Time{}
		return p.exchange(ctx, a, c, form)
	}
}
