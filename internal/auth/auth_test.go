package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stuft2/knok/internal/config"
)

func TestClientCredentialsAndProtectedReuse(t *testing.T) {
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != "read write" {
					t.Error("incorrect grant")
				}
				if method == "client_secret_basic" {
					id, secret, ok := r.BasicAuth()
					if !ok || id != url.QueryEscape("app +:") || secret != url.QueryEscape("sec:ret +/") {
						t.Error("incorrect basic credentials")
					}
				} else if r.Form.Get("client_secret") != "sec:ret +/" || r.Form.Get("client_id") != "app +:" {
					t.Error("incorrect form credentials")
				}
				testWrite(t, w, `{"access_token":"access-token","token_type":"Bearer","expires_in":3600}`)
			}))
			defer server.Close()
			a := config.Auth{Type: "oauth2-client-credentials", TokenURL: server.URL, ClientID: "app +:", TokenAuthMethod: method, Scopes: []string{"read", "write"}}
			p := Provider{Client: server.Client(), Store: testStore(t)}
			if err := p.Login(context.Background(), "api.example", a, "sec:ret +/"); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example/users", nil)
				if err := p.Apply(context.Background(), req, a, nil); err != nil {
					t.Fatal(err)
				}
				if req.Header.Get("Authorization") != "Bearer access-token" {
					t.Fatal("missing token")
				}
			}
			if calls.Load() != 1 {
				t.Fatal("did not reuse token")
			}
		})
	}
}
func TestBrowserLoginPKCEAndRefresh(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		t.Run(fmt.Sprint(rotate), func(t *testing.T) {
			var challenge, callbackURI string
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				calls.Add(1)
				switch r.Form.Get("grant_type") {
				case "authorization_code":
					h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
					if base64.RawURLEncoding.EncodeToString(h[:]) != challenge || r.Form.Get("code") != "code-secret" || r.Form.Get("redirect_uri") != callbackURI {
						t.Error("invalid code exchange or PKCE")
					}
					testWrite(t, w, `{"access_token":"initial","token_type":"Bearer","refresh_token":"refresh-one","expires_in":1}`)
				case "refresh_token":
					if r.Form.Get("refresh_token") != "refresh-one" {
						t.Error("wrong refresh token")
					}
					refresh := ""
					if rotate {
						refresh = `,"refresh_token":"refresh-two"`
					}
					testWritef(t, w, `{"access_token":"renewed","token_type":"Bearer","expires_in":3600%s}`, refresh)
				default:
					t.Error("unexpected grant")
				}
			}))
			defer server.Close()
			a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, AuthorizeURL: "https://auth.example/authorize", ClientID: "app", RedirectURI: "http://127.0.0.1:0/callback", TokenAuthMethod: "none", PKCE: "S256"}
			p := Provider{Client: server.Client(), Store: testStore(t), OpenBrowser: func(launchCtx context.Context, raw string) error {
				u, _ := url.Parse(raw)
				q := u.Query()
				challenge = q.Get("code_challenge")
				callbackURI = q.Get("redirect_uri")
				if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
					t.Error("missing PKCE/state")
				}
				// Invalid state must be rejected without consuming the valid login.
				res, err := testGet(launchCtx, callbackURI+"?code=attacker&state=wrong")
				if err != nil {
					return err
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusBadRequest {
					t.Error("accepted wrong state")
				}
				res, err = testGet(launchCtx, callbackURI+"?code=code-secret&state="+url.QueryEscape(q.Get("state")))
				if err == nil {
					_ = res.Body.Close()
				}
				return err
			}}
			if err := p.Login(context.Background(), "api.example", a, ""); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example/users", nil)
					if err := p.Apply(context.Background(), req, a, nil); err != nil {
						t.Error(err)
					} else if req.Header.Get("Authorization") != "Bearer renewed" {
						t.Error("wrong renewed token")
					}
				})
			}
			wg.Wait()
			if calls.Load() != 2 {
				t.Fatal("concurrent refresh was not serialized", calls.Load())
			}
			c, err := p.Store.Load(Identity("api.example", a))
			want := "refresh-one"
			if rotate {
				want = "refresh-two"
			}
			if err != nil || c.RefreshToken != want {
				t.Fatal("refresh rotation lost", err)
			}
		})
	}
}
func TestOAuthFailuresAndMissingExpiry(t *testing.T) {
	for _, tc := range []struct {
		body   string
		status int
		bad    bool
	}{
		{`{"access_token":"abc","token_type":"Bearer"}`, 200, false},
		{`{"access_token":"abc","token_type":"Bearer","expires_in":"3600"}`, 200, false},
		{`{"access_token":"sensitive","token_type":"MAC"}`, 200, true},
		{`{"access_token":"sensitive\n","token_type":"Bearer"}`, 200, true},
		{`sensitive`, 200, true},
		{strings.Repeat("s", 1<<20+1), 200, true},
		{`{"error":"sensitive"}`, 401, true},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.status); testWrite(t, w, tc.body) }))
		a := config.Auth{TokenURL: server.URL, ClientID: "app", TokenAuthMethod: "client_secret_basic"}
		c, err := (Provider{Client: server.Client()}).exchange(context.Background(), a, Credentials{Secret: "sensitive"}, url.Values{"grant_type": {"client_credentials"}})
		server.Close()
		if (err != nil) != tc.bad {
			t.Fatal(err)
		}
		if err != nil && strings.Contains(err.Error(), "sensitive") {
			t.Fatal("error disclosed secret")
		}
		if !tc.bad && !c.ExpiresAt.IsZero() {
			t.Fatal("provider omitted a valid expiry but one was invented")
		}
	}
}
func TestTokenRedirectBlocked(t *testing.T) {
	var hits atomic.Int32
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer dest.Close()
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dest.URL, http.StatusFound) }))
	defer src.Close()
	_, err := (Provider{Client: src.Client()}).exchange(context.Background(), config.Auth{TokenURL: src.URL, ClientID: "app"}, Credentials{Secret: "secret"}, url.Values{})
	if err == nil || hits.Load() != 0 {
		t.Fatal("followed token redirect")
	}
}
func TestHTTPSAndCredentialModes(t *testing.T) {
	for _, a := range []config.Auth{{Type: "bearer"}, {Type: "basic", Username: "user"}, {Type: "api-key", Header: "X-Key"}} {
		c := Credentials{Secret: "secret", AccessToken: "token"}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.example", nil)
		if err := (Provider{}).Apply(context.Background(), req, a, &c); err == nil {
			t.Fatal("HTTP credentials allowed")
		}
		req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example", nil)
		if err := (Provider{}).Apply(context.Background(), req, a, &c); err != nil {
			t.Fatal(err)
		}
		if a.Type == "basic" {
			u, p, ok := req.BasicAuth()
			if !ok || u != "user" || p != "secret" {
				t.Fatal("wrong basic")
			}
		}
	}
}
func TestIdentityIsolation(t *testing.T) {
	a := config.Auth{Type: "oauth2-authorization-code", ClientID: "app", TokenURL: "https://auth.example/token", Scopes: []string{"read"}} //nolint:gosec // Synthetic OAuth configuration contains no credentials.
	id := Identity("API.example.", a)
	if id != Identity("api.example", a) {
		t.Fatal("hostname normalization")
	}
	for _, change := range []func(*config.Auth){func(a *config.Auth) { a.ClientID = "other" }, func(a *config.Auth) { a.Scopes = []string{"write"} }, func(a *config.Auth) { a.TokenURL = "https://other/token" }} {
		b := a
		change(&b)
		if id == Identity("api.example", b) {
			t.Fatal("identity not isolated")
		}
	}
	if id == Identity("other.example", a) {
		t.Fatal("host not isolated")
	}
}
func TestReadSecret(t *testing.T) {
	for _, input := range []string{"", "\n", strings.Repeat("x", 64<<10+1)} {
		if _, err := ReadSecret(t.Context(), strings.NewReader(input)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	for _, tc := range []struct {
		name, input, want string
	}{
		{"LF", "password\n", "password"},
		{"CRLF", "password\r\n", "password"},
		{"bare CR", "password\r", "password\r"},
		{"only CR", "\r", "\r"},
		{"one ending", "password\n\n", "password\n"},
		{"CR before CRLF", "password\r\r\n", "password\r"},
		{"spaces", "has trailing space \r\n", "has trailing space "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadSecret(t.Context(), strings.NewReader(tc.input))
			if err != nil || got != tc.want {
				t.Fatalf("ReadSecret = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestReadSecretLeavesSuccessfulInputOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := &trackedSecretInput{Reader: strings.NewReader("password\n")}
	got, err := ReadSecret(ctx, input)
	cancel()
	if err != nil || got != "password" {
		t.Fatalf("ReadSecret = %q, %v", got, err)
	}
	if input.closed.Load() {
		t.Fatal("successful credential read closed caller input")
	}
}

type trackedSecretInput struct {
	io.Reader
	closed atomic.Bool
}

func (in *trackedSecretInput) Close() error {
	in.closed.Store(true)
	return nil
}

func TestLogoutSerializesWithRefresh(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-finish
		testWrite(t, w, `{"access_token":"new","token_type":"Bearer","expires_in":3600}`)
	}))
	defer server.Close()
	a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, ClientID: "app", TokenAuthMethod: "none"}
	s := testStore(t)
	id := Identity("api.example", a)
	if err := s.WithLock(context.Background(), id, func() error {
		return s.Save(id, Credentials{RefreshToken: "refresh", ExpiresAt: time.Now().Add(-time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	p := Provider{Client: server.Client(), Store: s}
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example", nil)
		done <- p.Apply(context.Background(), req, a, nil)
	}()
	<-started
	logout := make(chan error, 1)
	go func() { logout <- p.Logout(context.Background(), "api.example", a) }()
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-logout; err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(id); !errors.Is(err, ErrSessionMissing) {
		t.Fatal("refresh resurrected logged out session", err)
	}
}

func TestBrowserFailuresAndPKCEException(t *testing.T) {
	for _, mode := range []string{"denied", "canceled", "open-failed", "pkce-disabled"} {
		t.Run(mode, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				if r.Form.Get("code_verifier") != "" {
					t.Error("explicit PKCE exception ignored")
				}
				testWrite(t, w, `{"access_token":"token","token_type":"Bearer","expires_in":3600}`)
			}))
			defer server.Close()
			a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, AuthorizeURL: "https://auth.example/authorize", ClientID: "app", RedirectURI: "http://127.0.0.1:0/callback", TokenAuthMethod: "none", PKCE: "S256"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := Provider{Client: server.Client(), Store: testStore(t), OpenBrowser: func(launchCtx context.Context, raw string) error {
				if mode == "open-failed" {
					return fmt.Errorf("sensitive browser error")
				}
				if mode == "canceled" {
					cancel()
					return nil
				}
				u, _ := url.Parse(raw)
				q := u.Query()
				suffix := "error=access_denied"
				if mode == "pkce-disabled" {
					suffix = "code=code"
					if q.Get("code_challenge") != "" {
						t.Error("PKCE not disabled")
					}
				}
				res, err := testGet(launchCtx, q.Get("redirect_uri")+"?"+suffix+"&state="+url.QueryEscape(q.Get("state")))
				if err == nil {
					_ = res.Body.Close()
				}
				return err
			}}
			if mode == "pkce-disabled" {
				a.PKCE = "disabled"
			}
			err := p.Login(ctx, "api.example", a, "")
			if (err == nil) != (mode == "pkce-disabled") {
				t.Fatal(err)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive") {
				t.Fatal("secret in error")
			}
		})
	}
}
func TestRevokedAndUnrefreshableSessions(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		testWrite(t, w, `{"error":"invalid_grant","error_description":"sensitive"}`)
	}))
	defer server.Close()
	for _, refresh := range []string{"", "old-refresh"} {
		a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, ClientID: "app", TokenAuthMethod: "none"}
		s := testStore(t)
		id := Identity("api.example", a)
		if err := s.WithLock(context.Background(), id, func() error { return s.Save(id, Credentials{RefreshToken: refresh}) }); err != nil {
			t.Fatal(err)
		}
		p := Provider{Client: server.Client(), Store: s, OpenBrowser: func(context.Context, string) error { t.Error("normal request opened browser"); return nil }}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example", nil)
		err := p.Apply(context.Background(), req, a, nil)
		if err == nil || !strings.Contains(err.Error(), "login") || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("missing safe reauthorization message", err)
		}
	}
}

func TestSavedTokenExpiryPolicy(t *testing.T) {
	now := time.Now()
	a := config.Auth{Type: "oauth2-authorization-code"}
	for _, tc := range []struct {
		name    string
		expiry  time.Time
		refresh string
		renew   bool
	}{
		{"unknown without refresh", time.Time{}, "", false},
		{"unknown with refresh", time.Time{}, "refresh", false},
		{"near expiry without refresh", now.Add(time.Second), "", false},
		{"near expiry with refresh", now.Add(time.Second), "refresh", true},
		{"expired without refresh", now.Add(-time.Second), "", true},
		{"fresh", now.Add(time.Hour), "refresh", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Credentials{AccessToken: "token", ExpiresAt: tc.expiry, RefreshToken: tc.refresh}
			if got := needsRenewal(a, c, now); got != tc.renew {
				t.Fatalf("needsRenewal = %v, want %v", got, tc.renew)
			}
		})
	}
	s := testStore(t)
	id := Identity("api.example", a)
	ctx := context.Background()
	if err := s.WithLock(ctx, id, func() error {
		return s.Save(id, Credentials{AccessToken: "token"})
	}); err != nil {
		t.Fatal(err)
	}
	p := Provider{Store: s}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example", nil)
	if err := p.Apply(ctx, req, a, nil); err != nil || req.Header.Get("Authorization") != "Bearer token" {
		t.Fatal("unknown expiry prevented use of unrenewable token", err)
	}
	status, err := p.Status(ctx, "api.example", a)
	if err != nil || !status.Saved || status.Valid || status.CanRenew {
		t.Fatal("unknown expiry reported as confirmed valid", status, err)
	}
}

func TestRefreshPersistenceFailure(t *testing.T) {
	s := testStore(t)
	keys := s.Keys.(*memoryKeys)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys.mu.Lock()
		keys.unavailable = true
		keys.mu.Unlock()
		testWrite(t, w, `{"access_token":"new-secret","token_type":"Bearer","refresh_token":"rotated-secret","expires_in":3600}`)
	}))
	defer server.Close()
	a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, ClientID: "app", TokenAuthMethod: "none"}
	ctx := context.Background()
	id := Identity("api.example", a)
	if err := s.WithLock(ctx, id, func() error {
		return s.Save(id, Credentials{RefreshToken: "old-refresh"})
	}); err != nil {
		t.Fatal(err)
	}
	p := Provider{Store: s, Client: server.Client()}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example", nil)
	err := p.Apply(ctx, req, a, nil)
	if err == nil || !strings.Contains(err.Error(), "knok auth login") || strings.Contains(err.Error(), "new-secret") || strings.Contains(err.Error(), "rotated-secret") {
		t.Fatal("missing safe recovery guidance", err)
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatal("used an unpersisted refreshed token")
	}
	keys.mu.Lock()
	keys.unavailable = false
	keys.mu.Unlock()
	got, err := s.Load(id)
	if err != nil || got.RefreshToken != "old-refresh" {
		t.Fatal("previous encrypted session was not preserved", err)
	}
}

func testWrite(t *testing.T, w http.ResponseWriter, value string) {
	t.Helper()
	if _, err := fmt.Fprint(w, value); err != nil {
		t.Error(err)
	}
}

func testWritef(t *testing.T, w http.ResponseWriter, format string, args ...any) {
	t.Helper()
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		t.Error(err)
	}
}

func testGet(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func TestUnknownExpiryDoesNotRotateRefreshToken(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		testWrite(t, w, `{"access_token":"unexpected","token_type":"Bearer"}`)
	}))
	defer server.Close()
	a := config.Auth{Type: "oauth2-authorization-code", TokenURL: server.URL, ClientID: "app", TokenAuthMethod: "none"}
	s := testStore(t)
	id := Identity("api.example", a)
	ctx := t.Context()
	if err := s.WithLock(ctx, id, func() error {
		return s.Save(id, Credentials{AccessToken: "initial", RefreshToken: "refresh"})
	}); err != nil {
		t.Fatal(err)
	}
	p := Provider{Store: s, Client: server.Client()}
	for range 3 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Apply(ctx, req, a, nil); err != nil || req.Header.Get("Authorization") != "Bearer initial" {
			t.Fatal("unknown expiry token not reused", err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unexpected token exchange")
	}
}

func TestBrowserLauncherReceivesLoginContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := config.Auth{Type: "oauth2-authorization-code", AuthorizeURL: "https://auth.example/authorize", RedirectURI: "http://127.0.0.1:0/callback", ClientID: "app", TokenAuthMethod: "none"}
	p := Provider{Store: testStore(t), OpenBrowser: func(launchCtx context.Context, _ string) error {
		cancel()
		if !errors.Is(launchCtx.Err(), context.Canceled) {
			t.Error("browser launcher did not inherit login cancellation")
		}
		return launchCtx.Err()
	}}
	if err := p.Login(ctx, "api.example", a, ""); err == nil {
		t.Fatal("canceled login succeeded")
	}
}
