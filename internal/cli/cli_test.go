package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stuft2/knok/internal/auth"
	"github.com/stuft2/knok/internal/config"
)

func TestCredentialInputCancellation(t *testing.T) {
	for _, login := range []bool{false, true} {
		for _, deadline := range []bool{false, true} {
			t.Run(fmt.Sprintf("login=%t/deadline=%t", login, deadline), func(t *testing.T) {
				path := configFile(t, "api.example", "      type: bearer\n")
				in, writer, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = in.Close(); _ = writer.Close() })
				ctx, cancel := context.WithCancel(t.Context())
				if deadline {
					cancel()
					ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
				}
				defer cancel()
				args := []string{"--config", path, "--ephemeral", "--token-stdin", "https://api.example"}
				if login {
					args = []string{"auth", "login", "--config", path, "--host", "api.example", "--token-stdin"}
				}
				started := make(chan struct{})
				input := &observedCredentialInput{ReadCloser: in, started: started}
				done := make(chan int, 1)
				go func() { done <- (Runner{}).Run(ctx, args, input, io.Discard, io.Discard) }()
				select {
				case <-started:
				case <-time.After(time.Second):
					t.Fatal("credential read did not start")
				}
				if !deadline {
					cancel()
				}
				select {
				case code := <-done:
					if code != 1 {
						t.Fatalf("exit code = %d, want 1", code)
					}
				case <-time.After(time.Second):
					_ = writer.Close()
					<-done
					t.Fatal("credential read ignored cancellation or deadline")
				}
			})
		}
	}
}

type observedCredentialInput struct {
	io.ReadCloser
	started chan struct{}
	once    sync.Once
}

func (in *observedCredentialInput) Read(b []byte) (int, error) {
	in.once.Do(func() { close(in.started) })
	return in.ReadCloser.Read(b)
}

func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
}
func run(t *testing.T, r Runner, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := r.Run(context.Background(), args, strings.NewReader("stdin-data"), &out, &errOut)
	return code, out.String(), errOut.String()
}
func configFile(t *testing.T, host, auth string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "version: 2\nhosts:\n  " + host + ":\n    auth:\n" + auth
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestRequestCLI(t *testing.T) {
	isolate(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "knok/"+Version {
			t.Error("incorrect User-Agent")
		}
		if r.Method != "POST" || r.Header.Get("X-Test") != "yes" {
			t.Error("incorrect request")
		}
		var b bytes.Buffer
		if _, err := b.ReadFrom(r.Body); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Response", "yes")
		w.WriteHeader(http.StatusTeapot)
		testWrite(t, w, b.String())
	}))
	defer server.Close()
	code, out, errOut := run(t, Runner{}, server.URL, "-H", "X-Test: yes", "--data", "stdin-data", "--include")
	if code != 0 || errOut != "" || !strings.Contains(out, "418") || !strings.Contains(out, "X-Response: yes") || !strings.HasSuffix(out, "stdin-data") {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	target := filepath.Join(t.TempDir(), "response")
	code, out, errOut = run(t, Runner{}, "--header=X-Test: yes", "--data", "@-", "--output", target, server.URL)
	if code != 0 || out != "" || errOut != "" {
		t.Fatal(code, out, errOut)
	}
	b, err := os.ReadFile(target) //nolint:gosec // Read the response file in this test’s temporary directory.
	if err != nil || string(b) != "stdin-data" {
		t.Fatal("incorrect output file", err)
	}
	body := filepath.Join(t.TempDir(), "body")
	if err := os.WriteFile(body, []byte("from-file"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, Runner{}, server.URL, "-H", "X-Test: yes", "-d", "@"+body)
	if code != 0 || out != "from-file" || errOut != "" {
		t.Fatal(code, out, errOut)
	}
}
func TestAuthenticationSelection(t *testing.T) {
	isolate(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { testWrite(t, w, r.Header.Get("Authorization")) }))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: bearer\n")
	r := savedRunner(t, server.Client(), path, "configured")
	for _, tc := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"configured", nil, "Bearer configured"},
		{"disabled", []string{"--no-auth"}, ""},
		{"override", []string{"-H", "Authorization: Bearer explicit"}, "Bearer explicit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--config", path, server.URL}, tc.extra...)
			code, out, errOut := run(t, r, args...)
			if code != 0 || out != tc.want || errOut != "" {
				t.Fatal(code, out, errOut)
			}
		})
	}
	// Explicit Authorization bypasses the saved session.
	code, out, errOut := run(t, r, "--config", path, "-H", "Authorization: explicit", server.URL)
	if code != 0 || out != "explicit" || errOut != "" {
		t.Fatal(code, out, errOut)
	}
	unmatched := configFile(t, "unmatched.example", "      type: bearer\n")
	code, out, errOut = run(t, r, "--config", unmatched, server.URL)
	if code != 0 || out != "" || errOut != "" {
		t.Fatal("unmatched host got auth", code, out, errOut)
	}
}
func TestRedirectIsolation(t *testing.T) {
	isolate(t)
	var destHits atomic.Int32
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destHits.Add(1) }))
	defer dest.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, dest.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			testWrite(t, w, r.Header.Get("Authorization"))
		}
	}))
	defer source.Close()
	path := configFile(t, "127.0.0.1", "      type: bearer\n")
	r := savedRunner(t, source.Client(), path, "credential")
	code, out, errOut := run(t, r, "--config", path, "--location", source.URL+"/same")
	if code != 0 || out != "Bearer credential" || errOut != "" {
		t.Fatal(code, out, errOut)
	}
	code, out, errOut = run(t, r, "--config", path, source.URL+"/cross", "-i")
	if code != 0 || !strings.Contains(out, "302") || errOut != "" {
		t.Fatal("default followed redirect", code, out, errOut)
	}
	for _, endpoint := range []string{"/cross", "/loop"} {
		code, _, errOut = run(t, r, "--config", path, "--location", source.URL+endpoint)
		if code != 1 || errOut == "" || strings.Contains(errOut, "credential") {
			t.Fatal(code, errOut)
		}
	}
	if destHits.Load() != 0 {
		t.Fatal("credentials sent across origin")
	}
}
func TestInvalidArgumentsAndConfig(t *testing.T) {
	isolate(t)
	for _, args := range [][]string{
		{}, {"example.com"}, {"https://user:secret@example.com"}, {"https://example.com/#fragment"},
		{"--unknown"}, {"--timeout", "0", "https://example.com"}, {"-X"},
		{"-H", "Authorization: one", "-H", "authorization: two", "http://example.com"},
		{"-H", "X-Test: sensitive\r\nInjected: yes", "http://example.com"},
		{"--config", "/does/not/exist", "http://example.com"},
		{"http://example.com", "http://other.example"},
	} {
		code, out, errOut := run(t, Runner{}, args...)
		if code != 2 || out != "" || errOut == "" || strings.Contains(errOut, "sensitive") || strings.Contains(errOut, "secret") {
			t.Fatalf("args %v: %d %q %q", args, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"--help"}, {"--version"}} {
		code, out, errOut := run(t, Runner{}, args...)
		if code != 0 || !strings.Contains(out, "knok") || errOut != "" {
			t.Fatal(code, out, errOut)
		}
	}
}
func TestNoConfiguredCredentialsOverHTTP(t *testing.T) {
	isolate(t)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: bearer\n")
	code, _, errOut := run(t, Runner{}, "--config", path, server.URL)
	if code != 1 || !strings.Contains(errOut, "HTTPS") || hits.Load() != 0 {
		t.Fatal(code, errOut)
	}
}
func TestTimeout(t *testing.T) {
	isolate(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	code, _, errOut := run(t, Runner{}, "--timeout", "50ms", server.URL)
	if code != 1 || !strings.Contains(errOut, "timed out") {
		t.Fatal(code, errOut)
	}
}
func TestSameOrigin(t *testing.T) {
	// This is additionally covered over real HTTP redirects above; these cases
	// protect normalization and the scheme boundary without external DNS.
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://EXAMPLE.com/", "https://example.com:443/", true},
		{"https://example.com/", "http://example.com/", false},
		{"https://example.com/", "https://sub.example.com/", false},
	} {
		a, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.a, nil)
		b, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.b, nil)
		if sameOrigin(a.URL, b.URL) != tc.want {
			t.Fatal(tc)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("output unavailable") }
func TestOutputFailure(t *testing.T) {
	isolate(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { testWrite(t, w, "response") }))
	defer server.Close()
	var diagnostics bytes.Buffer
	code := (Runner{}).Run(context.Background(), []string{server.URL}, strings.NewReader(""), brokenWriter{}, &diagnostics)
	if code != 1 || diagnostics.Len() == 0 {
		t.Fatal("output failure ignored", code, diagnostics.String())
	}
}

func TestAPIKeySelection(t *testing.T) {
	isolate(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testWrite(t, w, r.Header.Get("X-API-Key"))
	}))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: api-key\n      header: X-API-Key\n")
	for _, tc := range []struct {
		name, key, want string
		args            []string
		code            int
	}{
		{"configured", "synthetic-key", "synthetic-key", nil, 0},
		{"missing", "", "", nil, 1},
		{"invalid", "synthetic key", "", nil, 1},
		{"override", "", "explicit", []string{"-H", "x-api-key: explicit"}, 0},
		{"empty override", "", "", []string{"-H", "X-API-Key:"}, 0},
		{"authorization bypass", "", "", []string{"-H", "Authorization: explicit"}, 0},
		{"disabled", "", "", []string{"--no-auth"}, 0},
		{"duplicates", "", "", []string{"-H", "X-API-Key: one", "-H", "x-api-key: two"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--config", path, server.URL}, tc.args...)
			runner := Runner{Client: server.Client(), Store: cliStore(t)}
			if tc.key != "" {
				cfg, err := config.Load(path, true)
				if err != nil {
					t.Fatal(err)
				}
				id := auth.Identity("127.0.0.1", cfg.Hosts["127.0.0.1"].Auth)
				if err := runner.Store.WithLock(context.Background(), id, func() error { return runner.Store.Save(id, auth.Credentials{Secret: tc.key}) }); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errOut := run(t, runner, args...)
			if code != tc.code || out != tc.want {
				t.Fatal(code, out, errOut)
			}
			if strings.Contains(errOut, "synthetic") {
				t.Fatal("credential exposed")
			}
		})
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("HTTP request should be blocked") }))
	defer plain.Close()
	if code, _, _ := run(t, Runner{}, "--config", path, plain.URL); code != 1 {
		t.Fatal("HTTP accepted")
	}
	unmatched := configFile(t, "unmatched.example", "      type: api-key\n      header: X-API-Key\n")
	if code, out, errOut := run(t, Runner{Client: server.Client()}, "--config", unmatched, server.URL); code != 0 || out != "" {
		t.Fatal(code, out, errOut)
	}
}

type cliKeys struct {
	mu     sync.Mutex
	values map[string]string
}

func (k *cliKeys) Get(s, a string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.values[s+a]
	if !ok {
		return "", auth.ErrKeyMissing
	}
	return v, nil
}
func (k *cliKeys) Set(s, a, v string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.values[s+a] = v
	return nil
}
func (k *cliKeys) Delete(s, a string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.values, s+a)
	return nil
}
func cliStore(t *testing.T) *auth.Store {
	return &auth.Store{Dir: filepath.Join(t.TempDir(), "sessions"), Keys: &cliKeys{values: map[string]string{}}}
}
func savedRunner(t *testing.T, client *http.Client, path, value string) Runner {
	t.Helper()
	r := Runner{Client: client, Store: cliStore(t)}
	cfg, err := config.Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Hosts["127.0.0.1"].Auth
	if err := (auth.Provider{Client: client, Store: r.Store}).Login(context.Background(), "127.0.0.1", a, value); err != nil {
		t.Fatal(err)
	}
	return r
}

type unreadable struct{}

func (unreadable) Read([]byte) (int, error) { return 0, errors.New("sensitive read error") }
func TestStdinConflictBeforeSideEffects(t *testing.T) {
	for _, args := range [][]string{
		{"--token-stdin", "--ephemeral", "-d", "@-", "https://example.com"},
		{"--secret-stdin", "--token-stdin", "--ephemeral", "https://example.com"},
		{"--token-stdin", "https://example.com"},
		{"--ephemeral", "https://example.com"},
		{"--secret-stdin", "--ephemeral", "--no-auth", "https://example.com"},
	} {
		var out, diag bytes.Buffer
		if code := (Runner{}).Run(context.Background(), args, unreadable{}, &out, &diag); code != 2 || strings.Contains(diag.String(), "sensitive") {
			t.Fatal(code, diag.String())
		}
	}
}
func TestEphemeralRequestsDoNotTouchSavedSessions(t *testing.T) {
	isolate(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { testWrite(t, w, r.Header.Get("Authorization")) }))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: bearer\n")
	// An unusable store proves ephemeral mode never touches keyring/storage.
	runner := Runner{Client: server.Client(), Store: &auth.Store{}}
	code, out, diag := run(t, runner, "--config", path, "--token-stdin", "--ephemeral", server.URL)
	if code != 0 || out != "Bearer stdin-data" || diag != "" {
		t.Fatal(code, out, diag)
	}
}
func TestLoginStatusLogoutAndBodyStdin(t *testing.T) {
	isolate(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer stdin-data" {
			t.Error("wrong auth")
		}
		testWrite(t, w, "ok")
	}))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: bearer\n")
	r := Runner{Client: server.Client(), Store: cliStore(t)}
	for _, args := range [][]string{
		{"auth", "login", "--host", "127.0.0.1", "--config", path, "--token-stdin"},
		{"auth", "status", "--host", "127.0.0.1", "--config", path},
		{"--config", path, "-d", "@-", server.URL},
		{"auth", "logout", "--host", "127.0.0.1", "--config", path},
	} {
		code, out, diag := run(t, r, args...)
		if code != 0 || diag != "" || strings.Contains(out, "stdin-data") {
			t.Fatal(code, out, diag)
		}
	}
	code, _, diag := run(t, r, "--config", path, server.URL)
	if code != 1 || !strings.Contains(diag, "login") {
		t.Fatal(code, diag)
	}
}

func TestEphemeralClientCredentialsAndBasic(t *testing.T) {
	isolate(t)
	var tokenCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokenCalls.Add(1)
			_, secret, _ := r.BasicAuth()
			if secret != "stdin-data" {
				t.Error("wrong secret")
			}
			testWrite(t, w, `{"access_token":"transient","token_type":"Bearer","expires_in":3600}`)
			return
		}
		testWrite(t, w, r.Header.Get("Authorization"))
	}))
	defer server.Close()
	path := configFile(t, "127.0.0.1", "      type: oauth2-client-credentials\n      client_id: app\n      token_url: "+server.URL+"/token\n")
	r := Runner{Client: server.Client(), Store: &auth.Store{}}
	for range 2 {
		code, out, diag := run(t, r, "--config", path, "--secret-stdin", "--ephemeral", server.URL)
		if code != 0 || out != "Bearer transient" || diag != "" {
			t.Fatal(code, out, diag)
		}
	}
	if tokenCalls.Load() != 2 {
		t.Fatal("ephemeral token reused")
	}
	path = configFile(t, "127.0.0.1", "      type: basic\n      username: user\n")
	if code, out, diag := run(t, r, "--config", path, "--secret-stdin", "--ephemeral", server.URL); code != 0 || !strings.HasPrefix(out, "Basic ") || diag != "" {
		t.Fatal(code, out, diag)
	}
}

func testWrite(t *testing.T, w http.ResponseWriter, value string) {
	t.Helper()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := fmt.Fprint(w, value); err != nil { //nolint:gosec // Test-only echo preserves exact response bytes; the response is plain text, not HTML.
		t.Error(err)
	}
}

func TestHTTPFailureFlags(t *testing.T) {
	isolate(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/missing")
			w.WriteHeader(http.StatusFound)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		testWrite(t, w, "payload")
	}))
	defer server.Close()

	for _, tc := range []struct {
		name, path, flag string
		follow, keep     bool
		status, code     int
	}{
		{"default", "/missing", "", false, true, 404, 0},
		{"fail client error", "/missing", "--fail", false, false, 404, 22},
		{"fail server error", "/unavailable", "-f", false, false, 503, 22},
		{"keep client error", "/missing", "--fail-with-body", false, true, 404, 22},
		{"keep server error", "/unavailable", "--fail-with-body", false, true, 503, 22},
		{"fail success", "/", "--fail", false, true, 200, 0},
		{"keep success", "/", "--fail-with-body", false, true, 200, 0},
		{"redirect disabled", "/redirect", "--fail", false, true, 302, 0},
		{"redirect suppresses final body", "/redirect", "--fail", true, false, 404, 22},
		{"redirect keeps final body", "/redirect", "--fail-with-body", true, true, 404, 22},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--include", server.URL + tc.path}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			if tc.follow {
				args = append(args, "--location")
			}
			wantBody, wantDiagnostics := "", ""
			if tc.keep {
				wantBody = "payload"
			}
			if tc.code == 22 {
				wantDiagnostics = fmt.Sprintf("knok: HTTP status %d\n", tc.status)
			}
			code, stdout, diagnostics := run(t, Runner{}, args...)
			headers, body, ok := strings.Cut(stdout, "\r\n\r\n")
			if code != tc.code || diagnostics != wantDiagnostics || !ok ||
				!strings.HasPrefix(headers, fmt.Sprintf("HTTP/1.1 %d ", tc.status)) || body != wantBody {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, diagnostics)
			}

			path := filepath.Join(t.TempDir(), "response")
			code, out, diagnostics := run(t, Runner{}, append(args, "--output", path)...)
			content, err := os.ReadFile(path) //nolint:gosec // The response path is under this test’s temporary directory.
			_, body, ok = strings.Cut(string(content), "\r\n\r\n")
			if err != nil || code != tc.code || out != "" || diagnostics != wantDiagnostics || !ok || body != wantBody {
				t.Fatalf("exit %d, stdout %q, stderr %q, file %q, read error %v", code, out, diagnostics, content, err)
			}
		})
	}
}

func TestHTTPFailureFlagConflict(t *testing.T) {
	for _, flag := range []string{"--fail", "-f"} {
		code, out, diagnostics := run(t, Runner{}, flag, "--fail-with-body", "http://example.com")
		if code != 2 || out != "" || !strings.Contains(diagnostics, "mutually exclusive") {
			t.Fatalf("with %s: exit %d, stdout %q, stderr %q", flag, code, out, diagnostics)
		}
	}
}
