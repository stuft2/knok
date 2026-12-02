package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stuft2/knok/internal/auth"
	"github.com/stuft2/knok/internal/config"
)

func (r Runner) runAuth(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(errOut, "knok:", err); return code }
	const help = "Usage: knok auth login|status|logout --host HOST [--config FILE] [--secret-stdin | --token-stdin]\nLogin saves a protected session. Status emits JSON. Logout deletes local credentials only.\n"
	if len(args) == 0 || args[0] == "--help" {
		if _, err := fmt.Fprint(out, help); err != nil {
			return fail(1, fmt.Errorf("write help"))
		}
		return 0
	}
	action := args[0]
	if action != "login" && action != "status" && action != "logout" {
		return fail(2, fmt.Errorf("unknown auth command"))
	}
	var host, path string
	secretStdin, tokenStdin := false, false
	for i := 1; i < len(args); i++ {
		name, value, has := strings.Cut(args[i], "=")
		switch name {
		case "--host", "--config":
			if !has {
				i++
				if i >= len(args) {
					return fail(2, fmt.Errorf("missing auth option value"))
				}
				value = args[i] //nolint:gosec // The preceding bounds check rejects missing values.
			}
			if value == "" {
				return fail(2, fmt.Errorf("empty auth option value"))
			}
			if name == "--host" {
				host = config.Hostname(value)
			} else {
				path = value
			}
		case "--secret-stdin", "--token-stdin":
			if has {
				return fail(2, fmt.Errorf("credential input options take no values"))
			}
			if name == "--secret-stdin" {
				secretStdin = true
			} else {
				tokenStdin = true
			}
		default:
			return fail(2, fmt.Errorf("unknown auth option (see knok auth --help)"))
		}
	}
	if host == "" || secretStdin && tokenStdin || (action != "login" && (secretStdin || tokenStdin)) {
		return fail(2, fmt.Errorf("auth requires --host and compatible input options"))
	}
	explicit := path != ""
	var err error
	if path == "" {
		path, err = config.DefaultPath()
		if err != nil {
			return fail(2, err)
		}
	}
	cfg, err := config.Load(path, explicit)
	if err != nil {
		return fail(2, err)
	}
	h, ok := cfg.Hosts[host]
	if !ok {
		return fail(2, fmt.Errorf("auth host must have an exact configuration entry"))
	}
	a := h.Auth
	if action == "login" {
		requiresSecret := a.Type != "oauth2-authorization-code" || a.TokenAuthMethod != "none"
		if a.Type == "bearer" {
			if !tokenStdin || secretStdin {
				return fail(2, fmt.Errorf("bearer login requires --token-stdin"))
			}
		} else if tokenStdin || secretStdin != requiresSecret {
			return fail(2, fmt.Errorf("login requires --secret-stdin for passwords, API keys, and confidential clients; public OAuth clients need no secret"))
		}
	}
	store := r.Store
	if store == nil {
		store = auth.DefaultStore(path)
	}
	provider := auth.Provider{Client: r.Client, Store: store, OpenBrowser: r.OpenBrowser}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	switch action {
	case "login":
		var value string
		if secretStdin || tokenStdin {
			value, err = auth.ReadSecret(ctx, in)
			if err != nil {
				return fail(1, err)
			}
		}
		if err := provider.Login(ctx, host, a, value); err != nil {
			return fail(1, err)
		}
		if _, err := fmt.Fprintln(out, "Saved protected session."); err != nil {
			return fail(1, fmt.Errorf("write session confirmation"))
		}
	case "status":
		status, err := provider.Status(ctx, host, a)
		if err != nil {
			return fail(1, err)
		}
		if err := json.NewEncoder(out).Encode(status); err != nil {
			return fail(1, fmt.Errorf("write session status"))
		}
	case "logout":
		if err := provider.Logout(ctx, host, a); err != nil {
			return fail(1, err)
		}
		if _, err := fmt.Fprintln(out, "Removed local session; provider tokens were not revoked."); err != nil {
			return fail(1, fmt.Errorf("write session confirmation"))
		}
	}
	return 0
}
